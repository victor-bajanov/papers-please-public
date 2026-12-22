// SPDX-License-Identifier: BUSL-1.1
/**
 * `AUDIT {json}` log lines of the vault Worker (plan §5 "Vault audit", V2).
 * This is the only module in the vault Worker that writes to the log stream.
 *
 * The line is a closed, typed field set built from an allow-list: only the
 * fields of `AuditEntry` are read; the principal, session, grant, entry ref,
 * host, device id and approval id are written only as 12-hex digests (the contract's `approvalRef`,
 * the approvals Worker's `ref12`, so the two log streams join); `code` must be one of a fixed
 * set; `consumer` must be a deployment name; `tenant` must be a tenant slug.
 *
 * `vault.device-release` (phase 4b P4B-08) is one line per answered
 * `POST /device/v1/release`: `tenant`, `deviceRef`, `approvalRef`,
 * `code` (a release code or the PROTOCOL.md §13.9 error name), `count`
 * (values released) and `ms`.
 *
 * `vault.release-set` (RS-11, plan RS27) is exactly one line per
 * `releaseSet` call, success or refusal: the caller's refs, `setRef` (the
 * set ref) and `siteRef` (the site), each as a 12-hex digest like every other
 * ref, `count` (the set's host count), `code`, `ms`, and the readiness keys.
 * No host of the set is written, not even as a digest.
 *
 * `vault.device-sign` (ssh-agent plan SB25) is one line per answered
 * `POST /device/v1/sign`: `tenant`, `deviceRef`, `approvalRef`, `entryRef`,
 * the signing key's `keyFingerprint` (OpenSSH `SHA256:` form), `algorithm`,
 * `purpose`, then for a login `hostKeyRef` (the destination host key's
 * fingerprint) and `hops` (the forwarding hops' count), or for an SSHSIG
 * `namespace` and `repoRef` (the first 16 hex of SHA-256 over
 * `LP(root) ‖ OPT(origin)`, computed here: a repo path can name a person),
 * then `code`, `ms` and the readiness keys. Never the signed data, the
 * message, a signature or the SSH user name: there is no field for them.
 *
 * `vault.list`, `vault.release`, `vault.release-set`, `vault.device-release` and `vault.device-sign` may also carry
 * `connect` (the Connect port's readiness: `"warm"`, `"cold"` or
 * `"timeout"`) and `readyMs` (the wait for it, an integer under 60 000)
 * (plan C13). Never a value, a name, a ref, a key, a header
 * or the request text. There is no field for a value,
 * a field name, a label, a locator, a token or an error message, so none can
 * reach a line. Control, format and separator characters are escaped
 * (P1 decision 20). Formatting never throws: a field of the wrong type is
 * dropped, an unknown event becomes `"unknown"`.
 */
import {
  approvalRef,
  concat,
  DEVICE_HTTP_ERRORS,
  DEVICE_RELEASE_CODES,
  DEVICE_SIGN_CODES,
  hex,
  lp,
  opt,
  RELEASE_REFUSAL_CODES,
  sha256,
  SIGN_LIMITS,
  SIGN_PURPOSES,
  SSH_SIGN_ALGORITHMS,
  type DeviceHttpError,
  type DeviceReleaseCode,
  type DeviceSignCode,
  type ReleaseRefusalCode,
  type SignPurpose,
  type SshSignAlgorithm,
} from "@papers-please/contract";
import { NAME, TENANT_SLUG } from "../config/shared";
import type { Env } from "../env";
import { VAULT_REFUSAL_CODES, type VaultRefusalCode } from "../util/errors";

export const AUDIT_EVENTS = Object.freeze(["vault.hello", "vault.list", "vault.release", "config.invalid", "consumer.registry-mismatch", "vault.device-release", "vault.release-set", "vault.device-sign"] as const);

export type AuditEvent = (typeof AUDIT_EVENTS)[number];

/**
 * The PROTOCOL.md §13.9 error names a device release can be answered with:
 * the contract's `DEVICE_HTTP_ERRORS` keys. test/audit/log-line.test.ts pins
 * the eight names, so a contract addition cannot widen this allow-list unseen.
 */
export type DeviceHttpCode = DeviceHttpError;

/** Outcome codes: success, a release refusal, a `ConsumerApi` refusal, or a device release code or HTTP error name. */
export type AuditCode = "ok" | ReleaseRefusalCode | VaultRefusalCode | DeviceReleaseCode | DeviceSignCode | DeviceHttpCode;

/** Every key a line can carry. */
export const AUDIT_KEYS = Object.freeze([
  "deployment",
  "event",
  "consumer",
  "principalRef",
  "sessionRef",
  "grantRef",
  "entryRef",
  "hostRef",
  "tenant",
  "deviceRef",
  "approvalRef",
  "setRef",
  "siteRef",
  "code",
  "count",
  "ms",
  "connect",
  "readyMs",
  "keyFingerprint",
  "algorithm",
  "purpose",
  "hostKeyRef",
  "hops",
  "namespace",
  "repoRef",
] as const);

/** The readiness values `connect` may carry (plan C6, C13). */
export const AUDIT_CONNECT_STATES = Object.freeze(["warm", "cold", "timeout"] as const);

export type AuditConnectState = (typeof AUDIT_CONNECT_STATES)[number];

/** An OpenSSH SHA-256 fingerprint (unpadded standard base64). */
const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
/** An SSHSIG namespace (contract SB9). */
const NAMESPACE = new RegExp(`^[\\x21-\\x7e]{1,${SIGN_LIMITS.namespace}}$`);
const ALGORITHMS: ReadonlySet<string> = new Set(SSH_SIGN_ALGORITHMS);
/** The namespaces written as given; any other valid one is written as `other`. */
const KNOWN_NAMESPACES: ReadonlySet<string> = new Set(["git", "file"]);
const PURPOSES: ReadonlySet<string> = new Set(SIGN_PURPOSES);
const REPO_KEYS: ReadonlySet<string> = new Set(["root", "origin"]);

/** `repoRef` (SB25): the first 16 hex of SHA-256 over `LP(root) ‖ OPT(origin)`; null unless `repo` is a plain object of own string data members `root` and optional `origin`. */
async function repoRefOf(repo: unknown): Promise<string | null> {
  try {
    if (typeof repo !== "object" || repo === null || Array.isArray(repo)) return null;
    const names = Object.getOwnPropertyNames(repo);
    if (!names.every((k) => REPO_KEYS.has(k)) || Object.getOwnPropertySymbols(repo).length !== 0) return null;
    const read = (k: string): unknown => {
      const d = Object.getOwnPropertyDescriptor(repo, k);
      return d === undefined ? undefined : "value" in d ? d.value : null;
    };
    const root = read("root");
    const origin = read("origin");
    if (typeof root !== "string" || (origin !== undefined && typeof origin !== "string")) return null;
    return hex(await sha256(concat(lp(wellFormed(root)), opt(origin === undefined ? undefined : wellFormed(origin))))).slice(0, 16);
  } catch {
    return null;
  }
}

/** `readyMs` is written only below this (the C6 limit is 6 500). */
const READY_MS_LIMIT = 60_000;

export interface AuditEntry {
  event: AuditEvent;
  /** The consumer's deployment name (from props); dropped unless it is a valid deployment name. */
  consumer?: string;
  /** Written as `principalRef`. */
  principal?: string;
  /** The contract's session ref; re-digested to 12 hex. */
  sessionRef?: string;
  /** Written as `grantRef`. */
  grantId?: string;
  /** The entry ref; written as `entryRef`. */
  ref?: string;
  /** Written as `hostRef`. */
  host?: string;
  /** The tenant slug; dropped unless it is one. */
  tenant?: string;
  /** A `pp` device id; written as `deviceRef`. */
  deviceId?: string;
  /** A device approval's id; written as `approvalRef`. */
  approvalId?: string;
  /** A site release set's ref (64 hex); written as `setRef`, re-digested to 12 hex. */
  setRef?: string;
  /** A site release set's site; written as `siteRef`. */
  site?: string;
  code?: AuditCode;
  /** Entries listed, fields released, or a release set's host count. */
  count?: number;
  /** Elapsed milliseconds, rounded. */
  ms?: number;
  /** The Connect port's readiness; dropped unless one of `AUDIT_CONNECT_STATES`. */
  connect?: AuditConnectState;
  /** Milliseconds waited for readiness; dropped unless an integer in 0..59 999. */
  readyMs?: number;
  /** The signing key's OpenSSH fingerprint (`SHA256:` + 43 base64); dropped unless it is one. */
  keyFingerprint?: string;
  /** A signing algorithm of the contract list; dropped otherwise. */
  algorithm?: SshSignAlgorithm;
  /** `login` or `sshsig`; dropped otherwise. */
  purpose?: SignPurpose;
  /** A login's destination host key fingerprint, in the `keyFingerprint` form. */
  hostKeyRef?: string;
  /** A login's forwarding hops: an integer 0..7 (at most 8 binds). */
  hops?: number;
  /** An SSHSIG namespace: 1..64 printable ASCII without space; written as given only for `git` and `file`, else as `other`. */
  namespace?: string;
  /** An SSHSIG's repo as the device reported it; written only as `repoRef`. Own data members `root` (and `origin`), strings. */
  repo?: { root: string; origin?: string };
}

const EVENTS: ReadonlySet<string> = new Set(AUDIT_EVENTS);
const CONNECT_STATES: ReadonlySet<string> = new Set(AUDIT_CONNECT_STATES);
const CODES: ReadonlySet<string> = new Set<string>(["ok", ...RELEASE_REFUSAL_CODES, ...VAULT_REFUSAL_CODES, ...DEVICE_RELEASE_CODES, ...DEVICE_SIGN_CODES, ...Object.keys(DEVICE_HTTP_ERRORS)]);
/** Ref fields: logged only as `approvalRef(value)` under the mapped key. */
const REF_FIELDS = {
  principal: "principalRef",
  sessionRef: "sessionRef",
  grantId: "grantRef",
  ref: "entryRef",
  host: "hostRef",
  deviceId: "deviceRef",
  approvalId: "approvalRef",
  setRef: "setRef",
  site: "siteRef",
} as const;

// UNSAFE_CHARS, escapeUnsafe, LONE_SURROGATE and wellFormed are copies of packages/approval/src/audit/log-line.ts,
// kept in step by hand (S22: the vault never imports from the approvals package).

/** Controls (C0, DEL, C1), format characters and line/paragraph separators, each written as `\uXXXX`. */
const UNSAFE_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

function escapeUnsafe(json: string): string {
  return json.replace(UNSAFE_CHARS, (c) => {
    let out = "";
    for (let i = 0; i < c.length; i++) out += `\\u${c.charCodeAt(i).toString(16).padStart(4, "0")}`;
    return out;
  });
}

/** Lone surrogates, which UTF-8 cannot carry. */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

function wellFormed(s: string): string {
  return s.replace(LONE_SURROGATE, "�");
}

/** The longest deployment name written (an operator var); longer is cut. */
const DEPLOYMENT_MAX = 64;

type LogEnv = Pick<Env, "DEPLOYMENT_NAME">;

/** The line `auditLine` writes. */
export async function formatAuditLine(env: LogEnv, entry: AuditEntry): Promise<string> {
  const e = (typeof entry === "object" && entry !== null ? entry : {}) as unknown as Record<string, unknown>;
  const dep = typeof env?.DEPLOYMENT_NAME === "string" ? wellFormed(env.DEPLOYMENT_NAME).slice(0, DEPLOYMENT_MAX) : "unknown";
  const out: Record<string, unknown> = {
    deployment: dep,
    event: typeof e.event === "string" && EVENTS.has(e.event) ? e.event : "unknown",
  };
  // the registry's deployment-name rule
  if (typeof e.consumer === "string" && NAME.test(e.consumer)) out.consumer = e.consumer;
  if (typeof e.tenant === "string" && TENANT_SLUG.test(e.tenant)) out.tenant = e.tenant;
  const refs = await Promise.all(
    Object.entries(REF_FIELDS).map(async ([k, refKey]) => {
      const v = e[k];
      return typeof v === "string" ? ([refKey, await approvalRef(wellFormed(v))] as const) : null;
    }),
  );
  for (const r of refs) if (r !== null) out[r[0]] = r[1];
  if (typeof e.code === "string" && CODES.has(e.code)) out.code = e.code;
  if (typeof e.count === "number" && Number.isSafeInteger(e.count) && e.count >= 0) out.count = e.count;
  if (typeof e.ms === "number" && Number.isFinite(e.ms) && e.ms >= 0) out.ms = Math.round(e.ms);
  if (typeof e.connect === "string" && CONNECT_STATES.has(e.connect)) out.connect = e.connect;
  if (typeof e.readyMs === "number" && Number.isSafeInteger(e.readyMs) && e.readyMs >= 0 && e.readyMs < READY_MS_LIMIT) out.readyMs = e.readyMs;
  if (typeof e.keyFingerprint === "string" && FINGERPRINT.test(e.keyFingerprint)) out.keyFingerprint = e.keyFingerprint;
  if (typeof e.algorithm === "string" && ALGORITHMS.has(e.algorithm)) out.algorithm = e.algorithm;
  if (typeof e.purpose === "string" && PURPOSES.has(e.purpose)) out.purpose = e.purpose;
  if (typeof e.hostKeyRef === "string" && FINGERPRINT.test(e.hostKeyRef)) out.hostKeyRef = e.hostKeyRef;
  if (typeof e.hops === "number" && Number.isSafeInteger(e.hops) && e.hops >= 0 && e.hops < SIGN_LIMITS.binds) out.hops = e.hops;
  // a namespace is chosen by the requester: only the two well-known ones are written as given (security review L1)
  if (typeof e.namespace === "string" && NAMESPACE.test(e.namespace)) out.namespace = KNOWN_NAMESPACES.has(e.namespace) ? e.namespace : "other";
  if (e.repo !== undefined) {
    const r = await repoRefOf(e.repo);
    if (r !== null) out.repoRef = r;
  }
  return `AUDIT ${escapeUnsafe(JSON.stringify(out))}`;
}

/** Writes one `AUDIT` line for `entry`. */
export async function auditLine(env: LogEnv, entry: AuditEntry): Promise<void> {
  console.log(await formatAuditLine(env, entry));
}
