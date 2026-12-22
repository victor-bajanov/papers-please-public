// SPDX-License-Identifier: BUSL-1.1
/**
 * A pending signing approval made through the real `createSignApproval`
 * (plan P6, P10), for the page, offer and `/grants` tests: a fresh active
 * device of the object's own user (allowed every entry), a sign request
 * from `ssh-sign.ts` (fixed seeds, public test data), and a policy with
 * signing and standing approvals on.
 */
import { b64urlEncode, deviceIdOf, type DirectoryUser } from "@papers-please/contract";
import { DEFAULT_POLICY, type SignPolicy, type StandingPolicy, type TenantPolicy } from "../../src/tenant/policy";
import { insertDevice } from "../../src/user/devices";
import { createSignApproval } from "../../src/user/sign-service";
import type { UserState } from "../../src/user/state";
import { APPROVER, fakePush, recordingPort } from "../user/approval-fixtures";
import { hashOnlyWire, loginWire, signBody, sshsigWire, COMMIT, type EdKey, type LoginOpts, type SshsigOpts } from "./ssh-sign";

/** A policy with standing approvals and signing on (`standing` and `sign` overrides). */
export function signPolicy(sign: Partial<SignPolicy> = {}, standing: Partial<StandingPolicy> = {}): TenantPolicy {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  return {
    ...p,
    version: 1,
    // generous limits: a test may hold several open approvals at once
    limits: { ...p.limits, openPerUser: 20, createdPer10Min: 50, createdPerDay: 200, createdPerDeploymentPer10Min: 50 },
    standing: { ...p.standing, enabled: true, minNotify: "history", minAssurance: "software", ...standing },
    sign: { ...p.sign, enabled: true, minAssurance: "software", ...sign },
  } as TenantPolicy;
}

/** A tag object whose texts are markers. */
export const TAG = new TextEncoder().encode(`object ${"c".repeat(40)}\ntype commit\ntag v-marker\ntagger T <t@example.invalid> 1765900000 +1100\n\ntag-message-marker\n`);

export type SignPendingShape =
  | { purpose: "login"; opts?: LoginOpts }
  | { purpose: "sshsig"; opts?: SshsigOpts }
  /** A hash-only SSHSIG (SB28a): the agent socket's, with `hops` forwarding binds. */
  | { purpose: "hash"; opts?: { namespace?: string; hops?: number; message?: Uint8Array } };

export interface SignPending {
  approvalId: string;
  deviceId: string;
  /** The signing key's fingerprint. */
  keyFingerprint: string;
  /** The host keys of a login, first hop first; [] for sshsig. */
  hosts: EdKey[];
  wire: Record<string, unknown>;
}

/** A fresh active device of `s`'s user, with `assurance`. */
export async function newSignDevice(s: UserState, assurance: "enclave-app-bound" | "tpm" | "software" = "enclave-app-bound"): Promise<string> {
  const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  const deviceId = await deviceIdOf(point);
  const r = insertDevice(s, { deviceId, publicKey: b64urlEncode(point), name: "laptop", assurance, platform: "macos", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: ["*"] });
  if (!r.ok) throw new Error(r.code);
  return deviceId;
}

/** A pending tier-2 signing approval in `s` (its device made fresh unless `deviceId` is given). */
export async function signPending(s: UserState, shape: SignPendingShape, o: { policy?: TenantPolicy; deviceId?: string; host?: string } = {}): Promise<SignPending> {
  const deviceId = o.deviceId ?? (await newSignDevice(s));
  const made =
    shape.purpose === "login"
      ? await loginWire(shape.opts)
      : shape.purpose === "hash"
        ? await hashOnlyWire(shape.opts)
        : { ...(await sshsigWire({ message: COMMIT, ...shape.opts })), hosts: [] as EdKey[] };
  const r = await createSignApproval(
    s,
    {
      verified: { keyid: deviceId, nonce: b64urlEncode(crypto.getRandomValues(new Uint8Array(16))), created: Math.floor(s.now() / 1000) },
      body: await signBody(deviceId, made.wire),
      tenant: { slug: s.who.tenant, host: o.host ?? "approve-acme.example.test" },
      policy: o.policy ?? signPolicy(),
      approver: { ...APPROVER, userId: s.who.userId } as DirectoryUser,
      approverStale: false,
    },
    { fetch: fakePush().fetch, auditPort: recordingPort() },
  );
  if (!("status" in r) || r.status !== "pending") throw new Error(`sign approval not pending: ${JSON.stringify(r)}`);
  return { approvalId: r.approvalId, deviceId, keyFingerprint: made.key.fingerprint, hosts: made.hosts, wire: made.wire };
}
