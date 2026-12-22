// SPDX-License-Identifier: Apache-2.0
/**
 * The Display and action sentence of a sign request (plan SB16, card "What
 * the approval page can show"), built by the server from the facts
 * `checkSignRequest` derived and its own device row; `displayDigest` is the
 * contract's `displayDigestHex`. Only derived facts are shown: fingerprints
 * and types of the key and host keys, the user name and namespace parsed
 * from the signed bytes, the message's SHA-256, git details parsed from the
 * message; the repository is marked as reported by the device (D15). Never
 * the data, the message or a signature.
 *
 * Text from the bytes or the device is quoted with `q` (printable ASCII)
 * and cut with `…` to fit its field; fingerprints and hashes are never cut.
 *
 *   action    login   "Sign an SSH login to <dest fp> on <device>" | "Sign a forwarded SSH login to …"
 *             sshsig  "Sign a git commit|a git tag|git data on <device>" | "Sign `<ns>` data on <device>"
 *             (no repository in the action: the repo is the device's report, marked as such in the facts)
 *   headline  "<what> with an Ed25519 key | a hybrid post-quantum key on <device>, <assurance> key"
 *   items     login: "via <fp> (<type>)"… then "to <fp> (<type>)"; commit: "parent (from the signed commit) <hash>"…;
 *             tag: "object (from the signed tag) <hash>"; and "origin (reported by the device): <origin>"
 *   facts     key, vault entry, device; login: user, destination, forwarded, algorithm
 *             (a plain `publickey` login, not hostbound, has the fixed warning first: sec-final M1);
 *             sshsig: namespace, message SHA-256, repository (reported by the device),
 *             author and message (from the signed commit) | tag (from the signed tag)
 *   key       "<fp> (<type>)", or with a vault title "<fp> (<type>), vault title '<title>'": the title
 *             through `q`, always delimited, cut with `…` after the fingerprint, never before it; it
 *             never reaches the action, headline, items or another fact
 *
 * A hash-only sshsig (SB28a) has no message: its Display shows the fixed
 * warning first, then key, entry and device, the namespace, the hash
 * algorithm and the full hash in groups of 8 hex digits (so it can be
 * compared out of band, start and end alike), and the hops of a bound
 * connection, or "no session bind" (never "local": nothing checked that);
 * one item per hop, `via <fp> (<type>)`.
 *
 *   action    "Sign forwarded git data|`<ns>` data, known only by its hash, on <device>" with binds,
 *             "Sign git data|`<ns>` data, known only by its hash, no session bind, on <device>" without
 *   facts     warning, key, vault entry, device, namespace, hash algorithm, hash, forwarded
 *
 * Every git detail is labelled with its source (plan §4 invariant 3): parsed from the signed commit or tag
 * bytes, so it describes what is signed, but its content is the requester's.
 */
import { displayDigestHex } from "../display.js";
import { LIMITS } from "../limits.js";
import type { Display } from "../provider.js";
import { ASSURANCES, isDeviceName } from "../pp/binding.js";
import { invalid, isWellFormed } from "../pp/bytes.js";
import type { DeviceLabel } from "../pp/display.js";
import { q } from "../pp/quote.js";
import { VAULT_LIMITS } from "../vault.js";
import { isCheckedSignFacts, type SignFacts, type SshKeyFacts } from "./sign-request.js";

export interface SignDisplay {
  display: Display;
  action: string;
  displayDigest: string;
}

/**
 * The fixed warning of a login signed with plain `publickey` (not
 * hostbound; sec-final M1), shown first among its facts: its signed data
 * binds no host key, so the destination shown is only the key that vouched
 * for the session. A hostbound login has no warning.
 */
export const SSH_LOGIN_NOT_HOSTBOUND_WARNING =
  "This login is not bound to the server's host key. A program on your device could use this approval at a different server than the one named. Approve only if you started this login yourself.";

/** The fixed warning of a hash-only sshsig (SB28a), shown first among its facts. */
export const SSHSIG_HASH_ONLY_WARNING = "Only the hash of what will be signed is known. If you did not start this or do not recognise it, do not approve.";

/**
 * The `forwarded` fact of a hash-only sshsig with no session bind: what is known, not "local" (an OpenSSH
 * client before 8.9, another client, or a relay of the socket file forwards without binding).
 */
const SSHSIG_NO_BIND = "no session bind (local, or forwarded by a client that does not bind)";

/** Lower-case hex in groups of 8, space separated. */
function grouped(h: string): string {
  return (h.match(/.{1,8}/g) ?? []).join(" ");
}

/** Longest quoted namespace inside the action sentence. */
const PART_MAX = 24;
/**
 * Limits of the contract's `LIMITS`, read once at module load: `LIMITS` is not frozen at run time, so these
 * stay fixed after load (as in ../pp/display.ts).
 */
const MAX_ACTION = LIMITS.action;
const MAX_HEADLINE = LIMITS.display.headline;
const MAX_ITEMS = LIMITS.display.items;
const MAX_ITEM = LIMITS.display.item;
const MAX_FACTS = LIMITS.display.facts;
const MAX_FACT_LABEL = LIMITS.display.factLabel;
const MAX_FACT_VALUE = LIMITS.display.factValue;
const MAX_KEY_LABEL = VAULT_LIMITS.label;

const KEY_LABELS: Record<string, string> = {
  "ssh-ed25519": "Ed25519",
  "ssh-mldsa44-ed25519": "hybrid post-quantum",
  "ecdsa-sha2-nistp256": "ECDSA P-256",
  "ecdsa-sha2-nistp384": "ECDSA P-384",
  "ecdsa-sha2-nistp521": "ECDSA P-521",
  "ssh-rsa": "RSA",
};

function label(type: string): string {
  return KEY_LABELS[type] ?? q(type);
}

function keyText(k: SshKeyFacts): string {
  return `${k.fingerprint} (${label(k.type)})`;
}

/** `q(s)`, always visibly delimited: `q` leaves a bare-safe string unquoted, so that one gets `'…'`. */
function quoted(s: string): string {
  const v = q(s);
  return v.startsWith("'") || v.startsWith("$'") ? v : `'${v}'`;
}

/** `s` (printable ASCII) cut to `max` with `…`. */
function fit(s: string, max: number): string {
  return s.length <= max ? s : s.slice(0, max - 1) + "…";
}

/**
 * `{ display, action, displayDigest }` for facts `checkSignRequest` returned
 * and the device row's label. Throws `papers-please: invalid_request` for
 * anything else, or for a device name or assurance outside their grammar.
 *
 * `keyLabel`, when given, is the vault entry's title the vault reported when
 * this key last signed for this entry (display-only, never from the device):
 * a string of 1..`VAULT_LIMITS.label` well-formed UTF-16 units, else
 * `invalid_request`. It is appended to the `key` fact only, quoted and
 * labelled; the action, headline, items and other facts never carry it.
 * Without it the Display and digest are byte for byte the untitled ones.
 */
export async function buildSignDisplay(facts: SignFacts, device: DeviceLabel, keyLabel?: string): Promise<SignDisplay> {
  if (!isCheckedSignFacts(facts)) throw invalid();
  if (keyLabel !== undefined && (typeof keyLabel !== "string" || keyLabel.length < 1 || keyLabel.length > MAX_KEY_LABEL || !isWellFormed(keyLabel))) throw invalid();
  if (typeof device !== "object" || device === null) throw invalid();
  const name: unknown = device.name;
  const assurance: unknown = device.assurance;
  if (typeof name !== "string" || !isDeviceName(name)) throw invalid();
  if (typeof assurance !== "string" || !(ASSURANCES as readonly string[]).includes(assurance)) throw invalid();

  const typeLabel = label(facts.key.type);
  const withKey = `with ${/^[AEIOU]/.test(typeLabel) ? "an" : "a"} ${typeLabel} key on ${name}, ${assurance} key`;
  // the fingerprint and type come first (at most 72 + 14 characters), so `fit` can cut only the title
  const keyFact = keyLabel === undefined ? keyText(facts.key) : fit(`${keyText(facts.key)}, vault title ${quoted(keyLabel)}`, MAX_FACT_VALUE);
  const common: Array<[string, string]> = [
    ...(facts.purpose === "sshsig" && facts.sshsig.hashOnly === true ? ([["warning", SSHSIG_HASH_ONLY_WARNING]] as Array<[string, string]>) : []),
    ...(facts.purpose === "login" && facts.login.method !== "publickey-hostbound-v00@openssh.com" ? ([["warning", SSH_LOGIN_NOT_HOSTBOUND_WARNING]] as Array<[string, string]>) : []),
    ["key", keyFact],
    ["vault entry", facts.entryRef + (facts.entryVersion === undefined ? "" : ` @${facts.entryVersion}`)],
    ["device", `${name} (${assurance})`],
  ];
  let action: string;
  let headline: string;
  const items: string[] = [];
  const facts2: Array<[string, string]> = [];

  if (facts.purpose === "login") {
    const l = facts.login;
    action = `Sign ${l.forwarded ? "a forwarded" : "an"} SSH login to ${l.destination.fingerprint} on ${name}`;
    headline = `Sign ${l.forwarded ? "a forwarded" : "an"} SSH login ${withKey}`;
    for (const h of l.hops) items.push(`via ${keyText(h)}`);
    items.push(`to ${keyText(l.destination)}`);
    const n = l.hops.length;
    facts2.push(
      ["user", fit(q(l.user), MAX_FACT_VALUE)],
      ["destination", keyText(l.destination)],
      ["forwarded", n === 0 ? "no" : `yes, through ${n} ${n === 1 ? "hop" : "hops"}`],
      ["algorithm", facts.algorithm],
    );
  } else if (facts.sshsig.hashOnly === true) {
    const s = facts.sshsig;
    const ns = q(s.namespace);
    const data = s.namespace === "git" ? "git data" : ns.length <= PART_MAX ? `\`${ns}\` data` : "SSHSIG data";
    // No bind is not a verified "local": a client that sends no session-bind can forward the socket too.
    const what = s.forwarded ? `forwarded ${data}, known only by its hash,` : `${data}, known only by its hash, no session bind,`;
    action = `Sign ${what} on ${name}`;
    headline = `Sign ${what} ${withKey}`;
    for (const h of s.hops) items.push(`via ${keyText(h)}`);
    const n = s.hops.length;
    facts2.push(["namespace", ns], ["hash algorithm", s.hashAlgorithm], ["hash", grouped(s.hash)], ["forwarded", n === 0 ? SSHSIG_NO_BIND : `yes, through ${n} ${n === 1 ? "hop" : "hops"}`]);
  } else {
    const s = facts.sshsig;
    const git = s.git;
    let what: string;
    if (s.namespace === "git") what = git?.kind === "commit" ? "a git commit" : git?.kind === "tag" ? "a git tag" : "git data";
    else {
      const ns = q(s.namespace);
      what = ns.length <= PART_MAX ? `\`${ns}\` data` : "SSHSIG data";
    }
    action = `Sign ${what} on ${name}`;
    headline = `Sign ${what} ${withKey}`;
    facts2.push(["namespace", q(s.namespace)], ["message SHA-256", s.messageDigest]);
    if (s.repo !== undefined) facts2.push(["repository (reported by the device)", fit(q(s.repo.root), MAX_FACT_VALUE)]);
    if (git?.kind === "commit") {
      facts2.push(["author (from the signed commit)", fit(q(git.author), MAX_FACT_VALUE)], ["message (from the signed commit)", fit(q(git.firstLine), MAX_FACT_VALUE)]);
      for (const p of git.parents) items.push(`parent (from the signed commit) ${p}`);
    } else if (git?.kind === "tag") {
      facts2.push(["tag (from the signed tag)", fit(q(git.tagName), MAX_FACT_VALUE)]);
      items.push(`object (from the signed tag) ${git.object}`);
    }
    if (s.repo?.origin !== undefined) items.push(fit(`origin (reported by the device): ${q(s.repo.origin)}`, MAX_ITEM));
  }
  if (action.length > MAX_ACTION || headline.length > MAX_HEADLINE) throw invalid();

  const all = [...common, ...facts2];
  if (all.length > MAX_FACTS || items.length > MAX_ITEMS) throw invalid();
  const factObject: Record<string, string> = {};
  for (const [k, v] of all) {
    if (Object.hasOwn(factObject, k) || k.length > MAX_FACT_LABEL || v.length > MAX_FACT_VALUE) throw invalid();
    Object.defineProperty(factObject, k, { value: v, enumerable: true, writable: true, configurable: true });
  }
  const display: Display = { headline, items, facts: factObject };
  return { display, action, displayDigest: await displayDigestHex(display, action) };
}
