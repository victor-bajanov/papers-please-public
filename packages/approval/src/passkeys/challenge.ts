// SPDX-License-Identifier: BUSL-1.1
/**
 * WebAuthn challenges (§5.4, Q10). Each is SHA-256 over length-prefixed
 * fields, so no shift of bytes across a field boundary yields the same
 * challenge (Y4), and each starts with its own domain string, so an approval
 * challenge, a purpose challenge and a standing challenge never equal one
 * another.
 *
 * approval = SHA-256( LP("papers-please-approval-v2") ‖ LP(approvalId) ‖ LP(nonce) ‖ LP(tenant)
 *            ‖ LP(userId) ‖ LP(deployment) ‖ LP(provider) ‖ LP(capability) ‖ LP(targetKey)
 *            ‖ LP(sessionRef) ‖ LP(expiresAt) ‖ LP(requestDigest) ‖ LP(displaySnapshotDigest)
 *            ‖ LP(standingSpecDigest) )
 * purpose  = SHA-256( LP("papers-please-purpose-v1") ‖ LP(purpose) ‖ LP(nonce) ‖ LP(tenant)
 *            ‖ LP(userId) ‖ LP(bindingDigest) )
 * standing = SHA-256( LP("papers-please-standing-v1") ‖ LP(nonce) ‖ LP(tenant) ‖ LP(userId)
 *            ‖ LP(specDigest) )
 *
 * Every field is a string, LP'd as UTF-8; `nonce` is its 43-character
 * base64url form and `expiresAt` (milliseconds) its decimal digits. The
 * domain string is LP'd too (Q10 counts 13 LP fields for v1; v2 adds one).
 * The record fields always come from the server's own record, never from a
 * request.
 *
 * Standing approvals (Card D2, S5, §4.2, §4.3, SA-R8): v2 binds the spec
 * digest of a timed standing approval chosen on the approval page, as one
 * more LP field: exactly `""` when none was chosen, else 64 lower-case hex
 * (anything else is refused, never hashed). `""` and a digest have different
 * lengths, so with LP framing no (fields, digest) pair hashes the bytes of
 * another. The purpose `standing-create` (configured creation on `/grants`)
 * has its own challenge, `standingChallenge`; the purpose formula refuses it.
 */
import { isTenantSlug } from "../naming";
import { b64url, utf8 } from "../util/bytes";
import { canonicalJson } from "../util/canonical-json";
import { refusal } from "../util/errors";
import { isId, isToken } from "../util/ids";
import { lp, sha256, sha256Hex } from "../util/lp";

export const APPROVAL_CHALLENGE_DOMAIN = "papers-please-approval-v2";
export const PURPOSE_CHALLENGE_DOMAIN = "papers-please-purpose-v1";
export const STANDING_CHALLENGE_DOMAIN = "papers-please-standing-v1";

/**
 * What a purpose challenge (and its nonce) can be for (Q10). Phase 4b D18
 * adds `enrol-device` (the passkey assertion that enrols a `pp` device on
 * `/devices`) and `device-allow` (the one that edits a device's allow-list).
 * Card D2 adds `standing-create` (the assertion that creates a configured
 * standing approval on `/grants`); its nonce's `bindingDigest` is the spec
 * digest and its challenge is `standingChallenge`, not `purposeChallenge`.
 */
export const PURPOSES = ["enrol", "add-passkey", "remove-passkey", "link", "admin", "enrol-device", "device-allow", "standing-create"] as const;
export type Purpose = (typeof PURPOSES)[number];

export function isPurpose(x: unknown): x is Purpose {
  return typeof x === "string" && (PURPOSES as readonly string[]).includes(x);
}

const HEX64 = /^[0-9a-f]{64}$/;

/** 64 lower-case hex characters (a SHA-256 digest). */
export function isDigestHex(x: unknown): x is string {
  return typeof x === "string" && HEX64.test(x);
}

/** The record fields the approval challenge binds (all from the stored record). */
export interface ApprovalChallengeFields {
  approvalId: string;
  deployment: string;
  provider: string;
  capability: string;
  targetKey: string;
  sessionRef: string;
  /** Milliseconds since the epoch. */
  expiresAt: number;
  requestDigest: string;
  displaySnapshotDigest: string;
}

export interface Challenge {
  /** The 32 challenge bytes, for the options. */
  bytes: Uint8Array<ArrayBuffer>;
  /** Their base64url, the `expectedChallenge` the verifier compares. */
  b64url: string;
}

function str(x: unknown): string {
  if (typeof x !== "string") throw refusal("invalid_request");
  return x;
}

function checkWho(nonce: unknown, tenant: unknown, userId: unknown): void {
  if (!isToken(nonce) || !isTenantSlug(tenant) || !isId(userId)) throw refusal("invalid_request");
}

async function digest(parts: Uint8Array[]): Promise<Challenge> {
  const bytes = await sha256(...parts);
  return { bytes, b64url: b64url(bytes) };
}

/** `""` (no standing approval chosen) or 64 lower-case hex; nothing else. */
function isStandingSpecDigest(x: unknown): x is string {
  return x === "" || isDigestHex(x);
}

/**
 * The §5.4 approval challenge (v2) for `record`, `nonce` and the approver
 * `who`, binding `standingSpecDigest`: `""` when no standing approval was
 * chosen, else the digest of the staged spec (Card D2, §4.2).
 */
export async function approvalChallenge(
  record: ApprovalChallengeFields,
  nonce: string,
  who: { tenant: string; userId: string },
  standingSpecDigest: string,
): Promise<Challenge> {
  checkWho(nonce, who.tenant, who.userId);
  if (!isStandingSpecDigest(standingSpecDigest)) throw refusal("invalid_request");
  if (!isId(record.approvalId)) throw refusal("invalid_request");
  if (!Number.isSafeInteger(record.expiresAt) || record.expiresAt < 0) throw refusal("invalid_request");
  return digest([
    lp(APPROVAL_CHALLENGE_DOMAIN),
    lp(record.approvalId),
    lp(nonce),
    lp(who.tenant),
    lp(who.userId),
    lp(str(record.deployment)),
    lp(str(record.provider)),
    lp(str(record.capability)),
    lp(str(record.targetKey)),
    lp(str(record.sessionRef)),
    lp(String(record.expiresAt)),
    lp(str(record.requestDigest)),
    lp(str(record.displaySnapshotDigest)),
    lp(standingSpecDigest),
  ]);
}

/**
 * A purpose challenge (enrol, add or remove a passkey, link, admin action).
 * `bindingDigest` is `bindingDigestOf` what the action does: the ticket
 * hash, the link code hash with deployment and principal, or the admin
 * action body.
 */
export async function purposeChallenge(
  purpose: Purpose,
  nonce: string,
  tenant: string,
  userId: string,
  bindingDigest: string,
): Promise<Challenge> {
  checkWho(nonce, tenant, userId);
  // `standing-create` is signed over `standingChallenge` only: one purpose, one formula
  if (!isPurpose(purpose) || purpose === "standing-create" || !isDigestHex(bindingDigest)) throw refusal("invalid_request");
  return digest([lp(PURPOSE_CHALLENGE_DOMAIN), lp(purpose), lp(nonce), lp(tenant), lp(userId), lp(bindingDigest)]);
}

/**
 * The challenge of a configured standing approval's creation (`/grants`,
 * §4.3, purpose `standing-create`): binds the nonce, the owner and
 * `specDigest` (64 lower-case hex, the staged spec's `specDigest`).
 */
export async function standingChallenge(nonce: string, tenant: string, userId: string, specDigest: string): Promise<Challenge> {
  checkWho(nonce, tenant, userId);
  if (!isDigestHex(specDigest)) throw refusal("invalid_request");
  return digest([lp(STANDING_CHALLENGE_DOMAIN), lp(nonce), lp(tenant), lp(userId), lp(specDigest)]);
}

/** hex(SHA-256(UTF-8 canonical JSON of `value`)): the `bindingDigest` of a purpose challenge. */
export async function bindingDigestOf(value: unknown): Promise<string> {
  return sha256Hex(utf8(canonicalJson(value)));
}
