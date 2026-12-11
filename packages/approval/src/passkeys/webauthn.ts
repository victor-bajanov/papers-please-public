// SPDX-License-Identifier: BUSL-1.1
/**
 * Design §5.8 policy over @simplewebauthn/server 14.1.0, lifted from
 * spikes/a11-webauthn/src/passkeys.ts with the Q3 changes:
 *
 * - options carry our own challenge (the §5.4 approval challenge or a Q10
 *   purpose challenge, as bytes), never a library-generated one;
 * - assertion options carry `allowCredentials` = the user's credential ids;
 * - `verifyAssertion` also requires `userHandle` to be the expected userId
 *   (§3.2 step 3), refuses cross-origin (framed) ceremonies, and applies the
 *   sign-counter rule itself, after the signature has verified, so only a
 *   validly signed assertion can ever report a counter fault;
 * - `verifyRegistration` returns the AAGUID, the backup flags and transports;
 * - a refusal `reason` is a fixed code, never the library's message (G9);
 * - every entry point requires the RP ID to be a lower-case host, and both
 *   verifiers an origin of exactly `https://<rpID>` (P7); a violation is a
 *   caller bug and throws `invalid_request`.
 *
 * Pure functions: nothing here touches storage.
 */
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
  type WebAuthnCredential,
} from "@simplewebauthn/server";
import { b64url, b64urlDecode, constantTimeEqualString, utf8Decode } from "../util/bytes";
import { refusal } from "../util/errors";
import { isId } from "../util/ids";
import { isRecord } from "../util/record";

export const REFUSAL_REASONS = ["not_verified", "credential_mismatch", "user_handle", "counter", "malformed"] as const;
export type RefusalReason = (typeof REFUSAL_REASONS)[number];

export type Result<T, R extends string = RefusalReason> = ({ ok: true } & T) | { ok: false; reason: R };

/** What verification needs of a stored credential. */
export interface StoredCredential {
  /** base64url credential id. */
  id: string;
  /** COSE public key. */
  publicKey: Uint8Array;
  counter: number;
  transports?: string[];
}

/** A verified registration: what the credential store keeps (§5.1 `credential`). */
export interface RegisteredCredential extends StoredCredential {
  transports: string[];
  /** Unattested AAGUID, UUID form (§5.7: a display name only, never trusted). */
  aaguid: string;
  /** BE flag: the credential may sync to other devices. */
  backupEligible: boolean;
  /** BS flag: the credential is currently backed up. */
  backupState: boolean;
}

/** WebAuthn caps credential ids at 1023 bytes (1364 base64url characters). */
const MAX_CREDENTIAL_ID_CHARS = 1364;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;

export function isCredentialId(x: unknown): x is string {
  return typeof x === "string" && x.length > 0 && x.length <= MAX_CREDENTIAL_ID_CHARS && B64URL_RE.test(x);
}

/**
 * The WebAuthn `user.id` for a userId (§5.8 "user.id = userId bytes"): the
 * 16 bytes the 22-character id encodes. Its base64url, which an assertion
 * returns as `userHandle`, is therefore the userId itself.
 */
export function userHandleBytes(userId: string): Uint8Array<ArrayBuffer> {
  if (!isId(userId)) throw refusal("invalid_request");
  return b64urlDecode(userId);
}

const HOST_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

/** A lower-case host name with no scheme, port or path: what an RP ID is here (§5.8). */
export function isRpHost(x: unknown): x is string {
  return typeof x === "string" && HOST_RE.test(x);
}

/** The RP ID must be a host; a verifier's origin must be exactly `https://<rpID>` (P7). A caller bug throws. */
function checkRp(rpID: unknown, origin?: unknown): void {
  if (!isRpHost(rpID)) throw refusal("invalid_request");
  if (origin !== undefined && origin !== `https://${rpID}`) throw refusal("invalid_request");
}

function isChallenge(x: unknown): x is Uint8Array {
  return x instanceof Uint8Array && x.length >= 16;
}

export function registrationOptions(p: {
  rpID: string;
  rpName: string;
  userId: string;
  userName: string;
  /** The purpose challenge bytes (Q10). */
  challenge: Uint8Array;
  excludeCredentialIds: string[];
}): Promise<PublicKeyCredentialCreationOptionsJSON> {
  checkRp(p.rpID);
  if (!isChallenge(p.challenge) || !p.excludeCredentialIds.every(isCredentialId)) throw refusal("invalid_request");
  return generateRegistrationOptions({
    rpID: p.rpID,
    rpName: p.rpName,
    userID: userHandleBytes(p.userId),
    userName: p.userName,
    challenge: p.challenge as Uint8Array<ArrayBuffer>,
    attestationType: "none",
    excludeCredentials: p.excludeCredentialIds.map((id) => ({ id })),
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    supportedAlgorithmIDs: [-7, -8, -257],
  });
}

export function authenticationOptions(p: {
  rpID: string;
  /** The approval or purpose challenge bytes (§5.4, Q10). */
  challenge: Uint8Array;
  /** This user's credential ids (§5.4). */
  allowCredentialIds: string[];
}): Promise<PublicKeyCredentialRequestOptionsJSON> {
  checkRp(p.rpID);
  if (!isChallenge(p.challenge) || !p.allowCredentialIds.every(isCredentialId)) throw refusal("invalid_request");
  return generateAuthenticationOptions({
    rpID: p.rpID,
    challenge: p.challenge as Uint8Array<ArrayBuffer>,
    userVerification: "required",
    allowCredentials: p.allowCredentialIds.map((id) => ({ id })),
  });
}

/**
 * Shape checks the library would otherwise answer with a thrown message,
 * plus the clientData rule the library leaves open: a ceremony run inside a
 * frame (`crossOrigin: true`, or any `topOrigin`) is refused, since no
 * approvals page may be framed (§5.3).
 */
function precheck(
  response: unknown,
  fields: readonly string[],
): { ok: true; clientData: Record<string, unknown> } | { ok: false; reason: RefusalReason } {
  if (!isRecord(response)) return { ok: false, reason: "malformed" };
  const { id, rawId, type } = response;
  if (!isCredentialId(id) || rawId !== id || type !== "public-key") return { ok: false, reason: "malformed" };
  const inner = response.response;
  if (!isRecord(inner)) return { ok: false, reason: "malformed" };
  for (const f of fields) if (typeof inner[f] !== "string") return { ok: false, reason: "malformed" };
  let clientData: unknown;
  try {
    clientData = JSON.parse(utf8Decode(b64urlDecode(inner.clientDataJSON as string)));
  } catch {
    return { ok: false, reason: "malformed" };
  }
  if (!isRecord(clientData)) return { ok: false, reason: "malformed" };
  if (clientData.crossOrigin !== undefined && clientData.crossOrigin !== false) return { ok: false, reason: "not_verified" };
  if (clientData.topOrigin !== undefined) return { ok: false, reason: "not_verified" };
  return { ok: true, clientData };
}

export async function verifyRegistration(p: {
  response: RegistrationResponseJSON;
  expectedChallenge: string;
  origin: string;
  rpID: string;
}): Promise<Result<{ credential: RegisteredCredential }>> {
  checkRp(p.rpID, p.origin);
  const pre = precheck(p.response, ["clientDataJSON", "attestationObject"]);
  if (!pre.ok) return pre;
  try {
    const v = await verifyRegistrationResponse({
      response: p.response,
      expectedChallenge: p.expectedChallenge,
      expectedOrigin: p.origin,
      expectedRPID: p.rpID,
      requireUserVerification: true,
    });
    if (!v.verified || !v.registrationInfo.userVerified) return { ok: false, reason: "not_verified" };
    const info = v.registrationInfo;
    const c = info.credential;
    if (c.id !== p.response.id || !isCredentialId(c.id)) return { ok: false, reason: "credential_mismatch" };
    return {
      ok: true,
      credential: {
        id: c.id,
        publicKey: c.publicKey,
        counter: c.counter,
        transports: [...(c.transports ?? [])],
        aaguid: info.aaguid,
        backupEligible: info.credentialDeviceType === "multiDevice",
        backupState: info.credentialBackedUp,
      },
    };
  } catch {
    return { ok: false, reason: "not_verified" };
  }
}

/** §5.8: both zero → accept; otherwise the new value must exceed the stored one. */
export function counterAcceptable(stored: number, next: number): boolean {
  if (stored === 0 && next === 0) return true;
  return next > stored;
}

export async function verifyAssertion(p: {
  response: AuthenticationResponseJSON;
  expectedChallenge: string;
  origin: string;
  rpID: string;
  credential: StoredCredential;
  /** The userId whose object holds `credential`; `userHandle` must name it. */
  userId: string;
}): Promise<Result<{ newCounter: number; userVerified: boolean }>> {
  checkRp(p.rpID, p.origin);
  const pre = precheck(p.response, ["clientDataJSON", "authenticatorData", "signature"]);
  if (!pre.ok) return pre;
  if (p.response.id !== p.credential.id) return { ok: false, reason: "credential_mismatch" };
  const handle = p.response.response.userHandle;
  if (typeof handle !== "string" || !isId(p.userId) || !constantTimeEqualString(handle, b64url(userHandleBytes(p.userId)))) {
    return { ok: false, reason: "user_handle" };
  }
  let newCounter: number;
  let userVerified: boolean;
  try {
    const v = await verifyAuthenticationResponse({
      response: p.response,
      expectedChallenge: p.expectedChallenge,
      expectedOrigin: p.origin,
      expectedRPID: p.rpID,
      // Counter 0 turns off the library's own counter check, which runs
      // before the signature check; ours runs after it (below).
      credential: {
        id: p.credential.id,
        publicKey: p.credential.publicKey,
        counter: 0,
      } as unknown as WebAuthnCredential,
      requireUserVerification: true,
    });
    if (!v.verified || !v.authenticationInfo.userVerified) return { ok: false, reason: "not_verified" };
    ({ newCounter, userVerified } = v.authenticationInfo);
  } catch {
    return { ok: false, reason: "not_verified" };
  }
  if (!counterAcceptable(p.credential.counter, newCounter)) return { ok: false, reason: "counter" };
  return { ok: true, newCounter, userVerified };
}
