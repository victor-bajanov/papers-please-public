// SPDX-License-Identifier: BUSL-1.1
/**
 * CSRF tokens (§5.4, Q10):
 *
 *   token = b64url(HMAC-SHA-256(APPROVAL_STATE_KEY, LP("papers-please-csrf-v1")
 *             ‖ LP(identityRef) ‖ LP(tenant) ‖ LP(sessionRef) ‖ LP(approvalId or "-")
 *             ‖ LP(purpose) ‖ LP(hour)))
 *   identityRef = hex(SHA-256(LP(issuer) ‖ LP(subject))),  hour = floor(now / 3600000)
 *
 * `tenant` (the slug, amended into Q10) keeps a token from one tenant off
 * another tenant that shares the identity issuer. A non-finite `now` is
 * refused. The current and previous hour verify. Comparison is constant time over the
 * token text. The key is the standard-base64 secret (≥ 32 bytes); a missing
 * or malformed key refuses every check and makes issuing throw `unavailable`.
 */
import type { VerifiedIdentity } from "@papers-please/contract";
import type { Env } from "../env";
import { b64url, constantTimeEqualString, hexOf } from "../util/bytes";
import { refusal } from "../util/errors";
import { isId } from "../util/ids";
import { isTenantSlug } from "../naming";
import { hmacSha256, importStateKey, lp, sha256 } from "../util/lp";
import type { SiteContext } from "./context";

const DOMAIN = "papers-please-csrf-v1";
const HOUR_MS = 3_600_000;
const PURPOSE = /^[a-z][a-z0-9-]{0,31}$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

type KeyEnv = Pick<Env, "APPROVAL_STATE_KEY">;

let keyMemo: { raw: string; key: Promise<CryptoKey | null> } | undefined;

function stateKey(env: KeyEnv): Promise<CryptoKey | null> {
  const raw = env.APPROVAL_STATE_KEY;
  if (keyMemo?.raw !== raw) {
    keyMemo = { raw, key: importStateKey(raw) };
  }
  return keyMemo.key;
}

function validInputs(tenant: string, approvalId: string | null, purpose: string, now: number): boolean {
  return (
    isTenantSlug(tenant) &&
    (approvalId === null || isId(approvalId)) &&
    typeof purpose === "string" &&
    PURPOSE.test(purpose) &&
    typeof now === "number" &&
    Number.isFinite(now)
  );
}

/** Q10 `identityRef = hex(SHA-256(LP(issuer) ‖ LP(subject)))`: the one implementation (nonces, CSRF). */
export async function identityRefOf(identity: Pick<VerifiedIdentity, "issuer" | "subject">): Promise<string> {
  return hexOf(await sha256(lp(identity.issuer), lp(identity.subject)));
}

async function tokenFor(
  key: CryptoKey,
  tenant: string,
  id: VerifiedIdentity,
  approvalId: string | null,
  purpose: string,
  hour: number,
): Promise<string> {
  const identityRef = await identityRefOf(id);
  const mac = await hmacSha256(
    key,
    new Uint8Array([
      ...lp(DOMAIN),
      ...lp(identityRef),
      ...lp(tenant),
      ...lp(id.sessionRef),
      ...lp(approvalId ?? "-"),
      ...lp(purpose),
      ...lp(String(hour)),
    ]),
  );
  return b64url(mac);
}

function hourOf(now: number): number {
  return Math.floor(now / HOUR_MS);
}

/**
 * The token for (tenant, identity, session, approval or none, purpose) in the hour of
 * `now` (ms). Throws `invalid_request` for a malformed tenant, approval id, purpose or `now`
 * and `unavailable` when the state key is missing or malformed.
 */
export async function issueCsrf(
  env: KeyEnv,
  tenant: string,
  identity: VerifiedIdentity,
  approvalId: string | null,
  purpose: string,
  now: number,
): Promise<string> {
  if (!validInputs(tenant, approvalId, purpose, now)) throw refusal("invalid_request");
  const key = await stateKey(env);
  if (key === null) throw refusal("unavailable");
  return tokenFor(key, tenant, identity, approvalId, purpose, hourOf(now));
}

/** `issueCsrf` for a handler's context: its env, tenant slug, identity and one `now()`. */
export function issueCsrfFor(
  ctx: Pick<SiteContext, "tenant" | "identity" | "now"> & { env: KeyEnv },
  purpose: string,
  approvalId: string | null = null,
): Promise<string> {
  return issueCsrf(ctx.env, ctx.tenant.tenant, ctx.identity, approvalId, purpose, ctx.now());
}

/** Whether `token` was issued for these inputs in the current or previous hour. Never throws. */
export async function checkCsrf(
  env: KeyEnv,
  tenant: string,
  identity: VerifiedIdentity,
  approvalId: string | null,
  purpose: string,
  token: unknown,
  now: number,
): Promise<boolean> {
  try {
    if (typeof token !== "string" || !TOKEN.test(token) || !validInputs(tenant, approvalId, purpose, now)) return false;
    const key = await stateKey(env);
    if (key === null) return false;
    const hour = hourOf(now);
    const current = await tokenFor(key, tenant, identity, approvalId, purpose, hour);
    const previous = await tokenFor(key, tenant, identity, approvalId, purpose, hour - 1);
    // Both comparisons always run.
    const a = constantTimeEqualString(token, current);
    const b = constantTimeEqualString(token, previous);
    return a || b;
  } catch {
    return false;
  }
}
