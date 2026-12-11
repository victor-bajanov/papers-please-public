// SPDX-License-Identifier: BUSL-1.1
/**
 * Request guards for site mutations (G12, §5.4, Q19): every POST must come
 * from this tenant's own pages (`Origin` exactly `https://<host>` and
 * `Sec-Fetch-Site: same-origin`, both present), and carries a JSON object of
 * at most 32 KiB, read as a stream and cut off once over the cap.
 */
import type { TenantConfig } from "@papers-please/contract";
import type { Env } from "../env";
import { utf8Decode } from "../util/bytes";
import { readCapped } from "../util/stream";
import type { SiteContext } from "./context";
import { checkCsrf } from "./csrf";
import { statusPage } from "./headers";

export const MAX_JSON_BODY = 32 * 1024;

/** `null` when the request is same-origin for `tenant`; otherwise a 403 page. */
export function requireSameOrigin(req: Request, tenant: TenantConfig): Response | null {
  const origin = req.headers.get("Origin");
  const site = req.headers.get("Sec-Fetch-Site");
  if (origin === null || site === null) return statusPage(403);
  if (origin !== `https://${tenant.host}` || site !== "same-origin") return statusPage(403);
  return null;
}

export type JsonBody = { ok: true; value: Record<string, unknown> } | { ok: false; response: Response };

const JSON_TYPE = /^application\/json\s*(?:;\s*charset\s*=\s*"?utf-8"?\s*)?$/i;

function refuse(status: number): JsonBody {
  return { ok: false, response: statusPage(status) };
}

/**
 * Reads a JSON object body: content type `application/json` (optionally
 * `; charset=utf-8`) else 415; a declared or streamed size over `max` → 413
 * (reading stops at the first chunk past the cap); invalid UTF-8, invalid
 * JSON, anything but a plain object, or a top-level `__proto__`,
 * `constructor` or `prototype` key → 400. The value has a null prototype.
 */
export async function readJsonBody(req: Request, max: number = MAX_JSON_BODY): Promise<JsonBody> {
  if (!JSON_TYPE.test(req.headers.get("Content-Type") ?? "")) return refuse(415);
  const declared = req.headers.get("Content-Length");
  if (declared !== null) {
    if (!/^\d+$/.test(declared)) return refuse(400);
    if (Number(declared) > max) return refuse(413);
  }
  if (req.body === null) return refuse(400);
  const read = await readCapped(req.body, max);
  if (!read.ok) return refuse(read.reason === "too_large" ? 413 : 400);
  let value: unknown;
  try {
    value = JSON.parse(utf8Decode(read.bytes));
  } catch {
    return refuse(400);
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return refuse(400);
  const out: Record<string, unknown> = Object.create(null);
  for (const key of Object.keys(value)) {
    if (PROTO_KEYS.has(key)) return refuse(400);
    out[key] = (value as Record<string, unknown>)[key];
  }
  return { ok: true, value: out };
}

const PROTO_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);


export type MutationGuard = { ok: true; body: Record<string, unknown> } | { ok: false; response: Response };

/**
 * The one guard every state-changing route runs (G12), in this order: `POST`
 * (else 405), same origin (else 403, before the body is read), a JSON object
 * body (415/413/400), then the CSRF token in `body.csrf` for this tenant,
 * identity, session, approval and purpose (else 403).
 */
export async function guardMutation(
  req: Request,
  ctx: Pick<SiteContext, "tenant" | "identity" | "now"> & { env: Pick<Env, "APPROVAL_STATE_KEY"> },
  purpose: string,
  approvalId: string | null,
): Promise<MutationGuard> {
  if (req.method !== "POST") return { ok: false, response: methodNotAllowed(["POST"]) };
  const origin = requireSameOrigin(req, ctx.tenant);
  if (origin !== null) return { ok: false, response: origin };
  const body = await readJsonBody(req);
  if (!body.ok) return body;
  const valid = await checkCsrf(ctx.env, ctx.tenant.tenant, ctx.identity, approvalId, purpose, body.value.csrf, ctx.now());
  if (!valid) return { ok: false, response: statusPage(403) };
  return { ok: true, body: body.value };
}

/**
 * `guardMutation` for a route that needs a directory user: an unlinked
 * identity (`userId === null`) is the fixed 403 first, before the origin,
 * body or CSRF checks; then `guardMutation` for `purpose` with no approval
 * id. On success, the signed-in user's id and the body.
 */
export async function guardSignedIn(
  req: Request,
  ctx: Pick<SiteContext, "tenant" | "identity" | "now" | "userId"> & { env: Pick<Env, "APPROVAL_STATE_KEY"> },
  purpose: string,
): Promise<{ ok: true; userId: string; body: Record<string, unknown> } | { ok: false; response: Response }> {
  if (ctx.userId === null) return { ok: false, response: statusPage(403) };
  const g = await guardMutation(req, ctx, purpose, null);
  if (!g.ok) return g;
  return { ok: true, userId: ctx.userId, body: g.body };
}

/** A 405 page naming the allowed methods. */
export function methodNotAllowed(allow: readonly string[]): Response {
  const res = statusPage(405);
  res.headers.set("Allow", allow.join(", "));
  return res;
}
