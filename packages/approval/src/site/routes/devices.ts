// SPDX-License-Identifier: BUSL-1.1
/**
 * `/devices` (§2.3, §5.6, §5.7, E1): the signed-in user's passkeys and push
 * subscriptions.
 *
 *   GET  /devices                       the page
 *   POST /devices/passkeys/add/begin    {} → assertion options over the
 *                                       "add-passkey" challenge (this user's
 *                                       usable passkeys only) and registration
 *                                       options whose nonce is bound to it
 *   POST /devices/passkeys/add/finish   the assertion is verified, then the
 *                                       registration; both nonces are spent
 *                                       in the transaction that stores the
 *                                       key (E1)
 *   POST /devices/passkeys/remove/begin  { credentialId } → assertion options
 *                                       bound to that credential (never the
 *                                       last usable passkey)
 *   POST /devices/passkeys/remove/finish the assertion, then the delete
 *   POST /devices/push/subscribe        { subscription } (CSRF only): an
 *                                       allow-listed push service endpoint,
 *                                       stored with the VAPID key id
 *   POST /devices/push/unsubscribe      { endpointHash } (CSRF only)
 *
 * pp devices (P4B-12: §5.13 "Enrolment", D18, D19, D52(h); PROTOCOL §13.3):
 *
 *   POST /devices/pp/lookup       { code } → TenantDO.lookupEnrolment (one
 *                                 of the code's 5 lookups; a wrong code is
 *                                 a miss) → the device's name, platform,
 *                                 self-reported assurance and fingerprint,
 *                                 and the tenant's server key fingerprint
 *   POST /devices/pp/begin        { code, allowList, expiry } → the list
 *                                 and the expiry parsed here (the UserDO's
 *                                 grammar) → UserDO.enrolDeviceBegin
 *                                 ("enrol-device" assertion options) plus
 *                                 the parsed `binding`, which the page
 *                                 sends back unchanged to finish
 *   POST /devices/pp/finish       { code, nonce, assertion, allowedRefs,
 *                                 expiryDays } → UserDO.enrolDeviceFinish
 *                                 (claim, assertion, row, index). Arguments
 *                                 that differ from begin's spend the claim
 *                                 and answer `replay` (D52(h)).
 *   POST /devices/pp/revoke       { deviceId } (CSRF only: it lowers
 *                                 privilege) → UserDO.revokeOwnDevice; the
 *                                 next device request is 403
 *   POST /devices/pp/allow/begin  { deviceId, allowList } → "device-allow"
 *                                 assertion options plus the parsed binding
 *   POST /devices/pp/allow/finish { deviceId, nonce, assertion, allowedRefs }
 *                                 → UserDO.allowDeviceFinish
 *
 * Lookup and enrolment answer `pp_unavailable` before any lookup when the
 * tenant serves no pp (D21: no `VERIFIERS` entry serves it, or no
 * `DEVICE_SERVER_KEYS` entry; `ppServerKey`). A wrong code and a
 * user locked out by misses both answer `invalid_code` at lookup and begin;
 * finish names `too_many_attempts`, as `/link` does. Error bodies are fixed
 * codes; no code, key, name, ref or assertion reaches a log or an error (B7).
 *
 * After every passkey change the TenantDO's credential count is set from the
 * user object's usable count (decision 26: `countUsable`).
 */
import { b64urlDecode, fingerprintOf, isDeviceId } from "@papers-please/contract";
import { ppServerKey } from "../../config/device-keys";
import { loadVapid } from "../../push/vapid";
import type { DeviceDirectoryRpc } from "../../tenant/device-directory";
import type { DeviceServiceRpc, EnrolDeviceFinishResult } from "../../user/device-service";
import { DEVICE_EXPIRY_DAYS, parseAllowedRefs, type DeviceExpiryDays } from "../../user/devices";
import { cleanDialogText } from "../../util/clean-text";
import type { AuditChainRpc } from "../../tenant/audit-chain";
import type { DirectoryRpc } from "../../tenant/directory";
import type { CredentialsRpc } from "../../user/credentials";
import type { EnrolServiceRpc } from "../../user/enrol-service";
import { validSubscription, type SubscriptionsRpc } from "../../user/subscriptions";
import { isCredentialId } from "../../passkeys/webauthn";
import { isRefusal } from "../../util/errors";
import { isToken } from "../../util/ids";
import type { Route, SiteContext, SiteHandler } from "../context";
import { identityRefOf, issueCsrfFor } from "../csrf";
import { guardSignedIn } from "../guards";
import { jsonResponse, statusPage } from "../headers";
import { devicesPageResponse } from "../pages/devices-page";
import { onPasskeySuspended, type SuspensionUsers } from "./approvals";
import { afterPasskeyChange, jsonError, passkeyUserName, recordEvent, rpOf } from "./enrol";
import { normaliseLinkCode } from "./link";
import { isRecord } from "../../util/record";

export const DEVICES_CSRF_PURPOSE = "devices";

export type DevicesUser = Pick<EnrolServiceRpc, "beginAddPasskey" | "finishAddPasskey" | "beginRemovePasskey" | "finishRemovePasskey"> &
  Pick<CredentialsRpc, "listCredentials"> &
  Pick<SubscriptionsRpc, "addSubscription" | "removeSubscription" | "listSubscriptions"> &
  /** Suspension notices to the owner and the tenant admins (decision 41; userIds from `listUsers` only, G1). */
  SuspensionUsers &
  /** The pp section (P4B-12); never the device-call methods. */
  Pick<DeviceServiceRpc, "enrolDeviceBegin" | "enrolDeviceFinish" | "allowDeviceBegin" | "allowDeviceFinish" | "listOwnDevices" | "revokeOwnDevice">;
export type DevicesTenant = Pick<DirectoryRpc, "setCredentialCount" | "listUsers"> & Pick<AuditChainRpc, "appendAudit"> & Pick<DeviceDirectoryRpc, "lookupEnrolment">;
type Ctx = SiteContext<DevicesUser, DevicesTenant>;

const HASH_RE = /^[0-9a-f]{64}$/;

/** A short, generic label from a User-Agent header ("Safari on iPhone"); never the raw header. */
export function userAgentLabel(ua: string | null): string {
  if (typeof ua !== "string") return "Browser";
  const browser = /Edg\//.test(ua)
    ? "Edge"
    : /Firefox\/|FxiOS\//.test(ua)
      ? "Firefox"
      : /Chrome\/|CriOS\//.test(ua)
        ? "Chrome"
        : /Safari\//.test(ua)
          ? "Safari"
          : "Browser";
  const os = /iPhone/.test(ua)
    ? "iPhone"
    : /iPad/.test(ua)
      ? "iPad"
      : /Android/.test(ua)
        ? "Android"
        : /CrOS/.test(ua)
          ? "ChromeOS"
          : /Macintosh|Mac OS X/.test(ua)
            ? "Mac"
            : /Windows/.test(ua)
              ? "Windows"
              : /Linux/.test(ua)
                ? "Linux"
                : null;
  return os === null ? browser : `${browser} on ${os}`;
}

const refused = (reason: string) => jsonError(403, "passkey_refused", { reason });

/** PROTOCOL §5 fingerprint of the tenant's release key, or null when the tenant serves no pp (§13.3 ship condition). */
async function serverKeyFingerprint(ctx: Ctx): Promise<string | null> {
  const key = ppServerKey(ctx.env, ctx.tenant.tenant);
  if (key === null) return null;
  const point = b64urlDecode(key.serverKey);
  return point === null ? null : fingerprintOf(point);
}

/** GET /devices */
export const devicesPage: SiteHandler<DevicesUser, DevicesTenant> = async (_req, ctx) => {
  if (ctx.userId === null) return statusPage(403);
  const [credentials, subscriptions, vapid, csrf, ppDevices, serverKey] = await Promise.all([
    ctx.user.listCredentials(),
    ctx.user.listSubscriptions(),
    loadVapid(ctx.env),
    issueCsrfFor(ctx, DEVICES_CSRF_PURPOSE),
    ctx.user.listOwnDevices(),
    serverKeyFingerprint(ctx),
  ]);
  return devicesPageResponse({
    csrf,
    credentials,
    subscriptions,
    vapidPublicKey: vapid === null ? null : ctx.env.VAPID_PUBLIC_KEY,
    ppDevices,
    serverKeyFingerprint: serverKey,
    now: ctx.now(),
  });
};

/** POST /devices/passkeys/add/begin */
export const addPasskeyBegin: SiteHandler<DevicesUser, DevicesTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, DEVICES_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const begun = await ctx.user.beginAddPasskey({ identityRef: await identityRefOf(ctx.identity), rpID: rpOf(ctx).rpID, userName: passkeyUserName(ctx.identity) });
  if (!begun.ok) return jsonError(409, begun.reason);
  const { ok: _ok, ...body } = begun;
  return jsonResponse(200, body);
};

/** POST /devices/passkeys/add/finish */
export const addPasskeyFinish: SiteHandler<DevicesUser, DevicesTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, DEVICES_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const { assertNonce, assertion, registerNonce, registration, label } = g.body;
  if (!isToken(assertNonce) || !isToken(registerNonce) || !isRecord(assertion) || !isRecord(registration)) return refused("malformed");
  const r = await ctx.user.finishAddPasskey({
    identityRef: await identityRefOf(ctx.identity),
    ...rpOf(ctx),
    assertNonce,
    assertion: assertion as never,
    registerNonce,
    registration: registration as never,
    label,
  });
  if (!r.ok) {
    if (r.reason === "counter") await onPasskeySuspended(ctx, g.userId, r);
    return refused(r.reason);
  }
  await afterPasskeyChange(ctx, { event: "credential.added", userId: g.userId, usable: r.usable, credentialId: r.credentialId });
  return jsonResponse(200, { ok: true });
};

/** POST /devices/passkeys/remove/begin */
export const removePasskeyBegin: SiteHandler<DevicesUser, DevicesTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, DEVICES_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const credentialId = g.body.credentialId;
  if (!isCredentialId(credentialId)) return jsonError(409, "cannot_remove");
  const begun = await ctx.user.beginRemovePasskey({ identityRef: await identityRefOf(ctx.identity), rpID: rpOf(ctx).rpID, credentialId });
  if (begun === null) return jsonError(409, "cannot_remove");
  return jsonResponse(200, begun);
};

/** POST /devices/passkeys/remove/finish */
export const removePasskeyFinish: SiteHandler<DevicesUser, DevicesTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, DEVICES_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const { credentialId, nonce, assertion } = g.body;
  if (!isCredentialId(credentialId) || !isToken(nonce) || !isRecord(assertion)) return refused("malformed");
  const r = await ctx.user.finishRemovePasskey({ identityRef: await identityRefOf(ctx.identity), ...rpOf(ctx), credentialId, nonce, assertion: assertion as never });
  if (!r.ok) {
    if (r.reason === "counter") await onPasskeySuspended(ctx, g.userId, r);
    return refused(r.reason);
  }
  await afterPasskeyChange(ctx, { event: "credential.removed", userId: g.userId, usable: r.usable, credentialId });
  return jsonResponse(200, { ok: true });
};

/** POST /devices/push/subscribe */
export const pushSubscribe: SiteHandler<DevicesUser, DevicesTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, DEVICES_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const sub = validSubscription(g.body.subscription);
  if (sub === null) return jsonError(400, "invalid_subscription");
  const vapid = await loadVapid(ctx.env);
  if (vapid === null) return jsonError(503, "push_unavailable");
  let stored: { endpointHash: string; created: boolean };
  try {
    stored = await ctx.user.addSubscription(sub, { vapidKeyId: vapid.keyId, userAgentLabel: userAgentLabel(req.headers.get("User-Agent")) });
  } catch (e) {
    if (isRefusal(e, "invalid_request")) return jsonError(400, "invalid_subscription");
    throw e;
  }
  if (stored.created) await recordEvent(ctx, { event: "subscription.added", userId: g.userId, subscriptionId: stored.endpointHash });
  return jsonResponse(200, { ok: true });
};

/** POST /devices/push/unsubscribe */
export const pushUnsubscribe: SiteHandler<DevicesUser, DevicesTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, DEVICES_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const hash = g.body.endpointHash;
  if (typeof hash !== "string" || !HASH_RE.test(hash)) return jsonError(400, "invalid_subscription");
  const removed = await ctx.user.removeSubscription(hash);
  if (removed) await recordEvent(ctx, { event: "subscription.removed", userId: g.userId, subscriptionId: hash });
  return jsonResponse(200, { ok: true, removed });
};

// ---------------------------------------------------------------------------
// pp devices (P4B-12)

const ALLOW_LIST_TEXT_MAX = 12_000;

/** The typed allow-list (refs separated by whitespace or commas; `*` alone for every entry) as the UserDO takes it, or null. */
export function parseAllowListText(x: unknown): string[] | null {
  if (typeof x !== "string" || x.length > ALLOW_LIST_TEXT_MAX) return null;
  const words = x.split(/[\s,]+/u).filter((w) => w.length > 0);
  return parseAllowedRefs(words);
}

/** The expiry choice of the form (`none`, `30`, `90`, `365`), or undefined. */
export function parseExpiryChoice(x: unknown): DeviceExpiryDays | null | undefined {
  if (x === "none") return null;
  if (x === "30") return 30;
  if (x === "90") return 90;
  if (x === "365") return 365;
  return undefined;
}

/** The expiry as begin answered it and finish sends it back (`null` or a D19 day count), or undefined. */
function expiryDaysOf(x: unknown): DeviceExpiryDays | null | undefined {
  if (x === null) return null;
  return typeof x === "number" && (DEVICE_EXPIRY_DAYS as readonly number[]).includes(x) ? (x as DeviceExpiryDays) : undefined;
}

const INVALID_CODE = () => jsonError(404, "invalid_code");
const PP_UNAVAILABLE = () => jsonError(404, "pp_unavailable");
const BAD_LIST = () => jsonError(400, "invalid_allow_list");
const BAD_EXPIRY = () => jsonError(400, "invalid_expiry");
const DEVICE_NOT_FOUND = () => jsonError(404, "device_not_found");

const servesPp = (ctx: Ctx) => ppServerKey(ctx.env, ctx.tenant.tenant) !== null;

/** The fields of a device-sourced string the page shows, cleaned (no controls, no bidi characters). */
const clean = (s: unknown) => cleanDialogText(String(s ?? ""));

/**
 * A `counter` refusal has already suspended the credential in the user's
 * object; the tenant count, the audit row and the notices follow here, as
 * for every other passkey ceremony (S1). The device service does not return
 * the usable count, so it is read back.
 */
async function afterRefusal(ctx: Ctx, userId: string, reason: string, assertion: Record<string, unknown>): Promise<void> {
  if (reason !== "counter") return;
  const creds = await ctx.user.listCredentials();
  const id = assertion.id;
  const hit = creds.find((c) => c.credentialId === id && c.suspendedAt !== null);
  if (hit === undefined) return;
  await onPasskeySuspended(ctx, userId, { usable: creds.filter((c) => c.suspendedAt === null).length, credentialId: hit.credentialId });
}

const FINISH_REFUSAL: Partial<Record<Extract<EnrolDeviceFinishResult, { ok: false }>["reason"], [number, string]>> = {
  invalid_code: [404, "invalid_code"],
  too_many_attempts: [429, "too_many_attempts"],
  too_many_devices: [409, "too_many_devices"],
  device_exists: [409, "device_exists"],
  not_claimed: [409, "not_claimed"],
  unavailable: [503, "enrol_unavailable"],
};

/** POST /devices/pp/lookup */
export const ppLookup: SiteHandler<DevicesUser, DevicesTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, DEVICES_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const serverKey = await serverKeyFingerprint(ctx);
  if (serverKey === null) return PP_UNAVAILABLE();
  const code = normaliseLinkCode(g.body.code);
  if (code === null) return INVALID_CODE();
  const info = await ctx.tenantDo.lookupEnrolment({ code, userId: g.userId });
  if (info === null) return INVALID_CODE();
  const point = b64urlDecode(info.publicKey);
  if (point === null) return INVALID_CODE();
  return jsonResponse(200, {
    name: clean(info.name),
    platform: clean(info.platform),
    assurance: clean(info.assurance),
    fingerprint: await fingerprintOf(point),
    serverKey,
  });
};

/** POST /devices/pp/begin */
export const ppEnrolBegin: SiteHandler<DevicesUser, DevicesTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, DEVICES_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  if (!servesPp(ctx)) return PP_UNAVAILABLE();
  const allowedRefs = parseAllowListText(g.body.allowList);
  if (allowedRefs === null) return BAD_LIST();
  const expiryDays = parseExpiryChoice(g.body.expiry);
  if (expiryDays === undefined) return BAD_EXPIRY();
  const code = normaliseLinkCode(g.body.code);
  if (code === null) return INVALID_CODE();
  const begun = await ctx.user.enrolDeviceBegin({ identityRef: await identityRefOf(ctx.identity), rpID: rpOf(ctx).rpID, code, allowedRefs, expiryDays });
  if (!begun.ok) return begun.reason === "no_passkey" ? jsonError(409, "no_passkey") : INVALID_CODE();
  return jsonResponse(200, { nonce: begun.nonce, options: begun.options, binding: { allowedRefs, expiryDays } });
};

/** POST /devices/pp/finish */
export const ppEnrolFinish: SiteHandler<DevicesUser, DevicesTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, DEVICES_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  if (!servesPp(ctx)) return PP_UNAVAILABLE();
  const { nonce, assertion } = g.body;
  const code = normaliseLinkCode(g.body.code);
  if (code === null) return INVALID_CODE();
  const allowedRefs = parseAllowedRefs(g.body.allowedRefs);
  if (allowedRefs === null) return BAD_LIST();
  const expiryDays = expiryDaysOf(g.body.expiryDays);
  if (expiryDays === undefined) return BAD_EXPIRY();
  if (!isToken(nonce) || !isRecord(assertion)) return refused("malformed");
  const r = await ctx.user.enrolDeviceFinish({
    identityRef: await identityRefOf(ctx.identity),
    ...rpOf(ctx),
    code,
    allowedRefs,
    expiryDays,
    nonce,
    assertion: assertion as never,
  });
  if (r.ok) return jsonResponse(200, { ok: true });
  const mapped = FINISH_REFUSAL[r.reason];
  if (mapped !== undefined) return jsonError(mapped[0], mapped[1]);
  await afterRefusal(ctx, g.userId, r.reason, assertion);
  return refused(r.reason);
};

/** POST /devices/pp/revoke (CSRF only: it lowers privilege) */
export const ppRevoke: SiteHandler<DevicesUser, DevicesTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, DEVICES_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const deviceId = g.body.deviceId;
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return DEVICE_NOT_FOUND();
  const r = await ctx.user.revokeOwnDevice(deviceId);
  if (r.ok) return jsonResponse(200, { ok: true, changed: r.changed });
  // unavailable: this object's row is revoked (every device call is already 403), the tenant index is not yet
  return r.reason === "unavailable" ? jsonError(503, "revoke_incomplete") : DEVICE_NOT_FOUND();
};

/** POST /devices/pp/allow/begin */
export const ppAllowBegin: SiteHandler<DevicesUser, DevicesTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, DEVICES_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const deviceId = g.body.deviceId;
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return DEVICE_NOT_FOUND();
  const allowedRefs = parseAllowListText(g.body.allowList);
  if (allowedRefs === null) return BAD_LIST();
  const begun = await ctx.user.allowDeviceBegin({ identityRef: await identityRefOf(ctx.identity), rpID: rpOf(ctx).rpID, deviceId, allowedRefs });
  if (!begun.ok) return begun.reason === "no_passkey" ? jsonError(409, "no_passkey") : DEVICE_NOT_FOUND();
  return jsonResponse(200, { nonce: begun.nonce, options: begun.options, binding: { deviceId, allowedRefs } });
};

/** POST /devices/pp/allow/finish */
export const ppAllowFinish: SiteHandler<DevicesUser, DevicesTenant> = async (req, ctx) => {
  const g = await guardSignedIn(req, ctx, DEVICES_CSRF_PURPOSE);
  if (!g.ok) return g.response;
  const { deviceId, nonce, assertion } = g.body;
  if (typeof deviceId !== "string" || !isDeviceId(deviceId)) return DEVICE_NOT_FOUND();
  const allowedRefs = parseAllowedRefs(g.body.allowedRefs);
  if (allowedRefs === null) return BAD_LIST();
  if (!isToken(nonce) || !isRecord(assertion)) return refused("malformed");
  const r = await ctx.user.allowDeviceFinish({ identityRef: await identityRefOf(ctx.identity), ...rpOf(ctx), deviceId, allowedRefs, nonce, assertion: assertion as never });
  if (r.ok) return jsonResponse(200, { ok: true });
  if (r.reason === "not_found") return DEVICE_NOT_FOUND();
  await afterRefusal(ctx, g.userId, r.reason, assertion);
  return refused(r.reason);
};

export const DEVICES_ROUTES: Route<DevicesUser, DevicesTenant>[] = [
  { method: "GET", path: "/devices", access: "authenticated", handler: devicesPage },
  { method: "POST", path: "/devices/passkeys/add/begin", access: "authenticated", handler: addPasskeyBegin },
  { method: "POST", path: "/devices/passkeys/add/finish", access: "authenticated", handler: addPasskeyFinish },
  { method: "POST", path: "/devices/passkeys/remove/begin", access: "authenticated", handler: removePasskeyBegin },
  { method: "POST", path: "/devices/passkeys/remove/finish", access: "authenticated", handler: removePasskeyFinish },
  { method: "POST", path: "/devices/push/subscribe", access: "authenticated", handler: pushSubscribe },
  { method: "POST", path: "/devices/push/unsubscribe", access: "authenticated", handler: pushUnsubscribe },
  { method: "POST", path: "/devices/pp/lookup", access: "authenticated", handler: ppLookup },
  { method: "POST", path: "/devices/pp/begin", access: "authenticated", handler: ppEnrolBegin },
  { method: "POST", path: "/devices/pp/finish", access: "authenticated", handler: ppEnrolFinish },
  { method: "POST", path: "/devices/pp/revoke", access: "authenticated", handler: ppRevoke },
  { method: "POST", path: "/devices/pp/allow/begin", access: "authenticated", handler: ppAllowBegin },
  { method: "POST", path: "/devices/pp/allow/finish", access: "authenticated", handler: ppAllowFinish },
];
