// SPDX-License-Identifier: BUSL-1.1
/**
 * The push services the Worker will POST to (Q20, SSRF control). Checked when
 * a subscription is stored and again on every send, so a row written by any
 * other path still cannot point the Worker at an arbitrary host.
 */

/** Lifted from the device kit. A leading dot is a suffix, else an exact host. */
export const PUSH_HOST_SUFFIXES = [".push.apple.com", "fcm.googleapis.com", ".push.services.mozilla.com", ".notify.windows.com"] as const;

/** Longest endpoint accepted, in UTF-16 units. */
export const ENDPOINT_MAX = 2048;

/**
 * The parsed endpoint when `raw` is an `https:` URL on an allow-listed push
 * service with no userinfo, port or fragment; else null. Its `href` is the
 * canonical spelling to store, hash and send to.
 */
export function pushEndpoint(raw: unknown): URL | null {
  if (typeof raw !== "string" || raw.length > ENDPOINT_MAX) return null;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || u.username !== "" || u.password !== "" || u.port !== "") return null;
  if (u.hash !== "" || raw.includes("#")) return null;
  const host = u.hostname;
  if (!PUSH_HOST_SUFFIXES.some((sfx) => (sfx.startsWith(".") ? host.endsWith(sfx) : host === sfx))) return null;
  return u;
}
