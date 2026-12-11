// SPDX-License-Identifier: BUSL-1.1
/**
 * The bypass assets (§2.3 bypass row, §5.6 "the service worker"):
 * `/sw.js`, `/manifest.webmanifest`, `/icons/*`. They are served without an
 * identity check, so they are constants: `staticResponse` takes a method and
 * a path, never a request, and cannot read a cookie or header (P5). Lifted
 * from spikes/device-kit/src/static.ts without the kit's log calls.
 *
 * The service worker has no fetch handler and makes no network call, so it
 * never caches or replays a page. It shows only the fixed texts and opens
 * only URLs on its own origin; on WebKit it leaves a declarative message's
 * proposed notification to the browser (§5.6, A15).
 */
import { FAVICON_SVG, LOGO_SVG } from "./brand";
import { ICON_180_PNG_B64, ICON_192_PNG_B64, ICON_512_PNG_B64 } from "./icons";

/**
 * Every title a push of ours may carry (G8: fixed text only). Anything else
 * is shown as the first. The suspension and standing titles are copied from
 * `src/push/webpush.ts` `SUSPENDED_PAYLOAD_TITLE` (P1-10) and
 * `STANDING_PAYLOAD_TITLE` (standing approvals, Card H), not imported, to
 * keep this asset module free of the approval code; a test pins them equal.
 */
export const SW_TITLES = Object.freeze([
  "Approval pending",
  "Account recovery started",
  "A passkey was suspended",
  "A passkey in your tenant was suspended",
  "Approved by a standing approval",
  "Standing approvals were used",
] as const);

export const SW_JS = `// Papers Please approvals service worker. No fetch handler: nothing is cached or replayed.
"use strict";
const TITLES = ${JSON.stringify(SW_TITLES)};
const BODY = "Open to review.";

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

// An https: URL on this origin, else the origin root.
function sameOrigin(u) {
  const root = new URL("/", self.location.origin).href;
  if (typeof u !== "string") return root;
  try {
    const url = new URL(u, self.location.origin);
    if (url.protocol !== "https:" || url.origin !== self.location.origin) return root;
    return url.href;
  } catch (e) {
    return root;
  }
}

self.addEventListener("push", (event) => {
  let msg = null;
  try { msg = event.data ? event.data.json() : null; } catch (e) { msg = null; }
  const n = msg && typeof msg === "object" && msg.notification && typeof msg.notification === "object" ? msg.notification : null;
  // WebKit Declarative Web Push: the push event carries the proposed
  // notification; if this handler shows nothing, WebKit displays it.
  if (n !== null && msg.web_push === 8030 && "notification" in event && event.notification) return;
  // Elsewhere always show something (a push that shows nothing loses the subscription on Safari).
  const title = n !== null && TITLES.indexOf(n.title) >= 0 ? n.title : TITLES[0];
  const url = sameOrigin(n !== null ? n.navigate : undefined);
  event.waitUntil(self.registration.showNotification(title, { body: BODY, tag: url, data: { url } }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const data = event.notification.data;
  const url = sameOrigin(data && typeof data === "object" ? data.url : undefined);
  event.waitUntil(self.clients.openWindow(url));
});
`;

export const MANIFEST = Object.freeze({
  id: "/",
  name: "Papers Please",
  short_name: "Approvals",
  start_url: "/",
  scope: "/",
  display: "standalone",
  background_color: "#FFF8F2",
  theme_color: "#1C1A19",
  icons: Object.freeze([
    Object.freeze({ src: "/icons/icon-192.png", sizes: "192x192", type: "image/png" }),
    Object.freeze({ src: "/icons/icon-512.png", sizes: "512x512", type: "image/png" }),
  ]),
});

const MANIFEST_JSON = JSON.stringify(MANIFEST);

function b64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const ICONS: ReadonlyMap<string, Uint8Array<ArrayBuffer>> = new Map([
  ["/icons/icon-180.png", b64ToBytes(ICON_180_PNG_B64)],
  ["/icons/icon-192.png", b64ToBytes(ICON_192_PNG_B64)],
  ["/icons/icon-512.png", b64ToBytes(ICON_512_PNG_B64)],
]);

const SVGS: ReadonlyMap<string, string> = new Map([
  ["/icons/favicon.svg", FAVICON_SVG],
  ["/icons/logo.svg", LOGO_SVG],
]);

/** Opened directly, a brand SVG may run nothing and load nothing; only its own `<style>` applies. */
const SVG_CSP = "default-src 'none'; style-src 'unsafe-inline'";

const NOSNIFF = { "X-Content-Type-Options": "nosniff" } as const;

function asset(method: string, body: string | Uint8Array<ArrayBuffer>, headers: Record<string, string>): Response {
  // A fresh copy of the bytes each time, so no response can alter a later one.
  const payload = typeof body === "string" ? body : body.slice();
  return new Response(method === "HEAD" ? null : payload, { headers: { ...headers, ...NOSNIFF } });
}

/** The response for a bypass path, or null when `path` is not one or the method is not GET/HEAD. */
export function staticResponse(method: string, path: string): Response | null {
  if (method !== "GET" && method !== "HEAD") return null;
  if (path === "/sw.js") {
    return asset(method, SW_JS, {
      "Content-Type": "text/javascript; charset=utf-8",
      "Service-Worker-Allowed": "/",
      "Cache-Control": "no-cache",
    });
  }
  if (path === "/manifest.webmanifest") {
    return asset(method, MANIFEST_JSON, { "Content-Type": "application/manifest+json", "Cache-Control": "public, max-age=300" });
  }
  const icon = ICONS.get(path);
  if (icon !== undefined) {
    return asset(method, icon, { "Content-Type": "image/png", "Cache-Control": "public, max-age=86400" });
  }
  const svg = SVGS.get(path);
  if (svg !== undefined) {
    return asset(method, svg, {
      "Content-Type": "image/svg+xml",
      "Content-Security-Policy": SVG_CSP,
      "Cache-Control": "public, max-age=86400",
    });
  }
  return null;
}

/** Paths the bypass application must cover (§5.6). */
export const BYPASS_PATHS = ["/sw.js", "/manifest.webmanifest", "/icons/*"] as const;
