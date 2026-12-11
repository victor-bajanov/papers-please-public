// SPDX-License-Identifier: BUSL-1.1
/** The bypass assets (§2.3 bypass row, §5.6 "the service worker", P5). */
import { describe, expect, it } from "vitest";
import { ICON_180_PNG_B64, ICON_192_PNG_B64, ICON_512_PNG_B64 } from "../../src/site/icons";
import { FAVICON_SVG, LOGO_SVG } from "../../src/site/brand";
import { BYPASS_PATHS, MANIFEST, staticResponse, SW_JS, SW_TITLES } from "../../src/site/static";
import { STANDING_PAYLOAD_TITLE, SUSPENDED_PAYLOAD_TITLE } from "../../src/push/webpush";

const ORIGIN = "https://approve-acme.example.test";
const PATHS = [
  "/sw.js",
  "/manifest.webmanifest",
  "/icons/icon-180.png",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
  "/icons/favicon.svg",
  "/icons/logo.svg",
];

/** How a router hands a request to the bypass handler: method and path only. */
function serve(req: Request): Response | null {
  return staticResponse(req.method, new URL(req.url).pathname);
}

async function bytes(r: Response): Promise<string> {
  return Array.from(new Uint8Array(await r.arrayBuffer())).join(",");
}

describe("bypass assets", () => {
  it("staticResponse takes no request: only a method and a path", () => {
    expect(staticResponse.length).toBe(2);
    expect(BYPASS_PATHS).toEqual(["/sw.js", "/manifest.webmanifest", "/icons/*"]);
  });

  it("sw.js, manifest and each icon return identical bytes whatever the request carries (P5)", async () => {
    const variants: HeadersInit[] = [
      {},
      { Cookie: "session=abc; other=1", Authorization: "Bearer x" },
      { "User-Agent": "Mozilla/5.0 (iPhone)", "Accept-Language": "fr", "X-Forwarded-For": "203.0.113.9" },
    ];
    for (const path of PATHS) {
      const seen = new Set<string>();
      const headerSets = new Set<string>();
      for (const headers of variants) {
        for (const q of ["", "?v=2&user=bob"]) {
          const r = serve(new Request(`${ORIGIN}${path}${q}`, { headers }));
          expect(r, path).not.toBeNull();
          expect(r!.status).toBe(200);
          seen.add(await bytes(r!));
          headerSets.add(JSON.stringify([...r!.headers]));
        }
      }
      expect(seen.size, path).toBe(1);
      expect(headerSets.size, path).toBe(1);
    }
  });

  it("no Set-Cookie on bypass responses", () => {
    for (const path of PATHS) {
      for (const method of ["GET", "HEAD"]) {
        const r = staticResponse(method, path)!;
        expect(r.headers.get("Set-Cookie")).toBeNull();
        expect(r.headers.get("Cache-Control")).not.toBeNull();
        expect(r.headers.get("X-Content-Type-Options")).toBe("nosniff");
      }
    }
  });

  it("sw.js sends Service-Worker-Allowed: /", () => {
    const r = staticResponse("GET", "/sw.js")!;
    expect(r.headers.get("Service-Worker-Allowed")).toBe("/");
    expect(r.headers.get("Content-Type")).toBe("text/javascript; charset=utf-8");
    expect(r.headers.get("Cache-Control")).toBe("no-cache");
  });

  it("HEAD has the GET headers and no body", async () => {
    for (const path of PATHS) {
      const get = staticResponse("GET", path)!;
      const head = staticResponse("HEAD", path)!;
      expect([...head.headers]).toEqual([...get.headers]);
      expect(head.body).toBeNull();
    }
  });

  it("manifest is standalone and references only same-origin icons", async () => {
    const r = staticResponse("GET", "/manifest.webmanifest")!;
    expect(r.headers.get("Content-Type")).toBe("application/manifest+json");
    const m = (await r.json()) as typeof MANIFEST;
    expect(m).toEqual(MANIFEST);
    expect(m.display).toBe("standalone");
    expect(m.name).toBe("Papers Please");
    expect(m.short_name).toBe("Approvals");
    expect(m.start_url).toBe("/");
    expect(m.scope).toBe("/");
    expect(m.icons.length).toBeGreaterThan(0);
    for (const icon of m.icons) {
      expect(icon.src).toMatch(/^\/icons\/[a-z0-9-]+\.png$/);
      expect(new URL(icon.src, ORIGIN).origin).toBe(ORIGIN);
      const served = staticResponse("GET", icon.src);
      expect(served, icon.src).not.toBeNull();
      expect(served!.headers.get("Content-Type")).toBe("image/png");
    }
    expect(JSON.stringify(m)).not.toMatch(/https?:|\/\//);
  });

  it("favicon and logo are the brand SVGs, served as inert images", async () => {
    for (const [path, svg] of [
      ["/icons/favicon.svg", FAVICON_SVG],
      ["/icons/logo.svg", LOGO_SVG],
    ] as const) {
      const r = staticResponse("GET", path)!;
      expect(r.headers.get("Content-Type")).toBe("image/svg+xml");
      // opened directly, the SVG may run nothing and load nothing; only its own <style> applies
      expect(r.headers.get("Content-Security-Policy")).toBe("default-src 'none'; style-src 'unsafe-inline'");
      expect(await r.text()).toBe(svg);
    }
  });

  it("the manifest takes the brand colours", () => {
    expect(MANIFEST.theme_color).toBe("#1C1A19");
    expect(MANIFEST.background_color).toBe("#FFF8F2");
  });

  it("icons are the brand PNGs", async () => {
    for (const [path, b64] of [
      ["/icons/icon-180.png", ICON_180_PNG_B64],
      ["/icons/icon-192.png", ICON_192_PNG_B64],
      ["/icons/icon-512.png", ICON_512_PNG_B64],
    ] as const) {
      const got = new Uint8Array(await staticResponse("GET", path)!.arrayBuffer());
      expect(Array.from(got.slice(0, 8))).toEqual([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
      expect(btoa(String.fromCharCode(...got))).toBe(b64);
    }
  });

  it("sw.js contains no fetch handler and no network call", () => {
    for (const banned of [
      /addEventListener\(\s*["']fetch["']/,
      /onfetch/,
      /\bfetch\s*\(/,
      /importScripts/,
      /XMLHttpRequest/,
      /sendBeacon/,
      /WebSocket/,
      /EventSource/,
      /\bcaches\b/,
      /\/api\//,
      /\beval\b/,
      /\bFunction\s*\(/,
    ]) {
      expect(SW_JS, String(banned)).not.toMatch(banned);
    }
    expect(SW_JS).toMatch(/addEventListener\("push"/);
    expect(SW_JS).toMatch(/addEventListener\("notificationclick"/);
  });

  it("sw.js shows only the fixed texts and opens only same-origin URLs", () => {
    expect(SW_JS).toContain('"Approval pending"');
    expect(SW_JS).toContain('"Account recovery started"');
    expect(SW_JS).toContain('"Open to review."');
    // the declarative WebKit branch is kept: the proposed notification is left alone
    expect(SW_JS).toMatch(/web_push === 8030/);
    expect(SW_JS).toMatch(/event\.notification/);
    // openWindow is reached only through the same-origin check
    expect(SW_JS).toMatch(/\.origin !== self\.location\.origin/);
  });

  it("the service worker's title list is exactly the fixed push titles, including P1-10's suspension notices and Card H's standing notices", () => {
    expect(SW_TITLES).toEqual([
      "Approval pending",
      "Account recovery started",
      SUSPENDED_PAYLOAD_TITLE.owner,
      SUSPENDED_PAYLOAD_TITLE.admin,
      STANDING_PAYLOAD_TITLE.use,
      STANDING_PAYLOAD_TITLE.digest,
    ]);
    expect(SW_JS).toContain(`const TITLES = ${JSON.stringify(SW_TITLES)};`);
  });

  it("non-GET/HEAD on a bypass path returns null", () => {
    for (const path of PATHS) {
      for (const method of ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "get"]) {
        expect(staticResponse(method, path), `${method} ${path}`).toBeNull();
      }
    }
  });

  it("other paths return null", () => {
    for (const path of ["/", "/sw.js/", "/SW.JS", "/icons/", "/icons/icon-999.png", "/icons/../sw.js", "/manifest.json", "/icons/icon-192.png.map"]) {
      expect(staticResponse("GET", path), path).toBeNull();
    }
  });
});
