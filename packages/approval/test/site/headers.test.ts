// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import {
  CONTENT_SECURITY_POLICY,
  escapeHtml,
  htmlResponse,
  jsonResponse,
  notFoundPage,
  securityHeaders,
  statusPage,
} from "../../src/site/headers";
import { APP_CSS } from "../../src/site/assets/app-css";
import { ADMIN_JS } from "../../src/site/assets/admin-js";
import { APPROVE_JS } from "../../src/site/assets/approve-js";
import { DEVICES_JS } from "../../src/site/assets/devices-js";
import { ASSET_ROUTES } from "../../src/site/router";

function directives(csp: string): Map<string, string> {
  const m = new Map<string, string>();
  for (const part of csp.split(";")) {
    const [name, ...values] = part.trim().split(/\s+/);
    if (name) m.set(name, values.join(" "));
  }
  return m;
}

describe("securityHeaders", () => {
  it("CSP has default-src 'none', script/style/img/connect/manifest/worker 'self', form-action 'self', frame-ancestors 'none', base-uri 'none'", () => {
    const csp = securityHeaders().get("Content-Security-Policy")!;
    expect(csp).toBe(CONTENT_SECURITY_POLICY);
    const d = directives(csp);
    expect(Object.fromEntries(d)).toEqual({
      "default-src": "'none'",
      "script-src": "'self'",
      "style-src": "'self'",
      "img-src": "'self'",
      "connect-src": "'self'",
      "manifest-src": "'self'",
      "worker-src": "'self'",
      "form-action": "'self'",
      "frame-ancestors": "'none'",
      "base-uri": "'none'",
    });
    expect(csp).not.toMatch(/unsafe|data:|https?:|\*/);
  });

  it("Cache-Control no-store, Referrer-Policy no-referrer, nosniff", () => {
    const h = securityHeaders();
    expect(h.get("Cache-Control")).toBe("no-store");
    expect(h.get("Referrer-Policy")).toBe("no-referrer");
    expect(h.get("X-Content-Type-Options")).toBe("nosniff");
  });

  it("each call returns a fresh Headers object", () => {
    const a = securityHeaders();
    a.set("X-Test", "1");
    expect(securityHeaders().get("X-Test")).toBeNull();
  });
});

describe("responses", () => {
  it("htmlResponse sets status, HTML content type and every security header", async () => {
    const res = htmlResponse(200, "<p>hi</p>");
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toBe("text/html; charset=utf-8");
    expect(res.headers.get("Content-Security-Policy")).toBe(CONTENT_SECURITY_POLICY);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(res.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(res.headers.get("Set-Cookie")).toBeNull();
    expect(await res.text()).toBe("<p>hi</p>");
  });

  it("jsonResponse sets JSON content type and the security headers", async () => {
    const res = jsonResponse(409, { ok: false });
    expect(res.status).toBe(409);
    expect(res.headers.get("Content-Type")).toBe("application/json; charset=utf-8");
    expect(res.headers.get("Content-Security-Policy")).toBe(CONTENT_SECURITY_POLICY);
    expect(await res.json()).toEqual({ ok: false });
  });

  it("notFoundPage is byte-identical for every caller", async () => {
    const a = notFoundPage();
    const b = notFoundPage();
    expect(a.status).toBe(404);
    expect(b.status).toBe(404);
    expect(await a.text()).toBe(await b.text());
    expect([...a.headers].sort()).toEqual([...b.headers].sort());
    expect(await statusPage(404).text()).toBe(await notFoundPage().text());
  });

  it.each([400, 403, 404, 405, 409, 413, 415, 429, 500])("statusPage(%i) has that status and a fixed body without script", async (s) => {
    const res = statusPage(s);
    expect(res.status).toBe(s);
    const body = await res.text();
    expect(body).not.toMatch(/<script|style=/i);
    expect(body).toBe(await statusPage(s).text());
  });
});

describe("escapeHtml", () => {
  it("escapes the five HTML-significant characters", () => {
    expect(escapeHtml(`<a href="x" onclick='y'>&amp;</a>`)).toBe(
      "&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;amp;&lt;/a&gt;",
    );
  });

  it("leaves other text alone", () => {
    expect(escapeHtml("Approve a phone check — 5 €")).toBe("Approve a phone check — 5 €");
  });
});

describe("the exact header set of every response builder (S3-c simp-1)", () => {
  const base = (contentType: string) => ({
    "cache-control": "no-store",
    "content-security-policy": CONTENT_SECURITY_POLICY,
    "content-type": contentType,
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
  });
  const all = (res: Response) => Object.fromEntries([...res.headers.entries()]);

  it("/assets/app.css and the page scripts: 200, the four security headers and their content type, nothing else", async () => {
    const want: Record<string, [string, string]> = {
      "/assets/app.css": [APP_CSS, "text/css; charset=utf-8"],
      "/assets/approve.js": [APPROVE_JS, "text/javascript; charset=utf-8"],
      "/assets/devices.js": [DEVICES_JS, "text/javascript; charset=utf-8"],
      "/assets/admin.js": [ADMIN_JS, "text/javascript; charset=utf-8"],
    };
    expect(ASSET_ROUTES.map((r) => r.path).sort()).toEqual(Object.keys(want).sort());
    for (const r of ASSET_ROUTES) {
      const [body, type] = want[String(r.path)]!;
      const res = await (r.handler as unknown as () => Promise<Response>)();
      expect(res.status, r.path).toBe(200);
      expect(all(res), r.path).toEqual(base(type));
      expect(await res.text(), r.path).toBe(body);
    }
  });

  it("htmlResponse and jsonResponse: the same four security headers and their content type, nothing else", async () => {
    const h = htmlResponse(201, "<p>x</p>");
    expect(h.status).toBe(201);
    expect(all(h)).toEqual(base("text/html; charset=utf-8"));
    const j = jsonResponse(409, { a: 1 });
    expect(j.status).toBe(409);
    expect(all(j)).toEqual(base("application/json; charset=utf-8"));
    expect(await j.text()).toBe('{"a":1}');
  });
});
