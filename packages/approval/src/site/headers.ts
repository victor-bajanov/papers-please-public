// SPDX-License-Identifier: BUSL-1.1
/**
 * Response headers and fixed pages for the approval site (§5.3, Q19). Every
 * site response carries the CSP (with `manifest-src` and `worker-src` so the
 * PWA stays installable) and the three §5.3 headers. Error pages are fixed
 * strings per status, so "not found" and "not yours" are byte-identical (G6).
 */

export const CONTENT_SECURITY_POLICY = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "connect-src 'self'",
  "manifest-src 'self'",
  "worker-src 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
].join("; ");

/** A fresh set of the site's security headers. */
export function securityHeaders(): Headers {
  return new Headers({
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
  });
}

/** A response with the security headers and one Content-Type. */
export function typedResponse(status: number, body: string, contentType: string): Response {
  const headers = securityHeaders();
  headers.set("Content-Type", contentType);
  return new Response(body, { status, headers });
}

/** An HTML response with the security headers. `body` must already be escaped. */
export function htmlResponse(status: number, body: string): Response {
  return typedResponse(status, body, "text/html; charset=utf-8");
}

/** A JSON response with the security headers (for first-party scripts). */
export function jsonResponse(status: number, value: unknown): Response {
  return typedResponse(status, JSON.stringify(value), "application/json; charset=utf-8");
}

const ESCAPES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

/** Escapes `& < > " '` for HTML text and double- or single-quoted attributes. */
export function escapeHtml(s: string): string {
  return String(s).replace(/[&<>"']/g, (c) => ESCAPES[c]!);
}

const STATUS_TEXT: Record<number, string> = {
  400: "That request could not be read.",
  403: "You are not allowed to do that here.",
  404: "Not found.",
  405: "That method is not allowed here.",
  409: "That has already been decided.",
  413: "That request is too large.",
  415: "That request has the wrong content type.",
  429: "Too many requests. Wait a minute and try again.",
  500: "Something went wrong. Nothing was changed.",
};

function fixedPage(status: number): string {
  const text = STATUS_TEXT[status] ?? STATUS_TEXT[500]!;
  return (
    '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<meta name="referrer" content="no-referrer">' +
    `<title>${status}</title><link rel="stylesheet" href="/assets/app.css"></head>` +
    `<body><main><h1>${escapeHtml(text)}</h1></main></body></html>`
  );
}

/**
 * A fixed page for `status` with no request-derived content. Pages that need
 * detail (409 "what and when") are rendered by their route instead.
 */
export function statusPage(status: number): Response {
  return htmlResponse(status, fixedPage(status));
}

/** The one 404: unknown host, unknown id and "not yours" all get these bytes (G6). */
export function notFoundPage(): Response {
  return statusPage(404);
}
