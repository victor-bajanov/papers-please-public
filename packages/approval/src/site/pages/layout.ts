// SPDX-License-Identifier: BUSL-1.1
/**
 * The page shell (§5.3, Q19): no inline script or style, nothing loaded from
 * another origin. Links the stylesheet, the manifest, the touch icon and the
 * favicons, and at most one page script, all served by this Worker. Every page
 * opens with the brand header: the logo, the one image on the site (I8 allows
 * exactly this element, in this place).
 */
import { refusal } from "../../util/errors";
import { escapeHtml } from "../headers";

const ASSET_NAME = /^[a-z][a-z0-9-]{0,31}$/;

/** The logo, linking home. A fixed string: nothing in it comes from a request. */
export const BRAND_HEADER = '<header class="brand"><a href="/"><img src="/icons/logo.svg" alt="Papers Please"></a></header>';

export interface LayoutOptions {
  /** Plain text; escaped here. */
  title: string;
  /** Already-escaped HTML for the `<body>`. Callers escape every value with `escapeHtml`. */
  body: string;
  /** Optional page script, served as `/assets/<script>.js`. */
  script?: string;
}

export function renderLayout(opts: LayoutOptions): string {
  if (opts.script !== undefined && !ASSET_NAME.test(opts.script)) throw refusal("invalid_request");
  const script = opts.script === undefined ? "" : `<script src="/assets/${opts.script}.js" defer></script>`;
  return (
    "<!doctype html>" +
    '<html lang="en"><head>' +
    '<meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<meta name="referrer" content="no-referrer">' +
    `<title>${escapeHtml(opts.title)}</title>` +
    '<link rel="stylesheet" href="/assets/app.css">' +
    '<link rel="manifest" href="/manifest.webmanifest">' +
    '<link rel="apple-touch-icon" href="/icons/icon-180.png">' +
    // declared so the browser takes it instead of requesting /favicon.ico, which the site does not serve
    '<link rel="icon" type="image/png" href="/icons/icon-192.png">' +
    '<link rel="icon" type="image/svg+xml" href="/icons/favicon.svg">' +
    script +
    "</head><body>" +
    BRAND_HEADER +
    opts.body +
    "</body></html>"
  );
}
