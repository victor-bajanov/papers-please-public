// SPDX-License-Identifier: BUSL-1.1
/**
 * The site stylesheet, served as `/assets/app.css` (Q19). The CSP allows
 * styles only from this origin, so pages carry no `style` attribute and no
 * `<style>` element; everything visual lives here. No imports beyond the approval rules, no `url()`.
 */
import { APPROVAL_CSS } from "./approval-css";

/** The rules every page uses. */
export const BASE_CSS = `:root {
  color-scheme: light dark;
  --bg: #ffffff;
  --fg: #1a1a1a;
  --muted: #5c5c5c;
  --line: #d6d6d6;
  --panel: #f4f4f4;
  --accent: #0b57d0;
  --accent-fg: #ffffff;
  --danger: #b3261e;
  --warn-bg: #fff4d6;
  --warn-line: #c99a00;
  --ok: #1e7a3c;
  --code-bg: #eef1f6;
  --mono: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  line-height: 1.45;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #121212;
    --fg: #ececec;
    --muted: #a8a8a8;
    --line: #3a3a3a;
    --panel: #1e1e1e;
    --accent: #8ab4f8;
    --accent-fg: #0b1a33;
    --danger: #f2b8b5;
    --warn-bg: #2e2610;
    --warn-line: #a88400;
    --ok: #7fd49b;
    --code-bg: #1b2230;
  }
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--fg); }
body { padding: env(safe-area-inset-top) 16px calc(24px + env(safe-area-inset-bottom)); }
header.brand { max-width: 40rem; margin: 0 auto; padding-top: 12px; }
body:has(main.wide) > header.brand { max-width: 100rem; }
header.brand a { display: inline-block; }
header.brand img { display: block; height: 2.25rem; width: auto; }
main { max-width: 40rem; margin: 0 auto; padding-top: 16px; }
main.wide { max-width: 100rem; }
main.wide > :not(.table-scroll) { max-width: 40rem; }
h1 { font-size: 1.35rem; margin: 0.5rem 0 1rem; overflow-wrap: break-word; }
h2 { font-size: 1.1rem; margin: 1.25rem 0 0.5rem; overflow-wrap: break-word; }
p, li, dd, dt { overflow-wrap: break-word; }
.muted { color: var(--muted); font-size: 0.9rem; }
.panel { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; margin: 12px 0; }
.warning { background: var(--warn-bg); border: 1px solid var(--warn-line); border-radius: 10px; padding: 12px 14px; margin: 12px 0; }
.literal { font-family: var(--mono); white-space: pre-wrap; overflow-wrap: anywhere; direction: ltr; unicode-bidi: bidi-override; }
bdi { unicode-bidi: isolate; }
bdi.literal { unicode-bidi: isolate-override; }
dl.facts { display: grid; grid-template-columns: fit-content(40%) minmax(0, 1fr); gap: 4px 12px; margin: 0; }
dl.facts dt { color: var(--muted); }
dl.facts dd { margin: 0; min-width: 0; }
ul.list dl.facts .literal { display: inline-block; max-width: 100%; }
main[data-page="devices"] dl.facts .literal { display: inline-block; max-width: 100%; }
@media (max-width: 30rem) {
  ul.list dl.facts { grid-template-columns: minmax(0, 1fr); gap: 0; }
  ul.list dl.facts dd { margin-bottom: 6px; }
  main[data-page="devices"] dl.facts { grid-template-columns: minmax(0, 1fr); gap: 0; }
  main[data-page="devices"] dl.facts dd { margin-bottom: 6px; }
}
ol.items { padding-left: 1.4rem; }
ul.plain { list-style: none; padding: 0; margin: 0; }
ul.plain li { border-bottom: 1px solid var(--line); padding: 10px 0; }
a { color: var(--accent); }
.actions { display: flex; gap: 12px; flex-wrap: wrap; margin: 20px 0; }
button {
  font: inherit; font-size: 1rem; min-height: 44px; padding: 10px 18px;
  border-radius: 10px; border: 1px solid var(--line); background: var(--panel); color: var(--fg);
  cursor: pointer;
}
button.primary { background: var(--accent); color: var(--accent-fg); border-color: var(--accent); }
button.danger { color: var(--danger); border-color: var(--danger); }
button:disabled { opacity: 0.5; cursor: default; }
input, select, textarea {
  font: inherit; font-size: 1rem; width: 100%; padding: 8px 10px;
  border: 1px solid var(--line); border-radius: 8px; background: var(--bg); color: var(--fg);
}
label { display: block; margin: 12px 0 4px; }
.status { min-height: 1.5em; margin: 8px 0; }
.status.error { color: var(--danger); }
.hidden { display: none; }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { white-space: nowrap; }
.nowrap { white-space: nowrap; }
.table-scroll { overflow-x: auto; max-width: 100%; }
.table-scroll:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.id { display: inline-block; max-width: 100%; font-family: var(--mono); overflow-wrap: anywhere; }
.cell { font-family: var(--mono); min-width: 24ch; }
.cell.details { min-width: 42ch; }
td .actions { margin: 0; }
dl.kv { display: grid; grid-template-columns: fit-content(40%) minmax(0, 1fr); gap: 2px 8px; margin: 0; }
dl.kv dt { color: var(--muted); }
dl.kv dd { margin: 0; min-width: 0; }
/* Standing approvals on /grants (Card G1); .fixed-line, .restate, .confirm and label.day are shared with the approval page. */
.standing-form fieldset { border: 1px solid var(--line); border-radius: 10px; padding: 8px 12px 12px; margin: 12px 0; min-width: 0; }
.standing-form fieldset[hidden] { display: none; }
.standing-form legend { font-weight: 600; padding: 0 4px; }
.standing-form .field { min-width: 0; }
.standing-form .kinds label, .standing-form label.day, label.day { display: inline-flex; align-items: center; gap: 6px; margin: 8px 16px 0 0; }
.standing-form input[type="checkbox"], .standing-form input[type="radio"] { width: auto; min-height: 0; }
.fixed-line { font-size: 0.85rem; color: var(--muted); margin: 8px 0; }
.restate { padding-left: 1.2rem; margin: 6px 0; }
.confirm { background: var(--warn-bg); border: 1px solid var(--warn-line); border-radius: 10px; padding: 10px 12px; margin: 12px 0; overflow-wrap: anywhere; }
.confirm[hidden] { display: none; }
.note { font-size: 0.85rem; color: var(--muted); margin: 4px 0; }
.note:empty { display: none; }
/* #72 SR10: the site release set editor; SR13: the ended standing approvals (both /grants only, layout plan §232). */
main[data-page="grants"] .set-rows { margin: 8px 0; min-width: 0; }
main[data-page="grants"] .set-row { border-top: 1px solid var(--line); padding: 4px 0 0; margin: 8px 0 0; min-width: 0; }
main[data-page="grants"] .set-row .actions { margin: 8px 0; }
main[data-page="grants"] .set-rows[hidden], main[data-page="grants"] .set-row[hidden], main[data-page="grants"] [data-single-release][hidden] { display: none; }
main[data-page="grants"] details.ended { margin: 12px 0; }
main[data-page="grants"] details.ended > summary { cursor: pointer; min-height: 44px; display: list-item; padding: 10px 0; overflow-wrap: break-word; }
/* Signing (plan P10): the /grants purpose blocks, and the approval page's device-reported repository. */
main[data-page="grants"] .sign-purpose { min-width: 0; }
main[data-page="grants"] .sign-purpose[hidden], main[data-page="grants"] [data-rate][hidden] { display: none; }
main[data-page="approval"] .sign-reported { border-left: 3px solid var(--line); padding-left: 10px; margin: 8px 0; min-width: 0; }
main[data-page="approval"] .sign-reported-label { color: var(--muted); font-size: 0.85rem; margin: 0 0 4px; }
`;

export const APP_CSS = BASE_CSS + APPROVAL_CSS;
