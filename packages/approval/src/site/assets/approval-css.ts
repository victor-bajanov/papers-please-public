// SPDX-License-Identifier: BUSL-1.1
/**
 * The approval page rules of the site stylesheet (redesign
 * 2026-12-02). `APP_CSS` serves them after the base rules, so the cascade
 * order is the one the single stylesheet had. No imports, no `url()`.
 */
export const APPROVAL_CSS = `/* The approval page (redesign 2026-12-02, mockup v3). */
/* Untrusted text breaks only where a word cannot fit its line, never between fullwidth letters or emoji (plan 2026-12-05 §3.3). */
main[data-page="approval"] { overflow-wrap: break-word; word-break: keep-all; }
main[data-page="home"] { overflow-wrap: break-word; word-break: keep-all; }
.p-status { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; font-size: 0.85rem; color: var(--muted); }
.p-status .pending { color: var(--accent); font-weight: 600; }
.p-who { display: flex; flex-wrap: wrap; gap: 6px; margin: 0 0 12px; }
.chip { display: inline-flex; align-items: center; gap: 4px; font-size: 0.8rem; padding: 3px 9px; border-radius: 999px; background: var(--panel); border: 1px solid var(--line); color: var(--fg); overflow-wrap: anywhere; }
.chip.ok { color: var(--ok); border-color: currentColor; background: transparent; }
.block { border-top: 1px solid var(--line); padding-top: 12px; margin-top: 12px; display: grid; grid-template-columns: minmax(0, 1fr); gap: 6px; min-width: 0; }
.block-label { font-size: 0.75rem; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); font-weight: 600; margin: 0; }
.headline { margin: 0; font-weight: 600; }
.cmd { background: var(--code-bg); border-radius: 10px; padding: 10px 12px; display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; min-width: 0; }
.cmd .line { font-size: 0.95rem; }
.cmd .line .tok { padding: 0 2px; border-radius: 4px; }
.cmd .line .prog { font-weight: 700; }
.gloss { display: grid; grid-template-columns: fit-content(40%) minmax(0, 1fr); gap: 3px 10px; font-size: 0.88rem; margin: 0; }
.gloss dt { color: var(--muted); }
.gloss dd { margin: 0; min-width: 0; }
.secret { display: grid; grid-template-columns: fit-content(40%) minmax(0, 1fr); gap: 2px 10px; align-items: baseline; padding: 8px 10px; border: 1px solid var(--line); border-radius: 10px; }
.secret .name { font-weight: 700; }
.secret .from { color: var(--muted); font-size: 0.88rem; min-width: 0; overflow-wrap: anywhere; }
.grants { font-size: 1rem; font-weight: 600; margin: 0; }
.fixed { font-size: 0.85rem; color: var(--muted); margin: 0; padding-left: 1.1rem; }
.key-name { display: block; font-size: 1.2rem; font-weight: 700; color: var(--fg); background: var(--panel); border-left: 3px solid var(--accent); border-radius: 6px; padding: 4px 10px; overflow-wrap: anywhere; }
.key-name-note { display: block; color: var(--muted); font-size: 0.8rem; margin-top: 2px; }
.warn { background: var(--warn-bg); border: 1px solid var(--warn-line); border-radius: 10px; padding: 10px 12px; margin: 12px 0 0; overflow-wrap: anywhere; }
/* The old stated-reason section; no page renders it since the review box replaced it (card UI). */
.reason { background: transparent; border: 1px dashed var(--warn-line); border-radius: 10px; padding: 10px 12px; margin: 12px 0 0; }
.reason .block-label { color: var(--warn-line); }
.reason p { margin: 6px 0 0; }
/* The review box (card UI, spec §2.3): untrusted claims, so no warning fill; the colour is the border and the labels. */
.review { background: transparent; border: 1px dashed var(--line); border-radius: 10px; padding: 10px 12px; margin: 12px 0 0; display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; min-width: 0; }
.review p { margin: 4px 0 0; }
.review .warn { margin: 0; }
.review-green { border: 2px solid var(--ok); }
.review-green .review-model .block-label { color: var(--ok); }
.review-red { border: 2px solid var(--danger); }
.review-red .review-model .block-label, .review-red .review-verdict { color: var(--danger); }
.review-amber { border: 1px dashed var(--warn-line); }
.review-amber .block-label, .review-amber .review-verdict { color: var(--warn-line); }
.review-grey, .review-reviewing { border: 1px dashed var(--line); }
.review-reasons { margin: 6px 0 0; padding-left: 1.1rem; display: grid; gap: 4px; }
.review-code { font-weight: 600; }
.review-list ul { margin: 4px 0 0; padding-left: 1.1rem; display: grid; gap: 4px; }
#review-not-followed, #review-remote { border-left: 3px solid var(--warn-line); padding-left: 8px; }
details.review-file { border: 1px solid var(--line); border-radius: 10px; margin-top: 6px; min-width: 0; }
details.review-file summary { cursor: pointer; padding: 8px 10px; overflow-wrap: anywhere; }
.review-role { font-weight: 600; }
ol.review-lines { margin: 0; padding: 8px 10px 10px 3rem; font-size: 0.85rem; background: var(--code-bg); }
.review-file-note, .review-file-cut { margin: 0; padding: 0 10px 10px; color: var(--muted); font-size: 0.85rem; }
.review-ack { margin: 14px 0 0; display: flex; align-items: center; gap: 8px; font-weight: 600; }
.verdict { display: inline-block; font-size: 0.8rem; padding: 1px 8px; border-radius: 999px; border: 1px solid var(--line); }
.verdict-green { color: var(--ok); border-color: currentColor; }
.verdict-red { color: var(--danger); border-color: currentColor; font-weight: 600; }
.verdict-amber { color: var(--warn-line); border-color: currentColor; }
.verdict-grey { color: var(--muted); }
.review-ack input[type="checkbox"] { width: auto; min-height: 0; margin: 0; }
.rows { display: grid; grid-template-columns: minmax(0, 1fr); gap: 6px; }
.placeholder { color: var(--muted); font-style: italic; margin: 0; }
.total-sent { margin: 0; font-size: 0.9rem; overflow-wrap: anywhere; }
.rows.unusual { border-left: 3px solid var(--warn-line); padding-left: 8px; }
.sender-note { margin: 0; color: var(--muted); font-size: 0.85rem; font-weight: 600; }
.cmd-label { margin: 0; font-size: 0.75rem; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted); font-weight: 600; }
.secret .field { display: block; }
.row { border: 1px solid var(--line); border-radius: 10px; padding: 8px 10px; display: grid; grid-template-columns: minmax(0, 1fr); gap: 1px; min-width: 0; }
.row .sub, details.group summary .sub { color: var(--muted); font-size: 0.85rem; }
details.group { border: 1px solid var(--line); border-radius: 10px; min-width: 0; }
details.group.odd { border-color: var(--warn-line); border-width: 2px; }
details.group summary { cursor: pointer; padding: 8px 10px; display: grid; grid-template-columns: minmax(0, 1fr); gap: 1px; list-style: none; }
details.group summary::-webkit-details-marker { display: none; }
details.group summary::after { content: "Show messages"; font-size: 0.8rem; color: var(--accent); }
details.group[open] summary::after { content: "Hide messages"; }
details.group.odd summary .who { font-weight: 700; }
ol.compact { margin: 0; padding: 0 10px 10px 2rem; font-size: 0.88rem; display: grid; grid-template-columns: minmax(0, 1fr); gap: 3px; }
details.more { margin-top: 14px; border: 1px solid var(--line); border-radius: 10px; }
details.more summary { cursor: pointer; padding: 10px 12px; color: var(--muted); }
details.more > dl.facts { padding: 0 12px 12px; font-size: 0.88rem; }
details.more dd { min-width: 0; }
summary:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 10px; }
.money { font-size: 1.6rem; font-weight: 700; font-variant-numeric: tabular-nums; margin: 0; overflow-wrap: anywhere; }
.actions2 { display: grid; grid-template-columns: 1fr 1.6fr; gap: 10px; margin-top: 16px; position: sticky; bottom: 0; background: var(--bg); padding: 8px 0 calc(8px + env(safe-area-inset-bottom)); z-index: 1; }
.actions2 button { width: 100%; }
/* The timed standing approval block (Card F1): the rate control only while a life above an hour is checked. */
.standing fieldset { border: 0; padding: 0; margin: 0; display: flex; flex-wrap: wrap; gap: 6px 14px; }
.standing legend { font-weight: 600; margin-bottom: 4px; }
.standing p { margin: 0; }
.standing label { margin-right: 6px; }
/* Each life radio and the git-clean box sits inline before its label text, as on /grants (final review G). */
.standing label:has(> input[type="radio"]), .standing label:has(> input[type="checkbox"]) { display: inline-flex; align-items: center; gap: 6px; margin: 4px 14px 0 0; }
.standing input[type="radio"], .standing input[type="checkbox"] { width: auto; min-height: 0; margin: 0; }
.standing-uph { display: none; }
#standing:has(input[name="standingLife"][value="240"]:checked) .standing-uph,
#standing:has(input[name="standingLife"][value="720"]:checked) .standing-uph,
#standing:has(input[name="standingLife"][value="1440"]:checked) .standing-uph { display: block; }
details.standing-more { border: 1px solid var(--line); border-radius: 10px; padding: 0 12px; }
details.standing-more[open] { padding-bottom: 10px; display: grid; gap: 8px; }
details.standing-more summary { cursor: pointer; padding: 10px 0; color: var(--muted); }
/* A narrow screen puts each label over its value, so a value gets the whole width (plan 2026-12-05 §3.3). */
@media (max-width: 30rem) {
  main[data-page="approval"] dl.facts { grid-template-columns: minmax(0, 1fr); gap: 0; }
  main[data-page="approval"] dl.facts dd { margin-bottom: 6px; }
  .gloss { grid-template-columns: minmax(0, 1fr); gap: 0; }
  .gloss dd { margin-bottom: 4px; }
  .secret { grid-template-columns: minmax(0, 1fr); }
}
`;
