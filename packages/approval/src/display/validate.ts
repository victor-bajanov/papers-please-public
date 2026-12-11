// SPDX-License-Identifier: BUSL-1.1
/**
 * Arrival check of a request's `Display` and `action` (G7, Q9, §4.8, §5.3).
 * Every shown string must already be clean (`cleanDialogText` leaves it
 * unchanged) and within its bound; then `displayDigest` is recomputed with the
 * contract's encoding and must match. A request that fails is refused, never
 * re-cleaned, so the passkey signs exactly what the page renders.
 */
import { LIMITS, displayDigestHex, type Display } from "@papers-please/contract";
import { isDigestHex } from "../passkeys/challenge";
import { constantTimeEqualString } from "../util/bytes";
import { isClean } from "../util/clean-text";
import { refusal } from "../util/errors";
import { isPlainRecord } from "../util/record";

const B = LIMITS.display;

/**
 * Total length of `query`. The contract bounds only the pair count; this
 * allows 16 pairs of a 40-unit key, `=` and a 200-unit value, joined by `&`
 * (the scaffold's dialog bounds for a query pair).
 */
export const QUERY_MAX = B.queryPairs * (B.factLabel + 1 + B.factValue) + (B.queryPairs - 1);

const LONE_SURROGATE = /\p{Cs}/u;

/** A string that is clean, well-formed UTF-16 and at most `max` UTF-16 units long. */
export function isBoundedCleanText(x: unknown, max: number): x is string {
  return typeof x === "string" && x.length <= max && !LONE_SURROGATE.test(x) && isClean(x);
}

function text(x: unknown, max: number): string {
  if (!isBoundedCleanText(x, max)) throw refusal("invalid_request");
  return x;
}

function optionalText(x: unknown, max: number): string | undefined {
  return x === undefined ? undefined : text(x, max);
}

function queryPairCount(q: string): number {
  return q === "" ? 0 : q.split("&").length;
}

/** The checked display with only the contract's fields, in a fresh object. */
function checkedDisplay(raw: unknown): Display {
  if (!isPlainRecord(raw)) throw refusal("invalid_request");
  const headline = text(raw.headline, B.headline);
  if (headline === "") throw refusal("invalid_request");

  let items: string[] | undefined;
  if (raw.items !== undefined) {
    if (!Array.isArray(raw.items) || raw.items.length > B.items) throw refusal("invalid_request");
    items = raw.items.map((item: unknown) => text(item, B.item));
  }

  const requestLine = optionalText(raw.requestLine, B.requestLine);
  const query = optionalText(raw.query, QUERY_MAX);
  if (query !== undefined && queryPairCount(query) > B.queryPairs) throw refusal("invalid_request");

  if (!isPlainRecord(raw.facts)) throw refusal("invalid_request");
  // count own keys first, stopping past the bound, so an oversized object costs nothing and no value is read
  let factCount = 0;
  for (const key in raw.facts) {
    if (Object.hasOwn(raw.facts, key) && ++factCount > B.facts) throw refusal("invalid_request");
  }
  const entries = Object.entries(raw.facts);
  if (entries.length > B.facts) throw refusal("invalid_request");
  const facts: Display["facts"] = {};
  for (const [label, value] of entries) {
    text(label, B.factLabel);
    let v: string | number | boolean;
    if (typeof value === "string") v = text(value, B.factValue);
    else if (typeof value === "number" && Number.isFinite(value)) v = value;
    else if (typeof value === "boolean") v = value;
    else throw refusal("invalid_request");
    // defineProperty keeps a "__proto__" label an own fact, as Object.entries saw it
    Object.defineProperty(facts, label, { value: v, enumerable: true, writable: true, configurable: true });
  }

  const attachments = optionalText(raw.attachments, B.attachments);
  const opaqueBody = optionalText(raw.opaqueBody, B.opaqueBody);

  return {
    headline,
    ...(items !== undefined ? { items } : {}),
    ...(requestLine !== undefined ? { requestLine } : {}),
    ...(query !== undefined ? { query } : {}),
    facts,
    ...(attachments !== undefined ? { attachments } : {}),
    ...(opaqueBody !== undefined ? { opaqueBody } : {}),
  };
}

/**
 * Checks `display` and `action` against the bounds and the clean-text rule and
 * `displayDigest` against the recomputed digest. Returns copies holding only
 * the contract's fields; any failure throws `invalid_request`.
 */
export async function validateDisplay(
  display: unknown,
  action: unknown,
  displayDigest: unknown,
): Promise<{ display: Display; action: string }> {
  const checkedAction = text(action, LIMITS.action);
  if (checkedAction === "") throw refusal("invalid_request");
  if (!isDigestHex(displayDigest)) throw refusal("invalid_request");
  const checked = checkedDisplay(display);
  let digest: string;
  try {
    digest = await displayDigestHex(checked, checkedAction);
  } catch {
    throw refusal("invalid_request");
  }
  if (!constantTimeEqualString(digest, displayDigest)) throw refusal("invalid_request");
  return { display: checked, action: checkedAction };
}
