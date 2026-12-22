// SPDX-License-Identifier: Apache-2.0
/**
 * Strict JSON for `pp` request bodies (clients/pp/PROTOCOL.md §1, §6.2,
 * §13.1): the server's parsed view must be the only view, so a duplicate
 * member at any depth and a lone surrogate in any string or member name
 * refuse the whole text.
 *
 * The duplicate-member scan is the algorithm of the approvals Worker's
 * `hasDuplicateKey` (packages/approval/src/util/json-keys.ts, held to one
 * pinned corpus with the vault's `parseJson`, which delegates here); it runs
 * only on text `JSON.parse` accepted. Both the scan and the surrogate walk are iterative, so nesting
 * depth cannot overflow the stack.
 *
 * Nesting deeper than `STRICT_JSON_MAX_DEPTH` is refused by a scan of the
 * text before `JSON.parse` runs, so a body of deep nesting costs one pass
 * over its characters and builds nothing.
 */
import { isWellFormed } from "./bytes.js";

export type StrictJsonResult = { ok: true; value: unknown } | { ok: false };

/**
 * The deepest nesting `parseStrictJson` accepts: open arrays and objects
 * around a value, the outermost container at depth 1. The deepest legitimate
 * texts it reads are a device approvals body (a binding nests 6 at most, the
 * approvals handler's own bound) and a sign request body at depth 5 (body,
 * `sign`, `login`, `binds`, one bind); the vault's registry vars are
 * shallower. 32 leaves a wide margin and matches the approvals Worker's
 * canonical JSON cap.
 */
export const STRICT_JSON_MAX_DEPTH = 32;

/**
 * Whether `text` opens more than `STRICT_JSON_MAX_DEPTH` containers at once,
 * brackets inside strings and member names not counted. Runs before any
 * parse: one pass, no allocation. Text that is not JSON is left to
 * `JSON.parse`, which refuses it.
 */
function tooDeep(text: string): boolean {
  let depth = 0;
  let i = 0;
  while (i < text.length) {
    const c = text.charCodeAt(i);
    if (c === 0x22) {
      // a string: skip to its closing quote, an escape taking the next unit with it
      i++;
      while (i < text.length && text.charCodeAt(i) !== 0x22) i += text.charCodeAt(i) === 0x5c ? 2 : 1;
    } else if (c === 0x5b || c === 0x7b) {
      if (++depth > STRICT_JSON_MAX_DEPTH) return true;
    } else if (c === 0x5d || c === 0x7d) {
      depth--;
    }
    i++;
  }
  return false;
}

/** Whether valid JSON text repeats a member name inside any one object, names compared decoded. */
function hasDuplicateMember(text: string): boolean {
  type Frame = { keys: Set<string>; expectKey: boolean } | null;
  const stack: Frame[] = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i]!;
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      if (j >= text.length) return true; // unterminated: fail closed
      const top = stack[stack.length - 1];
      if (top && top.expectKey) {
        const key = JSON.parse(text.slice(i, j + 1)) as string;
        if (top.keys.has(key)) return true;
        top.keys.add(key);
        top.expectKey = false;
      }
      i = j + 1;
      continue;
    }
    if (c === "{") stack.push({ keys: new Set(), expectKey: true });
    else if (c === "[") stack.push(null);
    else if (c === "}" || c === "]") stack.pop();
    else if (c === ",") {
      const top = stack[stack.length - 1];
      if (top) top.expectKey = true;
    }
    i++;
  }
  return false;
}

/** Whether every string and member name in a parsed JSON value is well-formed UTF-16. */
function allWellFormed(value: unknown): boolean {
  const pending: unknown[] = [value];
  while (pending.length > 0) {
    const v = pending.pop();
    if (typeof v === "string") {
      if (!isWellFormed(v)) return false;
    } else if (Array.isArray(v)) {
      for (const x of v) pending.push(x);
    } else if (typeof v === "object" && v !== null) {
      for (const [k, x] of Object.entries(v)) {
        if (!isWellFormed(k)) return false;
        pending.push(x);
      }
    }
  }
  return true;
}

/**
 * `JSON.parse(text)`, refused (`{ ok: false }`) when `text` is not a string,
 * is not JSON, repeats a member name in any object, or holds a lone surrogate
 * in any string or member name, or nests deeper than `STRICT_JSON_MAX_DEPTH`
 * (checked before parsing). Never throws.
 *
 * Numbers are not bounded: `1e999` parses as `Infinity` and a large integer
 * is rounded to the nearest double. Callers must range-check every number
 * themselves (`Number.isSafeInteger` and the field's own bounds).
 */
export function parseStrictJson(text: string): StrictJsonResult {
  if (typeof text !== "string") return { ok: false };
  if (tooDeep(text)) return { ok: false };
  let value: unknown;
  try {
    value = JSON.parse(text);
    if (hasDuplicateMember(text)) return { ok: false };
    if (!allWellFormed(value)) return { ok: false };
  } catch {
    return { ok: false };
  }
  return { ok: true, value };
}
