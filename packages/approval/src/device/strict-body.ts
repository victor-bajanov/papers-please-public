// SPDX-License-Identifier: BUSL-1.1
/**
 * Strict JSON request bodies (the device handler's steps 7 and 10, and the
 * `release` body as the vault reads it, P4B-08): UTF-8 decoded with
 * `fatal`, the BOM kept so it fails the parse, `parseStrictJson` (no
 * duplicate member, no `__proto__`), a plain object with exactly the named
 * members. No depth check of its own and no trimming here: the contract
 * refuses nesting past `STRICT_JSON_MAX_DEPTH`, the handler checks its own
 * tighter bound, and the release body must stay byte for byte the vault's.
 */
import { parseStrictJson } from "@papers-please/contract";
import { isPlainRecord } from "../util/record";

/** `o` has exactly the own keys `keys`. */
export function hasExactly(o: Record<string, unknown>, keys: readonly string[]): boolean {
  const own = Object.keys(o);
  return own.length === keys.length && keys.every((k) => Object.hasOwn(o, k));
}

/**
 * `o` has every own key of `required`, and no own key outside `required` and
 * `optional` (SR-D3: `approvals`' `review`, `DEVICE_OPTIONAL_MEMBERS`).
 */
export function hasMembers(o: Record<string, unknown>, required: readonly string[], optional: readonly string[]): boolean {
  return Object.keys(o).every((k) => required.includes(k) || optional.includes(k)) && required.every((k) => Object.hasOwn(o, k));
}

/**
 * `bytes` as a JSON object with exactly `members`, plus any of `optional`
 * (UTF-8, no BOM, no duplicate member), or null.
 */
export function strictJsonObject(bytes: Uint8Array, members: readonly string[], optional: readonly string[] = []): Record<string, unknown> | null {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
  const parsed = parseStrictJson(text);
  if (!parsed.ok || !isPlainRecord(parsed.value) || !hasMembers(parsed.value, members, optional)) return null;
  return parsed.value;
}
