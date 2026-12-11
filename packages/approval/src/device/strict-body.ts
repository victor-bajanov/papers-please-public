// SPDX-License-Identifier: BUSL-1.1
/**
 * Strict JSON request bodies (the device handler's steps 7 and 10, and the
 * `release` body as the vault reads it, P4B-08): UTF-8 decoded with
 * `fatal`, the BOM kept so it fails the parse, `parseStrictJson` (no
 * duplicate member, no `__proto__`), a plain object with exactly the named
 * members. No depth check and no trimming here: the handler checks depth
 * itself, and the release body must stay byte for byte the vault's.
 */
import { parseStrictJson } from "@papers-please/contract";
import { isPlainRecord } from "../util/record";

/** `o` has exactly the own keys `keys`. */
export function hasExactly(o: Record<string, unknown>, keys: readonly string[]): boolean {
  const own = Object.keys(o);
  return own.length === keys.length && keys.every((k) => Object.hasOwn(o, k));
}

/** `bytes` as a JSON object with exactly `members` (UTF-8, no BOM, no duplicate member), or null. */
export function strictJsonObject(bytes: Uint8Array, members: readonly string[]): Record<string, unknown> | null {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
  const parsed = parseStrictJson(text);
  if (!parsed.ok || !isPlainRecord(parsed.value) || !hasExactly(parsed.value, members)) return null;
  return parsed.value;
}
