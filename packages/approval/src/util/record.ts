// SPDX-License-Identifier: BUSL-1.1
/** Shape guard shared by the parsers and validators. */

/** A non-null, non-array object (any prototype; callers that need a plain prototype check it themselves). */
export function isRecord(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

/** A record whose prototype is `Object.prototype` or null (what a JSON parse gives): no class instance, no array. */
export function isPlainRecord(x: unknown): x is Record<string, unknown> {
  if (!isRecord(x)) return false;
  const p: unknown = Object.getPrototypeOf(x);
  return p === Object.prototype || p === null;
}
