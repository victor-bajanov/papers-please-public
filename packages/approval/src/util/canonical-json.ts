// SPDX-License-Identifier: BUSL-1.1
/**
 * The canonical JSON behind the purpose `bindingDigest` and the grant spec
 * inside the request digest. It is not the audit chain's encoder
 * (`tenant/audit-chain.ts`), which drops undefined members: the two stay
 * separate encodings (Q5), since merging them would change stored digests.
 */
import { refusal } from "./errors";
import { isPlainRecord } from "./record";

const LONE_SURROGATE = /\p{Cs}/u;

/**
 * The deepest nesting `canonicalJson` accepts: 32 containers (arrays or
 * objects; scalars do not count), the outermost at depth 0. Deeper input is
 * refused before it can exhaust the stack (Q6). Its own constant, equal to the
 * audit chain's but not imported from it. The largest legitimate input is an
 * admin `policy-replace` binding at 7 containers.
 */
export const CANONICAL_JSON_MAX_DEPTH = 32;

/**
 * Canonical JSON: object keys sorted by UTF-16 code units at every depth, no
 * whitespace. Only null, booleans, finite numbers, well-formed strings,
 * arrays and plain objects are accepted; anything JSON would drop or alter
 * (undefined, NaN, Infinity, functions, bigint, Date, Map, a lone surrogate)
 * is refused, and so is nesting deeper than CANONICAL_JSON_MAX_DEPTH.
 */
export function canonicalJson(value: unknown): string {
  return encode(value, 0);
}

/** `depth` is private: no caller (nor an `Array.prototype.map` index) can supply it. */
function encode(value: unknown, depth: number): string {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw refusal("invalid_request");
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    if (LONE_SURROGATE.test(value)) throw refusal("invalid_request");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    if (depth >= CANONICAL_JSON_MAX_DEPTH) throw refusal("invalid_request");
    return `[${Array.from(value, (v) => encode(v, depth + 1)).join(",")}]`;
  }
  if (typeof value === "object" && isPlainRecord(value)) {
    if (depth >= CANONICAL_JSON_MAX_DEPTH) throw refusal("invalid_request");
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${encode(k, depth + 1)}:${encode(value[k], depth + 1)}`).join(",")}}`;
  }
  throw refusal("invalid_request");
}
