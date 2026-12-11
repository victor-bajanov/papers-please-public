// SPDX-License-Identifier: BUSL-1.1
/** Shapes and name rules shared by the vault Worker's registries (Q31). */
import { parseStrictJson } from "@papers-please/contract";

/** Deployment and provider names: lower-case, digits, `-` and `_`, at most 64 (the approvals `PROVIDERS` rule). */
export const NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/;

/** A `SCOPES` credential slot (Q31); the adapter names the secret it selects. */
export const SLOT = /^[a-z0-9]{1,16}$/;

/** A tenant slug: `^[a-z0-9][a-z0-9-]{0,30}$` (design §3.4). */
export const TENANT_SLUG = /^[a-z0-9][a-z0-9-]{0,30}$/;

export function isPlainObject(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

/**
 * A non-array object whose prototype is `Object.prototype` or null: what
 * `JSON.parse` and structured cloning give. A class instance or an object
 * inheriting from anything else is refused (stricter than `isPlainObject`).
 */
export function isPlainRecord(x: unknown): x is Record<string, unknown> {
  if (!isPlainObject(x)) return false;
  const proto = Object.getPrototypeOf(x) as unknown;
  return proto === Object.prototype || proto === null;
}

/** Whether every own key of `o` is in `allowed` (a registry entry has a closed key set). */
export function onlyKeys(o: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  return Object.keys(o).every((k) => allowed.has(k));
}

/**
 * `JSON.parse` of a registry var; `undefined` when it is not a string, does
 * not parse, repeats a key in any object (`JSON.parse` would keep the last
 * one silently, so a shadowed entry would never be checked), or holds a lone
 * surrogate in any string or key (Q10). The contract's `parseStrictJson` does
 * the work: one strict JSON rule for the vault's vars and `pp` bodies.
 */
export function parseJson(raw: unknown): unknown {
  if (typeof raw !== "string") return undefined;
  const r = parseStrictJson(raw);
  return r.ok ? r.value : undefined;
}
