// SPDX-License-Identifier: BUSL-1.1
/**
 * Helpers shared by the approvals registry parsers (`TENANTS`, `PROVIDERS`,
 * `VERIFIERS`). Every registry is operator JSON, valid as a whole or not at
 * all, and a key repeated in any object invalidates it (CR#6): `JSON.parse`
 * keeps the last copy silently, so a shadowed entry would never be reviewed.
 */
import { hasDuplicateKey } from "../util/json-keys";
import { isRecord } from "../util/record";

/** The top-level object of registry text `raw`; null when it is not a string, not JSON, not an object, or repeats a key anywhere. */
export function parseRegistryJson(raw: unknown): Record<string, unknown> | null {
  if (typeof raw !== "string") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (hasDuplicateKey(raw) || !isRecord(parsed)) return null;
  return parsed;
}
