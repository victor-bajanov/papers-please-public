// SPDX-License-Identifier: BUSL-1.1
/**
 * The owner's store of vault entry labels (approval redesign card C,
 * §2.1 #2): the title the vault last reported for each released vault ref,
 * one `entry_label` row per ref (USER_SCHEMA step 4).
 *
 * Display-only (C8): the approval page shows a stored label next to the
 * entry's ref on later device approvals. Nothing that decides or verifies
 * reads it: not the release, not the device policy, not the grant. It is
 * written only by `noteEntryLabels` after a strict check, and deleted with
 * everything else on deprovision. No log line or history row carries a
 * label.
 */
import { isReleaseRef, VAULT_LIMITS } from "@papers-please/contract";
import { isBoundedCleanText } from "../display/validate";
import { visiblyBlank } from "../util/clean-text";
import { isPlainRecord } from "../util/record";

/** One label as the vault reports it. */
export interface EntryLabel {
  ref: string;
  label: string;
}

/** The own data property `key` of `o`, or undefined; never calls an accessor (an accessor reads as undefined). */
function own(o: object, key: string): unknown {
  const d = Object.getOwnPropertyDescriptor(o, key);
  return d !== undefined && "value" in d ? d.value : undefined;
}

/**
 * `x` as fresh `{ ref, label }` objects, or null: an array of 1 to
 * `VAULT_LIMITS.fieldsPerRelease` plain objects whose string-named own
 * members are exactly `ref` and `label` (data properties), each `ref` a
 * valid release ref and distinct, each `label` not visibly blank, clean,
 * well-formed and at most `VAULT_LIMITS.label` UTF-16 units. No detail on
 * a refusal.
 */
export function checkEntryLabels(x: unknown): EntryLabel[] | null {
  if (!Array.isArray(x)) return null;
  // the count from length alone, before any copy or iteration: a sparse 2^32-1 array must cost nothing (review S1)
  const n: unknown = (x as unknown[]).length;
  if (typeof n !== "number" || n < 1 || n > VAULT_LIMITS.fieldsPerRelease) return null;
  const items = Array.from(x as unknown[]);
  if (items.length !== n) return null;
  const out: EntryLabel[] = [];
  const seen = new Set<string>();
  for (const raw of items) {
    if (!isPlainRecord(raw)) return null;
    const names = Object.getOwnPropertyNames(raw);
    if (names.length !== 2 || !names.includes("ref") || !names.includes("label")) return null;
    const ref = own(raw, "ref");
    const label = own(raw, "label");
    if (typeof ref !== "string" || !isReleaseRef(ref) || seen.has(ref)) return null;
    if (typeof label !== "string" || visiblyBlank(label) || !isBoundedCleanText(label, VAULT_LIMITS.label)) return null;
    seen.add(ref);
    out.push({ ref, label });
  }
  return out;
}

/** Upserts each label by ref. The caller has checked them (`checkEntryLabels`) and migrated the schema. Synchronous. */
export function storeEntryLabels(sql: SqlStorage, labels: readonly EntryLabel[], now: number): void {
  for (const { ref, label } of labels) {
    sql.exec("INSERT INTO entry_label (ref, label, updatedAt) VALUES (?, ?, ?) ON CONFLICT (ref) DO UPDATE SET label = excluded.label, updatedAt = excluded.updatedAt", ref, label, now);
  }
}

/** The stored labels of `refs` (refs without one are absent). The caller has migrated the schema. */
export function entryLabelsOf(sql: SqlStorage, refs: readonly string[]): Map<string, string> {
  const out = new Map<string, string>();
  const unique = [...new Set(refs)];
  if (unique.length === 0) return out;
  const rows = sql.exec<{ ref: string; label: string }>(`SELECT ref, label FROM entry_label WHERE ref IN (${unique.map(() => "?").join(", ")})`, ...unique).toArray();
  for (const r of rows) out.set(r.ref, r.label);
  return out;
}

/** Deletes every stored label (deprovision); answers how many were deleted. The caller has migrated the schema. */
export function deleteAllEntryLabels(sql: SqlStorage): number {
  return sql.exec("DELETE FROM entry_label").rowsWritten;
}
