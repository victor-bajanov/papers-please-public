// SPDX-License-Identifier: BUSL-1.1
/**
 * The owner's two stores of vault entry titles. Display-only (C8): nothing
 * that decides or verifies reads either: not the release, not the
 * signature, not the device policy, not the grant. Both are deleted with
 * everything else on deprovision.
 *
 * - `entry_label` (approval redesign card C, §2.1 #2; USER_SCHEMA step 4):
 *   the title the vault last reported for each released vault ref, one row
 *   per ref. The approval page shows a stored label next to the entry's ref
 *   on later device approvals. Written only by `noteEntryLabels` after a
 *   strict check. No log line or history row carries one of these labels.
 *   Never read for a signing approval: keyed by the ref alone, nothing binds
 *   it to a public key (sec-final L3).
 * - `sign_key_label` (plan 2026-12-18 ssh key title, §2.1, §2.2;
 *   USER_SCHEMA step 9): the title the vault reported after it signed with a
 *   key, one row per `(ref, fingerprint)`. Written only by
 *   `noteSignKeyLabel`, for a signing approval whose once grant that vault
 *   consumed, under the ref and fingerprint read from that approval record
 *   (never from the vault's arguments), and only when that grant was
 *   consumed no earlier than the stored row's (`consumedAt`), so a late or
 *   replayed note never brings back an older title. A later signing approval shows it
 *   only when its own `(entryRef, fingerprint)` equals the stored pair; at
 *   sign time the vault reads that same ref and refuses unless the item's
 *   key is the one with that fingerprint, so the title shown is bound to
 *   (vault item id, verified public key). It drifts only by a rename after
 *   the last signature. Unlike release labels it does reach the approval's
 *   Display (the `key` fact) and `signRequest.keyLabel`, so the decision's
 *   digest covers it (a title the fact would cut is shortened to the prefix
 *   it carries whole, sign-service.ts step 6); it never reaches a log line.
 */
import { isReleaseRef, VAULT_LIMITS } from "@papers-please/contract";
import { isBoundedCleanText } from "../display/validate";
import { visiblyBlank } from "../util/clean-text";
import { isPlainRecord } from "../util/record";

/**
 * The per-label rule of both stores: a string, not visibly blank, clean,
 * well-formed and at most `VAULT_LIMITS.label` UTF-16 units.
 */
export function isUsableLabel(x: unknown): x is string {
  return typeof x === "string" && !visiblyBlank(x) && isBoundedCleanText(x, VAULT_LIMITS.label);
}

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
    if (!isUsableLabel(label)) return null;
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

/**
 * Upserts the title for one `(ref, fingerprint)` noted for a signature whose
 * grant was consumed at `consumedAt`; answers the rows written (0 or 1). A
 * note older than the stored one (out of order or replayed, security review
 * L2) and an identical label (L3) write nothing; a note of the same or a
 * newer signature with another label replaces it. The caller has checked
 * the label (`isUsableLabel`) and migrated the schema. Synchronous.
 */
export function storeSignKeyLabel(sql: SqlStorage, ref: string, fingerprint: string, label: string, consumedAt: number, now: number): number {
  return sql
    .exec(
      `INSERT INTO sign_key_label (ref, fingerprint, label, consumedAt, updatedAt) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (ref, fingerprint) DO UPDATE SET label = excluded.label, consumedAt = excluded.consumedAt, updatedAt = excluded.updatedAt
        WHERE excluded.consumedAt >= sign_key_label.consumedAt AND excluded.label IS NOT sign_key_label.label
        RETURNING ref`,
      ref,
      fingerprint,
      label,
      consumedAt,
      now,
    )
    .toArray().length;
}

/**
 * The stored title for exactly `(ref, fingerprint)`, or null: none stored,
 * a row that fails `isUsableLabel` (damaged), or any storage fault. Never
 * throws. The caller has migrated the schema.
 */
export function signKeyLabelOf(sql: SqlStorage, ref: string, fingerprint: string): string | null {
  try {
    const rows = sql.exec<{ label: SqlStorageValue }>("SELECT label FROM sign_key_label WHERE ref = ? AND fingerprint = ?", ref, fingerprint).toArray();
    const label = rows.length === 1 ? rows[0]!.label : null;
    return isUsableLabel(label) ? label : null;
  } catch {
    return null;
  }
}

/** Deletes every stored sign key title (deprovision); answers how many were deleted. The caller has migrated the schema. */
export function deleteAllSignKeyLabels(sql: SqlStorage): number {
  return sql.exec("DELETE FROM sign_key_label").rowsWritten;
}
