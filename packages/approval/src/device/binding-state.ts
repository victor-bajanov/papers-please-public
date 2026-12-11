// SPDX-License-Identifier: BUSL-1.1
/**
 * The state a device approval keeps of its binding (phase 4b D32, D44, D23).
 *
 * `contextStateOf(binding)`: the untracked-content state of a request
 * (PROTOCOL §10.2 "Machine-readable state", §16), read from the `git`
 * entry's `git untracked` fact by its exact grammar, never by substring:
 *
 *   ^(1 file|(0|[1-9][0-9]*) files)( \(contents not bound: (over 32 MiB|special or unreadable file)\))?$
 *
 * - no `git` entry → `none`; an `unavailable` one → `unavailable`;
 * - a collected one whose fact matches: no suffix → `bound`, the size
 *   suffix → `unbound-size`, the special suffix → `unbound-special`;
 * - a collected one without that fact, or whose fact does not match the
 *   grammar exactly → `unbound-special` (fail closed: nothing says the
 *   contents are bound, so the page warns and `refuseUnboundContext`
 *   refuses it).
 *
 * The stored binding: `release` re-checks the tenant policy against the
 * request the owner approved (D23), which needs the binding itself, not
 * only the D35 columns. A validated binding does not survive storage
 * (D44), so its wire JSON is kept in this module's own table, one row per
 * device approval, and validated again before use:
 *
 *   device_binding(approvalId TEXT PRIMARY KEY, binding TEXT NOT NULL)
 *
 * created with `CREATE TABLE IF NOT EXISTS` on every call (D35: a new
 * store, not a column on an existing table, B11). It holds request text
 * (argv, cwd, refs), the same text the approval row's Display already
 * holds, and lives no longer than the approval can release: the row is
 * deleted when its grant is released or its device revoked, and
 * `sweepDeviceBindings` drops rows whose approval is gone, ended without
 * approval, or was approved longer ago than any release window. Nothing
 * here logs or returns the binding except `readDeviceBinding` to its
 * caller.
 */
import { isValidatedBinding, type Binding } from "@papers-please/contract";
import { ensureUserSchema } from "../storage/migrate";
import { RELEASE_WINDOW_MAX_MS } from "../user/grant-terms";
import { refusal } from "../util/errors";
import { isId } from "../util/ids";
import type { ContextState, ScriptState } from "./states";

/** The provider whose untracked fact carries the state (PROTOCOL §10.2). */
export const GIT_PROVIDER = "git";
/** The fact label, exactly. */
export const GIT_UNTRACKED_LABEL = "git untracked";

const UNTRACKED = /^(?:1 file|(?:0|[1-9][0-9]*) files)(?: \(contents not bound: (over 32 MiB|special or unreadable file)\))?$/;

/**
 * D32: the untracked-content state of a binding `validateBinding` returned
 * in this isolate (anything else throws `invalid_request`, D44). Returns
 * exactly one of `CONTEXT_STATES`.
 */
export function contextStateOf(binding: Binding): ContextState {
  if (!isValidatedBinding(binding)) throw refusal("invalid_request");
  const entry = binding.context.find((c) => c.name === GIT_PROVIDER);
  if (entry === undefined) return "none";
  if (entry.status === "unavailable") return "unavailable";
  const fact = entry.facts.find(([label]) => label === GIT_UNTRACKED_LABEL);
  if (fact === undefined) return "unbound-special";
  const m = UNTRACKED.exec(fact[1]);
  if (m === null) return "unbound-special";
  if (m[1] === undefined) return "bound";
  return m[1] === "over 32 MiB" ? "unbound-size" : "unbound-special";
}

/** The provider that binds the files a command names (PROTOCOL §10.3). */
export const SCRIPT_PROVIDER = "script";
/** Its one fact's label, exactly. */
export const SCRIPT_FILES_LABEL = "script files";

const SCRIPT_FILES =
  /^(?:1 file|([1-9][0-9]{0,8}) files), program [0-9a-f]{12}(?: \(([1-9][0-9]{0,8}) not bound: (over 256 MiB|unreadable|over 256 MiB, unreadable)\))?$/;

/**
 * D65: the script-binding state of a binding `validateBinding` returned in
 * this isolate (anything else throws `invalid_request`, D44), read from the
 * `script` entry's one `script files` fact by PROTOCOL §10.3's exact grammar,
 * never by substring:
 *
 *   ^(1 file|[1-9][0-9]* files), program [0-9a-f]{12}( \([1-9][0-9]* not bound: (over 256 MiB|unreadable|over 256 MiB, unreadable)\))?$
 *
 * - no `script` entry → `none` (a client older than §10.3; accepted as before);
 * - a collected one whose facts are exactly that one fact: no suffix →
 *   `bound`, a suffix → `unbound-<k>`;
 * - anything else throws `invalid_request`: an `unavailable` entry (pp
 *   refuses locally instead, exit 65, so it never sends one), a missing or
 *   extra fact, a value off the grammar, and a value that cannot be true (k
 *   not below the file count, since the program is always bound by content;
 *   both reasons with k = 1; a count over 9 digits). Unlike D32's git fact, a
 *   malformed one is not read as a warning state: the warning states k,
 *   which such a fact does not give.
 */
export function scriptStateOf(binding: Binding): ScriptState {
  if (!isValidatedBinding(binding)) throw refusal("invalid_request");
  const entry = binding.context.find((c) => c.name === SCRIPT_PROVIDER);
  if (entry === undefined) return "none";
  if (entry.status !== "collected" || entry.facts.length !== 1) throw refusal("invalid_request");
  const [label, value] = entry.facts[0]!;
  if (label !== SCRIPT_FILES_LABEL) throw refusal("invalid_request");
  const m = SCRIPT_FILES.exec(value);
  if (m === null) throw refusal("invalid_request");
  if (m[2] === undefined) return "bound";
  const n = m[1] === undefined ? 1 : Number(m[1]);
  const k = Number(m[2]);
  if (k >= n || (m[3] === "over 256 MiB, unreadable" && k < 2)) throw refusal("invalid_request");
  return `unbound-${k}`;
}

// ---------------------------------------------------------------------------
// The stored binding

/** Rows the sweep deletes at most per call. */
export const BINDING_SWEEP_BATCH = 100;

function ensureTable(sql: SqlStorage): void {
  sql.exec("CREATE TABLE IF NOT EXISTS device_binding (approvalId TEXT PRIMARY KEY, binding TEXT NOT NULL)");
}

/**
 * Stores the wire JSON of `binding` for `approvalId` (replacing any row).
 * Synchronous; call inside the transaction that inserts the approval.
 * Throws `invalid_request` for a binding not validated in this isolate or a
 * malformed id.
 */
export function storeDeviceBinding(sql: SqlStorage, approvalId: string, binding: Binding): void {
  if (!isId(approvalId) || !isValidatedBinding(binding)) throw refusal("invalid_request");
  ensureTable(sql);
  sql.exec("INSERT OR REPLACE INTO device_binding (approvalId, binding) VALUES (?, ?)", approvalId, JSON.stringify(binding));
}

/** The raw stored binding of `approvalId` (to be validated again by the caller), or null. */
export function readDeviceBinding(sql: SqlStorage, approvalId: string): unknown {
  if (!isId(approvalId)) return null;
  ensureTable(sql);
  const row = sql.exec<{ binding: string }>("SELECT binding FROM device_binding WHERE approvalId = ?", approvalId).toArray()[0];
  if (row === undefined) return null;
  try {
    return JSON.parse(row.binding) as unknown;
  } catch {
    return null;
  }
}

/** Deletes the stored binding of `approvalId`, if any. */
export function deleteDeviceBinding(sql: SqlStorage, approvalId: string): void {
  if (!isId(approvalId)) return;
  ensureTable(sql);
  sql.exec("DELETE FROM device_binding WHERE approvalId = ?", approvalId);
}

/** Whether the `device_binding` table exists (the store was ever used); creates nothing. */
function hasBindingTable(sql: SqlStorage): boolean {
  return sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'device_binding'").toArray().length > 0;
}

/** Deletes every stored binding (deprovision); creates nothing when the store was never used. */
export function deleteAllDeviceBindings(sql: SqlStorage): void {
  if (!hasBindingTable(sql)) return;
  sql.exec("DELETE FROM device_binding");
}

/**
 * Deletes at most `BINDING_SWEEP_BATCH` stored bindings that can no longer
 * release: their approval row is gone, ended other than approved, or was
 * approved more than the longest release window before `now` (ms; omitted,
 * only the first two). Returns how many it deleted. Run by `createDeviceApproval`
 * and by the UserDO alarm (so a binding never outlives its approval row).
 */
export function sweepDeviceBindings(sql: SqlStorage, now?: number): number {
  // the alarm sweeps every object: one that never stored a binding gets no table
  if (!hasBindingTable(sql)) return 0;
  ensureUserSchema(sql);
  const cutoff = Number.isSafeInteger(now) ? (now as number) - RELEASE_WINDOW_MAX_MS : null;
  return sql
    .exec(
      `DELETE FROM device_binding WHERE rowid IN (
         SELECT b.rowid FROM device_binding b LEFT JOIN approval a ON a.approvalId = b.approvalId
         WHERE a.approvalId IS NULL OR a.state NOT IN ('pending', 'approved')
            OR (a.state = 'approved' AND ? IS NOT NULL AND a.decidedAt < ?)
         LIMIT ?)
       RETURNING approvalId`,
      cutoff,
      cutoff,
      BINDING_SWEEP_BATCH,
    )
    .toArray().length;
}
