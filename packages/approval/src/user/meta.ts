// SPDX-License-Identifier: BUSL-1.1
/**
 * Object binding (Q18), a belt to G1's braces. The first call into an object
 * records who it belongs to in an `object_binding` row (this module owns that
 * table; Q18's "meta row"); every later call must name the
 * same owner or it is refused with `wrong_object`. A UserDO binds
 * `{ tenant, userId }`, a TenantDO binds `tenant`, and an object bound one
 * way refuses the other. `bindTenant` lives here because the tenant's own
 * meta module is outside this card.
 *
 * Synchronous: it touches SQL only, so a caller can run it inside the same
 * `transactionSync` as the work it guards.
 */
import { isTenantSlug, isUserId } from "../naming";
import type { TenantState } from "../tenant/state";
import { refusal } from "../util/errors";
import type { UserState } from "./state";

const WHO_KEY = "bound.who";
const TENANT_KEY = "bound.tenant";

function ensureBindingTable(storage: DurableObjectStorage): void {
  storage.sql.exec("CREATE TABLE IF NOT EXISTS object_binding (k TEXT PRIMARY KEY, v TEXT NOT NULL)");
}

/** Binds `key` to `value` on first use; refuses any other value, or an object bound under `otherKey`. */
function bind(storage: DurableObjectStorage, key: string, otherKey: string, value: string): void {
  ensureBindingTable(storage);
  storage.transactionSync(() => {
    const rows = storage.sql
      .exec<{ k: string; v: string }>("SELECT k, v FROM object_binding WHERE k IN (?, ?)", key, otherKey)
      .toArray();
    if (rows.some((r) => r.k === otherKey)) throw refusal("wrong_object");
    const mine = rows.find((r) => r.k === key);
    if (mine === undefined) {
      storage.sql.exec("INSERT INTO object_binding (k, v) VALUES (?, ?)", key, value);
      return;
    }
    if (mine.v !== value) throw refusal("wrong_object");
  });
}

/** Checks (binding on first call) that this object belongs to `state.who`. */
export function bindWho(state: UserState): void {
  const { tenant, userId } = state.who;
  if (!isTenantSlug(tenant) || !isUserId(userId)) throw refusal("invalid_request");
  bind(state.storage, WHO_KEY, TENANT_KEY, JSON.stringify([tenant, userId]));
}

/** Checks (binding on first call) that this object belongs to `state.tenant`. */
export function bindTenant(state: TenantState): void {
  if (!isTenantSlug(state.tenant)) throw refusal("invalid_request");
  bind(state.storage, TENANT_KEY, WHO_KEY, state.tenant);
}

/** The recorded value under `key`, or null (no table, no row, or any read failure). Creates nothing. */
function recorded(storage: DurableObjectStorage, key: string): string | null {
  try {
    const exists = storage.sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'object_binding'").toArray().length > 0;
    if (!exists) return null;
    const row = storage.sql.exec<{ v: string }>("SELECT v FROM object_binding WHERE k = ?", key).toArray()[0];
    return row === undefined ? null : row.v;
  } catch {
    return null;
  }
}

/** The `who` this object was bound to by `bindWho`, or null (for an object's alarm, which has no caller). */
export function boundWho(storage: DurableObjectStorage): { tenant: string; userId: string } | null {
  const v = recorded(storage, WHO_KEY);
  if (v === null) return null;
  try {
    const parsed: unknown = JSON.parse(v);
    if (!Array.isArray(parsed) || parsed.length !== 2) return null;
    const [tenant, userId] = parsed as unknown[];
    return isTenantSlug(tenant) && isUserId(userId) ? { tenant, userId } : null;
  } catch {
    return null;
  }
}

/** The tenant this object was bound to by `bindTenant`, or null. */
export function boundTenant(storage: DurableObjectStorage): string | null {
  const v = recorded(storage, TENANT_KEY);
  return isTenantSlug(v) ? v : null;
}
