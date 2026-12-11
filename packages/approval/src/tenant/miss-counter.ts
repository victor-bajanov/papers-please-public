// SPDX-License-Identifier: BUSL-1.1
/**
 * The D13 wrong-guess counter, shared by link codes (`link-codes.ts`) and
 * `pp` enrolments (`device-directory.ts`). Every miss counts against the
 * signed-in user (`user:<userId>`) and the tenant (`tenant`); once either
 * scope reaches its limit inside a window of `windowMs` from its first miss,
 * that scope is blocked until the window has passed. A miss at or after
 * `windowStart + windowMs` starts a new window.
 *
 * The table is one of two fixed names, chosen once by each caller at module
 * load; it is never taken from a request, a row or config. Both tables are
 * `(scope TEXT PRIMARY KEY, windowStart INTEGER NOT NULL, count INTEGER NOT NULL)`
 * and are created by their owners. `blocked` and `record` run inside the
 * caller's transaction; none of the three opens one.
 */

export type MissTable = "link_code_miss" | "device_enrolment_miss";

export interface MissCounterConfig {
  table: MissTable;
  /** Wrong guesses allowed per user inside one window. */
  perUser: number;
  /** Wrong guesses allowed per tenant inside one window. */
  perTenant: number;
  windowMs: number;
}

export interface MissCounter {
  /** Whether the user or the tenant has used up its wrong guesses in the current window. Call inside the transaction. */
  blocked(sql: SqlStorage, userId: string, now: number): boolean;
  /** Counts one wrong guess against the user and the tenant. Call inside the transaction. */
  record(sql: SqlStorage, userId: string, now: number): void;
  /** Deletes miss windows that have passed. */
  tidy(sql: SqlStorage, now: number): void;
}

export function missCounter(config: MissCounterConfig): MissCounter {
  const { table, perUser, perTenant, windowMs } = config;
  // the type already allows only these two; this keeps any other text out of the SQL at run time too
  if (table !== "link_code_miss" && table !== "device_enrolment_miss") throw new Error("missCounter: unknown table");
  const scopes = (userId: string): [string, number][] => [
    [`user:${userId}`, perUser],
    ["tenant", perTenant],
  ];
  return {
    blocked(sql, userId, now) {
      for (const [scope, limit] of scopes(userId)) {
        const r = sql.exec<{ windowStart: number; count: number }>(`SELECT windowStart, count FROM ${table} WHERE scope = ?`, scope).toArray()[0];
        if (r && now < r.windowStart + windowMs && r.count >= limit) return true;
      }
      return false;
    },
    record(sql, userId, now) {
      for (const [scope] of scopes(userId)) {
        const r = sql.exec<{ windowStart: number }>(`SELECT windowStart FROM ${table} WHERE scope = ?`, scope).toArray()[0];
        if (!r || now >= r.windowStart + windowMs) {
          sql.exec(`INSERT OR REPLACE INTO ${table} (scope, windowStart, count) VALUES (?, ?, 1)`, scope, now);
        } else {
          sql.exec(`UPDATE ${table} SET count = count + 1 WHERE scope = ?`, scope);
        }
      }
    },
    tidy(sql, now) {
      sql.exec(`DELETE FROM ${table} WHERE windowStart + ? <= ?`, windowMs, now);
    },
  };
}
