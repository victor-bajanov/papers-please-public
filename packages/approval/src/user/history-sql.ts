// SPDX-License-Identifier: BUSL-1.1
/**
 * SQL fragments of the history store shared by `history.ts` and the UserDO
 * schema steps (`USER_SCHEMA`, src/storage/migrate.ts), kept in this leaf
 * module so neither imports the other.
 */

/**
 * Events that record a use of a grant (plan item 105). `/` shows them
 * grouped per grant, apart from every other event, so a caller replaying a
 * reusable grant can never push the user's approvals off the page (review M1).
 */
export const GRANT_USE_EVENTS = ["grant.redeemed", "grant.verified-for-release"] as const;
/** The use events as an SQL list; textually the WHERE of the partial indexes and of the queries that walk them. */
export const USE_LIST = GRANT_USE_EVENTS.map((e) => `'${e}'`).join(", ");
/** A use row's grantRef; textually the expression of index `history_use_by_grant`. */
export const GRANT_REF = "json_extract(entry, '$.grantRef')";

/**
 * The SELECT that groups the kept use rows matching `extra` (an `AND ...`
 * clause over `history`) into grant-use summaries: the one definition of a
 * summary (text `grantRef` only; capability: the greatest text capability,
 * else NULL). The backfill and `tidy`'s recount both use it.
 */
export function summariesSql(extra: string): string {
  return `SELECT ${GRANT_REF},
            MAX(CASE WHEN json_type(entry, '$.capability') = 'text' THEN json_extract(entry, '$.capability') END),
            SUM(event = 'grant.redeemed'), SUM(event = 'grant.verified-for-release'), MAX(ts)
     FROM history
     WHERE event IN (${USE_LIST}) AND json_type(entry, '$.grantRef') = 'text' ${extra}
     GROUP BY ${GRANT_REF}`;
}

/** Inserts the summary of every grant whose use rows match `extra`, grouped from the kept rows (`summariesSql`). */
export function insertSummariesFromHistory(sql: SqlStorage, extra: string, ...binds: (string | number)[]): void {
  sql.exec(`INSERT INTO grant_use_summary (grantRef, capability, uses, releases, lastAt) ${summariesSql(extra)}`, ...binds);
}
