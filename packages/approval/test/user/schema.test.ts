// SPDX-License-Identifier: BUSL-1.1
/**
 * P3-17 (plan item 112): the UserDO schema is versioned (`USER_SCHEMA`), the
 * phase-3 release data lives in columns, not side tables, and an object at
 * the phase-1 schema (commit 1e94974, as deployed on approvals-dev)
 * migrates in place.
 */
import { displayDigestHex, type Decision } from "@papers-please/contract";
import { describe, expect, it } from "vitest";
import { ensureUserSchema, schemaVersion, USER_SCHEMA } from "../../src/storage/migrate";
import { getForOwner } from "../../src/user/approvals";
import { approverRefOf } from "../../src/user/approver-ref";
import { approvalsRpc } from "../../src/user/create-service";
import { applyDecision } from "../../src/user/decide-service";
import { listOwn, redeem } from "../../src/user/grants";
import { listHistory, listHomeHistory, outboxRows, recordEvent } from "../../src/user/history";
import { releaseRefOf, verifyForRelease } from "../../src/user/release";
import { runUserAlarm } from "../../src/user/alarm";
import type { UserState } from "../../src/user/state";
import { DISPLAY, ACTION, clock, makeInput, newPending, PRINCIPAL, recordingPort, REQUEST_DIGEST, SESSION } from "./approval-fixtures";
import { PHASE1_USER_DDL } from "./phase1-schema.fixture";
import { inUserDo } from "./support";

const SIDE_TABLES = ["approval_release", "approval_release_entry", "grant_release_window", "history_meta"];
const RELEASE = { ref: "ppdevitem00000000000000001", version: "7" };

const tables = (sql: SqlStorage): string[] =>
  sql
    .exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY name")
    .toArray()
    .map((r) => r.name);

const columns = (sql: SqlStorage, table: string): string[] =>
  sql
    .exec<{ name: string }>(`PRAGMA table_info("${table}")`)
    .toArray()
    .map((r) => r.name);

function approve(s: UserState, approvalId: string) {
  const decision: Decision = {
    outcome: "approved",
    actor: { issuer: "https://idp.example", subject: "alice-subject" },
    assurance: { userVerified: true, authTime: Math.floor(s.now() / 1000), method: "passkey" },
    evidence: { credentialRef: "abcdefabcdef" },
  };
  return applyDecision(s, { approvalId, decision, actorUserId: s.who.userId });
}

describe("USER_SCHEMA (P3-17)", () => {
  it("a fresh object is at the latest version with the release columns, the grant-use summary, and no side table", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      expect(schemaVersion(sql)).toBe(0);
      ensureUserSchema(sql);
      expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
      expect(USER_SCHEMA.length).toBe(13); // step 12: standing unused secrets (allowUnusedSecrets); step 11: script review (SR-D20); step 10: sign message (SR-D24); step 9: sign key labels (ssh key title); step 8: no masking (NM4); step 7: ssh sign (plan SB16, SB17); step 2: the phase-4b device columns (P4B-03, D35); step 3: scriptState (D65); step 4: entry labels (approval redesign); step 5: standing approvals (Card D1); step 6: site release sets (RS-04)
      expect(columns(sql, "approval")).toEqual(expect.arrayContaining(["releaseRef", "releaseWindowMs", "releaseEntryRef", "releaseEntryVersion"]));
      expect(columns(sql, "grant")).toContain("releaseNotAfter");
      expect(tables(sql)).toEqual(expect.arrayContaining(["approval", "grant", "history", "audit_outbox", "grant_use_summary", "schema_meta"]));
      for (const t of SIDE_TABLES) expect(tables(sql)).not.toContain(t);
    });
  });

  it("no side table exists after a whole release flow: create, page view, approve, redeem, verify, list, alarm", async () => {
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        const id = await newPending(s, { release: RELEASE }, { auditPort: port });
        const view = await approvalsRpc(s, { auditPort: port }).viewApproval(id);
        expect(view?.release).toEqual({ ref: RELEASE.ref, version: RELEASE.version, windowSeconds: 600 });
        const r = approve(s, id);
        expect(r).toMatchObject({ ok: true, state: "approved" });
        const rec = getForOwner(s, id)!;
        const binding = { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION, capability: rec.capability, targetKey: rec.targetKey };
        expect(redeem(s.storage, { ...binding, requestDigest: REQUEST_DIGEST, displayDigest: await displayDigestHex(DISPLAY, ACTION) }, s.now()).ok).toBe(true);
        const pin = await approverRefOf(s.who.tenant, s.who.userId);
        const grantId = (r as { grantId: string }).grantId;
        const v = await verifyForRelease(s.storage, { ...binding, grantId, releaseRef: await releaseRefOf(RELEASE.ref, RELEASE.version), approverRef: pin, verifier: "vault-test", liveHostsCap: 5 }, s.now(), pin);
        expect(v).toMatchObject({ ok: true });
        expect(listOwn(s.storage, s.now())).toHaveLength(1);
        listHomeHistory(s);
        await runUserAlarm(s, { auditPort: port });
        for (const t of SIDE_TABLES) expect(tables(s.storage.sql)).not.toContain(t);
      },
      { clock: clock() },
    );
  });

  it("a release approval keeps its releaseRef, window and plain entry on its own row; its grant keeps releaseNotAfter on the grant row", async () => {
    await inUserDo(
      async (s, { clock: c }) => {
        const id = await newPending(s, { release: { ref: RELEASE.ref }, releaseWindowSeconds: 600 });
        const plain = await newPending(s, { sessionRef: "fedcba9876543210" });
        const row = (approvalId: string) =>
          s.storage.sql
            .exec("SELECT releaseRef, releaseWindowMs, releaseEntryRef, releaseEntryVersion FROM approval WHERE approvalId = ?", approvalId)
            .one();
        expect(row(id)).toEqual({ releaseRef: await releaseRefOf(RELEASE.ref), releaseWindowMs: 600_000, releaseEntryRef: RELEASE.ref, releaseEntryVersion: null });
        expect(row(plain)).toEqual({ releaseRef: null, releaseWindowMs: null, releaseEntryRef: null, releaseEntryVersion: null });
        c.advance(5_000);
        approve(s, id);
        approve(s, plain);
        const g = (approvalId: string) =>
          s.storage.sql.exec("SELECT releaseRef, releaseNotAfter, expiresAt FROM \"grant\" WHERE approvalId = ?", approvalId).one();
        expect(g(id)).toEqual({ releaseRef: await releaseRefOf(RELEASE.ref), releaseNotAfter: s.now() + 600_000, expiresAt: s.now() + 300_000 });
        expect(g(plain)).toEqual({ releaseRef: null, releaseNotAfter: null, expiresAt: s.now() + 300_000 });
      },
      { clock: clock() },
    );
  });
});

describe("a phase-1 object (1e94974's DDL, with rows) migrates in place (P3-17)", () => {
  /** Builds the object as phase 1 left it: its tables, one pending approval, one approved approval with a reusable grant, history and outbox rows. */
  async function seedPhase1(s: UserState): Promise<{ pending: string; approved: string; grantId: string; targetKey: string }> {
    const sql = s.storage.sql;
    for (const ddl of PHASE1_USER_DDL) sql.exec(ddl);
    const i = await makeInput();
    const displayDigest = await displayDigestHex(DISPLAY, ACTION);
    const targetKey = "c".repeat(64);
    const now = s.now();
    const insert = (approvalId: string, state: string, grantSpec: string, idem: string) =>
      sql.exec(
        `INSERT INTO approval (approvalId, approvalRef, approverUserId, idempotencyKey, deployment, provider, capability, category,
           targetKind, targetValue, targetKey, sessionRef, principal, clientLabel, display, action, reason, requestDigest,
           displayDigest, tier, minTier, policyVersion, grantSpec, policy, channel, state, createdAt, expiresAt, decidedAt,
           decidedBy, coApproval, displaySnapshotDigest, notified)
         VALUES (?, ?, ?, ?, 'gmail-test', 'gmail', ?, 'destructive', 'message', 'msg-1', ?, ?, ?, 'Claude', ?, ?, NULL, ?, ?, 2, 1, 1, ?, ?, 'push', ?, ?, ?, ?, NULL, NULL, ?, 1)`,
        approvalId,
        approvalId.slice(0, 12).toLowerCase().replace(/[^0-9a-f]/g, "0"),
        s.who.userId,
        idem,
        i.request.capability,
        targetKey,
        SESSION,
        PRINCIPAL,
        JSON.stringify(DISPLAY),
        ACTION,
        REQUEST_DIGEST,
        displayDigest,
        grantSpec,
        // a phase-1 policy snapshot: limits only, no onceGrantSeconds
        JSON.stringify({ limits: i.limits }),
        state,
        now - 10_000,
        now + 110_000,
        state === "pending" ? null : now - 5_000,
        "d".repeat(64),
      );
    const pending = "PPPPPPPPPPPPPPPPPPPPPP";
    const approved = "AAAAAAAAAAAAAAAAAAAAAB";
    insert(pending, "pending", JSON.stringify({ mode: "once" }), "1".repeat(64));
    insert(approved, "approved", JSON.stringify({ mode: "reusable", reuseSeconds: 3600 }), "2".repeat(64));
    const grantId = "GGGGGGGGGGGGGGGGGGGGGG";
    sql.exec(
      `INSERT INTO "grant" (grantId, approvalId, approvalRef, deployment, principal, capability, targetKey, sessionRef, mode,
         requestDigest, displayDigest, releaseRef, createdAt, expiresAt)
       VALUES (?, ?, 'aaaaaaaaaaab', 'gmail-test', ?, ?, ?, ?, 'reusable', NULL, NULL, NULL, ?, ?)`,
      grantId,
      approved,
      PRINCIPAL,
      i.request.capability,
      targetKey,
      SESSION,
      now - 5_000,
      now + 3_595_000,
    );
    const entry = JSON.stringify({ event: "approval.created", ts: now - 10_000, approvalId: pending, state: "pending" });
    sql.exec("INSERT INTO history (ts, event, approvalId, entry) VALUES (?, 'approval.created', ?, ?)", now - 10_000, pending, entry);
    sql.exec("INSERT INTO audit_outbox (seq, entry) VALUES (1, ?)", entry);
    return { pending, approved, grantId, targetKey };
  }

  const dump = (sql: SqlStorage, table: string) => sql.exec(`SELECT * FROM "${table}" ORDER BY rowid`).toArray();

  it("keeps every row, adds the new columns as NULL, records the latest version and creates no side table", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        await seedPhase1(s);
        const before = Object.fromEntries(["approval", "grant", "history", "audit_outbox"].map((t) => [t, dump(sql, t)]));
        expect(schemaVersion(sql)).toBe(0);
        ensureUserSchema(sql);
        expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
        const nulls = { releaseRef: null, releaseWindowMs: null, releaseEntryRef: null, releaseEntryVersion: null, deviceId: null, deviceEntries: null, recipientKey: null, contextState: null, scriptState: null, siteEntries: null, signRequest: null, masking: null, signMessage: null, signMessageLength: null, signMessageEncoding: null };
        expect(dump(sql, "approval")).toEqual(before.approval!.map((r) => ({ ...r, ...nulls })));
        expect(dump(sql, "grant")).toEqual(before.grant!.map((r) => ({ ...r, releaseNotAfter: null, releaseHosts: null })));
        expect(dump(sql, "history")).toEqual(before.history);
        expect(dump(sql, "audit_outbox")).toEqual(before.audit_outbox);
        expect(dump(sql, "grant_use_summary")).toEqual([]);
        for (const t of SIDE_TABLES) expect(tables(sql)).not.toContain(t);
        // idempotent: a second call changes nothing
        ensureUserSchema(sql);
        expect(dump(sql, "history")).toEqual(before.history);
      },
      { clock: clock() },
    );
  });

  it("drops the side tables an unreleased phase-3 build left, rows and all, so no plain entry ref outlives retention (Mythos P317 L2)", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        const { approved, grantId } = await seedPhase1(s);
        // the side tables as the pre-P3-17 phase-3 build created them (ccf125b), each with a row
        sql.exec("CREATE TABLE approval_release (approvalId TEXT PRIMARY KEY, releaseRef TEXT NOT NULL, releaseWindowMs INTEGER NOT NULL)");
        sql.exec("CREATE TABLE approval_release_entry (approvalId TEXT PRIMARY KEY, ref TEXT NOT NULL, version TEXT)");
        sql.exec("CREATE TABLE grant_release_window (grantId TEXT PRIMARY KEY, releaseNotAfter INTEGER NOT NULL)");
        sql.exec("CREATE TABLE history_meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)");
        sql.exec("INSERT INTO approval_release VALUES (?, ?, 600000)", approved, "e".repeat(64));
        sql.exec("INSERT INTO approval_release_entry VALUES (?, ?, '7')", approved, RELEASE.ref);
        sql.exec("INSERT INTO grant_release_window VALUES (?, ?)", grantId, s.now() + 600_000);
        sql.exec("INSERT INTO history_meta VALUES ('summaryBackfilled', 1)");
        for (const t of SIDE_TABLES) expect(tables(sql)).toContain(t);
        const before = Object.fromEntries(["approval", "grant", "history", "audit_outbox"].map((t) => [t, dump(sql, t).length]));
        ensureUserSchema(sql);
        expect(schemaVersion(sql)).toBe(USER_SCHEMA.length);
        for (const t of SIDE_TABLES) expect(tables(sql), t).not.toContain(t);
        // the plain entry ref is nowhere in the object any more
        for (const t of tables(sql)) {
          for (const r of dump(sql, t)) expect(JSON.stringify(r), t).not.toContain(RELEASE.ref);
        }
        // the phase-1 rows are untouched
        for (const t of ["approval", "grant", "history", "audit_outbox"]) expect(dump(sql, t).length, t).toBe(before[t]);
      },
      { clock: clock() },
    );
  });

  it("then works for its old approvals and grants and for new release approvals", async () => {
    await inUserDo(
      async (s) => {
        const port = recordingPort();
        const old = await seedPhase1(s);
        // the old rows read back through the current code (first call migrates)
        expect(listHistory(s, 10).map((h) => h.event)).toEqual(["approval.created"]);
        expect(outboxRows(s.storage.sql).map((r) => r.seq)).toEqual([1]);
        const view = await approvalsRpc(s, { auditPort: port }).viewApproval(old.pending);
        expect(view).toMatchObject({ approvalId: old.pending, state: "pending", onceGrantSeconds: 300 });
        expect(view?.release).toBeUndefined();
        // the old reusable grant still redeems and is listed
        const binding = { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION, capability: "gmail.messages.delete", targetKey: old.targetKey };
        const displayDigest = await displayDigestHex(DISPLAY, ACTION);
        expect(redeem(s.storage, { ...binding, requestDigest: "9".repeat(64), displayDigest }, s.now())).toMatchObject({ ok: true, grantId: old.grantId, mode: "reusable" });
        expect(listOwn(s.storage, s.now()).map((g) => g.grantId)).toEqual([old.grantId]);
        // the old pending approval is approved under the legacy once life (no snapshot onceGrantSeconds)
        const r = approve(s, old.pending);
        expect(r).toMatchObject({ ok: true, state: "approved" });
        const grantId = (r as { grantId: string }).grantId;
        expect(s.storage.sql.exec(`SELECT mode, releaseRef, releaseNotAfter, expiresAt FROM "grant" WHERE grantId = ?`, grantId).one()).toEqual({
          mode: "once",
          releaseRef: null,
          releaseNotAfter: null,
          expiresAt: s.now() + 300_000,
        });
        expect(redeem(s.storage, { ...binding, requestDigest: REQUEST_DIGEST, displayDigest }, s.now())).toMatchObject({ ok: true, grantId, mode: "once" });
        // a new release approval goes the whole way: create, approve, redeem, verify once
        const relId = await newPending(s, { sessionRef: "fedcba9876543210", release: RELEASE }, { auditPort: port });
        const rel = approve(s, relId) as { grantId: string };
        const rec = getForOwner(s, relId)!;
        const relBinding = { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: "fedcba9876543210", capability: rec.capability, targetKey: rec.targetKey };
        expect(redeem(s.storage, { ...relBinding, requestDigest: REQUEST_DIGEST, displayDigest }, s.now()).ok).toBe(true);
        const pin = await approverRefOf(s.who.tenant, s.who.userId);
        const args = { ...relBinding, grantId: rel.grantId, releaseRef: await releaseRefOf(RELEASE.ref, RELEASE.version), approverRef: pin, verifier: "vault-test", liveHostsCap: 5 };
        expect(await verifyForRelease(s.storage, args, s.now(), pin)).toEqual({ ok: true, leaseSeconds: 15, expiresAt: new Date(s.now() + 600_000).toISOString() });
        expect(await verifyForRelease(s.storage, args, s.now(), pin)).toEqual({ ok: false });
        // an old grant never verifies for release (no releaseRef, no window)
        expect(await verifyForRelease(s.storage, { ...binding, grantId: old.grantId, releaseRef: args.releaseRef, approverRef: pin, verifier: "vault-test", liveHostsCap: 5 }, s.now(), pin)).toEqual({ ok: false });
        for (const t of SIDE_TABLES) expect(tables(s.storage.sql)).not.toContain(t);
      },
      { clock: clock() },
    );
  });

  it("a phase-1 object whose history already holds grant-use rows is backfilled into grant_use_summary by the migration", async () => {
    await inUserDo(
      async (s) => {
        const sql = s.storage.sql;
        for (const ddl of PHASE1_USER_DDL) sql.exec(ddl);
        const use = (ts: number) =>
          sql.exec(
            "INSERT INTO history (ts, event, approvalId, entry) VALUES (?, 'grant.redeemed', NULL, ?)",
            ts,
            JSON.stringify({ event: "grant.redeemed", ts, grantRef: "0123456789ab", capability: "gmail.messages.delete", state: "reusable" }),
          );
        use(s.now() - 2000);
        use(s.now() - 1000);
        ensureUserSchema(sql);
        expect(dump(sql, "grant_use_summary")).toEqual([{ grantRef: "0123456789ab", capability: "gmail.messages.delete", uses: 2, releases: 0, lastAt: s.now() - 1000 }]);
        // the summary is then kept live by recordEvent
        recordEvent(sql, { event: "grant.redeemed", ts: s.now(), grantRef: "0123456789ab", capability: "gmail.messages.delete", state: "reusable" });
        expect(dump(sql, "grant_use_summary")).toEqual([{ grantRef: "0123456789ab", capability: "gmail.messages.delete", uses: 3, releases: 0, lastAt: s.now() }]);
      },
      { clock: clock() },
    );
  });
});
