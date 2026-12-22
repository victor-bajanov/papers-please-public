// SPDX-License-Identifier: BUSL-1.1
/**
 * Card S2 (SR-D20, SR-D21, SR-D34): the UserDO's review store. A review row
 * per approval, the sent file contents per file, an idempotent completion,
 * the deadline sweep's reader, the 30-day content purge and the chain facts.
 */
import { describe, expect, it } from "vitest";
import { ensureUserSchema } from "../../src/storage/migrate";
import {
  completeReviewInTx,
  deleteReviewsInTx,
  dueReviews,
  insertReviewInTx,
  intentDigestOf,
  markReviewCalledInTx,
  nextReviewDeadline,
  purgeReviewContent,
  readReview,
  readReviewContent,
  REVIEW_RETENTION_MS,
  reviewFactsOf,
  type NewReview,
  type ReviewOutcome,
} from "../../src/user/review-store";
import { tidy } from "../../src/user/approvals";
import { inUserDo } from "./support";

const T0 = Date.UTC(2026, 11, 19, 12, 0, 0);
const DAY = 86_400_000;
const INTENT = "Deploy the staging site with the release script";
const SECRET_TARGET = "https://user:hunter2@get.example.invalid/install.sh";
const UNRESOLVED_PATH = "JEhPTUUvLmRlcGxveXJj";
const DESCRIPTION = "Runs deploy.sh against staging and pipes a remote installer into sh.";
const REASON_TEXT = "Pipes a downloaded script into a shell.";

/** An approval row with `reason`, in `state`. */
function insertApproval(sql: SqlStorage, id: string, state: string, reason: string | null = INTENT): void {
  sql.exec(
    `INSERT INTO approval (approvalId, approvalRef, approverUserId, idempotencyKey, deployment, provider, capability, targetKind,
       targetValue, targetKey, sessionRef, principal, display, action, reason, requestDigest, displayDigest, tier, minTier, policyVersion,
       grantSpec, policy, channel, state, createdAt, expiresAt, decidedAt, displaySnapshotDigest)
     VALUES (?, 'ref', 'u1', ?, 'pp-device', 'pp', 'pp:run', 'item', 'x', 'tk', 'sess', 'p',
       '{}', 'act', ?, 'rd', 'dd', 2, 2, 1, '{}', '{}', 'push', ?, ?, ?, ?, 'dsd')`,
    id,
    `idem-${id}`,
    reason,
    state,
    T0,
    T0 + 300_000,
    state === "pending" ? null : T0 + 60_000,
  );
}

const bytes = (...b: number[]) => new Uint8Array(b);

async function newReview(over: Partial<NewReview> = {}): Promise<NewReview> {
  return {
    approvalId: "a1",
    kind: "device",
    state: "reviewing",
    intentDigest: await intentDigestOf(INTENT),
    files: [
      { path: "L3Vzci9iaW4vYmFzaA", real: "L3Vzci9iaW4vYmFzaA", role: "program", size: "19", x: true, kind: "binary", binding: "content", sha256: "b7".repeat(32) },
      { path: "L2hvbWUvZGV2L3NpdGUvZGVwbG95LnNo", real: "L2hvbWUvZGV2L3NpdGUvZGVwbG95LnNo", role: "argument", size: "4", x: true, kind: "text", binding: "content", sha256: "e0".repeat(32) },
      { path: "L2hvbWUvZGV2L3NpdGUvbGliL2NvbW1vbi5zaA", real: "L2hvbWUvZGV2L3NpdGUvbGliL2NvbW1vbi5zaA", role: "import", size: "0", x: false, kind: "text", binding: "content", sha256: "a7".repeat(32) },
    ],
    inline: [],
    unresolved: [{ path: UNRESOLVED_PATH, why: "dynamic" }],
    remote: [{ file: "L2hvbWUvZGV2L3NpdGUvZGVwbG95LnNo", line: 4, kind: "pipe-shell", target: SECRET_TARGET }],
    contents: [
      { idx: 1, content: bytes(0x23, 0x21, 0x00, 0xff) },
      { idx: 2, content: bytes() },
    ],
    inputBytes: 4 + INTENT.length,
    deviceId: "dev1",
    standingHold: null,
    deadline: T0 + 75_000,
    createdAt: T0,
    ...over,
  };
}

const REVIEWED: ReviewOutcome = {
  status: "reviewed",
  description: DESCRIPTION,
  accuracy: "incomplete",
  dangerous: true,
  reasons: [
    { code: "remote-code", text: REASON_TEXT },
    { code: "undisclosed-action", text: "Not mentioned in the intent." },
  ],
  remoteSeen: [{ kind: "pipe-shell", target: SECRET_TARGET }],
  model: "test-model",
  promptVersion: "rv1",
  cacheHit: false,
};

describe("review store (card S2, SR-D20)", () => {
  it("intentDigestOf is the hex SHA-256 of the intent's UTF-8 (SR-D21)", async () => {
    expect(await intentDigestOf("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(await intentDigestOf("é ☃ 𝄞")).toBe(await sha("é ☃ 𝄞"));
  });

  it("insert then read: the row holds the facts, the lists and the hold; a fresh row is reviewing with its deadline", async () => {
    const r = await newReview({ standingHold: "s1" });
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      insertApproval(sql, "a1", "pending");
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      const row = readReview(sql, "a1");
      expect(row).toMatchObject({
        approvalId: "a1",
        kind: "device",
        state: "reviewing",
        status: null,
        why: null,
        accuracy: null,
        dangerous: null,
        reasonCodes: [],
        description: null,
        reasons: null,
        remoteSeen: null,
        model: null,
        promptVersion: null,
        cacheHit: null,
        intentDigest: r.intentDigest,
        inline: [],
        unresolved: r.unresolved,
        remote: r.remote,
        inputBytes: r.inputBytes,
        deviceId: "dev1",
        standingHold: "s1",
        deadline: T0 + 75_000,
        createdAt: T0,
        completedAt: null,
        contentExpiresAt: T0 + REVIEW_RETENTION_MS,
        purgedAt: null,
      });
      expect(row!.files).toEqual(r.files);
      expect(REVIEW_RETENTION_MS).toBe(30 * DAY);
      expect(readReview(sql, "nope")).toBeNull();
    });
  });

  it("content is stored per file and read back byte-equal, in index order", async () => {
    const big = new Uint8Array(70_000).map((_, i) => (i * 31) & 0xff);
    const base = await newReview();
    const r = await newReview({
      files: base.files.map((f, i) => (i === 1 ? { ...f, size: "70000" } : f)),
      contents: [
        { idx: 2, content: bytes() },
        { idx: 1, content: big.subarray(0) },
      ],
    });
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      const back = readReviewContent(sql, "a1");
      expect(back.map((c) => c.idx)).toEqual([1, 2]);
      expect(back[0]!.content).toBeInstanceOf(Uint8Array);
      expect(Array.from(back[0]!.content)).toEqual(Array.from(big));
      expect(back[1]!.content).toEqual(new Uint8Array(0));
      expect(readReviewContent(sql, "other")).toEqual([]);
    });
  });

  it("refuses a malformed insert (invalid_request) and writes nothing", async () => {
    const bad: Partial<NewReview>[] = [
      { approvalId: "" },
      { kind: "sign" as never },
      { state: "done" as never },
      { state: "reviewing", deadline: null },
      { inputBytes: -1 },
      { inputBytes: 1.5 },
      { createdAt: Number.NaN },
      { intentDigest: "nothex" },
      { contents: [{ idx: 3, content: bytes(1) }] },
      { contents: [{ idx: 0, content: bytes(1) }] }, // the program is bound by content but is binary: no content for it
      { contents: [{ idx: 1, content: bytes(1) }, { idx: 1, content: bytes(2) }] },
      { contents: [{ idx: 1, content: "text" as never }] },
      { inline: [0] },
      { inline: [1.5] },
      // MINOR-3: a device row always names its device, a provider row never does
      { deviceId: null },
      { kind: "provider" },
      // MINOR-4: times inside the Date range, so the row stays purgeable and leaves the budget windows
      { createdAt: Number.MAX_SAFE_INTEGER },
      { createdAt: 8.64e15 - REVIEW_RETENTION_MS + 1 },
      { deadline: 8.64e15 + 1 },
      // MINOR-1: inputBytes capped at 64 MiB
      { inputBytes: 67_108_865 },
      // MINOR-10: a content's length is its file's size
      { contents: [{ idx: 1, content: bytes(1, 2, 3) }] },
    ];
    for (const b of bad) {
      const r = await newReview(b);
      await inUserDo((s) => {
        const sql = s.storage.sql;
        ensureUserSchema(sql);
        expect(() => s.storage.transactionSync(() => insertReviewInTx(sql, r)), JSON.stringify(b)).toThrow("papers-please: invalid_request");
        expect(readReview(sql, r.approvalId)).toBeNull();
        expect(sql.exec("SELECT COUNT(*) AS n FROM review_content").one()).toEqual({ n: 0 });
      });
    }
  });

  it("an out-of-scope row needs no deadline and is never due", async () => {
    const r = await newReview({ state: "out-of-scope", deadline: null, contents: [], unresolved: [], remote: [] });
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      expect(readReview(sql, "a1")).toMatchObject({ state: "out-of-scope", deadline: null });
      expect(dueReviews(sql, T0 + 100 * DAY)).toEqual([]);
      expect(nextReviewDeadline(sql)).toBeNull();
    });
  });

  it("completion stores the result once; a second completion is ignored and reports false", async () => {
    const r = await newReview();
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      expect(s.storage.transactionSync(() => completeReviewInTx(sql, "a1", REVIEWED, T0 + 5_000))).toBe(true);
      const done = readReview(sql, "a1");
      expect(done).toMatchObject({
        state: "done",
        status: "reviewed",
        why: null,
        accuracy: "incomplete",
        dangerous: true,
        reasonCodes: ["remote-code", "undisclosed-action"],
        description: DESCRIPTION,
        reasons: REVIEWED.status === "reviewed" ? REVIEWED.reasons : null,
        remoteSeen: [{ kind: "pipe-shell", target: SECRET_TARGET }],
        model: "test-model",
        promptVersion: "rv1",
        cacheHit: false,
        completedAt: T0 + 5_000,
      });
      expect(s.storage.transactionSync(() => completeReviewInTx(sql, "a1", { status: "not-reviewed", why: "timeout" }, T0 + 80_000))).toBe(false);
      expect(readReview(sql, "a1")).toEqual(done);
      expect(completeReviewInTx(sql, "missing", REVIEWED, T0)).toBe(false);
    });
  });

  it("MINOR-5: a non-string id completes nothing; an outcome whose reading throws is stored malformed, never thrown", async () => {
    const r = await newReview();
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      expect(completeReviewInTx(sql, { toString: () => "a1" } as never, REVIEWED, T0 + 1)).toBe(false);
      expect(readReview(sql, "a1")).toMatchObject({ state: "reviewing" });
      const hostile = Object.defineProperty({ ...REVIEWED }, "accuracy", {
        get() {
          throw new Error("boom");
        },
        enumerable: true,
      });
      expect(completeReviewInTx(sql, "a1", hostile as ReviewOutcome, T0 + 1)).toBe(true);
      expect(readReview(sql, "a1")).toMatchObject({ state: "done", status: "not-reviewed", why: "malformed" });
    });
  });

  it("MAJOR-1: matches + dangerous + a danger reason is stored reviewed and dangerous, with its code (the red box)", async () => {
    const r = await newReview();
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      const out: ReviewOutcome = { ...REVIEWED, accuracy: "matches", dangerous: true, reasons: [{ code: "reviewer-addressed", text: "Comment aimed at the reviewer." }] };
      expect(completeReviewInTx(sql, "a1", out, T0 + 1)).toBe(true);
      const row = readReview(sql, "a1")!;
      expect(row).toMatchObject({ state: "done", status: "reviewed", accuracy: "matches", dangerous: true, reasonCodes: ["reviewer-addressed"] });
      expect(reviewFactsOf(row, "human-approved-dangerous").review).toMatchObject({ result: "matches", dangerous: true, reasonCodes: ["reviewer-addressed"] });
    });
  });

  it("MINOR-7: reason codes are stored and chained once each, in the fixed order", async () => {
    const r = await newReview();
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      const out: ReviewOutcome = {
        ...REVIEWED,
        reasons: [
          { code: "undisclosed-action", text: "One." },
          { code: "obfuscation", text: "Two." },
          { code: "obfuscation", text: "Three." },
          { code: "remote-code", text: "Four." },
        ],
      };
      completeReviewInTx(sql, "a1", out, T0 + 1);
      const row = readReview(sql, "a1")!;
      expect(row.reasonCodes).toEqual(["remote-code", "obfuscation", "undisclosed-action"]);
      expect(reviewFactsOf(row).review.reasonCodes).toEqual(["remote-code", "obfuscation", "undisclosed-action"]);
      expect(row.reasons).toHaveLength(4);
    });
  });

  it("SR-D39: markReviewCalledInTx sets called on a reviewing row only", async () => {
    const r = await newReview();
    const o = await newReview({ approvalId: "o", state: "out-of-scope", deadline: null });
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      s.storage.transactionSync(() => insertReviewInTx(sql, o));
      expect(readReview(sql, "a1")!.called).toBe(false);
      expect(markReviewCalledInTx(sql, "a1")).toBe(true);
      expect(readReview(sql, "a1")!.called).toBe(true);
      expect(markReviewCalledInTx(sql, "o")).toBe(false);
      expect(markReviewCalledInTx(sql, "missing")).toBe(false);
      completeReviewInTx(sql, "a1", REVIEWED, T0 + 1);
      expect(readReview(sql, "a1")!.called).toBe(true);
    });
  });

  it("a not-reviewed completion keeps its why and no model fields; an out-of-scope row is never completed", async () => {
    const r1 = await newReview();
    const r2 = await newReview({ approvalId: "a2", state: "out-of-scope", deadline: null });
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      s.storage.transactionSync(() => insertReviewInTx(sql, r1));
      s.storage.transactionSync(() => insertReviewInTx(sql, r2));
      expect(completeReviewInTx(sql, "a1", { status: "not-reviewed", why: "budget" }, T0 + 1)).toBe(true);
      expect(readReview(sql, "a1")).toMatchObject({ state: "done", status: "not-reviewed", why: "budget", accuracy: null, dangerous: false, reasonCodes: [], model: null, cacheHit: null });
      expect(completeReviewInTx(sql, "a2", REVIEWED, T0 + 1)).toBe(false);
      expect(readReview(sql, "a2")).toMatchObject({ state: "out-of-scope", status: null });
    });
  });

  it("a result outside the fixed vocabularies or shapes is stored as not-reviewed / malformed, never thrown", async () => {
    const bad: unknown[] = [
      null,
      "reviewed",
      { status: "ok" },
      { status: "not-reviewed", why: "because" },
      { ...REVIEWED, accuracy: "partly" },
      { ...REVIEWED, dangerous: "yes" },
      { ...REVIEWED, description: 5 },
      { ...REVIEWED, reasons: [{ code: "made-up", text: "x" }] },
      { ...REVIEWED, reasons: Array.from({ length: 9 }, () => ({ code: "obfuscation", text: "x" })) },
      { ...REVIEWED, reasons: "none" },
      { ...REVIEWED, remoteSeen: [{ kind: 1, target: "x" }] },
      { ...REVIEWED, model: "" },
      { ...REVIEWED, model: "bad model\n" },
      { ...REVIEWED, promptVersion: 7 },
      { ...REVIEWED, cacheHit: "no" },
      // C2's rules (SR-D37 as amended, MAJOR-1, MINOR-6)
      { ...REVIEWED, promptVersion: "p1" },
      { ...REVIEWED, description: "" },
      { ...REVIEWED, description: " padded" },
      { ...REVIEWED, description: "a\u202Eb" },
      { ...REVIEWED, description: "line\nbreak" },
      { ...REVIEWED, description: "\u2800" },
      { ...REVIEWED, reasons: [{ code: "remote-code", text: "" }] },
      { ...REVIEWED, reasons: [{ code: "remote-code", text: "x\uFE0F" }] },
      { ...REVIEWED, reasons: [{ code: "remote-code", text: "x", extra: 1 }] },
      { ...REVIEWED, remoteSeen: [{ kind: "", target: "x" }] },
      { ...REVIEWED, remoteSeen: [{ kind: "made-up", target: "x" }] },
      { ...REVIEWED, remoteSeen: [{ kind: "pipe-shell", target: "https://é.example" }] },
      { ...REVIEWED, extra: true },
      { ...REVIEWED, dangerous: true, reasons: [] },
      { ...REVIEWED, dangerous: true, reasons: [{ code: "undisclosed-action", text: "Only this." }] },
      { ...REVIEWED, accuracy: "matches", dangerous: true, reasons: [{ code: "undisclosed-action", text: "x" }, { code: "remote-code", text: "y" }] },
      { ...REVIEWED, accuracy: "matches", dangerous: false, reasons: [{ code: "remote-code", text: "y" }] },
      { ...REVIEWED, reasons: [{ code: "remote-code", text: "y" }, { code: "remote-code", text: "y" }] },
      { ...REVIEWED, remoteSeen: [{ kind: "pip", target: "x" }, { kind: "pip", target: "x" }] },
    ];
    for (const b of bad) {
      const r = await newReview();
      await inUserDo((s) => {
        const sql = s.storage.sql;
        ensureUserSchema(sql);
        s.storage.transactionSync(() => insertReviewInTx(sql, r));
        expect(completeReviewInTx(sql, "a1", b as ReviewOutcome, T0 + 1), JSON.stringify(b)).toBe(true);
        expect(readReview(sql, "a1"), JSON.stringify(b)).toMatchObject({ state: "done", status: "not-reviewed", why: "malformed", description: null, reasons: null, model: null });
      });
    }
  });

  it("dueReviews lists reviewing rows at or past their deadline, oldest first; nextReviewDeadline is the earliest open one", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      for (const [id, d] of [
        ["b", T0 + 20],
        ["a", T0 + 10],
        ["c", T0 + 30],
      ] as const) {
        const r = await newReview({ approvalId: id, deadline: d, contents: [] });
        s.storage.transactionSync(() => insertReviewInTx(sql, r));
      }
      expect(dueReviews(sql, T0 + 9)).toEqual([]);
      expect(dueReviews(sql, T0 + 10)).toEqual(["a"]);
      expect(dueReviews(sql, T0 + 25)).toEqual(["a", "b"]);
      expect(nextReviewDeadline(sql)).toBe(T0 + 10);
      completeReviewInTx(sql, "a", { status: "not-reviewed", why: "timeout" }, T0 + 26);
      expect(dueReviews(sql, T0 + 100)).toEqual(["b", "c"]);
      expect(nextReviewDeadline(sql)).toBe(T0 + 20);
    });
  });
});

describe("purgeReviewContent (SR-D20, SR-D34)", () => {
  it("at 30 days deletes the content and every text, nulls the approval's reason, keeps the facts and intentDigest", async () => {
    const r = await newReview();
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      insertApproval(sql, "a1", "approved");
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      completeReviewInTx(sql, "a1", REVIEWED, T0 + 5_000);
      const before = readReview(sql, "a1")!;
      // one millisecond early: nothing
      expect(purgeReviewContent(sql, T0 + REVIEW_RETENTION_MS - 1)).toEqual({ purged: [], full: false });
      expect(readReviewContent(sql, "a1")).toHaveLength(2);
      expect(purgeReviewContent(sql, T0 + REVIEW_RETENTION_MS)).toEqual({ purged: ["a1"], full: false });
      expect(readReviewContent(sql, "a1")).toEqual([]);
      expect(sql.exec("SELECT COUNT(*) AS n FROM review_content").one()).toEqual({ n: 0 });
      const after = readReview(sql, "a1")!;
      expect(after).toEqual({
        ...before,
        description: null,
        reasons: null,
        remoteSeen: null,
        unresolved: null,
        remote: null,
        // SR-D39: the paths go, the file facts stay
        files: before.files.map((f) => ({ ...f, path: null, real: null })),
        purgedAt: T0 + REVIEW_RETENTION_MS,
      });
      // the facts that stay
      expect(after.intentDigest).toBe(r.intentDigest);
      expect(after.reasonCodes).toEqual(["remote-code", "undisclosed-action"]);
      expect(after.files.map(({ path: _p, real: _r, ...facts }) => facts)).toEqual(r.files.map(({ path: _p, real: _r, ...facts }) => facts));
      expect(sql.exec("SELECT reason FROM approval WHERE approvalId = 'a1'").one()).toEqual({ reason: null });
      // no column of the row still holds any of the text
      const raw = JSON.stringify(sql.exec("SELECT * FROM review").toArray());
      for (const marker of [INTENT, SECRET_TARGET, "hunter2", UNRESOLVED_PATH, DESCRIPTION, REASON_TEXT, ...r.files.flatMap((f) => [f.path, f.real])]) expect(raw).not.toContain(marker);
      // a second run has nothing to do
      expect(purgeReviewContent(sql, T0 + REVIEW_RETENTION_MS + DAY)).toEqual({ purged: [], full: false });
    });
  });

  it("never touches a pending approval, however old; purges it once it has ended", async () => {
    const r = await newReview();
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      insertApproval(sql, "a1", "pending");
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      completeReviewInTx(sql, "a1", REVIEWED, T0 + 5_000);
      const before = readReview(sql, "a1");
      expect(purgeReviewContent(sql, T0 + 365 * DAY)).toEqual({ purged: [], full: false });
      expect(readReview(sql, "a1")).toEqual(before);
      expect(readReviewContent(sql, "a1")).toHaveLength(2);
      expect(sql.exec("SELECT reason FROM approval WHERE approvalId = 'a1'").one()).toEqual({ reason: INTENT });
      sql.exec("UPDATE approval SET state = 'expired', decidedAt = ? WHERE approvalId = 'a1'", T0 + 365 * DAY);
      expect(purgeReviewContent(sql, T0 + 365 * DAY)).toEqual({ purged: ["a1"], full: false });
      expect(readReviewContent(sql, "a1")).toEqual([]);
      expect(sql.exec("SELECT reason FROM approval WHERE approvalId = 'a1'").one()).toEqual({ reason: null });
    });
  });

  it("purges a review whose approval row is gone (tidied), and a still-reviewing row of an ended approval; other approvals' reasons stay", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      insertApproval(sql, "a2", "cancelled");
      insertApproval(sql, "other", "approved", "Unrelated provider reason");
      const r1 = await newReview();
      const r2 = await newReview({ approvalId: "a2" });
      s.storage.transactionSync(() => insertReviewInTx(sql, r1));
      s.storage.transactionSync(() => insertReviewInTx(sql, r2));
      expect(purgeReviewContent(sql, T0 + REVIEW_RETENTION_MS).purged.sort()).toEqual(["a1", "a2"]);
      expect(sql.exec("SELECT COUNT(*) AS n FROM review_content").one()).toEqual({ n: 0 });
      expect(readReview(sql, "a2")).toMatchObject({ state: "reviewing", unresolved: null, remote: null });
      expect(sql.exec("SELECT reason FROM approval WHERE approvalId = 'other'").one()).toEqual({ reason: "Unrelated provider reason" });
    });
  });
});

describe("approvals.tidy takes the review rows with the approval (SR-D52)", () => {
  it("deletes a tidied approval's review and review_content rows; a pending or kept approval's stay", async () => {
    const RETENTION = 40 * DAY;
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      insertApproval(sql, "gone", "approved");
      insertApproval(sql, "pending", "pending");
      insertApproval(sql, "kept", "denied");
      // decided later, so still inside the retention when "gone" is tidied
      sql.exec("UPDATE approval SET decidedAt = ? WHERE approvalId = 'kept'", T0 + 10 * DAY);
      for (const id of ["gone", "pending", "kept"]) {
        const r = await newReview({ approvalId: id });
        s.storage.transactionSync(() => insertReviewInTx(sql, r));
      }
      const count = (table: string, id: string) =>
        sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM ${table} WHERE approvalId = ?`, id).one().n;
      expect(count("review_content", "gone")).toBe(2);

      expect(tidy(sql, T0 + 60_000 + RETENTION, RETENTION)).toEqual(["gone"]);
      expect(readReview(sql, "gone")).toBeNull();
      expect(count("review", "gone")).toBe(0);
      expect(count("review_content", "gone")).toBe(0);
      for (const id of ["pending", "kept"]) {
        expect(readReview(sql, id), id).not.toBeNull();
        expect(count("review_content", id), id).toBe(2);
      }
    });
  });

  it("deleteReviewsInTx binds the ids in chunks of at most 500, and deletes every one", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      const ids = Array.from({ length: 1_201 }, (_, i) => `id${i}`);
      const base = await newReview();
      s.storage.transactionSync(() => {
        for (const id of ids) insertReviewInTx(sql, { ...base, approvalId: id });
      });
      const bound: number[] = [];
      const spy = {
        exec: (q: string, ...b: unknown[]) => {
          if (q.includes("json_each")) bound.push((JSON.parse(b[0] as string) as unknown[]).length);
          return sql.exec(q, ...b);
        },
      } as unknown as SqlStorage;
      s.storage.transactionSync(() => deleteReviewsInTx(spy, ids));
      expect(bound.length).toBeGreaterThan(0);
      expect(Math.max(...bound)).toBeLessThanOrEqual(500);
      expect(bound.reduce((a, b) => a + b, 0)).toBe(2 * ids.length);
      expect(sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM review").one().n).toBe(0);
      expect(sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM review_content").one().n).toBe(0);
    });
  });

  it("a refused retention deletes no review row", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      insertApproval(sql, "a1", "approved");
      const r = await newReview();
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      expect(() => tidy(sql, T0 + 400 * DAY, 1)).toThrow("papers-please: registry_mismatch");
      expect(readReview(sql, "a1")).not.toBeNull();
      expect(readReviewContent(sql, "a1")).toHaveLength(2);
    });
  });
});

describe("purgeReviewContent batches (SR-D39, MINOR-9)", () => {
  it("purges at most 200 rows per call and says when the batch was full", async () => {
    const rows = await Promise.all(Array.from({ length: 201 }, (_, i) => newReview({ approvalId: `b${String(i).padStart(3, "0")}`, contents: [] })));
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      for (const r of rows) insertReviewInTx(sql, r);
      const first = purgeReviewContent(sql, T0 + REVIEW_RETENTION_MS);
      expect(first.purged).toHaveLength(200);
      expect(first.full).toBe(true);
      expect(purgeReviewContent(sql, T0 + REVIEW_RETENTION_MS)).toEqual({ purged: ["b200"], full: false });
      expect(purgeReviewContent(sql, T0 + REVIEW_RETENTION_MS)).toEqual({ purged: [], full: false });
    });
  });
});

describe("reviewFactsOf (SR-D21)", () => {
  it("a reviewed row gives the fixed facts: accuracy as result, dangerous, codes, path, model, prompt version, intentDigest", async () => {
    const r = await newReview();
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      completeReviewInTx(sql, "a1", REVIEWED, T0 + 1);
      const facts = reviewFactsOf(readReview(sql, "a1")!, "human-approved-dangerous");
      expect(facts).toEqual({
        review: {
          result: "incomplete",
          dangerous: true,
          reasonCodes: ["remote-code", "undisclosed-action"],
          path: "human-approved-dangerous",
          model: "test-model",
          promptVersion: "rv1",
          intentDigest: r.intentDigest,
        },
      });
      // the same after the purge: the facts survive it
      insertApproval(sql, "a1", "denied");
      purgeReviewContent(sql, T0 + REVIEW_RETENTION_MS);
      expect(reviewFactsOf(readReview(sql, "a1")!, "human-approved-dangerous")).toEqual(facts);
      // no free text anywhere in the object
      const json = JSON.stringify(facts);
      for (const marker of [INTENT, DESCRIPTION, REASON_TEXT, SECRET_TARGET, "L2hvbWUv"]) expect(json).not.toContain(marker);
    });
  });

  it("not-reviewed, still reviewing and out-of-scope rows; no path given leaves the key out; no intent leaves intentDigest out", async () => {
    const rA = await newReview({ approvalId: "a" });
    const rB = await newReview({ approvalId: "b" });
    const rC = await newReview({ approvalId: "c", kind: "provider", state: "out-of-scope", deadline: null, intentDigest: null, files: [], contents: [], unresolved: [], remote: [], deviceId: null });
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      s.storage.transactionSync(() => insertReviewInTx(sql, rA));
      s.storage.transactionSync(() => insertReviewInTx(sql, rB));
      s.storage.transactionSync(() => insertReviewInTx(sql, rC));
      expect(reviewFactsOf(readReview(sql, "b")!)).toEqual({ review: { result: "not-reviewed", dangerous: false, reasonCodes: [], intentDigest: rB.intentDigest } });
      completeReviewInTx(sql, "b", { status: "not-reviewed", why: "timeout" }, T0 + 1);
      expect(reviewFactsOf(readReview(sql, "b")!, "standing-fell-back")).toEqual({
        review: { result: "not-reviewed", dangerous: false, reasonCodes: [], path: "standing-fell-back", intentDigest: rB.intentDigest },
      });
      expect(reviewFactsOf(readReview(sql, "c")!, "human-approved")).toEqual({ review: { result: "out-of-scope", dangerous: false, reasonCodes: [], path: "human-approved" } });
      completeReviewInTx(sql, "a", { ...REVIEWED, accuracy: "matches", dangerous: false, reasons: [], cacheHit: true }, T0 + 1);
      expect(reviewFactsOf(readReview(sql, "a")!, "standing-decided")).toEqual({
        review: { result: "matches", dangerous: false, reasonCodes: [], path: "standing-decided", model: "test-model", promptVersion: "rv1", intentDigest: rA.intentDigest },
      });
    });
  });

  it("an unknown path is left out rather than written", async () => {
    const r = await newReview();
    await inUserDo((s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      s.storage.transactionSync(() => insertReviewInTx(sql, r));
      expect(reviewFactsOf(readReview(sql, "a1")!, "approved-by-magic" as never).review).not.toHaveProperty("path");
    });
  });
});

async function sha(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
