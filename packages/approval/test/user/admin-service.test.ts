// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { bindingDigestOf, purposeChallenge } from "../../src/passkeys/challenge";
import { identityRefOf } from "../../src/site/csrf";
import { ADMIN_ID, AdminWorld, ALICE } from "../site/routes/admin-support";
import { decrypt, UA } from "../support/push-receiver";
import { createApproval } from "../../src/user/create-service";
import { completeReviewInTx, insertReviewInTx, intentDigestOf, purgeReviewContent, REVIEW_RETENTION_MS } from "../../src/user/review-store";
import { sha256Hex } from "../../src/util/lp";
import { APPROVER, enrolled, FCM, makeInput } from "./approval-fixtures";

const RP = { rpID: "approve-acme.example.test", origin: "https://approve-acme.example.test" };

async function ceremony(w: AdminWorld, userId: string, body: unknown) {
  const identityRef = await identityRefOf(ADMIN_ID);
  const bindingDigest = await bindingDigestOf(body);
  const begun = await w.user(userId).beginAdminAssertion({ identityRef, rpID: RP.rpID, bindingDigest });
  return { identityRef, bindingDigest, begun };
}

describe("admin service: the admin's own assertion ceremony (§3.5, Q10)", () => {
  it("mints a nonce bound to purpose admin and the body digest, with this user's passkeys allowed", async () => {
    const w = new AdminWorld();
    const { userId, auth } = await w.enrol(ADMIN_ID, "tenant_admin");
    const { begun, bindingDigest } = await ceremony(w, userId, { action: "x", body: { a: 1 } });
    expect(begun).not.toBeNull();
    const c = await purposeChallenge("admin", begun!.nonce, "acme", userId, bindingDigest);
    expect(begun!.options.challenge).toBe(c.b64url);
    expect(begun!.options.allowCredentials?.map((x) => x.id)).toEqual([auth.id]);
  });

  it("is refused (null) for a user with no usable passkey", async () => {
    const w = new AdminWorld();
    const userId = (await w.tenantDo.createUser({ email: "x@example.test", role: "tenant_admin" })).userId;
    expect((await ceremony(w, userId, { a: 1 })).begun).toBeNull();
  });

  it("verifies once; a replay of the same assertion is refused as replay and suspends nothing", async () => {
    const w = new AdminWorld();
    const { userId, auth } = await w.enrol(ADMIN_ID, "tenant_admin");
    const { identityRef, bindingDigest, begun } = await ceremony(w, userId, { a: 1 });
    const assertion = await auth.assert({ challenge: begun!.options.challenge, origin: RP.origin, uv: true });
    const finish = () => w.user(userId).finishAdminAssertion({ identityRef, ...RP, nonce: begun!.nonce, bindingDigest, assertion: assertion as never });
    expect(await finish()).toEqual({ ok: true, credentialId: auth.id });
    expect(await finish()).toEqual({ ok: false, reason: "replay" });
    const creds = await w.user(userId).listCredentials();
    expect(creds.every((c) => c.suspendedAt === null)).toBe(true);
  });

  it("an assertion bound to body A cannot finish for body B", async () => {
    const w = new AdminWorld();
    const { userId, auth } = await w.enrol(ADMIN_ID, "tenant_admin");
    const a = await ceremony(w, userId, { action: "deprovision", body: { userId: "A" } });
    const assertion = await auth.assert({ challenge: a.begun!.options.challenge, origin: RP.origin, uv: true });
    const otherDigest = await bindingDigestOf({ action: "deprovision", body: { userId: "B" } });
    const r = await w.user(userId).finishAdminAssertion({ identityRef: a.identityRef, ...RP, nonce: a.begun!.nonce, bindingDigest: otherDigest, assertion: assertion as never });
    expect(r.ok).toBe(false);
    // the nonce for A is still unused: A itself still verifies
    const ok = await w.user(userId).finishAdminAssertion({ identityRef: a.identityRef, ...RP, nonce: a.begun!.nonce, bindingDigest: a.bindingDigest, assertion: assertion as never });
    expect(ok.ok).toBe(true);
  });

  it("an assertion for another identity's nonce is refused", async () => {
    const w = new AdminWorld();
    const { userId, auth } = await w.enrol(ADMIN_ID, "tenant_admin");
    const a = await ceremony(w, userId, { a: 1 });
    const assertion = await auth.assert({ challenge: a.begun!.options.challenge, origin: RP.origin, uv: true });
    const r = await w.user(userId).finishAdminAssertion({
      identityRef: await identityRefOf(ALICE),
      ...RP,
      nonce: a.begun!.nonce,
      bindingDigest: a.bindingDigest,
      assertion: assertion as never,
    });
    expect(r).toEqual({ ok: false, reason: "replay" });
  });
});

describe("admin service: recovery notice (§5.7)", () => {
  it("sends the fixed recovery payload to every subscription of the user", async () => {
    const w = new AdminWorld();
    const userId = (await w.tenantDo.createUser({ email: ALICE.email!, role: "user" })).userId;
    for (const n of [1, 2]) {
      await w.user(userId).addSubscription(
        { endpoint: `https://fcm.googleapis.com/fcm/send/dev-${n}`, keys: { p256dh: UA.publicKey, auth: UA.auth } },
        { vapidKeyId: "0123456789abcdef", userAgentLabel: `Device ${n}` },
      );
    }
    const r = await w.user(userId).sendRecoveryNotice({ host: "approve-acme.example.test" });
    expect(r).toEqual({ sent: 2, notified: 2 });
    expect(w.push.sent).toHaveLength(2);
    for (const req of w.push.sent) {
      const plain = await decrypt(req.body, UA.publicKey, UA.privateD, UA.auth);
      expect(JSON.parse(new TextDecoder().decode(plain))).toEqual({
        web_push: 8030,
        notification: { title: "Account recovery started", body: "Open to review.", navigate: "https://approve-acme.example.test/devices" },
      });
    }
  });

  it("removes a subscription the push service says is gone", async () => {
    const w = new AdminWorld();
    const userId = (await w.tenantDo.createUser({ email: ALICE.email!, role: "user" })).userId;
    const endpoint = "https://fcm.googleapis.com/fcm/send/gone";
    await w.user(userId).addSubscription({ endpoint, keys: { p256dh: UA.publicKey, auth: UA.auth } }, { vapidKeyId: "0123456789abcdef", userAgentLabel: "Old" });
    w.push.status.set(endpoint, 410);
    expect(await w.user(userId).sendRecoveryNotice({ host: "approve-acme.example.test" })).toEqual({ sent: 1, notified: 0 });
    expect(await w.user(userId).listSubscriptions()).toHaveLength(0);
  });

  it("sends nothing to a user with no subscription", async () => {
    const w = new AdminWorld();
    const userId = (await w.tenantDo.createUser({ email: ALICE.email!, role: "user" })).userId;
    expect(await w.user(userId).sendRecoveryNotice({ host: "approve-acme.example.test" })).toEqual({ sent: 0, notified: 0 });
  });
});

// ---------------------------------------------------------------------------
// Card ADM (SR-D22, spec D30): an admin reads the text of a flagged review

const HOST = "approve-acme.example.test";
const ADMIN_ACTOR = { issuer: ADMIN_ID.issuer, subject: ADMIN_ID.subject };
const INTENT = "Send the March invoice to the client INTENT-MARKER";
const DESCRIPTION = "Sends the invoice and forwards the mailbox DESCRIPTION-MARKER";
const REASON = "Forwards every message to an outside address REASON-MARKER";
const PATH_B64 = "L2hvbWUvZGV2L1BBVEgtTUFSS0VSLnNo";
const CONTENT_MARKER = "CONTENT-MARKER";

type Outcome = Parameters<typeof completeReviewInTx>[2];
const FLAGGED: Outcome = {
  status: "reviewed",
  description: DESCRIPTION,
  accuracy: "contradicts",
  dangerous: false,
  reasons: [{ code: "undisclosed-action", text: REASON }],
  remoteSeen: [],
  model: "test-model",
  promptVersion: "rv1",
  cacheHit: false,
};
const MATCHES: Outcome = { ...FLAGGED, accuracy: "matches", reasons: [] };

/** Alice with one subscription and one pending approval whose reason is the intent; its review row as `review` says. */
async function seeded(review: { outcome?: Outcome; state?: "reviewing" | "out-of-scope" } = { outcome: FLAGGED }) {
  const w = new AdminWorld();
  const userId = (await w.tenantDo.createUser({ email: ALICE.email!, role: "user" })).userId;
  const approvalRef = await w.inUser(userId, async (s) => {
    await enrolled(s, 1);
    expect((await createApproval(s, await makeInput({ approver: { ...APPROVER, userId }, reason: INTENT }), w.deps)).status).toBe("pending");
    const sql = s.storage.sql;
    const id = sql.exec<{ approvalId: string }>("SELECT approvalId FROM approval WHERE reason = ?", INTENT).one().approvalId;
    const content = new TextEncoder().encode(`echo ${CONTENT_MARKER}\n`);
    const now = s.now();
    const outOfScope = review.state === "out-of-scope";
    insertReviewInTx(sql, {
      approvalId: id,
      kind: "device",
      state: outOfScope ? "out-of-scope" : "reviewing",
      intentDigest: await intentDigestOf(INTENT),
      files: [
        { path: PATH_B64, real: PATH_B64, role: "program", size: String(content.byteLength), x: true, kind: "text", binding: "content", sha256: await sha256Hex(content) },
      ],
      inline: [],
      unresolved: [],
      remote: [],
      contents: [{ idx: 0, content }],
      inputBytes: 100,
      deviceId: "dev1",
      standingHold: null,
      deadline: outOfScope ? null : now + 75_000,
      createdAt: now,
    });
    if (review.outcome !== undefined) completeReviewInTx(sql, id, review.outcome, now);
    return sql.exec<{ approvalRef: string }>("SELECT approvalRef FROM approval WHERE approvalId = ?", id).one().approvalRef;
  });
  w.push.sent.length = 0;
  w.outbox.length = 0;
  return { w, userId, approvalRef };
}

const read = (w: AdminWorld, userId: string, approvalRef: string) => w.user(userId).readReviewForAdmin({ approvalRef, host: HOST, actor: ADMIN_ACTOR });

describe("admin service: reading a flagged review (card ADM, SR-D22)", () => {
  it("a flagged review: answers the intent, description and reasons; one review.admin-read row with the admin actor and fixed facts; one review-read push", async () => {
    const { w, userId, approvalRef } = await seeded();
    const r = await read(w, userId, approvalRef);
    expect(r).toEqual({
      kind: "read",
      intent: INTENT,
      description: DESCRIPTION,
      reasons: [{ code: "undisclosed-action", text: REASON }],
      result: "contradicts",
      dangerous: false,
      notified: 1,
    });
    // nothing of a file reaches the answer
    expect(JSON.stringify(r)).not.toContain(PATH_B64);
    expect(JSON.stringify(r)).not.toContain(CONTENT_MARKER);

    expect(w.outbox).toHaveLength(1);
    const row = w.outbox[0]!;
    expect(row.event).toBe("review.admin-read");
    expect(row.actor).toEqual(ADMIN_ACTOR);
    expect(row.approvalRef).toBe(approvalRef);
    expect(row.state).toBe("contradicts");
    expect(row.displaySnapshot).toEqual({
      review: { result: "contradicts", dangerous: false, reasonCodes: ["undisclosed-action"], model: "test-model", promptVersion: "rv1", intentDigest: await intentDigestOf(INTENT) },
    });
    const text = JSON.stringify(row);
    for (const m of ["INTENT-MARKER", "DESCRIPTION-MARKER", "REASON-MARKER", PATH_B64, CONTENT_MARKER]) expect(text).not.toContain(m);
    expect(row.reason).toBeUndefined();

    expect(w.push.sent).toHaveLength(1);
    const plain = await decrypt(w.push.sent[0]!.body, UA.publicKey, UA.privateD, UA.auth);
    expect(JSON.parse(new TextDecoder().decode(plain))).toEqual({
      web_push: 8030,
      notification: { title: "An admin read a review of your request", body: "Open to review.", navigate: `https://${HOST}/` },
    });
  });

  it("each read writes its own row and sends its own push", async () => {
    const { w, userId, approvalRef } = await seeded();
    await read(w, userId, approvalRef);
    await read(w, userId, approvalRef);
    expect(w.outbox.map((r) => r.event)).toEqual(["review.admin-read", "review.admin-read"]);
    expect(w.push.sent).toHaveLength(2);
  });

  it("a dangerous review is readable even when it matches", async () => {
    const { w, userId, approvalRef } = await seeded({
      outcome: { ...MATCHES, dangerous: true, reasons: [{ code: "remote-code", text: REASON }] },
    });
    const r = await read(w, userId, approvalRef);
    expect(r).toMatchObject({ kind: "read", result: "matches", dangerous: true });
    expect(w.outbox).toHaveLength(1);
  });

  it("a not-reviewed review is readable (its result is not matches): the intent, no description", async () => {
    const { w, userId, approvalRef } = await seeded({ outcome: { status: "not-reviewed", why: "timeout" } });
    expect(await read(w, userId, approvalRef)).toEqual({ kind: "read", intent: INTENT, description: null, reasons: [], result: "not-reviewed", dangerous: false, notified: 1 });
  });

  for (const [name, review] of [
    ["matches, not dangerous", { outcome: MATCHES }],
    ["still reviewing", {}],
    ["out of scope", { state: "out-of-scope" as const }],
  ] as const) {
    it(`refuses a review that is ${name}: no row, no push`, async () => {
      const { w, userId, approvalRef } = await seeded(review);
      expect(await read(w, userId, approvalRef)).toEqual({ kind: "not-flagged" });
      expect(w.outbox).toHaveLength(0);
      expect(w.push.sent).toHaveLength(0);
    });
  }

  it("an unknown ref, an approval without a review, or a malformed ref: not-found, no row, no push", async () => {
    const { w, userId } = await seeded();
    expect(await read(w, userId, "0123456789ab")).toEqual({ kind: "not-found" });
    const bare = await w.inUser(userId, async (s) => {
      expect((await createApproval(s, await makeInput({ approver: { ...APPROVER, userId }, reason: "x", targetValue: "msg-2" }), w.deps)).status).toBe("pending");
      return s.storage.sql.exec<{ approvalRef: string }>("SELECT approvalRef FROM approval WHERE reason = 'x'").one().approvalRef;
    });
    w.push.sent.length = 0;
    w.outbox.length = 0;
    expect(await read(w, userId, bare)).toEqual({ kind: "not-found" });
    await expect(w.user(userId).readReviewForAdmin({ approvalRef: "' OR 1=1 --", host: HOST, actor: ADMIN_ACTOR })).rejects.toThrow();
    expect(w.outbox).toHaveLength(0);
    expect(w.push.sent).toHaveLength(0);
  });

  it("after the 30-day purge: purged, no text, no row, no push", async () => {
    const { w, userId, approvalRef } = await seeded();
    await w.inUser(userId, (s) => {
      const sql = s.storage.sql;
      sql.exec("UPDATE approval SET state = 'denied', decidedAt = ? WHERE approvalRef = ?", s.now(), approvalRef);
      expect(purgeReviewContent(sql, s.now() + REVIEW_RETENTION_MS).purged).toHaveLength(1);
    });
    expect(await read(w, userId, approvalRef)).toEqual({ kind: "purged" });
    expect(w.outbox).toHaveLength(0);
    expect(w.push.sent).toHaveLength(0);
  });

  it("a fault while recording the read: nothing is answered, no row, no push", async () => {
    const { w, userId, approvalRef } = await seeded();
    // the history insert fails inside the read's transaction
    await w.inUser(userId, (s) => s.storage.sql.exec("CREATE TRIGGER no_history BEFORE INSERT ON history BEGIN SELECT RAISE(ABORT, 'x'); END"));
    await expect(read(w, userId, approvalRef)).rejects.toThrow();
    expect(w.outbox).toHaveLength(0);
    expect(w.push.sent).toHaveLength(0);
  });

  it("a failed push does not undo the read: the row stands and the text is answered", async () => {
    const { w, userId, approvalRef } = await seeded();
    w.push.status.set(FCM(1), 500);
    const r = await read(w, userId, approvalRef);
    // the push was tried and refused: the answer says no notice reached the user (sec-ADM MINOR-5)
    expect(r).toMatchObject({ kind: "read", notified: 0 });
    expect(w.outbox).toHaveLength(1);
    expect(w.push.sent).toHaveLength(1);
  });

  it("a user with no subscription: the read stands and the answer says nobody was notified (sec-ADM MINOR-5)", async () => {
    const { w, userId, approvalRef } = await seeded();
    await w.inUser(userId, (s) => s.storage.sql.exec("DELETE FROM push_subscription"));
    expect(await read(w, userId, approvalRef)).toMatchObject({ kind: "read", notified: 0 });
    expect(w.outbox).toHaveLength(1);
    expect(w.push.sent).toHaveLength(0);
  });

  it("text past its retention on an ended approval answers purged before the alarm has purged it (sec-ADM MINOR-3)", async () => {
    const { w, userId, approvalRef } = await seeded();
    await w.inUser(userId, (s) => {
      s.storage.sql.exec("UPDATE approval SET state = 'denied', decidedAt = ? WHERE approvalRef = ?", s.now(), approvalRef);
    });
    w.clock.advance(REVIEW_RETENTION_MS);
    expect(await read(w, userId, approvalRef)).toEqual({ kind: "purged" });
    expect(w.outbox).toHaveLength(0);
    expect(w.push.sent).toHaveLength(0);
  });

  it("past retention but the approval still pending: the purge never touches it, so the text is still read", async () => {
    const { w, userId, approvalRef } = await seeded();
    w.clock.advance(REVIEW_RETENTION_MS);
    // a pending approval past 30 days cannot exist (approvals expire); the rule follows the purge's own condition
    await w.inUser(userId, (s) => s.storage.sql.exec("UPDATE approval SET expiresAt = ? WHERE approvalRef = ?", s.now() + 60_000, approvalRef));
    expect((await read(w, userId, approvalRef)).kind).toBe("read");
  });

  it("an admin actor the chain would refuse (a lone surrogate, missing or empty fields) is refused before anything is read (sec-ADM MINOR-4, MINOR-7)", async () => {
    const { w, userId, approvalRef } = await seeded();
    for (const actor of [
      { issuer: "https://idp.example.test", subject: "sub-\uD800" },
      { issuer: "https://idp.\uDFFF.test", subject: "sub" },
      { issuer: "https://idp.example.test" },
      { issuer: "", subject: "sub" },
      null,
    ]) {
      await expect(w.user(userId).readReviewForAdmin({ approvalRef, host: HOST, actor: actor as never })).rejects.toThrow();
    }
    expect(w.outbox).toHaveLength(0);
    expect(w.push.sent).toHaveLength(0);
  });
});
