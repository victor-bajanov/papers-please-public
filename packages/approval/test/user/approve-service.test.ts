// SPDX-License-Identifier: BUSL-1.1
/** The site-passkey decision service (§5.4, §5.8; decisions 30, 31, 37, 38; C9, Y1, Y2). */
import { SITE_TARGET_KIND, type ApprovalRecord, type Decision, type SiteReleaseEntry } from "@papers-please/contract";
import { describe, expect, it, vi } from "vitest";
import { decisionChannelBattery, type DecisionSource } from "../../src/decision/battery";
import { SitePasskeyChannel } from "../../src/decision/site-passkey";
import { approvalChallenge } from "../../src/passkeys/challenge";
import { getForOwner } from "../../src/user/approvals";
import {
  approveServiceRpc,
  beginApproval,
  passkeyDecision,
  sessionDecision,
  timedOfferOf,
  type OfferRecord,
} from "../../src/user/approve-service";
import { SUSPENDED_PAYLOAD_TITLE } from "../../src/push/webpush";
import { get as getCredential, list as listCredentials } from "../../src/user/credentials";
import { listOwn } from "../../src/user/grants";
import type { UserState } from "../../src/user/state";
import { newNonce } from "../../src/util/ids";
import { bindingDigestOf } from "../../src/passkeys/challenge";
import { beginAdminAssertion, finishAdminAssertion } from "../../src/user/admin-service";
import { isCurrentPasskeyCeremony } from "../../src/user/nonces";
import { decryptJson } from "../support/push-receiver";
import type { SoftAuthenticator } from "../support/softauth";
import { devicePending, enrolSoftPasskey, GIT_CLEAN_CONTEXT, policyWith } from "../site/routes/approvals-support";
import type { TenantPolicy } from "../../src/tenant/policy";
import { listStanding } from "../../src/user/standing";
import { ensureUserSchema } from "../../src/storage/migrate";
import { revokeDevice } from "../../src/user/devices";
import { clock, fakePush, HOST, makeInput, recordingPort, seedSubscriptions } from "./approval-fixtures";
import { createApproval } from "../../src/user/create-service";
import { inUserDo, newHarnessStub, testEnv, TEST_WHO } from "./support";
import { deleteAllSubscriptions, listSubscriptions } from "../../src/user/subscriptions";
import { listHistory } from "../../src/user/history";
import { createNotifier } from "../../src/push/vapid";
import { ref12 } from "../../src/util/lp";

const ORIGIN = `https://${HOST}`;
const ME = { issuer: "https://idp.example", subject: "alice-subject" };
const OTHER = { issuer: "https://idp.example", subject: "bob-subject" };
const IDENTITY_REF = "7".repeat(64);
const OTHER_REF = "8".repeat(64);

const deps = () => ({ fetch: fakePush().fetch, auditPort: recordingPort() });

async function enrolled(s: UserState): Promise<SoftAuthenticator> {
  const auth = await enrolSoftPasskey(s, HOST);
  await seedSubscriptions(s, 1);
  return auth;
}

async function pending(s: UserState, o: Parameters<typeof makeInput>[0] = {}): Promise<string> {
  const r = await createApproval(s, await makeInput({ targetValue: `t-${Math.random()}`, ...o }), deps());
  if (r.status !== "pending") throw new Error(r.status);
  return r.approvalId;
}

function svc(s: UserState) {
  return approveServiceRpc(s, deps());
}

async function begin(s: UserState, approvalId: string, identityRef = IDENTITY_REF) {
  const b = await svc(s).beginApproval({ approvalId, identityRef, rpID: HOST, requireDeviceBoundCredential: false });
  if (!b.ok) throw new Error(`begin refused: ${b.reason}`);
  return b;
}

function approveInput(approvalId: string, nonce: string, response: unknown, identityRef = IDENTITY_REF) {
  return {
    approvalId,
    actor: ME,
    actorUserId: TEST_WHO.userId,
    identityRef,
    nonce,
    response: response as never,
    rpID: HOST,
    origin: ORIGIN,
    requireDeviceBoundCredential: false,
  };
}

describe("approve-service", () => {
  it("challenge is recomputed from the record, not from the request", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await begin(s, id);
        const rec = getForOwner(s, id)!;
        expect(b.options.challenge).toBe((await approvalChallenge(rec, b.nonce, s.who, "")).b64url);
        // the attacker's challenge: the same nonce over a record with another snapshot digest
        const forged = await approvalChallenge({ ...rec, displaySnapshotDigest: "f".repeat(64) }, b.nonce, s.who, "");
        const bad = await auth.assert({ challenge: forged.b64url, origin: ORIGIN, uv: true });
        const refused = await svc(s).approveWithAssertion({ ...approveInput(id, b.nonce, bad), challenge: forged.b64url } as never);
        expect(refused).toMatchObject({ ok: false, reason: "refused" });
        expect(getForOwner(s, id)!.state).toBe("pending");
        expect(listCredentials(s)[0]!.suspendedAt).toBeNull();

        const good = await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true });
        const r = await svc(s).approveWithAssertion(approveInput(id, b.nonce, good));
        expect(r).toMatchObject({ ok: true, state: "approved" });
        expect(listOwn(s.storage, s.now()).filter((g) => g.approvalId === id)).toHaveLength(1);
      },
      { clock: clock() },
    );
  });

  it("counter failure leaves the approval pending and suspends the credential", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const first = await pending(s);
        const b1 = await begin(s, first);
        expect(await svc(s).approveWithAssertion(approveInput(first, b1.nonce, await auth.assert({ challenge: b1.options.challenge, origin: ORIGIN, uv: true })))).toMatchObject({ ok: true });

        const second = await pending(s);
        const b2 = await begin(s, second);
        auth.counter = 0; // a cloned key: the counter does not move past the stored value
        const r = await svc(s).approveWithAssertion(approveInput(second, b2.nonce, await auth.assert({ challenge: b2.options.challenge, origin: ORIGIN, uv: true })));
        const credentialId = listCredentials(s)[0]!.credentialId;
        expect(r).toEqual({ ok: false, reason: "counter", credentialId, usable: 0 });
        expect(getForOwner(s, second)!.state).toBe("pending");
        expect(getCredential(s, credentialId)!.suspendedAt).not.toBeNull();
        expect(listOwn(s.storage, s.now()).filter((g) => g.approvalId === second)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("a replayed assertion is refused as a replay and never suspends the passkey (Y1, decision 30)", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await begin(s, id);
        const response = await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true });
        expect(await svc(s).approveWithAssertion(approveInput(id, b.nonce, response))).toMatchObject({ ok: true });
        const other = await pending(s);
        expect(await svc(s).approveWithAssertion(approveInput(id, b.nonce, response))).toMatchObject({ ok: false });
        expect(await svc(s).approveWithAssertion(approveInput(other, b.nonce, response))).toEqual({ ok: false, reason: "refused", detail: "replay" });
        expect(listCredentials(s)[0]!.suspendedAt).toBeNull();
        expect(getForOwner(s, other)!.state).toBe("pending");
      },
      { clock: clock() },
    );
  });

  it("a later passkey ceremony supersedes an earlier one, so assertions sent out of order never suspend the passkey (decision 31)", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const a = await pending(s);
        const b = await pending(s);
        const ba = await begin(s, a);
        const bb = await begin(s, b);
        const ra = await auth.assert({ challenge: ba.options.challenge, origin: ORIGIN, uv: true }); // counter 1
        const rb = await auth.assert({ challenge: bb.options.challenge, origin: ORIGIN, uv: true }); // counter 2
        expect(await svc(s).approveWithAssertion(approveInput(b, bb.nonce, rb))).toMatchObject({ ok: true, state: "approved" });
        // the earlier ceremony was superseded: a plain refusal, not a counter fault
        expect(await svc(s).approveWithAssertion(approveInput(a, ba.nonce, ra))).toEqual({ ok: false, reason: "refused", detail: "replay" });
        expect(listCredentials(s)[0]!.suspendedAt).toBeNull();
        expect(getForOwner(s, a)!.state).toBe("pending");
      },
      { clock: clock() },
    );
  });

  it("begin makes the approval nonce the user's current passkey ceremony and the commit ends it (decision 31, P1-06 slot)", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await begin(s, id);
        expect(isCurrentPasskeyCeremony(s.storage.sql, b.nonce, s.now())).toBe(true);
        const r = await svc(s).approveWithAssertion(approveInput(id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true })));
        expect(r).toMatchObject({ ok: true, state: "approved" });
        expect(isCurrentPasskeyCeremony(s.storage.sql, b.nonce, s.now())).toBe(false);
      },
      { clock: clock() },
    );
  });

  it("an approval ceremony interleaved with an admin ceremony never suspends the passkey (review probe P-B)", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await begin(s, id);
        const bindingDigest = await bindingDigestOf({ action: "probe" });
        const admin = await beginAdminAssertion(s, { identityRef: IDENTITY_REF, rpID: HOST, bindingDigest });
        if (admin === null) throw new Error("no admin ceremony");
        const approval = await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }); // counter 1
        const adminAssertion = await auth.assert({ challenge: admin.options.challenge, origin: ORIGIN, uv: true }); // counter 2
        const done = await finishAdminAssertion(s, { identityRef: IDENTITY_REF, rpID: HOST, origin: ORIGIN, bindingDigest, nonce: admin.nonce, assertion: adminAssertion } as never);
        expect(done).toMatchObject({ ok: true });
        // the superseded approval ceremony is a plain refusal, never a counter fault
        expect(await svc(s).approveWithAssertion(approveInput(id, b.nonce, approval))).toEqual({ ok: false, reason: "refused", detail: "replay" });
        expect(listCredentials(s)[0]!.suspendedAt).toBeNull();
        expect(getForOwner(s, id)!.state).toBe("pending");
      },
      { clock: clock() },
    );
  });

  it("a nonce minted for one identity is refused under another (Y3)", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await begin(s, id, IDENTITY_REF);
        const response = await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true });
        expect(await svc(s).approveWithAssertion(approveInput(id, b.nonce, response, OTHER_REF))).toEqual({ ok: false, reason: "refused", detail: "replay" });
        expect(getForOwner(s, id)!.state).toBe("pending");
      },
      { clock: clock() },
    );
  });

  it("begin offers only usable credentials, and only device-bound ones when policy requires it for credential_change", async () => {
    await inUserDo(
      async (s) => {
        await enrolSoftPasskey(s, HOST, { backupEligible: true });
        await seedSubscriptions(s, 1);
        const input = await makeInput({ targetValue: "cc" });
        input.request.category = "credential_change";
        const r = await createApproval(s, input, deps());
        if (r.status !== "pending") throw new Error(r.status);
        const plain = await svc(s).beginApproval({ approvalId: r.approvalId, identityRef: IDENTITY_REF, rpID: HOST, requireDeviceBoundCredential: false });
        expect(plain.ok && plain.options.allowCredentials).toHaveLength(1);
        const strict = await svc(s).beginApproval({ approvalId: r.approvalId, identityRef: IDENTITY_REF, rpID: HOST, requireDeviceBoundCredential: true });
        expect(strict).toEqual({ ok: false, reason: "no_passkey" });
        const t1 = await pending(s, { tier: 1 });
        expect(await svc(s).beginApproval({ approvalId: t1, identityRef: IDENTITY_REF, rpID: HOST, requireDeviceBoundCredential: false })).toEqual({ ok: false, reason: "not_passkey" });
        expect(await svc(s).beginApproval({ approvalId: "Z".repeat(22), identityRef: IDENTITY_REF, rpID: HOST, requireDeviceBoundCredential: false })).toEqual({ ok: false, reason: "not_found" });
      },
      { clock: clock() },
    );
  });

  it("T1 approves with a verified session of any age and decline records denied without a passkey", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const authTime = Math.floor(s.now() / 1000) - 60;
        const t1 = await pending(s, { tier: 1 });
        expect(await svc(s).approveWithSession({ approvalId: t1, actor: ME, actorUserId: TEST_WHO.userId, authTime })).toMatchObject({ ok: true, state: "approved" });
        const old = await pending(s, { tier: 1 });
        expect(await svc(s).approveWithSession({ approvalId: old, actor: ME, actorUserId: TEST_WHO.userId, authTime: authTime - 13 * 3600 })).toMatchObject({ ok: true, state: "approved" });
        const future = await pending(s, { tier: 1 });
        expect(await svc(s).approveWithSession({ approvalId: future, actor: ME, actorUserId: TEST_WHO.userId, authTime: authTime + 3600 })).toEqual({ ok: false, reason: "refused", detail: "assurance" });
        const t2 = await pending(s, { tier: 2 });
        expect(await svc(s).approveWithSession({ approvalId: t2, actor: ME, actorUserId: TEST_WHO.userId, authTime })).toEqual({ ok: false, reason: "refused", detail: "assurance" });
        const r = await svc(s).declineApproval({ approvalId: t2, actor: ME, actorUserId: TEST_WHO.userId, authTime });
        expect(r).toMatchObject({ ok: true, state: "denied" });
        expect(await svc(s).approveWithSession({ approvalId: t2, actor: ME, actorUserId: TEST_WHO.userId, authTime })).toEqual({
          ok: false,
          reason: "conflict",
          state: "denied",
          decidedAt: r.ok ? r.decidedAt : -1,
        });
      },
      { clock: clock() },
    );
  });

  it("approve and decline check the object binding first (Q18, decision 38)", async () => {
    const stub = newHarnessStub();
    const id = await inUserDo(
      async (s) => {
        await enrolled(s);
        const id = await pending(s, { tier: 1 });
        // the owner's first RPC binds the object to the owner
        expect(await svc(s).beginApproval({ approvalId: id, identityRef: IDENTITY_REF, rpID: HOST, requireDeviceBoundCredential: false })).toEqual({ ok: false, reason: "not_passkey" });
        return id;
      },
      { stub, clock: clock() },
    );
    const intruder = { tenant: "acme", userId: "BBBBBBBBBBBBBBBBBBBBBB" };
    await inUserDo(
      async (s) => {
        const authTime = Math.floor(s.now() / 1000);
        await expect(svc(s).declineApproval({ approvalId: id, actor: OTHER, actorUserId: intruder.userId, authTime })).rejects.toThrow("papers-please: wrong_object");
        await expect(svc(s).approveWithSession({ approvalId: id, actor: OTHER, actorUserId: intruder.userId, authTime })).rejects.toThrow("papers-please: wrong_object");
        await expect(svc(s).beginApproval({ approvalId: id, identityRef: OTHER_REF, rpID: HOST, requireDeviceBoundCredential: false })).rejects.toThrow("papers-please: wrong_object");
        await expect(svc(s).approveWithAssertion({ ...approveInput(id, newNonce(), {}), actorUserId: intruder.userId })).rejects.toThrow("papers-please: wrong_object");
      },
      { stub, clock: clock(), who: intruder },
    );
    await inUserDo((s) => expect(getForOwner(s, id)!.state).toBe("pending"), { stub, clock: clock() });
  });

  it("notifySuspension sends fixed, content-free text to every subscription of the object", async () => {
    await inUserDo(
      async (s) => {
        await seedSubscriptions(s, 2);
        const push = fakePush();
        const owner = await approveServiceRpc(s, { fetch: push.fetch, auditPort: recordingPort() }).notifySuspension({ host: HOST, audience: "owner" });
        expect(owner).toEqual({ notified: 2 });
        expect(push.requests).toHaveLength(2);
        for (const req of push.requests) {
          expect(await decryptJson(req)).toEqual({ web_push: 8030, notification: { title: SUSPENDED_PAYLOAD_TITLE.owner, body: "Open to review.", navigate: `${ORIGIN}/devices` } });
        }
        const adminPush = fakePush();
        await approveServiceRpc(s, { fetch: adminPush.fetch, auditPort: recordingPort() }).notifySuspension({ host: HOST, audience: "admin" });
        expect(await decryptJson(adminPush.requests[0]!)).toEqual({
          web_push: 8030,
          notification: { title: SUSPENDED_PAYLOAD_TITLE.admin, body: "Open to review.", navigate: `${ORIGIN}/admin/audit` },
        });
        // a bad host or audience sends nothing
        const none = fakePush();
        expect(await approveServiceRpc(s, { fetch: none.fetch }).notifySuspension({ host: "not a host", audience: "owner" })).toEqual({ notified: 0 });
        expect(await approveServiceRpc(s, { fetch: none.fetch }).notifySuspension({ host: HOST, audience: "x" as never })).toEqual({ notified: 0 });
        expect(none.requests).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  /** Runs `fn` with console.log captured; returns its lines once every waitUntil has settled. */
  async function capturingLines(fn: () => Promise<void>, settle: () => Promise<void>): Promise<string[]> {
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => {
      lines.push(String(l));
    });
    try {
      await fn();
      await settle();
    } finally {
      spy.mockRestore();
    }
    return lines;
  }

  it("with VAPID unset, notifySuspension sends nothing, writes one push.config-fault line per subscription and changes no row (S1-c, Q1)", async () => {
    await inUserDo(
      async (s, { settle }) => {
        await seedSubscriptions(s, 2);
        const before = listSubscriptions(s);
        const push = fakePush();
        let result: unknown;
        const lines = await capturingLines(async () => {
          result = await approveServiceRpc(s, { fetch: push.fetch, auditPort: recordingPort() }).notifySuspension({ host: HOST, audience: "owner" });
        }, settle);
        expect(result).toEqual({ notified: 0 });
        expect(push.requests).toHaveLength(0);
        const faults = lines.filter((l) => l.includes('"event":"push.config-fault"'));
        expect(faults).toHaveLength(2);
        for (const sub of before) {
          const ref = await ref12(sub.endpointHash);
          expect(faults.filter((l) => l.includes(`"subscriptionRef":"${ref}"`))).toHaveLength(1);
        }
        const after = listSubscriptions(s);
        expect(after.map((r) => [r.endpointHash, r.failures, r.lastOkAt])).toEqual(before.map((r) => [r.endpointHash, r.failures, r.lastOkAt]));
      },
      { clock: clock(), env: testEnv({ VAPID_PRIVATE_KEY: "" } as never) },
    );
  });

  it("a bad host or audience sends nothing and writes no line, even with VAPID unset (S1-c)", async () => {
    await inUserDo(
      async (s, { settle }) => {
        await seedSubscriptions(s, 2);
        const push = fakePush();
        const rpc = approveServiceRpc(s, { fetch: push.fetch, auditPort: recordingPort() });
        const lines = await capturingLines(async () => {
          expect(await rpc.notifySuspension({ host: "not a host", audience: "owner" })).toEqual({ notified: 0 });
          expect(await rpc.notifySuspension({ host: ["a.b"] as never, audience: "owner" })).toEqual({ notified: 0 });
          expect(await rpc.notifySuspension({ host: HOST, audience: "x" as never })).toEqual({ notified: 0 });
          expect(await rpc.notifySuspension({ host: HOST, audience: "suspended-owner" as never })).toEqual({ notified: 0 });
        }, settle);
        expect(push.requests).toHaveLength(0);
        expect(lines).toEqual([]);
      },
      { clock: clock(), env: testEnv({ VAPID_PRIVATE_KEY: "" } as never) },
    );
  });

  it("a suspension push carries TTL 86400 and Urgency high, padded to an approval push's length (S1-c)", async () => {
    await inUserDo(
      async (s) => {
        await seedSubscriptions(s, 1);
        const push = fakePush();
        expect(await approveServiceRpc(s, { fetch: push.fetch, auditPort: recordingPort() }).notifySuspension({ host: HOST, audience: "admin" })).toEqual({ notified: 1 });
        const req = push.requests[0]!;
        expect(req.headers.get("TTL")).toBe("86400");
        expect(req.headers.get("Urgency")).toBe("high");
        const approval = fakePush();
        const n = await createNotifier(s.env, { host: HOST, payload: "approval", fetch: approval.fetch, now: () => s.now() });
        await n.notify({ endpoint: listSubscriptions(s)[0]!.endpoint, keys: { p256dh: listSubscriptions(s)[0]!.p256dh, auth: listSubscriptions(s)[0]!.auth } }, { approvalId: "AbCdEfGhIjKlMnOpQrStUv", ttlSeconds: 60 });
        expect(req.headers.get("Content-Length")).toBe(approval.requests[0]!.headers.get("Content-Length"));
      },
      { clock: clock() },
    );
  });

  it("a 410 deletes the subscription and records subscription.removed (S1-c)", async () => {
    await inUserDo(
      async (s, { settle }) => {
        await seedSubscriptions(s, 2);
        const [gone, kept] = listSubscriptions(s);
        const push = fakePush({ [gone!.endpoint]: 410 });
        expect(await approveServiceRpc(s, { fetch: push.fetch, auditPort: recordingPort() }).notifySuspension({ host: HOST, audience: "owner" })).toEqual({ notified: 1 });
        await settle();
        expect(listSubscriptions(s).map((r) => r.endpointHash)).toEqual([kept!.endpointHash]);
        expect(listHistory(s).some((h) => h.event === "subscription.removed")).toBe(true);
      },
      { clock: clock() },
    );
  });
});

/** The decision the approval routes make, as a battery source (C9). */
function passkeySource(): DecisionSource {
  const auths = new WeakMap<UserState, SoftAuthenticator>();
  return {
    channelFor: (state) => new SitePasskeyChannel({ state, host: HOST, fetch: fakePush().fetch, auditPort: recordingPort() }),
    async setup(state) {
      auths.set(state, await enrolSoftPasskey(state, HOST));
    },
    async decide(state, record: ApprovalRecord, outcome) {
      const authTime = Math.floor(state.now() / 1000);
      if (outcome === "denied" || record.tier === 1) return { decision: sessionDecision(outcome, ME, authTime) };
      const b = await beginApproval(state, { approvalId: record.approvalId, identityRef: IDENTITY_REF, rpID: HOST, requireDeviceBoundCredential: false });
      if (!b.ok) throw new Error(`begin refused: ${b.reason}`);
      const response = await auths.get(state)!.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true });
      const d = await passkeyDecision(state, record, { actor: ME, identityRef: IDENTITY_REF, nonce: b.nonce, response, rpID: HOST, origin: ORIGIN, requireDeviceBoundCredential: false });
      if (!d.ok) throw new Error(`assertion refused: ${d.reason}`);
      return { decision: d.decision, sideEffects: d.sideEffects };
    },
    resolveActor: (actor: Decision["actor"]) =>
      actor.issuer === ME.issuer && actor.subject === ME.subject ? TEST_WHO.userId : actor.subject === OTHER.subject ? "BBBBBBBBBBBBBBBBBBBBBB" : null,
  };
}

/** Each battery run builds a dozen fresh objects; under a loaded full-suite run that can pass the 5 s default (as test/decision/battery.test.ts). */
const BATTERY_TIMEOUT_MS = 30_000;

describe("approve-service decisions under the C9 battery", () => {
  it("the passkey decision passes the battery, including a decision for approval A never granting approval B", async () => {
    const report = await decisionChannelBattery({
      source: passkeySource(),
      withState: (fn) => inUserDo((s) => fn(s), { clock: clock() }),
      foreignActor: OTHER,
    });
    expect(report.results.filter((r) => !r.ok)).toEqual([]);
    expect(report.results.map((r) => r.name)).toContain("a decision made for approval A never grants approval B");
  }, BATTERY_TIMEOUT_MS);
});

// ---------------------------------------------------------------------------
// Timed standing approvals from the approval page (Card F1; S3, S5, S13, §4.2; D2 duties)

const ON = policyWith();
const ceilingsOf = (p: TenantPolicy) => ({ maxDays: p.standing.maxDays, minNotify: p.standing.minNotify, usesPerHour: p.standing.usesPerHour });
const stagedRows = (s: UserState) => s.storage.sql.exec<{ nonce: string; specDigest: string; spec: string }>("SELECT nonce, specDigest, spec FROM standing_begin").toArray();
const standingRows = (s: UserState) => {
  ensureUserSchema(s.storage.sql);
  return s.storage.sql.exec<Record<string, SqlStorageValue>>("SELECT * FROM standing").toArray();
};
const grantsOf = (s: UserState, id: string) => listOwn(s.storage, s.now()).filter((g) => g.approvalId === id);

function standingSvc(s: UserState) {
  return approveServiceRpc(s, deps());
}

async function beginStanding(s: UserState, approvalId: string, choices: Record<string, unknown>, policy: TenantPolicy = ON) {
  return standingSvc(s).beginApproval({ approvalId, identityRef: IDENTITY_REF, rpID: HOST, requireDeviceBoundCredential: false, standing: { choices, policy } });
}

async function beganStanding(s: UserState, approvalId: string, choices: Record<string, unknown>, policy: TenantPolicy = ON) {
  const b = await beginStanding(s, approvalId, choices, policy);
  if (!b.ok) throw new Error(`begin refused: ${JSON.stringify(b)}`);
  const row = stagedRows(s).find((r) => r.nonce === b.nonce);
  return { ...b, digest: row?.specDigest ?? "" };
}

async function approveStanding(s: UserState, approvalId: string, nonce: string, response: unknown, policy: TenantPolicy | "none" = ON) {
  return standingSvc(s).approveWithAssertion({ ...approveInput(approvalId, nonce, response), ...(policy !== "none" ? { policy } : {}) });
}

async function devicePendingIn(s: UserState, o: Partial<Parameters<typeof devicePending>[1]> = {}) {
  return devicePending(s, { tenant: TEST_WHO.tenant, host: HOST, deps: deps(), ...o });
}

describe("approve-service: timed standing approvals (Card F1)", () => {
  it("the spec is built from the record, not the form", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const env = [
          { name: "TOKEN", ref: "cf-prod", field: "credential", version: "v3" },
          { name: "ACCOUNT", ref: "cf-acct", field: "id" },
        ];
        const { approvalId, deviceId } = await devicePendingIn(s, { env, passEnv: ["HOME_DIR"], context: [GIT_CLEAN_CONTEXT] });
        // a field that would name the matcher is not a form field: refused, nothing staged
        for (const extra of [{ cwd: "/" }, { standingCwd: "/" }, { standingRequestLine: "rm -rf /" }, { matcher: {} }]) {
          expect(await beginStanding(s, approvalId, { standingLife: "60", ...extra })).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        }
        expect(stagedRows(s)).toHaveLength(0);

        const b = await beganStanding(s, approvalId, { standingLife: "60", standingMaxUses: "5", standingGitClean: "on" });
        const rec = getForOwner(s, approvalId)!;
        expect(b.digest).toMatch(/^[0-9a-f]{64}$/);
        expect(b.options.challenge).toBe((await approvalChallenge(rec, b.nonce, s.who, b.digest)).b64url);
        const r = await approveStanding(s, approvalId, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }));
        expect(r).toMatchObject({ ok: true, state: "approved" });

        const rows = listStanding(s, ceilingsOf(ON));
        expect(rows).toHaveLength(1);
        const row = rows[0]!;
        expect(row.spec).toStrictEqual({
          kind: "timed",
          life: { minutes: 60 },
          limits: { maxUses: 5, notify: "history", usesPerHour: 30 },
          matcher: {
            callerKind: "device",
            deviceId,
            cwd: { eq: "/home/u/project" },
            program: { eq: "/usr/bin/wrangler" },
            requestLine: { eq: (rec.display as { requestLine: string }).requestLine },
            env: [
              { name: "ACCOUNT", ref: "cf-acct", field: "id" },
              { name: "TOKEN", ref: "cf-prod", field: "credential", version: "v3" },
            ],
            passEnv: ["HOME_DIR"],
            conditions: [{ label: "git tree", re: "clean" }],
          },
        });
        expect(row.specDigest).toBe(b.digest);
        expect(row.fromApprovalId).toBe(approvalId);
        expect(row.createdAt).toBe(s.now());
        expect(row.notAfter).toBe(s.now() + 60 * 60_000);
        const raw = standingRows(s)[0]!;
        expect(raw.credentialRef).toBe(await ref12(listCredentials(s)[0]!.credentialId));
        expect(raw.policyVersion).toBe(ON.version);
      },
      { clock: clock() },
    );
  });

  it("the spec is built from the record, not the form: a provider request, with its release", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s, { release: { ref: "ppdevitem00000000000000001", version: "7" } });
        const b = await beganStanding(s, id, { standingLife: "15", standingNotify: "push" });
        expect(await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }))).toMatchObject({ ok: true });
        const rec = getForOwner(s, id)!;
        expect(listStanding(s, ceilingsOf(ON))[0]!.spec).toStrictEqual({
          kind: "timed",
          life: { minutes: 15 },
          limits: { notify: "push", usesPerHour: 30 },
          matcher: {
            callerKind: "provider",
            deployment: rec.deployment,
            principal: rec.principal,
            capability: { eq: rec.capability },
            category: "destructive",
            targetKind: rec.targetKind,
            targetValue: { eq: rec.targetValue },
            release: { ref: { eq: "ppdevitem00000000000000001" }, version: "7" },
          },
        });
      },
      { clock: clock() },
    );
  });

  it("a changed duration after /begin fails the assertion", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const longer = await beganStanding(s, id, { standingLife: "1440" });
        const b = await beganStanding(s, id, { standingLife: "60" });
        expect(longer.digest).not.toBe(b.digest);
        const rec = getForOwner(s, id)!;
        // the page signs a challenge over another life: the server recomputes over the staged one
        const forged = await approvalChallenge(rec, b.nonce, s.who, longer.digest);
        const bad = await approveStanding(s, id, b.nonce, await auth.assert({ challenge: forged.b64url, origin: ORIGIN, uv: true }));
        expect(bad).toMatchObject({ ok: false, reason: "refused" });
        expect(getForOwner(s, id)!.state).toBe("pending");
        expect(standingRows(s)).toHaveLength(0);
        expect(grantsOf(s, id)).toHaveLength(0);
        // the one that was staged still goes through, and creates exactly what was staged
        const ok = await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }));
        expect(ok).toMatchObject({ ok: true });
        expect(listStanding(s, ceilingsOf(ON)).map((r) => (r.spec as { life: unknown }).life)).toEqual([{ minutes: 60 }]);
      },
      { clock: clock() },
    );
  });

  it("a changed `usesPerHour`, `maxUses` or `notify` after /begin fails the assertion", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const base = { standingLife: "240", standingUsesPerHour: "10", standingMaxUses: "20", standingNotify: "digest" };
        for (const changed of [{ standingUsesPerHour: "11" }, { standingMaxUses: "21" }, { standingNotify: "push" }]) {
          const other = await beganStanding(s, id, { ...base, ...changed });
          const b = await beganStanding(s, id, base);
          expect(other.digest).not.toBe(b.digest);
          const forged = await approvalChallenge(getForOwner(s, id)!, b.nonce, s.who, other.digest);
          const r = await approveStanding(s, id, b.nonce, await auth.assert({ challenge: forged.b64url, origin: ORIGIN, uv: true }));
          expect(r, JSON.stringify(changed)).toMatchObject({ ok: false, reason: "refused" });
          expect(getForOwner(s, id)!.state).toBe("pending");
          expect(standingRows(s)).toHaveLength(0);
        }
        // and a challenge with no spec at all (an ordinary approval) is refused too: the user did not sign that
        const b = await beganStanding(s, id, base);
        const plain = await approvalChallenge(getForOwner(s, id)!, b.nonce, s.who, "");
        expect(await approveStanding(s, id, b.nonce, await auth.assert({ challenge: plain.b64url, origin: ORIGIN, uv: true }))).toMatchObject({ ok: false, reason: "refused" });
        expect(getForOwner(s, id)!.state).toBe("pending");
      },
      { clock: clock() },
    );
  });

  it("a rate above the ceiling is refused, not clamped", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const id = await pending(s);
        const plain = await begin(s, id);
        for (const rate of ["31", "3600", "0", "-1", "1.5", "1e1", " 5", "", "x"]) {
          const r = await beginStanding(s, id, { standingLife: "240", standingUsesPerHour: rate === "" ? 5 : rate });
          expect(r, rate).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        }
        // nothing staged, no nonce minted: the earlier ceremony is still the current one
        expect(stagedRows(s)).toHaveLength(0);
        expect(isCurrentPasskeyCeremony(s.storage.sql, plain.nonce, s.now())).toBe(true);
        // at the ceiling it is accepted, and stored as posted
        const at = await beganStanding(s, id, { standingLife: "240", standingUsesPerHour: "30" });
        expect(JSON.parse(stagedRows(s).find((r) => r.nonce === at.nonce)!.spec).limits.usesPerHour).toBe(30);
        // a notify below the tenant minimum is refused too, never raised
        expect(await beginStanding(s, id, { standingLife: "60", standingNotify: "history" }, policyWith({ minNotify: "digest" }))).toEqual({ ok: false, reason: "standing", detail: "invalid" });
      },
      { clock: clock() },
    );
  });

  it("approve creates the row and the approval in one transaction (a failing row write leaves the approval pending)", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await beganStanding(s, id, { standingLife: "60" });
        s.storage.sql.exec("CREATE TRIGGER standing_fail BEFORE INSERT ON standing BEGIN SELECT RAISE(ABORT, 'no'); END");
        const counter = listCredentials(s)[0]!.signCount;
        const r = await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }));
        expect(r).toEqual({ ok: false, reason: "refused", detail: "side_effects" });
        expect(getForOwner(s, id)!.state).toBe("pending");
        expect(grantsOf(s, id)).toHaveLength(0);
        expect(standingRows(s)).toHaveLength(0);
        // everything rolled back: the staged spec, the nonce and the counter are as before
        expect(stagedRows(s).map((x) => x.nonce)).toEqual([b.nonce]);
        expect(listCredentials(s)[0]!.signCount).toBe(counter);
        expect(listHistory(s, 100).filter((h) => h.event === "standing.created" || h.event === "approval.approved")).toHaveLength(0);

        s.storage.sql.exec("DROP TRIGGER standing_fail");
        const b2 = await beganStanding(s, id, { standingLife: "60" });
        const ok = await approveStanding(s, id, b2.nonce, await auth.assert({ challenge: b2.options.challenge, origin: ORIGIN, uv: true }));
        expect(ok).toMatchObject({ ok: true, state: "approved" });
        expect(standingRows(s)).toHaveLength(1);
        expect(grantsOf(s, id)).toHaveLength(1);
        const events = listHistory(s, 100).map((h) => h.event);
        expect(events).toContain("standing.created");
        expect(events).toContain("approval.approved");
        expect(stagedRows(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("the take succeeds after the nonce row is consumed in the same transaction (the order used)", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await beganStanding(s, id, { standingLife: "15" });
        const nonceRow = () => s.storage.sql.exec<{ usedAt: number | null }>("SELECT * FROM nonce WHERE nonce = ?", b.nonce).toArray()[0];
        expect(nonceRow()).toBeDefined();
        const r = await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }));
        expect(r).toMatchObject({ ok: true });
        // the nonce is no longer usable, the staged spec was taken, and the row exists
        expect(nonceRow()).toBeUndefined();
        expect(isCurrentPasskeyCeremony(s.storage.sql, b.nonce, s.now())).toBe(false);
        expect(stagedRows(s)).toHaveLength(0);
        expect(standingRows(s)).toHaveLength(1);
      },
      { clock: clock() },
    );
  });

  it("a staged spec that is gone when the decision runs aborts it: never an ordinary approval when a standing one was signed", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await beganStanding(s, id, { standingLife: "60" });
        const response = await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true });
        // the digest is read before the assertion check; the row disappears while the check awaits
        const p = approveStanding(s, id, b.nonce, response);
        s.storage.sql.exec("DELETE FROM standing_begin");
        expect(await p).toEqual({ ok: false, reason: "refused", detail: "side_effects" });
        expect(getForOwner(s, id)!.state).toBe("pending");
        expect(grantsOf(s, id)).toHaveLength(0);
        expect(standingRows(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("a begin whose stage is refused rolls the mint back", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const id = await pending(s);
        const plain = await begin(s, id);
        ensureUserSchema(s.storage.sql);
        s.storage.sql.exec("CREATE TRIGGER stage_fail BEFORE INSERT ON standing_begin BEGIN SELECT RAISE(ABORT, 'no'); END");
        const nonces = () => s.storage.sql.exec<{ nonce: string }>("SELECT nonce FROM nonce ORDER BY nonce").toArray().map((r) => r.nonce);
        const before = nonces();
        expect(before).toContain(plain.nonce);
        expect(await beginStanding(s, id, { standingLife: "60" })).toEqual({ ok: false, reason: "standing", detail: "unavailable" });
        // the same nonce values: the minted one is gone and the earlier one (which mint replaces) is back
        expect(nonces()).toEqual(before);
        expect(s.storage.sql.exec("SELECT 1 FROM standing_begin").toArray()).toHaveLength(0);
        expect(isCurrentPasskeyCeremony(s.storage.sql, plain.nonce, s.now())).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("re-checks the offer and the current policy at approve time", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const at = async (policy: TenantPolicy | "none") => {
          const b = await beganStanding(s, id, { standingLife: "240", standingUsesPerHour: "30" });
          return approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }), policy);
        };
        for (const policy of [
          policyWith({ enabled: false }),
          policyWith({ usesPerHour: 29 }),
          policyWith({ minNotify: "push" }),
          policyWith({ neverEntries: [] }, { rules: [{ match: { capability: "gmail.messages.delete" }, alwaysAsk: true }] }),
          "none" as const,
        ]) {
          expect(await at(policy), JSON.stringify(policy)).toEqual({ ok: false, reason: "refused", detail: "side_effects" });
          expect(getForOwner(s, id)!.state).toBe("pending");
          expect(standingRows(s)).toHaveLength(0);
          expect(grantsOf(s, id)).toHaveLength(0);
        }
        expect(await at(ON)).toMatchObject({ ok: true });
        expect(standingRows(s)).toHaveLength(1);
      },
      { clock: clock() },
    );
  });

  it("declining or approving with (no) stages nothing and creates nothing", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await beganStanding(s, id, { standingLife: "no" });
        expect(stagedRows(s)).toHaveLength(0);
        expect(b.options.challenge).toBe((await approvalChallenge(getForOwner(s, id)!, b.nonce, s.who, "")).b64url);
        // "(no)" is the whole choice: the narrowing controls cannot ride along
        expect(await beginStanding(s, id, { standingLife: "no", standingMaxUses: "3" })).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        const b2 = await beganStanding(s, id, { standingLife: "no" });
        expect(await approveStanding(s, id, b2.nonce, await auth.assert({ challenge: b2.options.challenge, origin: ORIGIN, uv: true }))).toMatchObject({ ok: true });
        expect(standingRows(s)).toHaveLength(0);

        const other = await pending(s);
        await beganStanding(s, other, { standingLife: "60" });
        const d = await standingSvc(s).declineApproval({ approvalId: other, actor: ME, actorUserId: TEST_WHO.userId, authTime: Math.floor(s.now() / 1000) });
        expect(d).toMatchObject({ ok: true, state: "denied" });
        expect(standingRows(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("a T1 session approval never creates a row", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const id = await pending(s, { tier: 1 });
        expect(await beginStanding(s, id, { standingLife: "60" })).toEqual({ ok: false, reason: "not_passkey" });
        const r = await standingSvc(s).approveWithSession({ approvalId: id, actor: ME, actorUserId: TEST_WHO.userId, authTime: Math.floor(s.now() / 1000) });
        expect(r).toMatchObject({ ok: true, state: "approved" });
        expect(standingRows(s)).toHaveLength(0);
        expect(stagedRows(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("choices for a request that is not offered are refused, not ignored", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const id = await pending(s, { release: { ref: "ppdevitem00000000000000001" } });
        const refused = { ok: false, reason: "standing", detail: "not_offered" };
        expect(await beginStanding(s, id, { standingLife: "60" }, policyWith({ enabled: false }))).toEqual(refused);
        expect(await beginStanding(s, id, { standingLife: "no" }, policyWith({ enabled: false }))).toEqual(refused);
        expect(await beginStanding(s, id, { standingLife: "60" }, policyWith({ neverEntries: ["ppdevitem00000000000000001"] }))).toEqual(refused);
        expect(await beginStanding(s, id, { standingLife: "60" }, policyWith({}, { rules: [{ match: { deployment: "gmail-test" }, alwaysAsk: true }] }))).toEqual(refused);
        expect(await beginStanding(s, id, { standingLife: "60" }, policyWith({ maxDays: 0 }))).toEqual(refused);
        // SA-R32: a credential_change request is never decided by a standing approval
        const ccInput = await makeInput({ targetValue: `cc-${Math.random()}`, limits: { openPerUser: 20 } });
        ccInput.request.category = "credential_change";
        const cc = await createApproval(s, ccInput, deps());
        if (cc.status !== "pending") throw new Error(cc.status);
        expect(await beginStanding(s, cc.approvalId, { standingLife: "60" })).toEqual(refused);
        const low = await devicePendingIn(s, { assurance: "tpm" });
        expect(await beginStanding(s, low.approvalId, { standingLife: "60" }, policyWith({ minAssurance: "enclave-app-bound" }))).toEqual(refused);
        expect(stagedRows(s)).toHaveLength(0);
        // the git-clean condition only where git was collected (and never for a provider request)
        expect(await beginStanding(s, id, { standingLife: "60", standingGitClean: "on" })).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        const noGit = await devicePendingIn(s);
        expect(await beginStanding(s, noGit.approvalId, { standingLife: "60", standingGitClean: "on" })).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        // usesPerHour is a control only above an hour
        expect(await beginStanding(s, id, { standingLife: "60", standingUsesPerHour: "5" })).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        // a life that is not a preset, a non-string value, a missing life
        for (const c of [{ standingLife: "30" }, { standingLife: 60 }, { standingMaxUses: "3" }, { standingLife: "60", standingWindowDays: "Mon" }]) {
          expect(await beginStanding(s, id, c), JSON.stringify(c)).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        }
        expect(stagedRows(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("local times are converted on the server; the preset counts from notBefore; a gap or repeated time is refused", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        // T0 is 2099-01-01 12:00 UTC = 07:00 in New York (EST, UTC-5)
        const b = await beganStanding(s, id, {
          standingLife: "60",
          standingNotBefore: "2099-01-01T09:30",
          standingTz: "America/New_York",
          standingWindowStart: "22:00",
          standingWindowEnd: "02:00",
          standingWindowDays: ["Fri", "Mon"],
          standingMinInterval: "90",
        });
        expect(await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }))).toMatchObject({ ok: true });
        const notBefore = Date.UTC(2099, 0, 1, 14, 30);
        const row = listStanding(s, ceilingsOf(ON))[0]!;
        expect((row.spec as { limits: unknown }).limits).toStrictEqual({
          usesPerHour: 30,
          notify: "history",
          notBefore,
          window: { start: "22:00", end: "02:00", days: ["Mon", "Fri"], tz: "America/New_York" },
          minIntervalSeconds: 90,
        });
        expect(row.notAfter).toBe(notBefore + 60 * 60_000);

        const other = await pending(s);
        const at = (local: string, tz = "America/New_York") => beginStanding(s, other, { standingLife: "60", standingNotBefore: local, standingTz: tz });
        expect(await at("2099-03-08T02:30")).toEqual({ ok: false, reason: "standing", detail: "gap" });
        expect(await at("2099-11-01T01:30")).toEqual({ ok: false, reason: "standing", detail: "repeated" });
        expect(await at("2099-01-01T09:30", "+05:00")).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        expect(await at("tomorrow")).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        expect(await beginStanding(s, other, { standingLife: "60", standingNotBefore: "2099-01-01T09:30" })).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        // a start so late that the life runs past maxDays: refused, not shortened
        expect(await beginStanding(s, other, { standingLife: "1440", standingNotBefore: "2099-01-01T08:00", standingTz: "America/New_York" }, policyWith({ maxDays: 1 }))).toEqual({
          ok: false,
          reason: "standing",
          detail: "invalid",
        });
        expect(stagedRows(s).filter((r) => r.nonce !== b.nonce)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// F1 fix round 1 (review rev-f1: findings 1-6, forward note "approved page")

/** Copies the one existing standing row `n` times by SQL (fresh ids), as the reviewer's probe Q1. */
function copyRow(s: UserState, n: number, tag: string): void {
  for (let i = 0; i < n; i++) {
    s.storage.sql.exec(
      "INSERT INTO standing SELECT ? || substr(standingId, 4), kind, callerKind, deviceId, deployment, label, spec, specDigest, createdAt, notAfter, fromApprovalId, credentialRef, policyVersion, uses, lastUsedAt, revokedAt, revokedBy, expiredAt, matcherKind, allowUnusedSecrets FROM standing LIMIT 1",
      tag + String(i).padStart(2, "0"),
    );
  }
}

async function oneRow(s: UserState, auth: SoftAuthenticator): Promise<void> {
  const id = await pending(s);
  const b = await beganStanding(s, id, { standingLife: "60" });
  expect(await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }))).toMatchObject({ ok: true });
}

describe("approve-service: timed standing approvals for a site release set (#72 SR7)", () => {
  const SITE = "example.com";
  const ENTRIES: SiteReleaseEntry[] = [
    { host: "example.com", ref: "ppdevitem00000000000000001" },
    { host: "login.example.com", ref: "ppdevitem00000000000000002", version: "3" },
  ];
  const setOffer = { callerKind: "provider" as const, assurance: null, entryRefs: ENTRIES.map((e) => e.ref), releaseRef: null, releaseSet: true, gitCollected: false, fieldsFit: true };
  const plainOffer = { ...setOffer, entryRefs: [], releaseSet: false };
  const rec = (targetKind: unknown): OfferRecord => ({
    state: "pending",
    tier: 2,
    minTier: 2,
    deployment: "codemode",
    capability: "browser.login",
    category: null,
    targetKind,
  }) as OfferRecord;

  /** A pending set approval (as create-service.test's setInput); the approval id. */
  async function setPending(s: UserState, entries: SiteReleaseEntry[] = ENTRIES, o: Parameters<typeof makeInput>[0] = {}, standing?: unknown): Promise<{ status: string; approvalId: string }> {
    const base = await makeInput({ targetValue: `t-${Math.random()}`, ...o });
    const input = { ...base, request: { ...base.request, target: { kind: SITE_TARGET_KIND, value: SITE }, display: { headline: `Sign in to ${SITE}`, facts: {}, items: entries.map((e) => e.host) }, releases: entries } };
    return (await createApproval(s, { ...input, ...(standing !== undefined ? { standing } : {}) } as never, deps())) as { status: string; approvalId: string };
  }

  it("timedOfferOf offers a set approval: releaseSet true, anyBody false", () => {
    const offered = timedOfferOf(ON, rec(SITE_TARGET_KIND), setOffer);
    expect(offered).toMatchObject({ callerKind: "provider", releaseSet: true, anyBody: false, gitCollected: false });
    // the control: a plain provider approval without a release still matches any body, and is not a set
    expect(timedOfferOf(ON, rec("host"), plainOffer)).toMatchObject({ releaseSet: false, anyBody: true });
    expect(timedOfferOf(ON, rec("host"), { ...plainOffer, releaseRef: "ppdevitem00000000000000001" })).toMatchObject({ releaseSet: false, anyBody: false });
  });

  it("not offered: a site record whose offer has releaseSet false; a non-string target kind; a set with one ref in neverEntries; fieldsFit false", () => {
    // a site record without a stored set (the legacy plain site row), with or without a release ref
    expect(timedOfferOf(ON, rec(SITE_TARGET_KIND), plainOffer)).toBeNull();
    expect(timedOfferOf(ON, rec(SITE_TARGET_KIND), { ...plainOffer, releaseRef: "ppdevitem00000000000000001" })).toBeNull();
    for (const releaseSet of [undefined, "true", 1]) expect(timedOfferOf(ON, rec(SITE_TARGET_KIND), { ...setOffer, releaseSet } as never), String(releaseSet)).toBeNull();
    // a non-string target kind, or none
    const { targetKind: _k, ...noKind } = rec("host");
    expect(timedOfferOf(ON, noKind as OfferRecord, setOffer)).toBeNull();
    for (const targetKind of [undefined, null, 0, {}]) expect(timedOfferOf(ON, rec(targetKind), setOffer), String(targetKind)).toBeNull();
    // one ref of the set listed in neverEntries (SR4): never offered
    expect(timedOfferOf(policyWith({ neverEntries: [ENTRIES[1]!.ref] }), rec(SITE_TARGET_KIND), setOffer)).toBeNull();
    expect(timedOfferOf(policyWith({ neverEntries: ["ppdevitem00000000000000077"] }), rec(SITE_TARGET_KIND), setOffer)).not.toBeNull();
    // a field over its cap
    expect(timedOfferOf(ON, rec(SITE_TARGET_KIND), { ...setOffer, fieldsFit: false })).toBeNull();
    // a set offer on a record of another target kind disagrees with itself: not offered (fail closed)
    expect(timedOfferOf(ON, rec("host"), setOffer)).toBeNull();
    // a set offer that claims a device caller
    expect(timedOfferOf(ON, rec(SITE_TARGET_KIND), { ...setOffer, callerKind: "device" })).toBeNull();
  });

  it("approving with a timed choice creates a spec whose matcher has targetKind site, targetValue eq the site and releases from siteEntries, all eq, versions pinned as stored, no release", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const { approvalId: id } = await setPending(s);
        const b = await beganStanding(s, id, { standingLife: "15" });
        expect(await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }))).toMatchObject({ ok: true, state: "approved" });
        const a = getForOwner(s, id)!;
        const rows = listStanding(s, ceilingsOf(ON));
        expect(rows).toHaveLength(1);
        expect(rows[0]!.spec).toStrictEqual({
          kind: "timed",
          life: { minutes: 15 },
          limits: { notify: "history", usesPerHour: 30 },
          matcher: {
            callerKind: "provider",
            deployment: a.deployment,
            principal: a.principal,
            capability: { eq: a.capability },
            category: "destructive",
            targetKind: SITE_TARGET_KIND,
            targetValue: { eq: SITE },
            releases: [
              { host: "example.com", ref: { eq: "ppdevitem00000000000000001" } },
              { host: "login.example.com", ref: { eq: "ppdevitem00000000000000002" }, version: "3" },
            ],
          },
        });
      },
      { clock: clock() },
    );
  });

  it("the created row then decides the same set and not a changed one", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const { approvalId: id } = await setPending(s);
        const b = await beganStanding(s, id, { standingLife: "60" });
        expect(await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }))).toMatchObject({ ok: true });
        const standingId = listStanding(s, ceilingsOf(ON))[0]!.standingId;
        const standing = { policy: ON.standing, alwaysAsk: false };
        // the same set again: decided by the row, one use
        const same = await setPending(s, ENTRIES, { sessionRef: "1111111111111111" }, standing);
        expect(getForOwner(s, same.approvalId)).toMatchObject({ state: "approved", decidedBy: { subject: standingId } });
        // a changed set (another version, another ref, a host more): asks the person
        const changed: SiteReleaseEntry[][] = [
          [ENTRIES[0]!, { ...ENTRIES[1]!, version: "4" }],
          [ENTRIES[0]!, { ...ENTRIES[1]!, ref: "ppdevitem00000000000000009" }],
          [...ENTRIES, { host: "www.example.com", ref: "ppdevitem00000000000000003" }],
        ];
        for (const [i, entries] of changed.entries()) {
          const r = await setPending(s, entries, { sessionRef: `${i + 2}`.repeat(16) }, standing);
          expect(getForOwner(s, r.approvalId), JSON.stringify(entries)).toMatchObject({ state: "pending", decidedBy: null });
        }
        expect(listStanding(s, ceilingsOf(ON))[0]!.uses).toBe(1);
      },
      { clock: clock() },
    );
  });
});

describe("approve-service: timed standing approvals, fix round 1", () => {
  it("at the live-row cap, approve is refused and the approval stays pending", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        await oneRow(s, auth);
        copyRow(s, 48, "A"); // 49 live rows: begin still accepts
        const id = await pending(s);
        const b = await beganStanding(s, id, { standingLife: "60" });
        copyRow(s, 1, "B"); // the 50th arrives while the passkey prompt is open
        expect(standingRows(s)).toHaveLength(50);
        const r = await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }));
        expect(r).toEqual({ ok: false, reason: "refused", detail: "side_effects" });
        expect(getForOwner(s, id)!.state).toBe("pending");
        expect(grantsOf(s, id)).toHaveLength(0);
        expect(standingRows(s)).toHaveLength(50);
      },
      { clock: clock() },
    );
  });

  it("at the live-row cap, /begin refuses: no nonce minted, nothing staged", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        await oneRow(s, auth);
        copyRow(s, 49, "A");
        const id = await pending(s);
        const plain = await begin(s, id);
        const nonces = () => s.storage.sql.exec<{ nonce: string }>("SELECT nonce FROM nonce ORDER BY nonce").toArray().map((r) => r.nonce);
        const before = nonces();
        expect(await beginStanding(s, id, { standingLife: "60" })).toEqual({ ok: false, reason: "standing", detail: "unavailable" });
        expect(nonces()).toEqual(before);
        expect(stagedRows(s)).toHaveLength(0);
        expect(isCurrentPasskeyCeremony(s.storage.sql, plain.nonce, s.now())).toBe(true);
        // "(no)" still begins an ordinary approval
        expect(await beginStanding(s, id, { standingLife: "no" })).toMatchObject({ ok: true });
      },
      { clock: clock() },
    );
  });

  it("a posted standingTz is validated even when nothing else uses it", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const id = await pending(s);
        for (const tz of ["Not/AZone", "utc", "+05:00", ""]) {
          const r = await beginStanding(s, id, { standingLife: "60", standingTz: tz });
          if (tz === "") expect(r, tz).toMatchObject({ ok: true });
          else expect(r, tz).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        }
        expect(await beginStanding(s, id, { standingLife: "60", standingTz: "Australia/Sydney" })).toMatchObject({ ok: true });
      },
      { clock: clock() },
    );
  });

  it("the git-clean condition is re-checked at approve: git no longer collected in the stored binding aborts", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const d = await devicePendingIn(s, { context: [GIT_CLEAN_CONTEXT] });
        const b = await beganStanding(s, d.approvalId, { standingLife: "60", standingGitClean: "on" });
        const resp = await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true });
        const row = s.storage.sql.exec<{ binding: string }>("SELECT binding FROM device_binding WHERE approvalId = ?", d.approvalId).one();
        const bind = JSON.parse(row.binding) as { context: unknown[] };
        bind.context = [];
        s.storage.sql.exec("UPDATE device_binding SET binding = ? WHERE approvalId = ?", JSON.stringify(bind), d.approvalId);
        expect(await approveStanding(s, d.approvalId, b.nonce, resp)).toEqual({ ok: false, reason: "refused", detail: "side_effects" });
        expect(getForOwner(s, d.approvalId)!.state).toBe("pending");
        expect(standingRows(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("a timed standing approval created from an unmasked request has masking off in its matcher, and one from a masked request has no masking key (#77 NM9)", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const made = async (o: { masking?: "off" }) => {
          const d = await devicePendingIn(s, o);
          const b = await beganStanding(s, d.approvalId, { standingLife: "60" });
          // the rebuilt-and-compared spec at approve still matches what begin staged
          expect(await approveStanding(s, d.approvalId, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }))).toMatchObject({ ok: true, state: "approved" });
          const row = listStanding(s, ceilingsOf(ON)).find((r) => r.fromApprovalId === d.approvalId)!;
          expect(row.specDigest).toBe(b.digest);
          return row.spec as { matcher: Record<string, unknown> };
        };
        const off = await made({ masking: "off" });
        expect(off.matcher.masking).toBe("off");
        const on = await made({});
        expect(Object.hasOwn(on.matcher, "masking")).toBe(false);
        // the two differ only in masking
        const { masking: _m, ...rest } = off.matcher;
        expect(Object.keys(rest).sort()).toEqual(Object.keys(on.matcher).sort());
      },
      { clock: clock() },
    );
  });

  for (const bad of ["on", null, true, false, "", "OFF", 0]) {
    it(`a stored binding with masking ${JSON.stringify(bad)} makes timedMatcherOf throw invalid_request: begin refuses, nothing staged (#77 NM9)`, async () => {
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const d = await devicePendingIn(s);
          const row = s.storage.sql.exec<{ binding: string }>("SELECT binding FROM device_binding WHERE approvalId = ?", d.approvalId).one();
          s.storage.sql.exec("UPDATE device_binding SET binding = ? WHERE approvalId = ?", JSON.stringify({ ...(JSON.parse(row.binding) as object), masking: bad }), d.approvalId);
          expect(await beginStanding(s, d.approvalId, { standingLife: "60" })).toEqual({ ok: false, reason: "standing", detail: "invalid" });
          expect(stagedRows(s)).toHaveLength(0);
        },
        { clock: clock() },
      );
    });
  }

  it("a stored binding and a masking column that disagree make timedMatcherOf throw: begin refuses, nothing staged (#77 NM9, review S4)", async () => {
    for (const [binding, column] of [[undefined, "off"], ["off", null]] as const) {
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const d = await devicePendingIn(s, binding === undefined ? {} : { masking: binding });
          s.storage.sql.exec("UPDATE approval SET masking = ? WHERE approvalId = ?", column, d.approvalId);
          expect(await beginStanding(s, d.approvalId, { standingLife: "60" }), `${binding} vs ${column}`).toEqual({ ok: false, reason: "standing", detail: "invalid" });
          expect(stagedRows(s)).toHaveLength(0);
        },
        { clock: clock() },
      );
    }
  });

  it("an unmasked request's stored binding turned masked (or masking changed) between begin and approve aborts the decision (#77 NM9)", async () => {
    for (const change of [(b: Record<string, unknown>) => void delete b.masking, (b: Record<string, unknown>) => void (b.masking = "on")]) {
      await inUserDo(
        async (s) => {
          const auth = await enrolled(s);
          const d = await devicePendingIn(s, { masking: "off" });
          const b = await beganStanding(s, d.approvalId, { standingLife: "60" });
          const resp = await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true });
          const row = s.storage.sql.exec<{ binding: string }>("SELECT binding FROM device_binding WHERE approvalId = ?", d.approvalId).one();
          const bind = JSON.parse(row.binding) as Record<string, unknown>;
          change(bind);
          s.storage.sql.exec("UPDATE device_binding SET binding = ? WHERE approvalId = ?", JSON.stringify(bind), d.approvalId);
          expect(await approveStanding(s, d.approvalId, b.nonce, resp)).toEqual({ ok: false, reason: "refused", detail: "side_effects" });
          expect(getForOwner(s, d.approvalId)!.state).toBe("pending");
          expect(standingRows(s)).toHaveLength(0);
        },
        { clock: clock() },
      );
    }
  });

  it("a stored binding changed between begin and approve aborts the decision", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const d = await devicePendingIn(s, { context: [GIT_CLEAN_CONTEXT] });
        const b = await beganStanding(s, d.approvalId, { standingLife: "60" });
        const resp = await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true });
        const row = s.storage.sql.exec<{ binding: string }>("SELECT binding FROM device_binding WHERE approvalId = ?", d.approvalId).one();
        const bind = JSON.parse(row.binding) as { cwd: string };
        bind.cwd = "/";
        s.storage.sql.exec("UPDATE device_binding SET binding = ? WHERE approvalId = ?", JSON.stringify(bind), d.approvalId);
        expect(await approveStanding(s, d.approvalId, b.nonce, resp)).toEqual({ ok: false, reason: "refused", detail: "side_effects" });
        expect(getForOwner(s, d.approvalId)!.state).toBe("pending");
        expect(standingRows(s)).toHaveLength(0);
        expect(grantsOf(s, d.approvalId)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("a device revoked between begin and approve: refused, pending, no grant, no row", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const d = await devicePendingIn(s, { context: [GIT_CLEAN_CONTEXT] });
        const b = await beganStanding(s, d.approvalId, { standingLife: "60", standingGitClean: "on" });
        const resp = await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true });
        expect(revokeDevice(s, d.deviceId)).toBe(true);
        const r = await approveStanding(s, d.approvalId, b.nonce, resp);
        expect(r.ok).toBe(false);
        expect(["pending", "cancelled", "failed"]).toContain(getForOwner(s, d.approvalId)!.state);
        expect(getForOwner(s, d.approvalId)!.state).not.toBe("approved");
        expect(standingRows(s)).toHaveLength(0);
        expect(grantsOf(s, d.approvalId)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("a second begin during the approve's await (with a staged spec): the first is a replay, no row", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await beganStanding(s, id, { standingLife: "60" });
        const resp = await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true });
        const p = approveStanding(s, id, b.nonce, resp);
        const b2 = await beganStanding(s, id, { standingLife: "1440" });
        expect(await p).toEqual({ ok: false, reason: "refused", detail: "replay" });
        expect(getForOwner(s, id)!.state).toBe("pending");
        expect(standingRows(s)).toHaveLength(0);
        // the later ceremony still works, and creates exactly its own spec
        expect(await approveStanding(s, id, b2.nonce, await auth.assert({ challenge: b2.options.challenge, origin: ORIGIN, uv: true }))).toMatchObject({ ok: true });
        expect(listStanding(s, ceilingsOf(ON)).map((r) => (r.spec as { life: unknown }).life)).toEqual([{ minutes: 1440 }]);
      },
      { clock: clock() },
    );
  });

  it("after the commit the alarm covers the row's expiry and the standing.created AUDIT line is logged", async () => {
    await inUserDo(
      async (s, { settle }) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await beganStanding(s, id, { standingLife: "15" });
        const resp = await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true });
        await s.storage.deleteAlarm();
        const lines: string[] = [];
        let alarm: number | null = null;
        const spy = vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
        try {
          // a port that never flushes, so no outbox retry sets an alarm; applyDecision's rescheduleAlarm also covers
          // standing deadlines, so this pins the outcome (an alarm at or before notAfter after the commit), not which call set it
          const r = await approveServiceRpc(s, { fetch: fakePush().fetch, auditPort: recordingPort() }).approveWithAssertion({ ...approveInput(id, b.nonce, resp), policy: ON });
          expect(r).toMatchObject({ ok: true });
          // read before anything handed to waitUntil is awaited: an alarm at or before notAfter is set after the commit
          alarm = await s.storage.getAlarm();
          await settle(); // the AUDIT lines are written through waitUntil
        } finally {
          spy.mockRestore();
        }
        const notAfter = listStanding(s, ceilingsOf(ON))[0]!.notAfter!;
        expect(alarm).not.toBeNull();
        expect(alarm!).toBeLessThanOrEqual(notAfter);
        expect(lines.some((l) => l.startsWith("AUDIT") && l.includes('"event":"standing.created"'))).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("the result says whether a standing approval was created", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await beganStanding(s, id, { standingLife: "60" });
        expect(await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }))).toMatchObject({ ok: true, standingCreated: true });
        const other = await pending(s);
        const p = await beganStanding(s, other, { standingLife: "no" });
        const r = await approveStanding(s, other, p.nonce, await auth.assert({ challenge: p.options.challenge, origin: ORIGIN, uv: true }));
        expect(r).toMatchObject({ ok: true });
        expect("standingCreated" in r).toBe(false);
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// S16 (owner decision, 2026-12-09): no timed standing approval without a live push subscription when the
// notify level in force (the louder of the posted `notify` and the tenant `minNotify`, S7) needs a push.

describe("approve-service: timed standing approvals need a stored subscription (S16)", () => {
  const nonces = (s: UserState) => s.storage.sql.exec<{ nonce: string }>("SELECT nonce FROM nonce ORDER BY nonce").toArray().map((r) => r.nonce);
  const nonceRows = (s: UserState, nonce: string) => s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM nonce WHERE nonce = ?", nonce).one().n;

  it("SF2: the same assertion posted again after a subscription is re-added succeeds once and creates exactly one row", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await beganStanding(s, id, { standingLife: "60", standingNotify: "push" });
        const assertion = await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true });
        deleteAllSubscriptions(s);
        expect(await approveStanding(s, id, b.nonce, assertion)).toEqual({ ok: false, reason: "refused", detail: "side_effects" });
        await seedSubscriptions(s, 1);
        expect(await approveStanding(s, id, b.nonce, assertion)).toMatchObject({ ok: true, state: "approved", standingCreated: true });
        expect(standingRows(s)).toHaveLength(1);
        expect(getForOwner(s, id)!.state).toBe("approved");
        // once only: the nonce is now spent
        expect(await approveStanding(s, id, b.nonce, assertion)).toMatchObject({ ok: false });
        expect(standingRows(s)).toHaveLength(1);
      },
      { clock: clock() },
    );
  });

  it("begin with a push or digest level and no subscription is refused no_subscription: no nonce minted, nothing staged", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const id = await pending(s);
        const plain = await begin(s, id);
        deleteAllSubscriptions(s);
        const before = nonces(s);
        for (const notify of ["push", "digest"]) {
          expect(await beginStanding(s, id, { standingLife: "60", standingNotify: notify }), notify).toEqual({ ok: false, reason: "standing", detail: "no_subscription" });
        }
        // no notify posted: the tenant minimum is the level in force
        expect(await beginStanding(s, id, { standingLife: "60" }, policyWith({ minNotify: "digest" }))).toEqual({ ok: false, reason: "standing", detail: "no_subscription" });
        expect(nonces(s)).toEqual(before);
        expect(stagedRows(s)).toHaveLength(0);
        expect(isCurrentPasskeyCeremony(s.storage.sql, plain.nonce, s.now())).toBe(true);
        // "(no)" and a begin with no standing choice are unaffected
        expect(await beginStanding(s, id, { standingLife: "no" })).toMatchObject({ ok: true });
        expect(await svc(s).beginApproval({ approvalId: id, identityRef: IDENTITY_REF, rpID: HOST, requireDeviceBoundCredential: false })).toMatchObject({ ok: true });
      },
      { clock: clock() },
    );
  });

  it("a history level in force needs no subscription: begin and approve create the row", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        deleteAllSubscriptions(s);
        const b = await beganStanding(s, id, { standingLife: "60", standingNotify: "history" });
        const r = await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }));
        expect(r).toMatchObject({ ok: true, state: "approved", standingCreated: true });
        expect(standingRows(s)).toHaveLength(1);
      },
      { clock: clock() },
    );
  });

  it("the louder of the row's level and the tenant minimum applies: history under minNotify push is refused", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const id = await pending(s);
        deleteAllSubscriptions(s);
        const r = await beginStanding(s, id, { standingLife: "60", standingNotify: "history" }, policyWith({ minNotify: "push" }));
        expect(r).toMatchObject({ ok: false, reason: "standing" });
        expect(stagedRows(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("the subscription removed between begin and approve: the decision aborts, the approval stays pending, nothing is created", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        const b = await beganStanding(s, id, { standingLife: "60", standingNotify: "push" });
        const signCount = () => listCredentials(s)[0]!.signCount;
        const before = signCount();
        deleteAllSubscriptions(s);
        const r = await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }));
        expect(r).toEqual({ ok: false, reason: "refused", detail: "side_effects" });
        expect(getForOwner(s, id)!.state).toBe("pending");
        expect(grantsOf(s, id)).toHaveLength(0);
        expect(standingRows(s)).toHaveLength(0);
        // SF2: the transaction rolled back whole: the nonce is still unconsumed and current, the staged spec is still there, the counter unchanged
        expect(nonceRows(s, b.nonce)).toBe(1);
        expect(isCurrentPasskeyCeremony(s.storage.sql, b.nonce, s.now())).toBe(true);
        expect(stagedRows(s).filter((x) => x.nonce === b.nonce)).toHaveLength(1);
        expect(signCount()).toBe(before);
      },
      { clock: clock() },
    );
  });

  // N2: this one does not exercise the S16 check: createStandingInTx's own re-validation (a notify below the
  // current minimum) refuses it first. It pins that the combination still aborts.
  it("the tenant minimum raised to digest between begin and approve (refused by the create re-validation, not the S16 check): aborts, pending stays pending", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const id = await pending(s);
        deleteAllSubscriptions(s);
        const b = await beganStanding(s, id, { standingLife: "60", standingNotify: "history" });
        const r = await approveStanding(s, id, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }), policyWith({ minNotify: "digest" }));
        expect(r).toMatchObject({ ok: false, reason: "refused" });
        expect(getForOwner(s, id)!.state).toBe("pending");
        expect(standingRows(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// Signing requests (plan P10; SB17, SB17a, SB18, SB19, SB20)

describe("approve-service: timed standing approvals for signing (plan P10)", async () => {
  const { signPending, signPolicy, TAG } = await import("../support/sign-pending");
  const { signCeilingsOf } = await import("../../src/user/sign-service");
  const { standingOffer } = await import("../../src/user/standing");

  const SIGN_ON = signPolicy({ usesPerHour: 100 }, { usesPerHour: 30 });
  const SIGN_CEIL = signCeilingsOf(SIGN_ON)!;
  const REPO = { root: "/home/u/repo", origin: "git@example.invalid:o/r.git" };
  const signOffer = { callerKind: "sign" as const, assurance: "enclave-app-bound", entryRefs: ["ssh-key-ref"], releaseRef: null, releaseSet: false, gitCollected: false, fieldsFit: true, signMatchable: true, signAlgorithm: "ssh-ed25519", signForwarded: false };
  const signRec: OfferRecord = { state: "pending", tier: 2, minTier: 2, deployment: "pp-device", capability: "pp:ssh-sign", category: null, targetKind: "ssh-sign" } as OfferRecord;

  it("timedOfferOf offers a matchable signing request with the sign ceilings (sign.usesPerHour), never the standing ones", () => {
    const o = timedOfferOf(SIGN_ON, signRec, signOffer);
    expect(o).toMatchObject({ callerKind: "sign", ceilings: { maxDays: SIGN_ON.standing.maxDays, minNotify: "history", usesPerHour: 100 }, gitCollected: false, anyBody: false, releaseSet: false });
    expect(o!.presets.length).toBeGreaterThan(0);
  });

  it("timedOfferOf does not offer a signing request that could never match (SB17a, SB18), nor with signing off, below either minimum assurance, or with its entry never auto-approved", () => {
    expect(timedOfferOf(SIGN_ON, signRec, { ...signOffer, signMatchable: false })).toBeNull();
    const { signMatchable: _m, ...noFlag } = signOffer;
    expect(timedOfferOf(SIGN_ON, signRec, noFlag)).toBeNull();
    expect(timedOfferOf(signPolicy({ enabled: false }), signRec, signOffer)).toBeNull();
    expect(timedOfferOf(signPolicy({ minAssurance: "enclave-app-bound" }), signRec, { ...signOffer, assurance: "tpm" })).toBeNull();
    expect(timedOfferOf(signPolicy({}, { minAssurance: "enclave-app-bound" }), signRec, { ...signOffer, assurance: "tpm" })).toBeNull();
    expect(timedOfferOf(signPolicy({}, { neverEntries: ["ssh-key-ref"] }), signRec, signOffer)).toBeNull();
    // a sign offer on a record that is not tier 2 or not pending: not offered
    expect(timedOfferOf(SIGN_ON, { ...signRec, tier: 1 }, signOffer)).toBeNull();
  });

  it("timedOfferOf offers a signing row only when it could match under the current policy: the request's algorithm in sign.algorithms, a forwarded one only with sign.allowForwarded (review F3, SB20)", () => {
    // the algorithm dropped from sign.algorithms since the request: no offer; still listed: offered
    expect(timedOfferOf(signPolicy({ algorithms: ["ssh-mldsa44-ed25519"] }), signRec, signOffer)).toBeNull();
    expect(timedOfferOf(signPolicy({ algorithms: ["ssh-mldsa44-ed25519"] }), signRec, { ...signOffer, signAlgorithm: "ssh-mldsa44-ed25519" })).not.toBeNull();
    // no algorithm on the offer: fail closed
    const { signAlgorithm: _a, ...noAlg } = signOffer;
    expect(timedOfferOf(SIGN_ON, signRec, noAlg)).toBeNull();
    // forwarded: only while sign.allowForwarded; a direct request is unaffected by it
    expect(timedOfferOf(signPolicy({ allowForwarded: false }), signRec, { ...signOffer, signForwarded: true })).toBeNull();
    expect(timedOfferOf(signPolicy({ allowForwarded: true }), signRec, { ...signOffer, signForwarded: true })).not.toBeNull();
    expect(timedOfferOf(signPolicy({ allowForwarded: false }), signRec, signOffer)).not.toBeNull();
  });

  it("standingOffer carries the stored algorithm and forwarding, so the page offers nothing after the policy narrows (review F3)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const p = await signPending(s, { purpose: "login", opts: { binds: 2 } }, { policy: SIGN_ON });
        const offer = standingOffer(s, p.approvalId);
        expect(offer).toMatchObject({ signAlgorithm: "ssh-ed25519", signForwarded: true });
        const rec = getForOwner(s, p.approvalId)!;
        expect(timedOfferOf(SIGN_ON, rec, offer)).not.toBeNull();
        expect(timedOfferOf(signPolicy({ usesPerHour: 100, allowForwarded: false }, { usesPerHour: 30 }), rec, offer)).toBeNull();
        expect(timedOfferOf(signPolicy({ usesPerHour: 100, algorithms: ["ssh-mldsa44-ed25519"] }, { usesPerHour: 30 }), rec, offer)).toBeNull();
      },
      { clock: clock() },
    );
  });

  it("approving a login with 24 h creates SB17's timed spec: device, entry, key, user, the one destination, the hop chain", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const p = await signPending(s, { purpose: "login", opts: { binds: 2 } }, { policy: SIGN_ON });
        const b = await beganStanding(s, p.approvalId, { standingLife: "1440", standingUsesPerHour: "80" }, SIGN_ON);
        const r = await approveStanding(s, p.approvalId, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }), SIGN_ON);
        expect(r).toMatchObject({ ok: true, state: "approved", standingCreated: true });
        const rows = listStanding(s, ceilingsOf(SIGN_ON), SIGN_CEIL);
        expect(rows).toHaveLength(1);
        expect(rows[0]!.spec).toStrictEqual({
          kind: "timed",
          life: { minutes: 1440 },
          limits: { notify: "history", usesPerHour: 80 },
          matcher: {
            callerKind: "sign",
            deviceId: p.deviceId,
            entryRef: "ssh-key-ref",
            keyFingerprint: p.keyFingerprint,
            purpose: "login",
            login: { user: "git-user-marker", destinations: [p.hosts[1]!.fingerprint], hops: [p.hosts[0]!.fingerprint] },
          },
        });
        // listed under the sign ceilings: 80 per hour stands (the standing section's 30 would cut it)
        expect(rows[0]!.effective?.usesPerHour).toBe(80);
        expect(rows[0]!.policyUnavailable).toBe(false);
        // without the sign ceilings a signing row is never listed under the standing ones: "policy unavailable"
        for (const r of [listStanding(s, ceilingsOf(SIGN_ON)), listStanding(s, ceilingsOf(SIGN_ON), null), listStanding(s, ceilingsOf(SIGN_ON), { ...SIGN_CEIL, usesPerHour: 0 })]) {
          expect(r[0]).toMatchObject({ policyUnavailable: true, effective: null });
        }
        expect(standingRows(s)[0]).toMatchObject({ callerKind: "device", matcherKind: "sign", deviceId: p.deviceId });
      },
      { clock: clock() },
    );
  });

  it("approving a git commit (and a tag) with 24 h creates a repo-scoped spec: namespace git, the repo root and origin", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        for (const message of [undefined, TAG]) {
          const p = await signPending(s, { purpose: "sshsig", opts: { repo: REPO, ...(message !== undefined ? { message } : {}) } }, { policy: SIGN_ON });
          const b = await beganStanding(s, p.approvalId, { standingLife: "1440" }, SIGN_ON);
          expect(await approveStanding(s, p.approvalId, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }), SIGN_ON)).toMatchObject({ ok: true });
        }
        const rows = listStanding(s, ceilingsOf(SIGN_ON), SIGN_CEIL);
        expect(rows).toHaveLength(2);
        for (const row of rows) {
          expect((row.spec as { matcher: unknown }).matcher).toMatchObject({ callerKind: "sign", purpose: "sshsig", entryRef: "ssh-key-ref", sshsig: { namespace: "git", repo: REPO } });
          // no usesPerHour posted for a life above an hour: the row stores the sign ceiling
          expect((row.spec as { limits: { usesPerHour: number } }).limits.usesPerHour).toBe(100);
        }
      },
      { clock: clock() },
    );
  });

  it("a hash-only SSHSIG never matches a signing row (SB28a): with a git row and a login row for the same device, entry and key, it stays pending and no row is used", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const git = await signPending(s, { purpose: "sshsig", opts: { repo: REPO } }, { policy: SIGN_ON });
        const deviceId = git.deviceId;
        const login = await signPending(s, { purpose: "login" }, { policy: SIGN_ON, deviceId });
        for (const p of [git, login]) {
          const b = await beganStanding(s, p.approvalId, { standingLife: "1440" }, SIGN_ON);
          expect(await approveStanding(s, p.approvalId, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }), SIGN_ON)).toMatchObject({ ok: true, standingCreated: true });
        }
        expect(listStanding(s, ceilingsOf(SIGN_ON), SIGN_CEIL)).toHaveLength(2);
        // signPending throws unless the answer is pending: a matched row would auto-approve
        for (const opts of [{}, { hops: 2 }, { namespace: "file" }]) {
          const h = await signPending(s, { purpose: "hash", opts }, { policy: SIGN_ON, deviceId });
          expect(h.keyFingerprint).toBe(git.keyFingerprint);
          expect(standingOffer(s, h.approvalId)?.signMatchable).toBe(false);
        }
        for (const row of listStanding(s, ceilingsOf(SIGN_ON), SIGN_CEIL)) expect(row.uses).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("not offered (begin refuses not_offered, nothing staged): a plain publickey login, git without a repo, another namespace, a git message that is neither a commit nor a tag", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const shapes = [
          { purpose: "login" as const, opts: { method: "publickey" as const } },
          { purpose: "sshsig" as const, opts: {} },
          { purpose: "sshsig" as const, opts: { namespace: "file" } },
          { purpose: "sshsig" as const, opts: { repo: REPO, message: new TextEncoder().encode("not a git object\n") } },
          // SB28a: a hash-only SSHSIG, direct or through a bound forwarded agent, is never standing
          { purpose: "hash" as const, opts: {} },
          { purpose: "hash" as const, opts: { hops: 2 } },
        ];
        for (const shape of shapes) {
          const p = await signPending(s, shape, { policy: SIGN_ON });
          const offer = standingOffer(s, p.approvalId);
          expect(offer?.signMatchable).toBe(false);
          expect(timedOfferOf(SIGN_ON, getForOwner(s, p.approvalId)!, offer)).toBeNull();
          expect(await beginStanding(s, p.approvalId, { standingLife: "60" }, SIGN_ON)).toEqual({ ok: false, reason: "standing", detail: "not_offered" });
        }
        expect(stagedRows(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("the posted rate is checked against sign.usesPerHour: above it is refused, never clamped", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const p = await signPending(s, { purpose: "login" }, { policy: SIGN_ON });
        expect(await beginStanding(s, p.approvalId, { standingLife: "1440", standingUsesPerHour: "101" }, SIGN_ON)).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        const low = signPolicy({ usesPerHour: 5 }, { usesPerHour: 30 });
        expect(await beginStanding(s, p.approvalId, { standingLife: "1440", standingUsesPerHour: "20" }, low)).toEqual({ ok: false, reason: "standing", detail: "invalid" });
        expect(stagedRows(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("the git-clean box is never accepted for a signing request", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const p = await signPending(s, { purpose: "sshsig", opts: { repo: REPO } }, { policy: SIGN_ON });
        expect(await beginStanding(s, p.approvalId, { standingLife: "60", standingGitClean: "on" }, SIGN_ON)).toEqual({ ok: false, reason: "standing", detail: "invalid" });
      },
      { clock: clock() },
    );
  });

  it("signing turned off between begin and approve aborts the decision: pending, no row", async () => {
    await inUserDo(
      async (s) => {
        const auth = await enrolled(s);
        const p = await signPending(s, { purpose: "login" }, { policy: SIGN_ON });
        const b = await beganStanding(s, p.approvalId, { standingLife: "60" }, SIGN_ON);
        const r = await approveStanding(s, p.approvalId, b.nonce, await auth.assert({ challenge: b.options.challenge, origin: ORIGIN, uv: true }), signPolicy({ enabled: false, usesPerHour: 100 }, { usesPerHour: 30 }));
        expect(r.ok).toBe(false);
        expect(getForOwner(s, p.approvalId)!.state).toBe("pending");
        expect(standingRows(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });
});
