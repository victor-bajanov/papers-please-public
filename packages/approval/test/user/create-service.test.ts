// SPDX-License-Identifier: BUSL-1.1
/** Creating an approval (§2.5, §4.2 requestApproval, §4.4, §5.5, §5.6; F1, F2, F4, Q12, Q20). */
import { describe, expect, it, vi } from "vitest";
import { applyDecision } from "../../src/user/decide-service";
import { deviceColumnsOf, getForOwner, listPending, rowById } from "../../src/user/approvals";
import { approvalsRpc, createApproval, createApprovalFor, recordTierRefusal, standingFactsOf, standingPreExclusionOf } from "../../src/user/create-service";
import { insertDevice, revokeDevice } from "../../src/user/devices";
import { listHistory, outboxRows, recordEvent } from "../../src/user/history";
import { listSubscriptions } from "../../src/user/subscriptions";
import { pushesPaused, recordExpired } from "../../src/user/limits";
import { approveWithAssertion, approveWithSession, beginApproval, passkeyDecision } from "../../src/user/approve-service";
import { registrationOptions, userHandleBytes, verifyRegistration } from "../../src/passkeys/webauthn";
import { add as addCredential, newCredentialFrom } from "../../src/user/credentials";
import type { UserState } from "../../src/user/state";
import { SoftAuthenticator } from "../support/softauth";
import { isRefusal } from "../../src/util/errors";
import { decryptJson } from "../support/push-receiver";
import {
  APPROVER,
  clock,
  enrolled,
  FCM,
  fakePush,
  HOST,
  makeInput,
  newPending,
  PRINCIPAL,
  recordingPort,
  seedCredential,
  seedSubscriptions,
  SESSION,
} from "./approval-fixtures";
import { inUserDo, newHarnessStub } from "./support";
import { releaseRefOf } from "../../src/user/release";
import {
  b64urlEncode,
  buildDeviceDisplay,
  deviceIdOf,
  PP_CAPABILITY,
  PP_DEPLOYMENT,
  PP_PROVIDER,
  PP_TARGET_KIND,
  releaseSetRefOf,
  requestDigestHex,
  sessionRefOf,
  SITE_TARGET_KIND,
  siteReleaseSetRefOf,
  validateBinding,
  type SiteReleaseEntry,
} from "@papers-please/contract";
import type { CreateApprovalInput } from "../../src/user/create-service";
import type { ContextState, ScriptState } from "../../src/device/states";
import { readDeviceBinding, scriptStateOf } from "../../src/device/binding-state";

/** The release binding and plain entry kept on the approval row (P3-17: columns, no side table). */
const releaseFor = (storage: DurableObjectStorage, approvalId: string) => rowById(storage.sql, approvalId)?.release ?? null;
const releaseEntryFor = (storage: DurableObjectStorage, approvalId: string) => rowById(storage.sql, approvalId)?.releaseEntry ?? null;

const IDENTITY_REF = "7".repeat(64);

/** Registers a soft passkey for the test user (a real credential, for ceremony tests). */
async function softEnrol(state: UserState): Promise<SoftAuthenticator> {
  const auth = await SoftAuthenticator.create(HOST);
  const ro = await registrationOptions({ rpID: HOST, rpName: "Papers Please", userId: state.who.userId, userName: "u", challenge: crypto.getRandomValues(new Uint8Array(32)), excludeCredentialIds: [] });
  const reg = await verifyRegistration({
    response: await auth.register({ challenge: ro.challenge, origin: `https://${HOST}`, userId: userHandleBytes(state.who.userId), uv: true, fmt: "none" }),
    expectedChallenge: ro.challenge,
    origin: `https://${HOST}`,
    rpID: HOST,
  });
  if (!reg.ok) throw new Error(reg.reason);
  addCredential(state, newCredentialFrom(reg.credential, { label: "Soft key", enrolledVia: "enrol" }));
  return auth;
}

const deps = (push = fakePush()) => ({ fetch: push.fetch, auditPort: recordingPort() });

describe("createApproval", () => {
  it("pending result carries action, expiresAt, tier, url, notified", async () => {
    const c = clock();
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const push = fakePush();
        const port = recordingPort();
        const r = await createApproval(s, await makeInput(), { fetch: push.fetch, auditPort: port });
        expect(r).toEqual({
          status: "pending",
          approvalId: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/),
          action: "Delete the message from alice@example.com",
          expiresAt: new Date(c.now() + 120_000).toISOString(),
          tier: 2,
          url: `https://${HOST}/r/${(r as { approvalId: string }).approvalId}`,
          notified: 1,
        });
        await t.settle();
        // the push is content-free: fixed text and the approval URL only (G8)
        expect(push.requests).toHaveLength(1);
        const req = push.requests[0]!;
        expect(req.headers.get("Urgency")).toBe("high");
        expect(req.headers.get("TTL")).toBe("120");
        expect(req.headers.get("Topic")).toBeNull();
        expect(await decryptJson(req)).toEqual({
          web_push: 8030,
          notification: { title: "Approval pending", body: "Open to review.", navigate: `https://${HOST}/r/${(r as { approvalId: string }).approvalId}` },
        });
        // the alarm is set no later than the expiry
        const alarm = await s.storage.getAlarm();
        expect(alarm).not.toBeNull();
        expect(alarm!).toBeLessThanOrEqual(c.now() + 120_000);
        // created is recorded in history and forwarded to the tenant with snapshot and reason
        const h = listHistory(s, 5);
        expect(h[0]?.event).toBe("approval.created");
        expect(outboxRows(s.storage.sql)).toHaveLength(0);
        const created = port.rows.find((x) => x.event === "approval.created");
        expect(created).toMatchObject({ userId: s.who.userId, reason: "The user asked me to.", state: "pending", tier: 2 });
        expect((created?.displaySnapshot as { action?: string }).action).toBe("Delete the message from alice@example.com");
      },
      { clock: c },
    );
  });

  it("identical request returns the same id, no new push (F4)", async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const push = fakePush();
        const input = await makeInput();
        const [a, b] = await Promise.all([createApproval(s, input, deps(push)), createApproval(s, input, deps(push))]);
        const c = await createApproval(s, input, deps(push));
        expect(a.status).toBe("pending");
        const id = (a as { approvalId: string }).approvalId;
        expect((b as { approvalId: string }).approvalId).toBe(id);
        expect((c as { approvalId: string }).approvalId).toBe(id);
        await t.settle();
        expect(push.requests).toHaveLength(1);
        // no extra create counted: only one approval row, one created event
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n).toBe(1);
        expect(listHistory(s, 10).filter((h) => h.event === "approval.created")).toHaveLength(1);
        // a different session is a different request
        const d = await createApproval(s, await makeInput({ sessionRef: "fedcba9876543210" }), deps(push));
        expect((d as { approvalId: string }).approvalId).not.toBe(id);
      },
      { clock: clock() },
    );
  });

  it("an identical request after the first is decided creates a new approval", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const input = await makeInput();
        const a = (await createApproval(s, input, deps())) as { approvalId: string };
        s.storage.sql.exec("UPDATE approval SET state = 'cancelled', decidedAt = ? WHERE approvalId = ?", s.now(), a.approvalId);
        const b = (await createApproval(s, input, deps())) as { approvalId: string };
        expect(b.approvalId).not.toBe(a.approvalId);
      },
      { clock: clock() },
    );
  });

  it("4th open approval refused without a push (F1)", async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const push = fakePush();
        for (let i = 0; i < 3; i++) {
          const r = await createApproval(s, await makeInput({ targetValue: `m${i}` }), deps(push));
          expect(r.status).toBe("pending");
        }
        await t.settle();
        const before = push.requests.length;
        const r = await createApproval(s, await makeInput({ targetValue: "m4" }), deps(push));
        expect(r).toEqual({ status: "rate_limited", retryAfterSeconds: 120 });
        await t.settle();
        expect(push.requests).toHaveLength(before);
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n).toBe(3);
        expect(listHistory(s, 10).map((h) => h.event)).toContain("limit.hit");
      },
      { clock: clock() },
    );
  });

  it("the 11th in ten minutes is refused without a push (F1)", async () => {
    const c = clock();
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const push = fakePush();
        for (let i = 0; i < 10; i++) {
          const r = (await createApproval(s, await makeInput({ targetValue: `m${i}`, deployment: i < 5 ? "gmail-test" : "xero-test" }), deps(push))) as {
            approvalId: string;
          };
          expect(r.approvalId).toBeDefined();
          s.storage.sql.exec("UPDATE approval SET state = 'cancelled', decidedAt = ? WHERE approvalId = ?", s.now(), r.approvalId);
          c.advance(1000);
        }
        await t.settle();
        const n = push.requests.length;
        const r = await createApproval(s, await makeInput({ targetValue: "m11" }), deps(push));
        expect(r.status).toBe("rate_limited");
        await t.settle();
        expect(push.requests).toHaveLength(n);
      },
      { clock: c },
    );
  });

  it("no credential for T2 -> not_enrolled; no subscription -> not_enrolled", async () => {
    await inUserDo(
      async (s, t) => {
        const push = fakePush();
        await seedSubscriptions(s);
        expect(await createApproval(s, await makeInput({ tier: 2 }), deps(push))).toEqual({ status: "not_enrolled", enrolUrl: `https://${HOST}/enrol` });
        // T1 needs no passkey, only a device
        expect((await createApproval(s, await makeInput({ tier: 1 }), deps(push))).status).toBe("pending");
        await t.settle();
      },
      { clock: clock() },
    );
    await inUserDo(
      async (s) => {
        seedCredential(s);
        for (const tier of [1, 2] as const) {
          expect(await createApproval(s, await makeInput({ tier }), deps())).toEqual({ status: "not_enrolled", enrolUrl: `https://${HOST}/enrol` });
        }
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a suspended credential does not count as enrolled for T2", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        s.storage.sql.exec("UPDATE credential SET suspendedAt = ?", s.now());
        expect((await createApproval(s, await makeInput({ tier: 2 }), deps())).status).toBe("not_enrolled");
      },
      { clock: clock() },
    );
  });

  it("cooling_down after a denial (F2)", async () => {
    await inUserDo(
      async (s, t) => {
        const id = await newPending(s);
        const r = applyDecision(s, {
          approvalId: id,
          actorUserId: s.who.userId,
          decision: { outcome: "denied", actor: { issuer: "https://idp.example", subject: "alice" }, assurance: { userVerified: false, authTime: Math.floor(s.now() / 1000), method: "session" }, evidence: null },
        });
        expect(r.ok).toBe(true);
        const push = fakePush();
        expect(await createApproval(s, await makeInput(), deps(push))).toEqual({ status: "cooling_down", retryAfterSeconds: 600 });
        // another target in the same session is not cooling down
        expect((await createApproval(s, await makeInput({ targetValue: "other" }), deps(push))).status).toBe("pending");
        await t.settle();
        expect(push.requests).toHaveLength(1);
      },
      { clock: clock() },
    );
  });

  it("notified counts ok pushes; a 410 deletes the subscription; all failing -> notified 0 and the approval still exists", async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s, 3);
        const push = fakePush({ [FCM(2)]: 410, [FCM(3)]: 500 });
        const r = (await createApproval(s, await makeInput(), deps(push))) as { approvalId: string; notified: number };
        expect(r.notified).toBe(1);
        await t.settle();
        const subs = listSubscriptions(s);
        expect(subs.map((x) => x.endpoint).sort()).toEqual([FCM(1), FCM(3)]);
        // the 500 was retried once from waitUntil and counted as a failure
        expect(push.requests.filter((q) => q.url === FCM(3))).toHaveLength(2);
        expect(subs.find((x) => x.endpoint === FCM(3))?.failures).toBe(2);
        expect(listHistory(s, 10).map((h) => h.event)).toContain("subscription.removed");
      },
      { clock: clock() },
    );
    await inUserDo(
      async (s, t) => {
        await enrolled(s, 2);
        const push = fakePush({ [FCM(1)]: 503, [FCM(2)]: 403 });
        const r = (await createApproval(s, await makeInput(), deps(push))) as { approvalId: string; notified: number; status: string };
        expect(r.status).toBe("pending");
        expect(r.notified).toBe(0);
        expect(getForOwner(s, r.approvalId)?.state).toBe("pending");
        await t.settle();
        // config (403) is not retried and not counted
        expect(push.requests.filter((q) => q.url === FCM(2))).toHaveLength(1);
        expect(listSubscriptions(s).find((x) => x.endpoint === FCM(2))?.failures).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a push service that throws still leaves a pending approval with notified 0", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const r = await createApproval(s, await makeInput(), {
          fetch: async () => {
            throw new Error("network down");
          },
          auditPort: recordingPort(),
        });
        expect(r).toMatchObject({ status: "pending", notified: 0 });
      },
      { clock: clock() },
    );
  });

  it("a stale user or paused pushes -> notified 0, no fetch", async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const push = fakePush();
        const r = await createApproval(s, await makeInput({ stale: true }), deps(push));
        expect(r).toMatchObject({ status: "pending", notified: 0 });
        await t.settle();
        expect(push.requests).toHaveLength(0);
      },
      { clock: clock() },
    );
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const input = await makeInput();
        for (let i = 0; i < 3; i++) recordExpired(s.storage, input.limits, s.now());
        const push = fakePush();
        const r = await createApproval(s, input, deps(push));
        expect(r).toMatchObject({ status: "pending", notified: 0 });
        await t.settle();
        expect(push.requests).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("refuses inputs that do not belong to this object or are malformed", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const bad = async (mutate: (i: Awaited<ReturnType<typeof makeInput>>) => void, code: string) => {
          const i = await makeInput();
          mutate(i);
          try {
            await createApproval(s, i, deps());
          } catch (e) {
            expect(isRefusal(e, code as never), String(e)).toBe(true);
            return;
          }
          throw new Error("not refused");
        };
        await bad((i) => (i.approver = { ...APPROVER, userId: "BBBBBBBBBBBBBBBBBBBBBB" }), "invalid_request");
        await bad((i) => (i.approver = { ...APPROVER, status: "removed" }), "invalid_request");
        await bad((i) => (i.tenant = { ...i.tenant, slug: "beta" }), "invalid_request");
        await bad((i) => ((i.terms as { tier: number }).tier = 3), "unsupported_tier");
        await bad((i) => ((i.request as { tier: number }).tier = 3), "unsupported_tier");
        await bad((i) => ((i.request as { channel: string }).channel = "url"), "invalid_request");
        await bad((i) => (i.request.idempotencyKey = "x"), "invalid_request");
        await bad((i) => (i.terms.approvalTtlSeconds = 10_000), "invalid_request");
        await bad((i) => {
          i.request.minTier = 2;
          i.terms.tier = 1;
        }, "invalid_request");
        await bad((i) => (i.tenant.host = "evil.example/x"), "invalid_request");
        // B1: a lone surrogate anywhere would poison the tenant audit outbox
        const LONE = "ok \ud800";
        await bad((i) => (i.request.reason = LONE), "invalid_request");
        await bad((i) => (i.request.capability = LONE), "invalid_request");
        await bad((i) => (i.request.category = LONE), "invalid_request");
        await bad((i) => (i.request.action = LONE), "invalid_request");
        await bad((i) => (i.request.target = { kind: "message", value: LONE }), "invalid_request");
        await bad((i) => (i.request.caller = { ...i.request.caller, principal: LONE }), "invalid_request");
        await bad((i) => (i.request.caller = { ...i.request.caller, clientLabel: LONE }), "invalid_request");
        await bad((i) => (i.deployment = LONE), "invalid_request");
        await bad((i) => (i.provider = LONE), "invalid_request");
        await bad((i) => (i.request.reason = "\udc00 trailing"), "invalid_request");
        expect(listPending(s)).toHaveLength(0);
      },
      { clock: clock() },
    );
  });
});

describe("createApproval: fix round 1", () => {
  it("tier-3 refusals are coalesced: one recorded row per deployment, capability and session per 10 minutes; AUDIT lines always", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(globalThis.console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    const port = recordingPort();
    const c = clock();
    try {
      await inUserDo(
        async (s, t) => {
          const key = { deployment: "gmail-test", capability: "x.y", sessionRef: SESSION };
          const refused = () => listHistory(s, 500).filter((h) => h.event === "approval.refused").length;
          for (let i = 0; i < 40; i++) recordTierRefusal(s, key, { auditPort: port });
          expect(refused()).toBe(1);
          // another capability or session is its own key
          recordTierRefusal(s, { ...key, capability: "x.z" }, { auditPort: port });
          recordTierRefusal(s, { ...key, sessionRef: "fedcba9876543210" }, { auditPort: port });
          expect(refused()).toBe(3);
          c.advance(10 * 60_000 - 1);
          recordTierRefusal(s, key, { auditPort: port });
          expect(refused()).toBe(3);
          c.advance(1);
          recordTierRefusal(s, key, { auditPort: port });
          expect(refused()).toBe(4);
          // a rolled-back first call leaves the coalescing store usable (no schema memo)
          expect(() =>
            s.storage.transactionSync(() => {
              recordTierRefusal(s, { ...key, capability: "rolled.back" }, { auditPort: port });
              throw new Error("abort");
            }),
          ).toThrow("abort");
          recordTierRefusal(s, { ...key, capability: "rolled.back" }, { auditPort: port });
          expect(refused()).toBe(5);
          await t.settle();
        },
        { clock: c },
      );
    } finally {
      spy.mockRestore();
    }
    expect(port.rows.filter((r) => r.event === "approval.refused")).toHaveLength(5);
    // 40 + 2 + 1 + 1 + 1 (+1 from the rolled-back call, whose line is not suppressed: it is queued after the transaction)
    expect(lines.filter((l) => l.startsWith("AUDIT ") && l.includes('"approval.refused"')).length).toBeGreaterThanOrEqual(45);
  });

  it("tier 3 is refused with unsupported_tier and audited approval.refused (Q12)", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(globalThis.console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    const port = recordingPort();
    try {
      await inUserDo(
        async (s, t) => {
          await enrolled(s);
          const i = await makeInput();
          (i.request as { tier: number }).tier = 3;
          await expect(createApproval(s, i, { fetch: fakePush().fetch, auditPort: port })).rejects.toThrow("papers-please: unsupported_tier");
          await t.settle();
          const h = listHistory(s, 5);
          expect(h[0]?.event).toBe("approval.refused");
          expect(h[0]?.entry).toMatchObject({ tier: 3, deployment: "gmail-test", capability: "gmail.messages.delete", state: "unsupported_tier" });
          expect(listPending(s)).toHaveLength(0);
          // P1-09's entry point when resolveTerms refuses
          await approvalsRpc(s, { auditPort: port }).recordTierRefusal({ deployment: "gmail-test", capability: "x.y", sessionRef: SESSION });
          await t.settle();
          expect(listHistory(s, 5)[0]?.event).toBe("approval.refused");
        },
        { clock: clock() },
      );
    } finally {
      spy.mockRestore();
    }
    expect(port.rows.filter((r) => r.event === "approval.refused")).toHaveLength(2);
    expect(lines.filter((l) => l.startsWith("AUDIT ") && l.includes('"approval.refused"'))).toHaveLength(2);
  });

  it("an idempotency hit for another capability or target is refused (N2)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const first = (await createApproval(s, await makeInput(), deps())) as { approvalId: string };
        const same = (await createApproval(s, await makeInput(), deps())) as { approvalId: string };
        expect(same.approvalId).toBe(first.approvalId);
        const variants: ((i: Awaited<ReturnType<typeof makeInput>>) => void)[] = [
          (i) => (i.request.capability = "gmail.messages.read"),
          (i) => (i.request.target = { kind: "message", value: "msg-2" }),
        ];
        for (const v of variants) {
          const i = await makeInput();
          v(i);
          await expect(createApproval(s, i, deps())).rejects.toThrow("papers-please: invalid_request");
        }
        expect(getForOwner(s, first.approvalId)?.state).toBe("pending");
      },
      { clock: clock() },
    );
  });

  it("an idempotent retry after the policy changed the tier or grant cancels the old approval and creates one under the current terms", async () => {
    const approve = (s: Parameters<typeof applyDecision>[0], id: string) =>
      applyDecision(s, {
        approvalId: id,
        actorUserId: s.who.userId,
        decision: {
          outcome: "approved",
          actor: { issuer: "https://idp.example", subject: "alice" },
          assurance: { userVerified: true, authTime: Math.floor(s.now() / 1000), method: "passkey" },
          evidence: null,
        },
      });
    const variants: ((i: Awaited<ReturnType<typeof makeInput>>) => void)[] = [
      (i) => {
        i.terms.tier = 2; // the policy raised it from 1 to 2
        i.terms.policyVersion = 2;
      },
      (i) => {
        i.terms.grant = { reuseSeconds: 60 };
        i.terms.policyVersion = 2;
      },
      (i) => {
        i.terms.onceGrantSeconds = 120; // the policy shortened the once life (item 107)
        i.terms.policyVersion = 2;
      },
    ];
    for (const v of variants) {
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const old = (await createApproval(s, await makeInput({ tier: 1 }), deps())) as { approvalId: string; tier: number };
          expect(old.tier).toBe(1);
          const i = await makeInput({ tier: 1 });
          v(i);
          const fresh = (await createApproval(s, i, deps())) as { status: string; approvalId: string; tier: number };
          expect(fresh.status).toBe("pending");
          expect(fresh.approvalId).not.toBe(old.approvalId);
          expect(fresh.tier).toBe(i.terms.tier);
          // the old approval is cancelled and can never be approved
          expect(getForOwner(s, old.approvalId)?.state).toBe("cancelled");
          expect(approve(s, old.approvalId)).toEqual({ ok: false, conflict: { state: "cancelled", decidedAt: s.now() } });
          expect(listHistory(s, 20).some((h) => h.event === "approval.cancelled" && h.approvalId === old.approvalId && h.entry.detail === "policy-changed")).toBe(true);
          // a retry with the current terms returns the new approval unchanged
          const again = (await createApproval(s, i, deps())) as { approvalId: string };
          expect(again.approvalId).toBe(fresh.approvalId);
          expect(listPending(s).map((r) => r.approvalId)).toEqual([fresh.approvalId]);
        },
        { clock: clock() },
      );
    }
  });

  it("same policy version but different caller-supplied terms under the same key stays invalid_request (F1)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const old = (await createApproval(s, await makeInput({ tier: 1 }), deps())) as { approvalId: string };
        const variants: ((i: Awaited<ReturnType<typeof makeInput>>) => void)[] = [
          (i) => (i.terms.tier = 2), // the caller asked for more, same policy version
          (i) => (i.terms.grant = { reuseSeconds: 60 }),
        ];
        for (const v of variants) {
          const i = await makeInput({ tier: 1 });
          v(i);
          await expect(createApproval(s, i, deps())).rejects.toThrow("papers-please: invalid_request");
        }
        expect(getForOwner(s, old.approvalId)?.state).toBe("pending");
        expect(listPending(s).map((r) => r.approvalId)).toEqual([old.approvalId]);
      },
      { clock: clock() },
    );
  });

  it("a policy-change retry that is then refused keeps the cancel: old is cancelled, result is the refusal, nothing pending (F2, by design)", async () => {
    await inUserDo(
      async (s) => {
        await seedSubscriptions(s); // a device but no passkey
        const old = (await createApproval(s, await makeInput({ tier: 1 }), deps())) as { approvalId: string };
        const i = await makeInput({ tier: 1 });
        i.terms.tier = 2; // the policy now needs a passkey this user does not have
        i.terms.policyVersion = 2;
        expect(await createApproval(s, i, deps())).toEqual({ status: "not_enrolled", enrolUrl: `https://${HOST}/enrol` });
        expect(getForOwner(s, old.approvalId)?.state).toBe("cancelled");
        expect(listPending(s)).toEqual([]);
      },
      { clock: clock() },
    );
  });

  it("an in-flight ceremony for an approval cancelled by a policy-change retry cannot approve it (F3)", async () => {
    await inUserDo(
      async (s) => {
        const auth = await softEnrol(s);
        await seedSubscriptions(s);
        const A = (await createApproval(s, await makeInput({ tier: 2 }), deps())) as { approvalId: string };
        const begun = await beginApproval(s, { approvalId: A.approvalId, identityRef: IDENTITY_REF, rpID: HOST, requireDeviceBoundCredential: false });
        if (!begun.ok) throw new Error("begin failed");
        const response = await auth.assert({ challenge: begun.options.challenge, origin: `https://${HOST}`, uv: true });
        // the policy changes and the caller retries: A is cancelled, B replaces it
        const i = await makeInput({ tier: 2 });
        i.terms.grant = { reuseSeconds: 60 };
        i.terms.policyVersion = 2;
        const B = (await createApproval(s, i, deps())) as { approvalId: string };
        expect(B.approvalId).not.toBe(A.approvalId);
        const r = await approveWithAssertion(s, {
          approvalId: A.approvalId,
          actor: { issuer: "https://idp.example", subject: "alice" },
          actorUserId: s.who.userId,
          identityRef: IDENTITY_REF,
          nonce: begun.nonce,
          response,
          rpID: HOST,
          origin: `https://${HOST}`,
          requireDeviceBoundCredential: false,
        });
        expect(r).toMatchObject({ ok: false, reason: "conflict", state: "cancelled" });
        expect(getForOwner(s, A.approvalId)?.state).toBe("cancelled");
        expect(s.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM "grant" WHERE approvalId = ?`, A.approvalId).one().n).toBe(0);
        // the counter was not stored for the refused ceremony
        expect(s.storage.sql.exec<{ c: number }>("SELECT signCount AS c FROM credential").one().c).toBe(0);
        // a new begin for A is a conflict too; B is still pending
        expect(await beginApproval(s, { approvalId: A.approvalId, identityRef: IDENTITY_REF, rpID: HOST, requireDeviceBoundCredential: false })).toMatchObject({
          ok: false,
          reason: "conflict",
          state: "cancelled",
        });
        expect(getForOwner(s, B.approvalId)?.state).toBe("pending");
      },
      { clock: clock() },
    );
    // T1 variant: a session approve of the cancelled approval is a conflict
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const A = (await createApproval(s, await makeInput({ tier: 1 }), deps())) as { approvalId: string };
        const i = await makeInput({ tier: 1 });
        i.terms.grant = { reuseSeconds: 60 };
        i.terms.policyVersion = 2;
        await createApproval(s, i, deps());
        const r = approveWithSession(s, { approvalId: A.approvalId, actor: { issuer: "https://idp.example", subject: "alice" }, actorUserId: s.who.userId, authTime: Math.floor(s.now() / 1000) });
        expect(r).toMatchObject({ ok: false, reason: "conflict", state: "cancelled" });
      },
      { clock: clock() },
    );
  });

  it("a ceremony verified before a policy-change retry cancels its approval still cannot commit (F3, mid-flight)", async () => {
    await inUserDo(
      async (s) => {
        const auth = await softEnrol(s);
        await seedSubscriptions(s);
        const A = (await createApproval(s, await makeInput({ tier: 2 }), deps())) as { approvalId: string };
        const begun = await beginApproval(s, { approvalId: A.approvalId, identityRef: IDENTITY_REF, rpID: HOST, requireDeviceBoundCredential: false });
        if (!begun.ok) throw new Error("begin failed");
        const response = await auth.assert({ challenge: begun.options.challenge, origin: `https://${HOST}`, uv: true });
        // step 2 completes against the record while A is still pending
        const rec = getForOwner(s, A.approvalId)!;
        expect(rec.state).toBe("pending");
        const d = await passkeyDecision(s, rec, {
          actor: { issuer: "https://idp.example", subject: "alice" },
          identityRef: IDENTITY_REF,
          nonce: begun.nonce,
          response,
          rpID: HOST,
          origin: `https://${HOST}`,
          requireDeviceBoundCredential: false,
        });
        if (!d.ok) throw new Error(`decision refused: ${d.reason}`);
        // ...then, before step 3 commits, a policy-change retry cancels A
        const i = await makeInput({ tier: 2 });
        i.terms.grant = { reuseSeconds: 60 };
        i.terms.policyVersion = 2;
        expect((await createApproval(s, i, deps())).status).toBe("pending");
        expect(getForOwner(s, A.approvalId)?.state).toBe("cancelled");
        // step 3: the transaction re-reads the record and refuses
        const r = applyDecision(s, { approvalId: A.approvalId, decision: d.decision, actorUserId: s.who.userId, sideEffects: d.sideEffects });
        expect(r).toMatchObject({ ok: false, conflict: { state: "cancelled" } });
        expect(getForOwner(s, A.approvalId)?.state).toBe("cancelled");
        expect(s.storage.sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM "grant" WHERE approvalId = ?`, A.approvalId).one().n).toBe(0);
        // the side effects never ran: nonce unconsumed, counter unchanged
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM nonce WHERE nonce = ?", begun.nonce).one().n).toBe(1);
        expect(s.storage.sql.exec<{ c: number }>("SELECT signCount AS c FROM credential").one().c).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("end to end: never-pushed expiries interleaved do not stop the pause triggering after 3 pushed-then-expired (F4)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const create = async (n: number, stale: boolean) =>
          (await createApproval(s, await makeInput({ ttlSeconds: 120, targetValue: `e${n}`, stale }), deps())) as { approvalId: string; notified: number };
        const pausedUntil = () => s.storage.sql.exec<{ until: number }>(`SELECT until FROM counter WHERE scope = '["push-pause"]'`).toArray()[0]?.until;
        let n = 0;
        for (const stale of [false, true, false, true, false]) {
          const r = await create(n++, stale);
          expect(r.notified).toBe(stale ? 0 : 1);
          c.advance(120_000);
          expect(getForOwner(s, r.approvalId)?.state).toBe("expired");
        }
        expect(pushesPaused(s.storage, c.now())).toBe(true);
        const until = c.now() + 900_000;
        expect(pausedUntil()).toBe(until);
        // a fourth create while paused is not pushed, and its expiry does not extend the pause
        const fourth = await create(n++, false);
        expect(fourth.notified).toBe(0);
        c.advance(120_000);
        expect(getForOwner(s, fourth.approvalId)?.state).toBe("expired");
        expect(pausedUntil()).toBe(until);
      },
      { clock: c },
    );
  });

  it("an approval that was never pushed and then expires does not extend the pause", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const input = await makeInput({ ttlSeconds: 120 });
        for (let i = 0; i < 3; i++) recordExpired(s.storage, input.limits, s.now());
        const pause = () => s.storage.sql.exec<{ until: number }>(`SELECT until FROM counter WHERE scope = '["push-pause"]'`).one().until;
        const streak = () => s.storage.sql.exec<{ count: number }>(`SELECT count FROM counter WHERE scope = '["expired-streak"]'`).one().count;
        const pausedUntil = pause();
        expect(pausedUntil).toBe(c.now() + 900_000);
        const push = fakePush();
        const r = (await createApproval(s, input, deps(push))) as { approvalId: string; notified: number };
        expect(r.notified).toBe(0);
        c.advance(120_000);
        expect(getForOwner(s, r.approvalId)?.state).toBe("expired");
        expect(pause()).toBe(pausedUntil);
        expect(streak()).toBe(3);
        // a stale user's never-pushed approval does not count either
        const st = (await createApproval(s, await makeInput({ ttlSeconds: 120, targetValue: "m2", stale: true }), deps(push))) as { approvalId: string };
        c.advance(120_000);
        expect(getForOwner(s, st.approvalId)?.state).toBe("expired");
        expect(pause()).toBe(pausedUntil);
        expect(streak()).toBe(3);
        expect(push.requests).toHaveLength(0);
      },
      { clock: c },
    );
  });

  it("an approval that was pushed and then expires still counts towards the streak", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const r = (await createApproval(s, await makeInput({ ttlSeconds: 120 }), deps())) as { approvalId: string; notified: number };
        expect(r.notified).toBe(1);
        c.advance(120_000);
        expect(getForOwner(s, r.approvalId)?.state).toBe("expired");
        expect(s.storage.sql.exec<{ count: number }>(`SELECT count FROM counter WHERE scope = '["expired-streak"]'`).one().count).toBe(1);
      },
      { clock: c },
    );
  });

  it("the transaction uses the clock as it is after the digests are computed (N5)", async () => {
    let late = false;
    const c = clock();
    const lateClock = { ...c, now: () => (late ? c.now() + 60_000 : c.now()) };
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const first = await createApproval(s, await makeInput({ ttlSeconds: 60, limits: { openPerUser: 1 } }), deps());
        expect(first.status).toBe("pending");
        const i = await makeInput({ targetValue: "m2", limits: { openPerUser: 1 } });
        let calls = 0;
        const realNow = lateClock.now;
        (s as { now: () => number }).now = () => {
          calls++;
          late = calls > 1; // the first read (before the digests) is early; every later one is 60 s on
          return realNow();
        };
        // with a fresh clock the first approval has expired, so the open limit (1) is not hit
        expect((await createApproval(s, i, deps())).status).toBe("pending");
      },
      { clock: lateClock },
    );
  });
});

describe("approvalsRpc", () => {
  it("binds the object first, delegates, and never returns the stored idempotency key or policy snapshot", async () => {
    const stub = newHarnessStub();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const rpc = approvalsRpc(s, deps());
        const r = (await rpc.createApproval(await makeInput())) as { approvalId: string };
        const view = await rpc.viewApproval(r.approvalId);
        expect(view?.approvalId).toBe(r.approvalId);
        expect(view && "idempotencyKey" in view).toBe(false);
        expect(view && "policy" in view).toBe(false);
        expect((await rpc.listPending()).map((v) => v.approvalId)).toEqual([r.approvalId]);
        expect((await rpc.listPending()).every((v) => !("idempotencyKey" in v))).toBe(true);
        expect(await rpc.viewApproval("AAAAAAAAAAAAAAAAAAAAAB")).toBeNull();
        const b = { deployment: "gmail-test", principal: PRINCIPAL, sessionRef: SESSION, approvalId: r.approvalId };
        expect(await rpc.getApproval(b)).toMatchObject({ status: "pending" });
        expect(await rpc.cancelApproval(b)).toEqual({ status: "cancelled" });
        expect((await rpc.listHistory(10)).map((h) => h.event)).toContain("approval.cancelled");
        // the home page's one read (simplify A9e): history without grant uses, and the per-grant summaries
        recordEvent(s.storage.sql, { event: "grant.redeemed", ts: s.now(), grantRef: "0123456789ab", capability: "gmail.send", state: "reusable" });
        const home = await rpc.listHomeHistory(10);
        expect(home.history.map((h) => h.event)).toEqual(["approval.cancelled", "approval.created"]);
        expect(home.grantUses).toEqual([{ grantRef: "0123456789ab", capability: "gmail.send", uses: 1, releases: 0, lastUsedAt: s.now() }]);
      },
      { clock: clock(), stub },
    );
    // the same object addressed as another user refuses every method (Q18)
    await inUserDo(
      async (s) => {
        const rpc = approvalsRpc(s, deps());
        for (const call of [() => rpc.listPending(), () => rpc.viewApproval("AAAAAAAAAAAAAAAAAAAAAB"), async () => rpc.createApproval(await makeInput())]) {
          await expect(call()).rejects.toThrow("papers-please: wrong_object");
        }
      },
      { clock: clock(), stub, who: { tenant: "acme", userId: "BBBBBBBBBBBBBBBBBBBBBB" } },
    );
  });
});

describe("createApproval: release (P3-02, Q30)", () => {
  const RELEASE = { ref: "ppdevitem00000000000000001", version: "7" };
  const releaseRows = (s: UserState) => {
    try {
      return s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval WHERE releaseRef IS NOT NULL AND releaseWindowMs IS NOT NULL").one().n;
    } catch {
      return 0;
    }
  };

  it("a release request stores its release columns on the approval row in the create transaction", async () => {
    await inUserDo(
      async (s) => {
        // refused in the transaction (not enrolled): no row
        expect((await createApproval(s, await makeInput({ release: RELEASE }), deps())).status).toBe("not_enrolled");
        expect(releaseRows(s)).toBe(0);
        await enrolled(s);
        const input = await makeInput({ release: RELEASE, releaseWindowSeconds: 300 });
        const r = (await createApproval(s, input, deps())) as { status: string; approvalId: string };
        expect(r.status).toBe("pending");
        expect(releaseFor(s.storage, r.approvalId)).toEqual({ releaseRef: await releaseRefOf(RELEASE.ref, RELEASE.version), windowMs: 300_000 });
        expect(releaseRows(s)).toBe(1);
        // the idempotent retry returns the same approval and writes nothing more
        const again = (await createApproval(s, input, deps())) as { approvalId: string };
        expect(again.approvalId).toBe(r.approvalId);
        expect(releaseRows(s)).toBe(1);
        // a request without release stores no row
        const plain = (await createApproval(s, await makeInput({ sessionRef: "fedcba9876543210" }), deps())) as { approvalId: string };
        expect(releaseFor(s.storage, plain.approvalId)).toBeNull();
        expect(releaseRows(s)).toBe(1);
        // the ref and version reach the stored approval in clear only in its page-only entry columns (item 110),
        // and never the history or the outbox
        const rows = s.storage.sql.exec<Record<string, SqlStorageValue>>("SELECT * FROM approval").toArray();
        expect(rows.filter((x) => x.releaseEntryRef === RELEASE.ref && x.releaseEntryVersion === RELEASE.version)).toHaveLength(1);
        const dump = JSON.stringify([
          rows.map(({ releaseEntryRef: _r, releaseEntryVersion: _v, ...rest }) => rest),
          listHistory(s, 50),
          s.storage.sql.exec("SELECT * FROM audit_outbox").toArray(),
        ]);
        expect(dump).not.toContain(RELEASE.ref);
      },
      { clock: clock() },
    );
  });

  const entryRows = (s: UserState) => {
    try {
      return s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval WHERE releaseEntryRef IS NOT NULL").one().n;
    } catch {
      return 0;
    }
  };

  it("the stored plain entry is the one the stored releaseRef digests (Mythos final I1, pins existing behaviour)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        for (const [i, release] of [RELEASE, { ref: "ppdevitem00000000000000009" }].entries()) {
          const r = (await createApproval(s, await makeInput({ release, sessionRef: `${i}`.repeat(16) }), deps())) as { status: string; approvalId: string };
          expect(r.status).toBe("pending");
          const entry = releaseEntryFor(s.storage, r.approvalId);
          expect(entry).toEqual(release);
          expect(await releaseRefOf(entry!.ref, entry!.version)).toBe(releaseFor(s.storage, r.approvalId)!.releaseRef);
        }
        expect(entryRows(s)).toBe(2);
      },
      { clock: clock() },
    );
  });

  it("a release create refused or failing inside the transaction leaves no stored entry (Mythos final I1, pins existing behaviour)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const first = (await createApproval(s, await makeInput({ release: RELEASE }), deps())) as { approvalId: string };
        expect(entryRows(s)).toBe(1);
        // refused in the transaction: an idempotent retry naming another entry
        const e = await createApproval(s, await makeInput({ release: { ref: "ppdevitem00000000000000002", version: "7" } }), deps()).catch((x: unknown) => x);
        expect(isRefusal(e, "invalid_request")).toBe(true);
        expect(entryRows(s)).toBe(1);
        // failing in the transaction after the entry row is written (the history insert aborts): rolled back
        s.storage.sql.exec("CREATE TRIGGER fail_history BEFORE INSERT ON history BEGIN SELECT RAISE(ABORT, 'forced'); END");
        const f = await createApproval(s, await makeInput({ release: { ref: "ppdevitem00000000000000003" }, sessionRef: "1".repeat(16) }), deps()).catch((x: unknown) => x);
        expect(f).toBeInstanceOf(Error);
        s.storage.sql.exec("DROP TRIGGER fail_history");
        expect(entryRows(s)).toBe(1);
        expect(releaseRows(s)).toBe(1);
        expect(releaseEntryFor(s.storage, first.approvalId)).toEqual(RELEASE);
        // refused in the transaction by the create limits: rows only for the approvals that were created
        let created = 1;
        for (let i = 0; i < 20; i++) {
          const r = await createApproval(s, await makeInput({ release: { ref: `ppdevitem0000000000000010${i % 10}` }, targetValue: `t-${i}`, sessionRef: "2".repeat(16) }), deps()).catch((x: unknown) => x);
          if ((r as { status?: string }).status === "pending") created++;
          else if ((r as { status?: string }).status !== undefined) break;
        }
        expect(created).toBeLessThan(21);
        expect(entryRows(s)).toBe(created);
        expect(releaseRows(s)).toBe(created);
      },
      { clock: clock() },
    );
  });

  it("an idempotent retry with a different releaseRef is invalid_request", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const first = (await createApproval(s, await makeInput({ release: RELEASE }), deps())) as { approvalId: string };
        for (const release of [{ ref: RELEASE.ref, version: "8" }, { ref: RELEASE.ref }, { ref: "ppdevitem00000000000000002", version: "7" }, undefined]) {
          const e = await createApproval(s, await makeInput(release === undefined ? {} : { release }), deps()).catch((x: unknown) => x);
          expect(isRefusal(e, "invalid_request"), JSON.stringify(release)).toBe(true);
        }
        // and the other way round: a plain approval retried with a release
        const plain = await makeInput({ sessionRef: "fedcba9876543210" });
        await createApproval(s, plain, deps());
        const e = await createApproval(s, await makeInput({ sessionRef: "fedcba9876543210", release: RELEASE }), deps()).catch((x: unknown) => x);
        expect(isRefusal(e, "invalid_request")).toBe(true);
        // the first approval is untouched
        expect(releaseFor(s.storage, first.approvalId)).toEqual({ releaseRef: await releaseRefOf(RELEASE.ref, RELEASE.version), windowMs: 600_000 });
        expect(listPending(s).map((p) => p.approvalId)).toContain(first.approvalId);
      },
      { clock: clock() },
    );
  });

  it("a release at resolved tier 1 is invalid_request and stores nothing; tier 2 is created (P3-16, Mythos final L1)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const e = await createApproval(s, await makeInput({ tier: 1, release: RELEASE }), deps()).catch((x: unknown) => x);
        expect(isRefusal(e, "invalid_request")).toBe(true);
        expect(releaseRows(s)).toBe(0);
        expect(listPending(s)).toEqual([]);
        // the terms decide, not the request's own tier: a tier-2 request with tier-1 terms is refused too
        const lowered = await makeInput({ release: RELEASE });
        (lowered.terms as { tier: number }).tier = 1;
        expect(isRefusal(await createApproval(s, lowered, deps()).catch((x: unknown) => x), "invalid_request")).toBe(true);
        expect(listPending(s)).toEqual([]);
        // tier 2 is created; a tier-1 request without release is unaffected
        expect((await createApproval(s, await makeInput({ tier: 2, release: RELEASE }), deps())).status).toBe("pending");
        expect((await createApproval(s, await makeInput({ tier: 1, sessionRef: "1".repeat(16) }), deps())).status).toBe("pending");
        expect(releaseRows(s)).toBe(1);
      },
      { clock: clock() },
    );
  });

  it("a malformed release or release window is invalid_request and stores nothing", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const bad: Parameters<typeof makeInput>[0][] = [
          { release: { ref: "" } },
          { release: { ref: "a b" } },
          { release: { ref: "x".repeat(129) } },
          { release: { ref: ".." } },
          { release: { ref: "ok", version: "" } },
          { release: { ref: "ok", version: "v:1" } },
          { release: 42 as never },
          { release: { ref: "ok" }, releaseWindowSeconds: 59 },
          { release: { ref: "ok" }, releaseWindowSeconds: 901 },
          { release: { ref: "ok" }, releaseWindowSeconds: 600.5 },
          // the arrival check's own validateRelease (simplify A4): a symbol key or an accessor is refused too
          { release: { ref: "ok", [Symbol("extra")]: 1 } as never },
          { release: Object.defineProperty({}, "ref", { get: () => "ok", enumerable: true }) as never },
        ];
        for (const o of bad) {
          const e = await createApproval(s, await makeInput(o), deps()).catch((x: unknown) => x);
          expect(isRefusal(e, "invalid_request"), JSON.stringify(o)).toBe(true);
        }
        expect(releaseRows(s)).toBe(0);
        expect(listPending(s)).toEqual([]);
      },
      { clock: clock() },
    );
  });
});

describe("createApproval: once-grant life (P3-15, item 107)", () => {
  it("keeps the resolved onceGrantSeconds with the approval", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const r = (await createApproval(s, await makeInput({ onceGrantSeconds: 120 }), deps())) as { approvalId: string };
        expect(getForOwner(s, r.approvalId)!.policy.onceGrantSeconds).toBe(120);
      },
      { clock: clock() },
    );
  });

  it("a missing, malformed or out-of-bounds onceGrantSeconds, or one above the release window, is invalid_request and stores nothing", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const bad: Parameters<typeof makeInput>[0][] = [
          { onceGrantSeconds: 59 },
          { onceGrantSeconds: 901, releaseWindowSeconds: 900 },
          { onceGrantSeconds: 300.5 },
          { onceGrantSeconds: "300" as never },
          { onceGrantSeconds: 601, releaseWindowSeconds: 600 },
          { onceGrantSeconds: Number.NaN },
          { onceGrantSeconds: -60 },
          { onceGrantSeconds: 0 },
          { onceGrantSeconds: null as never },
        ];
        for (const o of bad) {
          const e = await createApproval(s, await makeInput(o), deps()).catch((x: unknown) => x);
          expect(isRefusal(e, "invalid_request"), JSON.stringify(o)).toBe(true);
        }
        const missing = await makeInput();
        delete (missing.terms as { onceGrantSeconds?: number }).onceGrantSeconds;
        expect(isRefusal(await createApproval(s, missing, deps()).catch((x: unknown) => x), "invalid_request")).toBe(true);
        expect(listPending(s)).toEqual([]);
      },
      { clock: clock() },
    );
  });

  it("an idempotent retry of an approval pending across the deploy (no snapshot onceGrantSeconds) at the same policy version is the existing approval (Mythos P315 L2)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const strip = (id: string) =>
          s.storage.sql.exec("UPDATE approval SET policy = json_remove(policy, '$.onceGrantSeconds') WHERE approvalId = ?", id);
        const old = (await createApproval(s, await makeInput(), deps())) as { approvalId: string };
        strip(old.approvalId);
        expect(((await createApproval(s, await makeInput(), deps())) as { approvalId: string }).approvalId).toBe(old.approvalId);
        // a release approval with a 120 s window: its legacy life is min(300, 120) = 120
        const RELEASE = { ref: "ppdevitem00000000000000001", version: "7" };
        const o = { sessionRef: "fedcba9876543210", release: RELEASE, releaseWindowSeconds: 120, onceGrantSeconds: 120 };
        const rel = (await createApproval(s, await makeInput(o), deps())) as { approvalId: string };
        strip(rel.approvalId);
        expect(((await createApproval(s, await makeInput(o), deps())) as { approvalId: string }).approvalId).toBe(rel.approvalId);
        expect(listPending(s).map((r) => r.approvalId).sort()).toEqual([old.approvalId, rel.approvalId].sort());
      },
      { clock: clock() },
    );
  });
});

// ---------------------------------------------------------------------------
// P4B-09 (plan D7, D8, D9, D35, D47; B7): the device release set on the approval row

describe("createApproval: device approvals (P4B-09)", () => {
  async function newPoint(): Promise<Uint8Array> {
    const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    return new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  }

  /** A create input as createDeviceApproval builds it (D9), for a fresh device and process key. */
  async function deviceInput(
    o: { contextState?: ContextState; script?: string; env?: { name: string; ref: string; field: string; version?: string }[]; deviceId?: string; recipientKey?: string; seed?: UserState; masking?: "off" } = {},
  ): Promise<CreateApprovalInput> {
    const point = await newPoint();
    const deviceId = o.deviceId ?? (await deviceIdOf(point));
    // the device row createApproval checks inside its insert transaction (fix round 1, item 1)
    if (o.seed !== undefined) {
      const r = insertDevice(o.seed, { deviceId, publicKey: b64urlEncode(point), name: "laptop-name-marker", assurance: "tpm", platform: "macos", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: ["*"] });
      if (!r.ok) throw new Error(r.code);
    }
    const recipientKey = o.recipientKey ?? b64urlEncode(await newPoint());
    const v = validateBinding({
      deviceId,
      recipientKey,
      cwd: "/home/u/secret-project",
      program: "/usr/bin/wrangler",
      argv: ["wrangler", "deploy", "--env", "prod-argv-marker"],
      env: o.env ?? [
        { name: "TOKEN", ref: "cf-prod-ref-marker", field: "credential" },
        { name: "ACCOUNT", ref: "cf-acct", field: "account id", version: "3" },
      ],
      passEnv: [],
      context: o.script === undefined ? [] : [{ name: "script", status: "collected", digestInput: b64urlEncode(new Uint8Array(32).fill(5)), facts: [["script files", o.script]] }],
      ...(o.masking !== undefined ? { masking: o.masking } : {}),
    });
    if (!v.ok) throw new Error(v.code);
    const shown = await buildDeviceDisplay(v.binding, { name: "laptop-name-marker", assurance: "tpm" });
    if (!shown.ok) throw new Error(shown.code);
    const requestDigest = await requestDigestHex(v.binding);
    const sessionRef = await sessionRefOf(deviceId, recipientKey);
    return {
      request: {
        caller: { principal: deviceId, sessionRef },
        capability: PP_CAPABILITY,
        target: { kind: PP_TARGET_KIND, value: deviceId },
        display: shown.display,
        requestDigest,
        displayDigest: shown.displayDigest,
        tier: 2,
        minTier: 2,
        grant: "once",
        channel: "push",
        action: shown.action,
        idempotencyKey: requestDigest + shown.displayDigest + sessionRef,
      },
      deployment: PP_DEPLOYMENT,
      provider: PP_PROVIDER,
      terms: { tier: 2, approvalTtlSeconds: 120, grant: "once", policyVersion: 1, releaseWindowSeconds: 600, onceGrantSeconds: 300, alwaysAsk: false },
      limits: { ...(await makeInput()).limits },
      approver: APPROVER,
      approverStale: false,
      tenant: { slug: "acme", host: HOST },
      deviceRelease: { binding: v.binding, contextState: o.contextState ?? "none", scriptState: scriptStateOf(v.binding) },
    };
  }

  type DeviceCols = { deviceId: string | null; deviceEntries: string | null; recipientKey: string | null; contextState: string | null; scriptState: string | null; deployment: string; releaseRef: string | null; releaseWindowMs: number | null };
  const colsOf = (s: UserState, id: string) =>
    s.storage.sql.exec<DeviceCols>("SELECT deviceId, deviceEntries, recipientKey, contextState, scriptState, deployment, releaseRef, releaseWindowMs FROM approval WHERE approvalId = ?", id).one();

  function expectInvalid(p: Promise<unknown>): Promise<void> {
    return p.then(
      (r) => {
        throw new Error(`expected invalid_request, got ${JSON.stringify(r)}`);
      },
      (e: unknown) => {
        expect(isRefusal(e, "invalid_request"), String(e)).toBe(true);
      },
    );
  }

  it("stores deviceId, the entries sorted by name, recipientKey, contextState, the set's releaseRef and the window; the binding is kept for release", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const input = await deviceInput({ contextState: "unbound-size", script: "3 files, program 0123456789ab (1 not bound: unreadable)", seed: s });
        const binding = input.deviceRelease!.binding;
        const r = (await createApproval(s, input, deps())) as { status: string; approvalId: string; tier: number };
        expect(r.status).toBe("pending");
        expect(r.tier).toBe(2);
        const c = colsOf(s, r.approvalId);
        expect(c.deployment).toBe("pp-device");
        expect(c.deviceId).toBe(binding.deviceId);
        expect(c.recipientKey).toBe(binding.recipientKey);
        expect(c.contextState).toBe("unbound-size");
        expect(c.scriptState).toBe("unbound-1");
        const entries = [
          { name: "ACCOUNT", ref: "cf-acct", version: "3", field: "account id" },
          { name: "TOKEN", ref: "cf-prod-ref-marker", field: "credential" },
        ];
        expect(JSON.parse(c.deviceEntries!)).toStrictEqual(entries);
        expect(c.releaseRef).toBe(await releaseSetRefOf(entries));
        expect(c.releaseWindowMs).toBe(600_000);
        // no plain vault entry on a device row: the page reads deviceEntries
        expect(rowById(s.storage.sql, r.approvalId)!.releaseEntry).toBeUndefined();
        expect(readDeviceBinding(s.storage.sql, r.approvalId)).toStrictEqual(JSON.parse(JSON.stringify(binding)));
      },
      { clock: clock() },
    );
  });

  it("the release columns: a device row has releaseRef and window but no entry; a plain release row has all four; a plain row none (S1-b simp-3 precondition)", async () => {
    type RelCols = { releaseRef: string | null; releaseWindowMs: number | null; releaseEntryRef: string | null; releaseEntryVersion: string | null };
    const relOf = (s: UserState, id: string) =>
      s.storage.sql.exec<RelCols>("SELECT releaseRef, releaseWindowMs, releaseEntryRef, releaseEntryVersion FROM approval WHERE approvalId = ?", id).one();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const dev = (await createApproval(s, await deviceInput({ seed: s }), deps())) as { status: string; approvalId: string };
        expect(dev.status).toBe("pending");
        const d = relOf(s, dev.approvalId);
        expect(typeof d.releaseRef).toBe("string");
        expect(d.releaseWindowMs).toBe(600_000);
        expect(d.releaseEntryRef).toBeNull();
        expect(d.releaseEntryVersion).toBeNull();
        const rel = { ref: "ppdevitem00000000000000001", version: "7" };
        const plainRel = (await createApproval(s, await makeInput({ release: rel, sessionRef: "1".repeat(16) }), deps())) as { status: string; approvalId: string };
        expect(plainRel.status).toBe("pending");
        expect(relOf(s, plainRel.approvalId)).toStrictEqual({
          releaseRef: await releaseRefOf(rel.ref, rel.version),
          releaseWindowMs: 600_000,
          releaseEntryRef: rel.ref,
          releaseEntryVersion: rel.version,
        });
        const plain = (await createApproval(s, await makeInput({ sessionRef: "2".repeat(16) }), deps())) as { status: string; approvalId: string };
        expect(relOf(s, plain.approvalId)).toStrictEqual({ releaseRef: null, releaseWindowMs: null, releaseEntryRef: null, releaseEntryVersion: null });
      },
      { clock: clock() },
    );
  });

  it("a device request whose device row is revoked or missing at insert time inserts nothing and pushes nothing: device_inactive, unavailable on createApproval (fix round 1, item 1)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const push = fakePush();
        const revoked = await deviceInput({ seed: s });
        revokeDevice(s, revoked.deviceRelease!.binding.deviceId);
        const missing = await deviceInput();
        for (const input of [revoked, missing]) {
          expect(await createApprovalFor(s, input, { fetch: push.fetch, auditPort: recordingPort() })).toStrictEqual({ status: "device_inactive" });
          await expect(createApproval(s, input, deps())).rejects.toThrow("papers-please: unavailable");
        }
        const tables = s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'approval'").toArray();
        if (tables.length > 0) expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n).toBe(0);
        expect(push.requests).toHaveLength(0);
      },
      { clock: clock() },
    );
  });

  it("an idempotent retry with the same device fields returns the open approval; other device fields under the same key are invalid_request", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const input = await deviceInput({ seed: s });
        const first = (await createApproval(s, input, deps())) as { approvalId: string };
        const again = (await createApproval(s, input, deps())) as { approvalId: string };
        expect(again.approvalId).toBe(first.approvalId);
        await expectInvalid(createApproval(s, { ...input, deviceRelease: { ...input.deviceRelease!, contextState: "bound" } }, deps()));
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n).toBe(1);
      },
      { clock: clock() },
    );
  });

  it("an idempotent retry identical but for the masking flag is not the same device request (sameDevice compares masking)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const input = await deviceInput({ seed: s });
        const first = (await createApproval(s, input, deps())) as { approvalId: string };
        // the open row's flag differs from the retry's binding (the digest binds it, so only a damaged row can get here)
        s.storage.sql.exec("UPDATE approval SET masking = 'off' WHERE approvalId = ?", first.approvalId);
        await expectInvalid(createApproval(s, input, deps()));
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n).toBe(1);
        // the flag back as the binding says: the retry is the same request again
        s.storage.sql.exec("UPDATE approval SET masking = NULL WHERE approvalId = ?", first.approvalId);
        expect(((await createApproval(s, input, deps())) as { approvalId: string }).approvalId).toBe(first.approvalId);
      },
      { clock: clock() },
    );
  });

  it("the ProviderApi path can never create a pp-device row or a row with a deviceId (D47)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const plain = await makeInput();
        // the reserved deployment without the device path
        await expectInvalid(createApproval(s, { ...plain, deployment: "pp-device" }, deps()));
        // the device release set under any other deployment or provider
        const dev = await deviceInput();
        await expectInvalid(createApproval(s, { ...dev, deployment: "gmail-test" }, deps()));
        await expectInvalid(createApproval(s, { ...dev, provider: "gmail" }, deps()));
        // the RPC surface the provider path uses refuses both outright
        const rpc = approvalsRpc(s, deps());
        await expectInvalid(rpc.createApproval(dev));
        await expectInvalid(rpc.createApproval({ ...plain, deployment: "pp-device" }));
        // P6: nor does it take a signing request, whatever else the input says
        const signLike = { deviceId: dev.deviceRelease!.binding.deviceId, facts: {} as never, publicKey: "AAAA" };
        await expectInvalid(rpc.createApproval({ ...plain, signRequest: signLike }));
        const { deviceRelease: _release, ...devNoRelease } = dev;
        await expectInvalid(rpc.createApproval({ ...devNoRelease, signRequest: signLike }));
        // a release set and a signing request together, or facts that are not the contract's checked facts: invalid_request
        await expectInvalid(createApproval(s, { ...dev, signRequest: signLike }, deps()));
        await expectInvalid(createApproval(s, { ...plain, signRequest: signLike }, deps()));
        // a provider caller presenting the pp provider, capability and a device target gets a plain row
        const lookalike = await makeInput({ capability: "pp:run" });
        const r = (await createApproval(s, { ...lookalike, provider: "pp", request: { ...lookalike.request, target: { kind: "device", value: dev.deviceRelease!.binding.deviceId } } }, deps())) as { approvalId: string };
        expect(colsOf(s, r.approvalId).deviceId).toBeNull();
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval WHERE deployment = 'pp-device' OR deviceId IS NOT NULL").one().n).toBe(0);
      },
      { clock: clock() },
    );
  });

  it("a device input whose D9 fields disagree with its binding is invalid_request and stores nothing", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const dev = await deviceInput();
        const other = await deviceInput();
        const r = dev.request;
        const bad: CreateApprovalInput[] = [
          { ...dev, request: { ...r, capability: "pp:other" } },
          { ...dev, request: { ...r, target: { kind: "message", value: r.target.value } } },
          { ...dev, request: { ...r, target: { kind: "device", value: other.deviceRelease!.binding.deviceId } } },
          { ...dev, request: { ...r, caller: { ...r.caller, principal: other.deviceRelease!.binding.deviceId } } },
          { ...dev, request: { ...r, caller: { ...r.caller, sessionRef: "0123456789abcdef" }, idempotencyKey: r.requestDigest + r.displayDigest + "0123456789abcdef" } },
          { ...dev, request: { ...r, minTier: 1 } },
          { ...dev, request: { ...r, release: { ref: "x" } } },
          { ...dev, request: { ...r, reason: "because" } },
          { ...dev, request: { ...r, caller: { ...r.caller, clientLabel: "label" } } },
          { ...dev, request: { ...r, requestDigest: "2".repeat(64), idempotencyKey: "2".repeat(64) + r.displayDigest + r.caller.sessionRef } },
          { ...dev, terms: { ...dev.terms, grant: { reuseSeconds: 60 } } },
          { ...dev, deviceRelease: { ...dev.deviceRelease!, contextState: "maybe" as ContextState } },
          // D65: a script state that is not one, or is not the binding's own
          { ...dev, deviceRelease: { ...dev.deviceRelease!, scriptState: "maybe" as ScriptState } },
          { ...dev, deviceRelease: { ...dev.deviceRelease!, scriptState: "bound" } },
          { ...dev, deviceRelease: { ...dev.deviceRelease!, scriptState: undefined as unknown as ScriptState } },
          { ...dev, deviceRelease: { ...dev.deviceRelease!, binding: structuredClone(dev.deviceRelease!.binding) } },
          { ...dev, deviceRelease: other.deviceRelease! },
        ];
        for (const input of bad) await expectInvalid(createApproval(s, input, deps()));
        expect(s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'approval'").toArray().length === 0 || s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n === 0).toBe(true);
      },
      { clock: clock() },
    );
  });

  it("a device approval's history and outbox carry no Display, argv, cwd, device name or ref (B7)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const port = recordingPort();
        const r = (await createApproval(s, await deviceInput({ seed: s }), { fetch: fakePush().fetch, auditPort: port })) as { approvalId: string };
        expect(listHistory(s, 50).map((h) => h.event)).toContain("approval.created");
        const dump = JSON.stringify([listHistory(s, 50), s.storage.sql.exec("SELECT * FROM audit_outbox").toArray(), port.rows]);
        for (const marker of ["prod-argv-marker", "secret-project", "laptop-name-marker", "cf-prod-ref-marker", "wrangler"]) expect(dump).not.toContain(marker);
        expect(r.approvalId).toBeTruthy();
      },
      { clock: clock() },
    );
  });

  it("the owner's view of a device approval carries contextState and the entries; a plain view has no device member", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const rpc = approvalsRpc(s, deps());
        const r = (await createApproval(s, await deviceInput({ contextState: "unbound-special", script: "4 files, program 0123456789ab (2 not bound: over 256 MiB, unreadable)", seed: s }), deps())) as { approvalId: string };
        const view = await rpc.viewApproval(r.approvalId);
        expect(view!.device).toStrictEqual({
          contextState: "unbound-special",
          scriptState: "unbound-2",
          masking: "on",
          entries: [
            { name: "ACCOUNT", ref: "cf-acct", version: "3", field: "account id", label: null },
            { name: "TOKEN", ref: "cf-prod-ref-marker", field: "credential", label: null },
          ],
        });
        const plainId = await newPending(s);
        const plain = await rpc.viewApproval(plainId);
        expect(plain).not.toHaveProperty("device");
        expect(Object.getPrototypeOf(view)).toBe(Object.prototype);
      },
      { clock: clock() },
    );
  });

  it("a device approval stores scriptState none without a script entry and bound with a bound one; a device row without it is damaged (D65)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const none = (await createApproval(s, await deviceInput({ seed: s }), deps())) as { approvalId: string };
        expect(colsOf(s, none.approvalId).scriptState).toBe("none");
        const bound = (await createApproval(s, await deviceInput({ script: "2 files, program 0123456789ab", seed: s }), deps())) as { approvalId: string };
        expect(colsOf(s, bound.approvalId).scriptState).toBe("bound");
        expect(deviceColumnsOf(s.storage.sql, bound.approvalId)!.scriptState).toBe("bound");
        // a device row whose scriptState is missing (written before D65's column) is half set: unavailable, fail closed
        s.storage.sql.exec("UPDATE approval SET scriptState = NULL WHERE approvalId = ?", bound.approvalId);
        expect(() => deviceColumnsOf(s.storage.sql, bound.approvalId)).toThrow("papers-please: unavailable");
      },
      { clock: clock() },
    );
  });

  // --- pp run --no-masking (NM4, NM8, NM10)

  const maskingOf = (s: UserState, id: string) => s.storage.sql.exec<{ masking: string | null }>("SELECT masking FROM approval WHERE approvalId = ?", id).one().masking;
  const ONE_ENV = [{ name: "TOKEN", ref: "cf-prod-ref-marker", field: "credential" }];
  const STANDING_ON = { enabled: true, maxDays: 90, minNotify: "history" as const, minAssurance: "tpm" as const, usesPerHour: 30, neverEntries: [] as string[] };

  /** A configured device row matching `input`'s binding exactly, with `masking: "off"` when asked. */
  async function deviceRowFor(s: UserState, input: CreateApprovalInput, masking?: "off"): Promise<string> {
    const { validateSpec, specDigest } = await import("../../src/standing/spec");
    const { createStandingInTx } = await import("../../src/user/standing");
    const { effects } = await import("../../src/user/approvals");
    const b = input.deviceRelease!.binding;
    const matcher = {
      callerKind: "device",
      deviceId: b.deviceId,
      cwd: { eq: b.cwd },
      program: { eq: b.program },
      requestLine: { eq: (input.request.display as { requestLine: string }).requestLine },
      env: b.env.map((e) => ({ ...e })),
      passEnv: [],
      conditions: [],
      ...(masking !== undefined ? { masking } : {}),
    };
    const ceilings = { maxDays: 90, minNotify: "history" as const, usesPerHour: 30 };
    const spec = validateSpec({ kind: "configured", matcher, life: { days: 7 }, limits: { usesPerHour: 10, notify: "push" } }, ceilings, s.now());
    const digest = await specDigest(spec);
    const credentialRef = (await import("../../src/util/lp")).ref12Sync("Y3JlZC0x");
    const r = s.storage.transactionSync(() => createStandingInTx(s, effects(), { spec, specDigest: digest, ceilings, now: s.now(), credentialRef, policyVersion: 1 }));
    if (!r.ok) throw new Error(r.reason);
    return r.standingId;
  }
  const withStanding = (i: CreateApprovalInput): CreateApprovalInput => ({ ...i, standing: { policy: STANDING_ON, alwaysAsk: false, device: { assurance: "tpm" } } });

  it("deviceReleaseOf takes masking from the validated binding into the columns, never from the input around it", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const off = (await createApproval(s, await deviceInput({ seed: s, masking: "off" }), deps())) as { status: string; approvalId: string };
        expect(off.status).toBe("pending");
        expect(maskingOf(s, off.approvalId)).toBe("off");
        expect(deviceColumnsOf(s.storage.sql, off.approvalId)!.masking).toBe("off");
        // the stored binding keeps its own member, so it re-validates unchanged at release
        expect(readDeviceBinding(s.storage.sql, off.approvalId)).toMatchObject({ masking: "off" });
        const onInput = await deviceInput({ seed: s });
        // a masking member anywhere but the validated binding is never read
        (onInput.deviceRelease as unknown as Record<string, unknown>).masking = "off";
        (onInput.request as unknown as Record<string, unknown>).masking = "off";
        const on = (await createApproval(s, onInput, deps())) as { status: string; approvalId: string };
        expect(on.status).toBe("pending");
        expect(maskingOf(s, on.approvalId)).toBeNull();
        expect(deviceColumnsOf(s.storage.sql, on.approvalId)!.masking).toBe("on");
        // an unmasked binding carried under a masked request digest is refused (the flag is bound into requestDigest)
        const masked = await deviceInput({ seed: s });
        const unmasked = await deviceInput({ deviceId: masked.deviceRelease!.binding.deviceId, recipientKey: masked.deviceRelease!.binding.recipientKey, masking: "off" });
        await expectInvalid(createApproval(s, { ...unmasked, request: { ...unmasked.request, requestDigest: masked.request.requestDigest } }, deps()));
      },
      { clock: clock() },
    );
  });

  it("standingFactsOf of a device request carries masking on or off from the binding, never from input", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        for (const masking of [undefined, "off"] as const) {
          const input = await deviceInput({ seed: s, ...(masking !== undefined ? { masking } : {}) });
          const b = input.deviceRelease!.binding;
          // the input says the opposite, and so do the columns: only the binding counts
          (input.request as unknown as Record<string, unknown>).masking = masking === "off" ? "on" : "off";
          (input.deviceRelease as unknown as Record<string, unknown>).masking = masking === "off" ? "on" : "off";
          const device = { columns: { deviceId: b.deviceId, entries: [], recipientKey: b.recipientKey, contextState: "none", scriptState: "none", masking: masking === "off" ? "on" : "off" }, releaseRef: "r", binding: b } as unknown as Parameters<typeof standingFactsOf>[2];
          const rec = { approvalId: "x" } as unknown as Parameters<typeof standingFactsOf>[1];
          const facts = standingFactsOf(input, rec, device) as unknown as Record<string, unknown>;
          expect(facts.callerKind).toBe("device");
          expect(facts.masking).toBe(masking ?? "on");
        }
      },
      { clock: clock() },
    );
  });

  it("an unmasked request is decided by an off row and not by a masked row; a masked request is not decided by an off row", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        // a masked row: an unmasked request of the same command goes to push
        const first = await deviceInput({ seed: s, env: ONE_ENV, masking: "off" });
        const deviceId = first.deviceRelease!.binding.deviceId;
        const maskedRow = await deviceRowFor(s, await deviceInput({ deviceId, env: ONE_ENV }));
        const r1 = (await createApprovalFor(s, withStanding(first), deps())) as { status: string; approvalId: string };
        expect(r1.status).toBe("pending");
        expect(rowById(s.storage.sql, r1.approvalId)).toMatchObject({ state: "pending", decidedBy: null });
        // the masked row still decides a masked request
        const r2 = (await createApprovalFor(s, withStanding(await deviceInput({ deviceId, env: ONE_ENV })), deps())) as { status: string; approvalId: string };
        expect(rowById(s.storage.sql, r2.approvalId)).toMatchObject({ state: "approved", decidedBy: { subject: maskedRow } });
        s.storage.sql.exec("DELETE FROM standing WHERE standingId = ?", maskedRow);
        // an off row: an unmasked request is decided, a masked one goes to push
        const offRow = await deviceRowFor(s, await deviceInput({ deviceId, env: ONE_ENV }), "off");
        const r3 = (await createApprovalFor(s, withStanding(await deviceInput({ deviceId, env: ONE_ENV, masking: "off" })), deps())) as { status: string; approvalId: string };
        expect(rowById(s.storage.sql, r3.approvalId)).toMatchObject({ state: "approved", decidedBy: { subject: offRow } });
        const r4 = (await createApprovalFor(s, withStanding(await deviceInput({ deviceId, env: ONE_ENV })), deps())) as { status: string; approvalId: string };
        expect(r4.status).toBe("pending");
        expect(rowById(s.storage.sql, r4.approvalId)).toMatchObject({ state: "pending", decidedBy: null });
      },
      { clock: clock() },
    );
  });

  it('the auto-approval of an unmasked request writes approval.approved with displaySnapshot { standingId, useNumber, usesInLastHour, notify, masking: "off" }; a masked one\'s snapshot has no masking key', async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const port = recordingPort();
        const first = await deviceInput({ seed: s, env: ONE_ENV, masking: "off" });
        const deviceId = first.deviceRelease!.binding.deviceId;
        const offRow = await deviceRowFor(s, first, "off");
        const maskedRow = await deviceRowFor(s, await deviceInput({ deviceId, env: ONE_ENV }));
        const off = (await createApprovalFor(s, withStanding(first), { fetch: fakePush().fetch, auditPort: port })) as { approvalId: string };
        const on = (await createApprovalFor(s, withStanding(await deviceInput({ deviceId, env: ONE_ENV })), { fetch: fakePush().fetch, auditPort: port })) as { approvalId: string };
        const approvedOf = (id: string) => listHistory(s, 100).find((h) => h.event === "approval.approved" && h.entry.approvalId === id)!.entry;
        expect(approvedOf(off.approvalId).displaySnapshot).toStrictEqual({ standingId: offRow, useNumber: 1, usesInLastHour: 1, notify: "push", masking: "off" });
        expect(approvedOf(on.approvalId).displaySnapshot).toStrictEqual({ standingId: maskedRow, useNumber: 1, usesInLastHour: 1, notify: "push" });
        // the created rows: the fixed flag only, no Display (B7)
        const createdOf = (id: string) => listHistory(s, 100).find((h) => h.event === "approval.created" && h.entry.approvalId === id)!.entry;
        expect(createdOf(off.approvalId).displaySnapshot).toStrictEqual({ masking: "off" });
        expect(createdOf(on.approvalId)).not.toHaveProperty("displaySnapshot");
        // the chain rows (forwarded to the tenant after the commit, named by approvalRef) carry the same
        await t.settle();
        const chain = (ev: string, id: string) => {
          const ref = rowById(s.storage.sql, id)!.approvalRef;
          const r = (port.rows as { event: string; approvalRef?: string; displaySnapshot?: unknown }[]).filter((e) => e.event === ev && e.approvalRef === ref);
          expect(r, `${ev} ${id}`).toHaveLength(1);
          return r[0]!;
        };
        expect(chain("approval.created", off.approvalId).displaySnapshot).toStrictEqual({ masking: "off" });
        expect(chain("approval.created", on.approvalId)).not.toHaveProperty("displaySnapshot");
        expect(chain("approval.approved", off.approvalId).displaySnapshot).toStrictEqual({ standingId: offRow, useNumber: 1, usesInLastHour: 1, notify: "push", masking: "off" });
        expect(chain("approval.approved", on.approvalId).displaySnapshot).toStrictEqual({ standingId: maskedRow, useNumber: 1, usesInLastHour: 1, notify: "push" });
      },
      { clock: clock() },
    );
  });

  it("ownerViewOf gives device.masking", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const rpc = approvalsRpc(s, deps());
        const off = (await createApproval(s, await deviceInput({ seed: s, masking: "off" }), deps())) as { approvalId: string };
        const on = (await createApproval(s, await deviceInput({ seed: s }), deps())) as { approvalId: string };
        expect((await rpc.viewApproval(off.approvalId))!.device!.masking).toBe("off");
        expect((await rpc.viewApproval(on.approvalId))!.device!.masking).toBe("on");
      },
      { clock: clock() },
    );
  });

  it("a plain approval creates no device_binding table and leaves the device columns NULL", async () => {
    await inUserDo(
      async (s) => {
        const id = await newPending(s);
        expect(colsOf(s, id)).toMatchObject({ deviceId: null, deviceEntries: null, recipientKey: null, contextState: null, scriptState: null });
        expect(s.storage.sql.exec("SELECT name FROM sqlite_master WHERE name = 'device_binding'").toArray()).toHaveLength(0);
      },
      { clock: clock() },
    );
  });
});

// Standing approvals Card E (S1, SA-R3): the ProviderApi path's RPC surface carries the standing input to the one hook,
// and a release request decided by a standing approval gets the release grant a human approval would write.
describe("createApproval: standing approvals (Card E)", () => {
  const ON = { enabled: true, maxDays: 90, minNotify: "history" as const, minAssurance: "tpm" as const, usesPerHour: 30, neverEntries: [] as string[] };
  const configured = (matcher: Record<string, unknown>) => ({ kind: "configured", matcher, life: { days: 7 }, limits: { usesPerHour: 10, notify: "push" } });
  const PM = { callerKind: "provider", deployment: "gmail-test", principal: PRINCIPAL, capability: { eq: "gmail.messages.delete" }, targetKind: "message", targetValue: { eq: "msg-1" } };

  async function row(s: UserState, matcher: Record<string, unknown>): Promise<string> {
    const { validateSpec, specDigest } = await import("../../src/standing/spec");
    const { createStandingInTx } = await import("../../src/user/standing");
    const { effects } = await import("../../src/user/approvals");
    const ceilings = { maxDays: 90, minNotify: "history" as const, usesPerHour: 30 };
    const spec = validateSpec(configured(matcher), ceilings, s.now());
    const digest = await specDigest(spec);
    // the seeded passkey created it (SA-R29: a row decides only while its creator is usable)
    const credentialRef = (await import("../../src/util/lp")).ref12Sync("Y3JlZC0x");
    const r = s.storage.transactionSync(() => createStandingInTx(s, effects(), { spec, specDigest: digest, ceilings, now: s.now(), credentialRef, policyVersion: 1 }));
    if (!r.ok) throw new Error(r.reason);
    return r.standingId;
  }

  it("the ApprovalsRpc createApproval passes the standing input to the hook (the ProviderApi path)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const id = await row(s, PM);
        const r = await approvalsRpc(s, deps()).createApproval({ ...(await makeInput()), standing: { policy: ON, alwaysAsk: false } });
        expect(r).toMatchObject({ status: "pending", notified: 0 });
        expect(rowById(s.storage.sql, (r as { approvalId: string }).approvalId)).toMatchObject({ state: "approved", decidedBy: { subject: id } });
      },
      { clock: clock() },
    );
  });

  it("a release request decided by a standing approval gets the release grant a human approval writes", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        await row(s, { ...PM, release: { ref: { eq: "vault-ref-1" }, version: "3" } });
        const r = await createApproval(s, { ...(await makeInput({ release: { ref: "vault-ref-1", version: "3" } })), standing: { policy: ON, alwaysAsk: false } }, deps());
        const id = (r as { approvalId: string }).approvalId;
        const g = s.storage.sql.exec<{ mode: string; releaseRef: string | null; releaseNotAfter: number | null; expiresAt: number; createdAt: number }>('SELECT mode, releaseRef, releaseNotAfter, expiresAt, createdAt FROM "grant" WHERE approvalId = ?', id).one();
        expect(g.mode).toBe("once");
        expect(g.releaseRef).toBe(await releaseRefOf("vault-ref-1", "3"));
        expect(g.releaseNotAfter).toBe(g.createdAt + 600_000);
        expect(g.expiresAt).toBe(g.createdAt + 300_000);
      },
      { clock: clock() },
    );
  });

  it("the single release is read once: a caller that changes its release after the call is matched on the one stored (SEC F1)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        // never auto-approve entry A; a row names entry B
        const id = await row(s, { ...PM, release: { ref: { eq: "vault-ref-b" } } });
        const release = { ref: "vault-ref-a" };
        const pending = createApproval(s, { ...(await makeInput({ release })), standing: { policy: { ...ON, neverEntries: ["vault-ref-a"] }, alwaysAsk: false } }, deps());
        // after the synchronous prologue: the caller's release now names B
        await Promise.resolve();
        release.ref = "vault-ref-b";
        const r = (await pending) as { status: string; approvalId: string };
        expect(r.status).toBe("pending");
        const rec = rowById(s.storage.sql, r.approvalId)!;
        expect(rec).toMatchObject({ state: "pending", decidedBy: null });
        expect(rec.releaseEntry).toEqual({ ref: "vault-ref-a" });
        expect(rec.release!.releaseRef).toBe(await releaseRefOf("vault-ref-a", undefined));
        expect(s.storage.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM "grant"').one().n).toBe(0);
        expect(s.storage.sql.exec<{ uses: number }>("SELECT uses FROM standing WHERE standingId = ?", id).one().uses).toBe(0);
      },
      { clock: clock() },
    );
  });
});

describe("createApproval: site release sets (RS-08)", () => {
  const SITE = "example.com";
  const ENTRIES: SiteReleaseEntry[] = [
    { host: "example.com", ref: "ppdevitem00000000000000001" },
    { host: "login.example.com", ref: "ppdevitem00000000000000002", version: "3" },
  ];
  /** A set request as `validateRequest` would pass it: target kind `site`, one Display item per entry host, in entry order. */
  async function setInput(o: Parameters<typeof makeInput>[0] = {}, releases: SiteReleaseEntry[] = ENTRIES, target: { kind: string; value: string } = { kind: SITE_TARGET_KIND, value: SITE }): Promise<CreateApprovalInput> {
    const base = await makeInput(o);
    return { ...base, request: { ...base.request, target, display: { headline: `Sign in to ${SITE}`, facts: {}, items: releases.map((e) => e.host) }, releases } };
  }
  const denied = (s: UserState) => ({
    outcome: "denied" as const,
    actor: { issuer: "https://idp.example", subject: "alice" },
    assurance: { userVerified: false, authTime: Math.floor(s.now() / 1000), method: "session" as const },
    evidence: null,
  });
  const siteRows = (s: UserState) => {
    try {
      return s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval WHERE siteEntries IS NOT NULL").one().n;
    } catch {
      return 0;
    }
  };

  it("a set approval stores its entries and its set ref", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const r = (await createApproval(s, await setInput({ releaseWindowSeconds: 300 }), deps())) as { status: string; approvalId: string };
        expect(r.status).toBe("pending");
        const rec = rowById(s.storage.sql, r.approvalId)!;
        expect(rec.targetKind).toBe(SITE_TARGET_KIND);
        expect(rec.targetValue).toBe(SITE);
        expect(rec.release).toEqual({ releaseRef: await siteReleaseSetRefOf(SITE, ENTRIES), windowMs: 300_000 });
        expect(rec.siteEntries).toEqual(ENTRIES);
        expect(rec.releaseEntry).toBeUndefined();
        expect(rec.grantSpec).toEqual({ mode: "once" });
        expect(siteRows(s)).toBe(1);
      },
      { clock: clock() },
    );
  });

  it("the same set retried with the same idempotency key returns the same approval; a changed set with the same key is refused", async () => {
    await inUserDo(
      async (s, t) => {
        await enrolled(s);
        const push = fakePush();
        const first = (await createApproval(s, await setInput(), deps(push))) as { approvalId: string };
        const again = (await createApproval(s, await setInput(), deps(push))) as { approvalId: string };
        expect(again.approvalId).toBe(first.approvalId);
        await t.settle();
        expect(push.requests).toHaveLength(1);
        const changed: SiteReleaseEntry[][] = [
          [ENTRIES[0]!, { ...ENTRIES[1]!, version: "4" }],
          [ENTRIES[0]!, { host: "login.example.com", ref: "ppdevitem00000000000000002" }],
          [{ host: "example.com", ref: "ppdevitem00000000000000009" }, ENTRIES[1]!],
          [ENTRIES[0]!, { host: "auth.example.com", ref: "ppdevitem00000000000000002", version: "3" }].sort((a, b) => (a.host < b.host ? -1 : 1)),
          [...ENTRIES, { host: "www.example.com", ref: "ppdevitem00000000000000003" }],
        ];
        for (const releases of changed) {
          const e = await createApproval(s, await setInput({}, releases), deps(push)).catch((x: unknown) => x);
          expect(isRefusal(e, "invalid_request"), JSON.stringify(releases)).toBe(true);
        }
        // a single release (or none) under the same key is refused too: another target and another releaseRef
        for (const o of [{ release: { ref: ENTRIES[0]!.ref } }, {}]) {
          const e = await createApproval(s, await makeInput(o), deps(push)).catch((x: unknown) => x);
          expect(isRefusal(e, "invalid_request"), JSON.stringify(o)).toBe(true);
        }
        expect(listPending(s).map((p) => p.approvalId)).toEqual([first.approvalId]);
        // the key covers the hosts (through the Display) but not the refs or versions: the replays above share it,
        // and none of them mixed into or replaced the first set (rev-rs06 O1)
        expect(rowById(s.storage.sql, first.approvalId)!.siteEntries).toEqual(ENTRIES);
        expect(rowById(s.storage.sql, first.approvalId)!.release).toEqual({ releaseRef: await siteReleaseSetRefOf(SITE, ENTRIES), windowMs: 600_000 });
        expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n).toBe(1);
      },
      { clock: clock() },
    );
  });

  it("the stored entries are the ones the stored set ref digests, even when the caller changes its entries after the call (rev-rs08 F1)", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const releases: SiteReleaseEntry[] = ENTRIES.map((e) => ({ ...e }));
        const i = await setInput({}, releases);
        const target = i.request.target as { kind: string; value: string };
        const pending = createApproval(s, i, deps());
        // after the synchronous prologue: another valid set on the same site, and another site
        await Promise.resolve();
        releases[1] = { host: "login.example.com", ref: "ppdevitem00000000000000099" };
        releases[0]!.ref = "ppdevitem00000000000000098";
        target.value = "example.org";
        const r = (await pending) as { status: string; approvalId: string };
        expect(r.status).toBe("pending");
        const rec = rowById(s.storage.sql, r.approvalId)!;
        expect(rec.targetValue).toBe(SITE);
        expect(rec.siteEntries).toEqual(ENTRIES);
        expect(rec.release!.releaseRef).toBe(await siteReleaseSetRefOf(rec.targetValue, rec.siteEntries!));
      },
      { clock: clock() },
    );
  });

  it("a set counts once towards createdPer10Min, createdPerDay, createdPerDeploymentPer10Min and openPerUser", async () => {
    for (const key of ["openPerUser", "createdPer10Min", "createdPerDay", "createdPerDeploymentPer10Min"] as const) {
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const limits = { [key]: 2 };
          // a set of three hosts is one request
          const three: SiteReleaseEntry[] = [...ENTRIES, { host: "www.example.com", ref: "ppdevitem00000000000000003" }];
          expect((await createApproval(s, await setInput({ limits }, three), deps())).status, key).toBe("pending");
          expect((await createApproval(s, await makeInput({ limits, targetValue: "m1" }), deps())).status, key).toBe("pending");
          expect(await createApproval(s, await makeInput({ limits, targetValue: "m2" }), deps()), key).toMatchObject({ status: "rate_limited" });
          expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM approval").one().n, key).toBe(2);
        },
        { clock: clock() },
      );
    }
  });

  it("a declined set is one denial: one cool-down on its site target and one count towards the session lock", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const limits = { sessionLockAfterDenials: 2 };
        const set = (await createApproval(s, await setInput({ limits }), deps())) as { approvalId: string };
        expect(applyDecision(s, { approvalId: set.approvalId, decision: denied(s), actorUserId: s.who.userId })).toMatchObject({ ok: true, state: "denied" });
        // the set is cooling down; another request of the session is not locked
        expect(await createApproval(s, await setInput({ limits, requestDigest: "c".repeat(64) }), deps())).toMatchObject({ status: "cooling_down" });
        const plain = (await createApproval(s, await makeInput({ limits, targetValue: "m1" }), deps())) as { status: string; approvalId: string };
        expect(plain.status).toBe("pending");
        // the second denial locks the session: the set counted exactly one
        expect(applyDecision(s, { approvalId: plain.approvalId, decision: denied(s), actorUserId: s.who.userId })).toMatchObject({ ok: true });
        expect(await createApproval(s, await makeInput({ limits, targetValue: "m2" }), deps())).toMatchObject({ status: "session_locked" });
      },
      { clock: clock() },
    );
  });

  it("a malformed set, or a set without a site target, a once grant, tier 2 or its Display items, is invalid_request and stores nothing", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const cases: [string, () => Promise<CreateApprovalInput>][] = [
          ["host target", () => setInput({}, ENTRIES, { kind: "host", value: SITE })],
          ["message target", () => setInput({}, ENTRIES, { kind: "message", value: SITE })],
          ["site target without releases", async () => {
            const i = await makeInput();
            return { ...i, request: { ...i.request, target: { kind: SITE_TARGET_KIND, value: SITE } } };
          }],
          ["release and releases", async () => {
            const i = await setInput();
            return { ...i, request: { ...i.request, release: { ref: "ppdevitem00000000000000001" } } };
          }],
          ["one entry", () => setInput({}, [ENTRIES[0]!])],
          ["unsorted", () => setInput({}, [ENTRIES[1]!, ENTRIES[0]!])],
          ["host outside the site", () => setInput({}, [ENTRIES[0]!, { host: "example.org", ref: "ppdevitem00000000000000002" }])],
          ["public suffix site", () => setInput({}, [{ host: "a.github.io", ref: "r1" }, { host: "b.github.io", ref: "r2" }], { kind: SITE_TARGET_KIND, value: "github.io" })],
          ["reusable grant", () => setInput({ grant: { reuseSeconds: 3600 } })],
          // the request's own grant offer, with once terms (rev-rs08 F5)
          ["reusable request grant", async () => {
            const i = await setInput();
            return { ...i, request: { ...i.request, grant: { maxReuseSeconds: 3600 } } };
          }],
          ["tier 1", () => setInput({ tier: 1 })],
          ["release window", () => setInput({ releaseWindowSeconds: 59 })],
          ["Display items", async () => {
            const i = await setInput();
            return { ...i, request: { ...i.request, display: { headline: "x", facts: {}, items: [ENTRIES[0]!.host] } } };
          }],
        ];
        for (const [name, make] of cases) {
          const e = await createApproval(s, await make(), deps()).catch((x: unknown) => x);
          expect(isRefusal(e, "invalid_request"), name).toBe(true);
        }
        expect(siteRows(s)).toBe(0);
        expect(listPending(s)).toEqual([]);
      },
      { clock: clock() },
    );
  });

  describe("standing approvals", () => {
    const ON = { enabled: true, maxDays: 90, minNotify: "history" as const, minAssurance: "tpm" as const, usesPerHour: 30, neverEntries: [] as string[] };
    const CEILINGS = { maxDays: 90, minNotify: "history" as const, usesPerHour: 30 };
    /** A host-kind standing row matching any host on the deployment, principal and capability, without a release. */
    const HOST_ROW = { callerKind: "provider", deployment: "gmail-test", principal: PRINCIPAL, capability: { eq: "gmail.messages.delete" }, targetKind: "host", targetValue: { re: ".*" } };

    async function hostRow(s: UserState, matcher: Record<string, unknown> = HOST_ROW): Promise<string> {
      const { validateSpec, specDigest } = await import("../../src/standing/spec");
      const { createStandingInTx } = await import("../../src/user/standing");
      const { effects } = await import("../../src/user/approvals");
      const spec = validateSpec({ kind: "configured", matcher, life: { days: 7 }, limits: { usesPerHour: 10, notify: "push" } }, CEILINGS, s.now());
      const digest = await specDigest(spec);
      const credentialRef = (await import("../../src/util/lp")).ref12Sync("Y3JlZC0x");
      const r = s.storage.transactionSync(() => createStandingInTx(s, effects(), { spec, specDigest: digest, ceilings: CEILINGS, now: s.now(), credentialRef, policyVersion: 1 }));
      if (!r.ok) throw new Error(r.reason);
      return r.standingId;
    }
    const hostInput = async (o: Parameters<typeof makeInput>[0] = {}) => {
      const i = await makeInput(o);
      return { ...i, request: { ...i.request, target: { kind: "host", value: SITE } } };
    };

    /** A set row naming exactly ENTRIES on SITE (SR1): eq refs, the second entry's version pinned. */
    const SET_ROW = {
      ...HOST_ROW,
      targetKind: SITE_TARGET_KIND,
      targetValue: { eq: SITE },
      releases: [
        { host: "example.com", ref: { eq: "ppdevitem00000000000000001" } },
        { host: "login.example.com", ref: { eq: "ppdevitem00000000000000002" }, version: "3" },
      ],
    };
    const standingOf = (s: UserState) => listHistory(s, 200).filter((h) => h.event.startsWith("standing."));
    const usesOf = (s: UserState, id: string) => s.storage.sql.exec<{ uses: number }>("SELECT uses FROM standing WHERE standingId = ?", id).one().uses;
    const on = { policy: ON, alwaysAsk: false };

    it("standingPreExclusionOf: a set is no longer pre-excluded; a stale owner, then a credential change, still are", async () => {
      const plain = (await hostInput()).request;
      const set = (await setInput()).request;
      expect(standingPreExclusionOf(plain, false)).toBeUndefined();
      // SR5: neither signal of a set excludes it any more; the matcher decides it
      expect(standingPreExclusionOf(set, false)).toBeUndefined();
      const { releases: _r, ...siteOnly } = set;
      expect(standingPreExclusionOf(siteOnly, false)).toBeUndefined();
      // order: approverStale, then credentialChange
      expect(standingPreExclusionOf(set, true)).toBe("approverStale");
      expect(standingPreExclusionOf({ ...set, category: "credential_change" }, true)).toBe("approverStale");
      expect(standingPreExclusionOf({ ...set, category: "credential_change" }, false)).toBe("credentialChange");
      expect(standingPreExclusionOf({ ...plain, category: "credential_change" }, false)).toBe("credentialChange");
    });

    it("a set is decided by a standing row that names exactly that set: approved, one once grant carrying the set's releaseRef and hosts, one use counted, approval.created and approval.approved recorded once", async () => {
      await inUserDo(
        async (s, t) => {
          await enrolled(s);
          const push = fakePush();
          const port = recordingPort();
          const id = await hostRow(s, SET_ROW);
          const r = (await createApproval(s, { ...(await setInput()), standing: on }, { fetch: push.fetch, auditPort: port })) as { status: string; approvalId: string; notified: number };
          // today's pending answer with no approval push (the row's own notice of the use is its notify level, push)
          expect(r).toMatchObject({ status: "pending", notified: 0 });
          await t.settle();
          // the row's notify level is push (above the tenant's history floor): exactly one push, the use notice
          expect(push.requests).toHaveLength(1);
          const sent = (await decryptJson(push.requests[0]!)) as { notification: { title: string; navigate: string } };
          expect(sent.notification.title).toBe("Approved by a standing approval");
          expect(sent.notification.title).not.toBe("Approval pending");
          expect(sent.notification.navigate).toBe(`https://${HOST}/r/${r.approvalId}`);
          expect(rowById(s.storage.sql, r.approvalId)).toMatchObject({ state: "approved", decidedBy: { subject: id }, siteEntries: ENTRIES });
          const grants = s.storage.sql.exec<{ mode: string; releaseRef: string; releaseHosts: string }>('SELECT mode, releaseRef, releaseHosts FROM "grant" WHERE approvalId = ?', r.approvalId).toArray();
          expect(grants).toEqual([{ mode: "once", releaseRef: await siteReleaseSetRefOf(SITE, ENTRIES), releaseHosts: JSON.stringify(ENTRIES.map((e) => e.host)) }]);
          expect(s.storage.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM "grant"').one().n).toBe(1);
          // one use for the whole set, not one per host
          expect(usesOf(s, id)).toBe(1);
          expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_use WHERE standingId = ?", id).one().n).toBe(1);
          const events = listHistory(s, 50).filter((h) => h.approvalId === r.approvalId).map((h) => h.event);
          expect(events.filter((e) => e === "approval.created")).toHaveLength(1);
          expect(events.filter((e) => e === "approval.approved")).toHaveLength(1);
          expect(port.rows.filter((x) => x.event === "approval.approved")).toHaveLength(1);
          expect(standingOf(s).filter((h) => h.event === "standing.excluded" || h.event === "standing.limited")).toHaveLength(0);
        },
        { clock: clock() },
      );
    });

    it("a set is not decided by a host-kind row without releases, by a row with release, or by a set row that differs in one host, ref or version: pending, no standing line", async () => {
      const [first, second] = SET_ROW.releases;
      const rows: [string, Record<string, unknown>][] = [
        ["host-kind row without releases", HOST_ROW],
        ["host-kind row with release", { ...HOST_ROW, release: { ref: { eq: "ppdevitem00000000000000001" } } }],
        ["another host", { ...SET_ROW, releases: [first, { ...second, host: "www.example.com" }] }],
        ["another ref", { ...SET_ROW, releases: [first, { ...second, ref: { eq: "ppdevitem00000000000000009" } }] }],
        ["another version", { ...SET_ROW, releases: [first, { ...second, version: "4" }] }],
        ["a host more", { ...SET_ROW, releases: [first, second, { host: "www.example.com", ref: { eq: "ppdevitem00000000000000003" } }] }],
      ];
      for (const [name, matcher] of rows) {
        await inUserDo(
          async (s) => {
            await enrolled(s);
            const id = await hostRow(s, matcher);
            const r = (await createApproval(s, { ...(await setInput()), standing: on }, deps())) as { status: string; approvalId: string };
            expect(r.status, name).toBe("pending");
            expect(rowById(s.storage.sql, r.approvalId), name).toMatchObject({ state: "pending", decidedBy: null });
            expect(s.storage.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM "grant"').one().n, name).toBe(0);
            expect(usesOf(s, id), name).toBe(0);
            expect(standingOf(s).filter((h) => h.event !== "standing.created"), name).toEqual([]);
          },
          { clock: clock() },
        );
      }
    });

    it("a credential_change set is excluded with credentialChange against the matching row", async () => {
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const id = await hostRow(s, SET_ROW);
          const i = await setInput();
          const r = (await createApproval(s, { ...i, request: { ...i.request, category: "credential_change" }, standing: on }, deps())) as { status: string; approvalId: string };
          expect(r.status).toBe("pending");
          expect(rowById(s.storage.sql, r.approvalId)).toMatchObject({ state: "pending", decidedBy: null });
          expect(usesOf(s, id)).toBe(0);
          const excluded = standingOf(s).filter((h) => h.event === "standing.excluded");
          expect(excluded.map((h) => h.entry.state)).toEqual(["credentialChange"]);
        },
        { clock: clock() },
      );
    });

    it("the facts come from the stored record: a request whose input releases differ from the stored siteEntries is matched on the stored ones", async () => {
      // the row names the stored set; the caller changes its input after the call (as rev-rs08 F1)
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const id = await hostRow(s, SET_ROW);
          const releases: SiteReleaseEntry[] = ENTRIES.map((e) => ({ ...e }));
          const i = await setInput({}, releases);
          const target = i.request.target as { kind: string; value: string };
          const pending = createApproval(s, { ...i, standing: on }, deps());
          await Promise.resolve();
          releases[0]!.ref = "ppdevitem00000000000000098";
          releases[1] = { host: "www.example.com", ref: "ppdevitem00000000000000099" };
          target.value = "example.org";
          const r = (await pending) as { approvalId: string };
          expect(rowById(s.storage.sql, r.approvalId)).toMatchObject({ state: "approved", decidedBy: { subject: id }, siteEntries: ENTRIES, targetValue: SITE });
        },
        { clock: clock() },
      );
      // and the other way: a row naming the changed set does not decide the stored one
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const id = await hostRow(s, { ...SET_ROW, releases: [{ host: "example.com", ref: { eq: "ppdevitem00000000000000098" } }, SET_ROW.releases[1]] });
          const releases: SiteReleaseEntry[] = ENTRIES.map((e) => ({ ...e }));
          const pending = createApproval(s, { ...(await setInput({}, releases)), standing: on }, deps());
          await Promise.resolve();
          releases[0]!.ref = "ppdevitem00000000000000098";
          const r = (await pending) as { approvalId: string };
          expect(rowById(s.storage.sql, r.approvalId)).toMatchObject({ state: "pending", siteEntries: ENTRIES });
          expect(usesOf(s, id)).toBe(0);
        },
        { clock: clock() },
      );
    });

    it("standingFactsOf: a record whose set and target kind disagree has no facts (the step's fault branch)", async () => {
      // createApproval never builds such a record (check() ties a set to the site kind, and the step reads only the
      // record it built), so the step cannot be driven with one; the defence of standingFactsOf is pinned here: an
      // inconsistent record has no facts, on which the standing step ends as a fault
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const id = await hostRow(s, SET_ROW);
          const r = (await createApproval(s, { ...(await setInput()), standing: on }, deps())) as { approvalId: string };
          const rec = rowById(s.storage.sql, r.approvalId)!;
          const input = await setInput();
          const facts = standingFactsOf(input, rec, null);
          expect(facts).toMatchObject({ callerKind: "provider", targetKind: SITE_TARGET_KIND, targetValue: SITE, releases: ENTRIES });
          // fresh copies, never the stored or input objects
          const got = (facts as { releases: readonly SiteReleaseEntry[] }).releases;
          expect(got).not.toBe(rec.siteEntries);
          for (const [k, e] of got.entries()) expect(e).not.toBe(rec.siteEntries![k]);
          expect(standingFactsOf(input, { ...rec, targetKind: "host" }, null)).toBeNull();
          const { siteEntries: _e, ...noSet } = rec;
          expect(standingFactsOf(input, noSet, null)).toBeNull();
          expect(usesOf(s, id)).toBe(1);
        },
        { clock: clock() },
      );
    });

    it("a stored standing row that names the site kind is read as damaged, so it decides no set (rev-rs08 F3)", async () => {
      await inUserDo(
        async (s) => {
          await enrolled(s);
          const id = await hostRow(s);
          // a row written by SQL (as before RS-05, or damaged) whose matcher names the site kind
          const stored = s.storage.sql.exec<{ spec: string }>("SELECT spec FROM standing WHERE standingId = ?", id).one().spec;
          const site = JSON.stringify({ ...JSON.parse(stored), matcher: { ...JSON.parse(stored).matcher, targetKind: SITE_TARGET_KIND, targetValue: { eq: SITE } } });
          s.storage.sql.exec("UPDATE standing SET spec = ? WHERE standingId = ?", site, id);
          const { liveRowsInTx, isDamaged } = await import("../../src/user/standing");
          const rows = liveRowsInTx(s.storage.sql, "provider", s.now(), CEILINGS as never);
          expect(rows).toHaveLength(1);
          expect(isDamaged(rows[0]!)).toBe(true);
          // so the set is never decided by it; the row is reported unavailable (spec.ts refuses the site kind
          // without releases, SR2)
          const r = (await createApproval(s, { ...(await setInput()), standing: { policy: ON, alwaysAsk: false } }, deps())) as { status: string; approvalId: string };
          expect(r.status).toBe("pending");
          expect(rowById(s.storage.sql, r.approvalId)).toMatchObject({ state: "pending", decidedBy: null });
          expect(s.storage.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM "grant"').one().n).toBe(0);
          expect(s.storage.sql.exec<{ uses: number }>("SELECT uses FROM standing WHERE standingId = ?", id).one().uses).toBe(0);
        },
        { clock: clock() },
      );
    });

    it("a host-kind single release decided by a standing approval gets the target host as its release hosts", async () => {
      await inUserDo(
        async (s) => {
          await enrolled(s);
          await hostRow(s, { ...HOST_ROW, release: { ref: { eq: "vault-ref-1" }, version: "3" } });
          const r = (await createApproval(s, { ...(await hostInput({ release: { ref: "vault-ref-1", version: "3" } })), standing: { policy: ON, alwaysAsk: false } }, deps())) as { approvalId: string };
          const g = s.storage.sql.exec<{ releaseRef: string; releaseHosts: string | null }>('SELECT releaseRef, releaseHosts FROM "grant" WHERE approvalId = ?', r.approvalId).one();
          expect(g).toEqual({ releaseRef: await releaseRefOf("vault-ref-1", "3"), releaseHosts: JSON.stringify([SITE]) });
        },
        { clock: clock() },
      );
    });
  });
});

describe("the owner's view of a signing approval carries no key label (final reviews: item 4 and sec-final L3)", async () => {
  const { ownerViewOf } = await import("../../src/user/create-service");
  const { storeEntryLabels } = await import("../../src/user/entry-labels");
  const { ensureUserSchema } = await import("../../src/storage/migrate");
  const { sshSign, stored } = await import("../site/approval-views");

  it("a label stored for the key's entry ref is not shown: nothing binds an entry title to the verified public key", async () => {
    await inUserDo(async (s) => {
      const sql = s.storage.sql;
      ensureUserSchema(sql);
      const signRequest = sshSign("login").sign!;
      const rec = stored({ deployment: "pp-device", provider: "pp", capability: "pp:ssh-sign", targetKind: "ssh-sign", targetValue: signRequest.key.fingerprint, signRequest });
      storeEntryLabels(sql, [{ ref: signRequest.entryRef, label: "Work laptop key" }], 2);
      const view = ownerViewOf(sql, rec);
      expect(Object.keys(view)).not.toContain("signKeyLabel");
      expect(JSON.stringify(view)).not.toContain("Work laptop key");
      expect(view.sign).toEqual(signRequest);
    });
  });
});

describe("a signing approval's vault key title (plan 2026-12-18 ssh key title)", async () => {
  const { buildSignDisplay, checkSignRequest, readSignRequest, PP_SIGN_CAPABILITY, SSH_SIGN_TARGET_KIND } = await import("@papers-please/contract");
  const { storedSignRequestOf, signSessionRefOf } = await import("../../src/user/create-service");
  const { readStoredSignRequest } = await import("../../src/user/approvals");
  const { loginWire, signBody } = await import("../support/ssh-sign");

  async function newPoint(): Promise<Uint8Array> {
    const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    return new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
  }

  /** A signing create input as `createSignApproval` builds it, with `keyLabel` in its sign part when given (`display` from `displayLabel`). */
  async function signInput(s: UserState, o: { keyLabel?: unknown; displayLabel?: string } = {}): Promise<CreateApprovalInput> {
    const point = await newPoint();
    const deviceId = await deviceIdOf(point);
    const r = insertDevice(s, { deviceId, publicKey: b64urlEncode(point), name: "laptop-name-marker", assurance: "tpm", platform: "macos", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: ["*"] });
    if (!r.ok) throw new Error(r.code);
    const { wire } = await loginWire();
    const body = await signBody(deviceId, wire);
    const read = readSignRequest(wire);
    if (!read.ok) throw new Error(read.code);
    const checked = await checkSignRequest(read.sign, ["ssh-ed25519"]);
    if (!checked.ok) throw new Error(checked.code);
    const facts = checked.facts;
    const shown = await buildSignDisplay(facts, { name: "laptop-name-marker", assurance: "tpm" }, o.displayLabel);
    const sessionRef = await signSessionRefOf(deviceId, body.requestDigest);
    return {
      request: {
        caller: { principal: deviceId, sessionRef },
        capability: PP_SIGN_CAPABILITY,
        target: { kind: SSH_SIGN_TARGET_KIND, value: facts.key.fingerprint },
        display: shown.display,
        requestDigest: body.requestDigest,
        displayDigest: shown.displayDigest,
        tier: 2,
        minTier: 2,
        grant: "once",
        channel: "push",
        action: shown.action,
        idempotencyKey: body.requestDigest + shown.displayDigest + sessionRef,
      },
      deployment: PP_DEPLOYMENT,
      provider: PP_PROVIDER,
      terms: { tier: 2, approvalTtlSeconds: 120, grant: "once", policyVersion: 1, releaseWindowSeconds: 600, onceGrantSeconds: 300, alwaysAsk: false },
      limits: { ...(await makeInput()).limits },
      approver: APPROVER,
      approverStale: false,
      tenant: { slug: "acme", host: HOST },
      signRequest: { deviceId, facts, publicKey: wire.publicKey as string, ...(Object.hasOwn(o, "keyLabel") ? { keyLabel: o.keyLabel as string } : {}) },
    };
  }

  function expectInvalid(p: Promise<unknown>): Promise<void> {
    return p.then(
      (r) => {
        throw new Error(`expected invalid_request, got ${JSON.stringify(r)}`);
      },
      (e: unknown) => {
        expect(isRefusal(e, "invalid_request"), String(e)).toBe(true);
      },
    );
  }

  it("storedSignRequestOf keeps keyLabel only when given; checkSign refuses a keyLabel that is not a usable label", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const titled = await signInput(s, { keyLabel: "SSH Proxymoxy root key pair", displayLabel: "SSH Proxymoxy root key pair" });
        const g = titled.signRequest!;
        expect(Object.hasOwn(storedSignRequestOf(g.facts, g.publicKey), "keyLabel")).toBe(false);
        expect(Object.hasOwn(storedSignRequestOf(g.facts, g.publicKey, undefined), "keyLabel")).toBe(false);
        expect(storedSignRequestOf(g.facts, g.publicKey, "SSH Proxymoxy root key pair").keyLabel).toBe("SSH Proxymoxy root key pair");
        // created with the title: the row keeps it; without: the row has no keyLabel member
        const a = (await createApproval(s, titled, deps())) as { approvalId: string };
        expect(rowById(s.storage.sql, a.approvalId)!.signRequest!.keyLabel).toBe("SSH Proxymoxy root key pair");
        const plain = (await createApproval(s, await signInput(s), deps())) as { approvalId: string };
        expect(Object.hasOwn(rowById(s.storage.sql, plain.approvalId)!.signRequest!, "keyLabel")).toBe(false);
        for (const bad of ["", " ", "͏", "x".repeat(201), "bidi ‮ override", "zero​width", "line\nbreak", "lone \ud800 surrogate", 7, null]) {
          await expectInvalid(createApproval(s, await signInput(s, { keyLabel: bad }), deps()));
        }
      },
      { clock: clock() },
    );
  });

  it("readStoredSignRequest reads keyLabel, and a stored keyLabel that is blank, unclean or over 200 units is damaged", async () => {
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const g = (await signInput(s)).signRequest!;
        const base = storedSignRequestOf(g.facts, g.publicKey);
        expect(readStoredSignRequest(JSON.stringify(base))).toEqual(base);
        expect(Object.hasOwn(readStoredSignRequest(JSON.stringify(base))!, "keyLabel")).toBe(false);
        const withLabel = { ...base, keyLabel: "x".repeat(200) };
        expect(readStoredSignRequest(JSON.stringify(withLabel))).toEqual(withLabel);
        for (const bad of ["", " ", "͏", "x".repeat(201), "bidi ‮ override", "zero​width", "two  spaces", "line\nbreak", 7, null, ["x"]]) {
          expect(readStoredSignRequest(JSON.stringify({ ...base, keyLabel: bad })), JSON.stringify(bad)).toBeNull();
        }
      },
      { clock: clock() },
    );
  });
});
