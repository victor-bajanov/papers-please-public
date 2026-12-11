// SPDX-License-Identifier: BUSL-1.1
/**
 * Standing approvals Card H: notifications (plan 2026-12-08 §4.4; S7; SA-R6,
 * SA-R30, SA-R33). The level in force at use is the louder of the row's
 * `notify` and the tenant's current `minNotify` (Card E computes it into
 * `autoApproved.notify`). `push`: one push per use after the commit, payload
 * kind `standing-use` (fixed text, link `/r/<approvalId>`). `digest`: at most
 * one push a day from the alarm, only when a digest-level use is waiting,
 * payload kind `standing-digest` (fixed text, link `/grants`). `history`:
 * nothing beyond the lines D1 and E write. A send never changes a decision
 * and never throws into the request.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import * as historyModule from "../../src/user/history";
import * as vapidModule from "../../src/push/vapid";
import * as subscriptionsModule from "../../src/user/subscriptions";
import type { StandingPolicy } from "../../src/tenant/policy";
import { rowById } from "../../src/user/approvals";
import { runUserAlarm, nextUserDeadline } from "../../src/user/alarm";
import { createApprovalDecided, type CreateApprovalInput, type StandingInput } from "../../src/user/create-service";
import { listHistory } from "../../src/user/history";
import type { UserState } from "../../src/user/state";
import { DIGEST_PERIOD_MS, digestPendingSince, nextDigestDeadline, notifyStandingUse, runDigest } from "../../src/user/standing-notify";
import { deleteAllSubscriptions, listSubscriptions } from "../../src/user/subscriptions";
import { ref12Sync } from "../../src/util/lp";
import { decryptJson } from "../support/push-receiver";
import { clock, enrolled, fakePush, HOST, makeInput, PRINCIPAL, recordingPort, type FakePush } from "./approval-fixtures";
import { configuredRaw, makeRow, MARKERS } from "./standing-fixtures";
import { inUserDo, newHarnessStub, testClock, testEnv, TEST_WHO } from "./support";
import { deprovision } from "../../src/user/deprovision-service";
import { enrolServiceRpc, type EnrolServiceRpc } from "../../src/user/enrol-service";
import { b64urlDecode } from "../../src/util/bytes";
import { SoftAuthenticator } from "../support/softauth";

vi.mock("../../src/user/history", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/user/history")>();
  return { ...real, recordEvent: vi.fn(real.recordEvent) };
});
const recordEventSpy = vi.mocked(historyModule.recordEvent);
vi.mock("../../src/push/vapid", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/push/vapid")>();
  return { ...real, createNotifier: vi.fn(real.createNotifier) };
});
const createNotifierSpy = vi.mocked(vapidModule.createNotifier);
vi.mock("../../src/user/subscriptions", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/user/subscriptions")>();
  return { ...real, applyPushOutcomesInTx: vi.fn(real.applyPushOutcomesInTx) };
});
const applyOutcomesSpy = vi.mocked(subscriptionsModule.applyPushOutcomesInTx);

afterEach(() => {
  vi.restoreAllMocks();
});

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

const ON: StandingPolicy = Object.freeze({ enabled: true, maxDays: 90, minNotify: "history", minAssurance: "tpm", usesPerHour: 30, neverEntries: Object.freeze([]) as readonly string[] });
const ROOMY = { openPerUser: 50, createdPer10Min: 50, createdPerDay: 500, createdPerDeploymentPer10Min: 50 };

/** The provider matcher for `makeInput()`'s request. */
const PM = {
  callerKind: "provider",
  deployment: "gmail-test",
  principal: PRINCIPAL,
  capability: { eq: "gmail.messages.delete" },
  targetKind: "message",
  targetValue: { eq: "msg-1" },
};
/** The row is created with the seeded passkey (SA-R29). */
const CRED_REF = ref12Sync("Y3JlZC0x");

const row = (s: UserState, notify: string, limits: Record<string, unknown> = {}) => makeRow(s, configuredRaw(PM, { notify, ...limits }), { credentialRef: CRED_REF });

let seq = 0;
async function input(minNotify: StandingPolicy["minNotify"]): Promise<CreateApprovalInput> {
  const i = await makeInput({ requestDigest: (++seq).toString(16).padStart(64, "0"), limits: ROOMY });
  const st: StandingInput = { policy: { ...ON, minNotify }, alwaysAsk: false };
  i.standing = st;
  return i;
}

/** One auto-approved request under `minNotify`; asserts it was auto-approved. */
async function use(s: UserState, minNotify: StandingPolicy["minNotify"], push: FakePush) {
  const r = await createApprovalDecided(s, await input(minNotify), { fetch: push.fetch, auditPort: recordingPort() });
  expect(r.autoApproved, "auto-approved").not.toBeNull();
  expect(r.result).toMatchObject({ status: "pending", notified: 0 });
  return r.autoApproved!;
}

const useDoc = (approvalId: string) => ({
  web_push: 8030,
  notification: { title: "Approved by a standing approval", body: "Open to review.", navigate: `https://${HOST}/r/${approvalId}` },
});
const DIGEST_DOC = { web_push: 8030, notification: { title: "Standing approvals were used", body: "Open to review.", navigate: `https://${HOST}/grants` } };

describe("standing approval notifications (Card H, S7)", () => {
  it("row notify below tenant min is raised at use", async () => {
    const cases: [row: string, min: StandingPolicy["minNotify"], level: string][] = [
      ["history", "push", "push"],
      ["digest", "push", "push"],
      ["history", "digest", "digest"],
      ["push", "history", "push"],
      ["digest", "history", "digest"],
      ["history", "history", "history"],
    ];
    for (const [rowNotify, minNotify, level] of cases) {
      const c = clock();
      await inUserDo(
        async (s) => {
          await enrolled(s);
          await row(s, rowNotify);
          const push = fakePush();
          const used = await use(s, minNotify, push);
          const name = `row ${rowNotify}, tenant ${minNotify}`;
          expect(used.notify, name).toBe(level);
          if (level === "push") {
            // exactly one push for this use, fixed text, the only variable part the approval id (no label, count or standing id)
            expect(push.requests, name).toHaveLength(1);
            expect(await decryptJson(push.requests[0]!), name).toStrictEqual(useDoc(used.approvalId));
          } else {
            expect(push.requests, name).toHaveLength(0);
          }
          expect(digestPendingSince(s.storage.sql), name).toBe(level === "digest" ? c.now() : null);
        },
        { clock: c },
      );
    }
  });

  it("digest sends only when there were uses, at most once a day", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        await row(s, "digest");
        const push = fakePush();
        const d = { fetch: push.fetch, auditPort: recordingPort() };
        expect(DIGEST_PERIOD_MS).toBe(DAY);
        // no uses: the alarm sends nothing and waits for no digest
        await runUserAlarm(s, d);
        expect(push.requests).toHaveLength(0);
        expect(nextDigestDeadline(s.storage.sql)).toBeNull();
        const t0 = c.now();
        await use(s, "history", push);
        c.advance(MIN);
        await use(s, "history", push);
        expect(push.requests).toHaveLength(0);
        // the digest is due a day after the first waiting use
        expect(nextDigestDeadline(s.storage.sql)).toBe(t0 + DAY);
        c.set(t0 + DAY - 1);
        await runUserAlarm(s, d);
        expect(push.requests).toHaveLength(0);
        c.set(t0 + DAY);
        await runUserAlarm(s, d);
        expect(push.requests).toHaveLength(1);
        expect(await decryptJson(push.requests[0]!)).toStrictEqual(DIGEST_DOC);
        // sent: nothing waits, and a second alarm sends nothing
        expect(nextDigestDeadline(s.storage.sql)).toBeNull();
        await runUserAlarm(s, d);
        expect(push.requests).toHaveLength(1);
        // a use an hour later waits a full day: never two digests within a day
        c.advance(HOUR);
        const t1 = c.now();
        await use(s, "history", push);
        expect(nextDigestDeadline(s.storage.sql)).toBe(t1 + DAY);
        c.set(t1 + DAY - 1);
        await runUserAlarm(s, d);
        expect(push.requests).toHaveLength(1);
        c.set(t1 + DAY);
        await runUserAlarm(s, d);
        expect(push.requests).toHaveLength(2);
        expect(await decryptJson(push.requests[1]!)).toStrictEqual(DIGEST_DOC);
        // a quiet day sends nothing
        c.advance(3 * DAY);
        await runUserAlarm(s, d);
        expect(push.requests).toHaveLength(2);
      },
      { clock: c },
    );
  });

  it("push and history uses never start a digest", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        await row(s, "history");
        const push = fakePush();
        await use(s, "history", push);
        await use(s, "push", push);
        expect(push.requests).toHaveLength(1);
        expect(digestPendingSince(s.storage.sql)).toBeNull();
        c.advance(2 * DAY);
        await runUserAlarm(s, { fetch: push.fetch, auditPort: recordingPort() });
        expect(push.requests).toHaveLength(1);
      },
      { clock: c },
    );
  });

  it("a use at the digest's own millisecond is in exactly one digest", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        await row(s, "digest");
        const push = fakePush();
        const d = { fetch: push.fetch, auditPort: recordingPort() };
        const t0 = c.now();
        await use(s, "history", push);
        c.set(t0 + DAY);
        // committed before the digest's transaction at the same millisecond: in this digest
        await use(s, "history", push);
        expect(await runDigest(s, d)).toBe(true);
        expect(push.requests).toHaveLength(1);
        // committed after it at the same millisecond: in the next digest, a full day later, and only there
        await use(s, "history", push);
        expect(digestPendingSince(s.storage.sql)).toBe(t0 + DAY);
        expect(await runDigest(s, d)).toBe(false);
        expect(nextDigestDeadline(s.storage.sql)).toBe(t0 + 2 * DAY);
        c.set(t0 + 2 * DAY);
        expect(await runDigest(s, d)).toBe(true);
        expect(await runDigest(s, d)).toBe(false);
        expect(push.requests).toHaveLength(2);
      },
      { clock: c },
    );
  });

  it("the push is sent after the commit; a failing send never changes the decision or throws", async () => {
    for (const mode of ["throws", "503", "410"] as const) {
      const c = clock();
      await inUserDo(
        async (s, tools) => {
          await enrolled(s);
          await row(s, "push");
          const states: string[] = [];
          const push = fakePush();
          const fetch = async (r: Request): Promise<Response> => {
            // the approval is already committed approved when the push goes out
            push.requests.push(r);
            states.push(...s.storage.sql.exec<{ state: string }>("SELECT state FROM approval").toArray().map((x) => x.state));
            if (mode === "throws") throw new Error("network down");
            return new Response(null, { status: mode === "503" ? 503 : 410 });
          };
          const r = await createApprovalDecided(s, await input("history"), { fetch, auditPort: recordingPort() });
          expect(r.result, mode).toMatchObject({ status: "pending", notified: 0 });
          expect(r.autoApproved, mode).not.toBeNull();
          expect(rowById(s.storage.sql, r.autoApproved!.approvalId)!.state, mode).toBe("approved");
          expect(push.requests, mode).toHaveLength(1);
          expect(states, mode).toStrictEqual(["approved"]);
          // a gone subscription is removed as for an approval push
          expect(listSubscriptions(s).length, mode).toBe(mode === "410" ? 0 : 1);
          expect(listHistory(s, 100).some((h) => h.event === "subscription.removed"), mode).toBe(mode === "410");
          // the one resend of a `retry` (fix round 1, N3) finishes inside the test
          await tools.settle();
          expect(push.requests, mode).toHaveLength(mode === "410" ? 1 : 2);
        },
        { clock: c },
      );
    }
  });

  it("no subscription, no push; an unknown level is sent as a push; nothing throws", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const push = fakePush();
        const d = { fetch: push.fetch, auditPort: recordingPort() };
        const approvalId = "AbCdEfGhIjKlMnOpQrStUv";
        // an unknown or missing level is the loudest (fail loud, SA1)
        for (const notify of ["nope", undefined, 2, null]) await notifyStandingUse(s, { approvalId, notify }, HOST, d);
        expect(push.requests).toHaveLength(4);
        for (const r of push.requests) expect(await decryptJson(r)).toStrictEqual(useDoc(approvalId));
        // a bad id or host sends nothing and does not throw
        await notifyStandingUse(s, { approvalId: "../admin", notify: "push" }, HOST, d);
        await notifyStandingUse(s, { approvalId, notify: "push" }, "not a host", d);
        expect(push.requests).toHaveLength(4);
        await deleteAllSubscriptions(s);
        await notifyStandingUse(s, { approvalId, notify: "push" }, HOST, d);
        expect(push.requests).toHaveLength(4);
        // a digest with no subscription is cleared, sends nothing, and leaves no deadline (no busy loop)
        await notifyStandingUse(s, { approvalId, notify: "digest" }, HOST, d);
        c.advance(DAY);
        expect(await runDigest(s, d)).toBe(true);
        expect(push.requests).toHaveLength(4);
        expect(nextDigestDeadline(s.storage.sql)).toBeNull();
      },
      { clock: c },
    );
  });

  it("a digest for a tenant whose host cannot be read is dropped, not retried in a loop", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const push = fakePush();
        const d = { fetch: push.fetch, auditPort: recordingPort() };
        await notifyStandingUse(s, { approvalId: "AbCdEfGhIjKlMnOpQrStUv", notify: "digest" }, HOST, d);
        // the precondition: a digest is waiting
        expect(digestPendingSince(s.storage.sql)).toBe(c.now());
        c.advance(DAY);
        await runUserAlarm(s, d);
        expect(push.requests).toHaveLength(0);
        expect(digestPendingSince(s.storage.sql)).toBeNull();
        expect(nextUserDeadline(s) === null || nextUserDeadline(s)! > c.now()).toBe(true);
      },
      { clock: c, env: testEnv({ TENANTS: "{" } as never) },
    );
  });

  // ---- fix round 1 (review rev-h N1, N3)

  it("the alarm is armed before the standing push is sent (N1)", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        await row(s, "push");
        expect(await s.storage.getAlarm()).toBeNull();
        const alarmAtSend: (number | null)[] = [];
        const push = fakePush();
        const fetch = async (r: Request): Promise<Response> => {
          alarmAtSend.push(await s.storage.getAlarm());
          return push.fetch(r);
        };
        const r = await createApprovalDecided(s, await input("history"), { fetch, auditPort: recordingPort() });
        expect(r.autoApproved?.notify).toBe("push");
        expect(push.requests).toHaveLength(1);
        expect(alarmAtSend).toHaveLength(1);
        expect(alarmAtSend[0]).not.toBeNull();
      },
      { clock: c },
    );
  });

  it("a standing push whose send is `retry` is resent once, through waitUntil (N3)", async () => {
    for (const kind of ["use", "digest"] as const) {
      for (const second of [201, 503]) {
        const c = clock();
        await inUserDo(
          async (s, tools) => {
            await enrolled(s);
            const statuses = [503, second, 201, 201];
            const sent: Request[] = [];
            const fetch = async (r: Request): Promise<Response> => {
              sent.push(r);
              return new Response(null, { status: statuses[sent.length - 1]! });
            };
            const d = { fetch, auditPort: recordingPort() };
            const name = `${kind}, second ${second}`;
            if (kind === "use") {
              await notifyStandingUse(s, { approvalId: "AbCdEfGhIjKlMnOpQrStUv", notify: "push" }, HOST, d);
            } else {
              await notifyStandingUse(s, { approvalId: "AbCdEfGhIjKlMnOpQrStUv", notify: "digest" }, HOST, d);
              c.advance(DAY);
              expect(await runDigest(s, d), name).toBe(true);
            }
            expect(sent, name).toHaveLength(1);
            expect(listSubscriptions(s)[0]!.failures, name).toBe(1);
            await tools.settle();
            // exactly one resend, the same fixed document
            expect(sent, name).toHaveLength(2);
            expect(await decryptJson(sent[1]!), name).toStrictEqual(kind === "use" ? useDoc("AbCdEfGhIjKlMnOpQrStUv") : DIGEST_DOC);
            expect(listSubscriptions(s)[0]!.failures, name).toBe(second === 201 ? 0 : 2);
            // a second retry is never sent
            await tools.settle();
            expect(sent, name).toHaveLength(2);
          },
          { clock: c },
        );
      }
    }
  });
});

// ---- fix round 1 (review rev-h N4, ruling SA-R40): deprovision clears a waiting digest, recovery keeps it

const ORIGIN = `https://${HOST}`;
const IDREF = "1".repeat(64);

function enrolService(stub: DurableObjectStub, c: ReturnType<typeof testClock>): EnrolServiceRpc {
  return new Proxy({} as EnrolServiceRpc, {
    get: (_t, name: string) =>
      (...args: unknown[]) =>
        inUserDo((s) => (enrolServiceRpc(s, { auditPort: recordingPort() }) as unknown as Record<string, (...a: unknown[]) => unknown>)[name]!(...args), { stub, clock: c, who: TEST_WHO }),
  });
}

async function register(svc: EnrolServiceRpc, kind: "enrol" | "recover", ticketHash: string): Promise<void> {
  const auth = await SoftAuthenticator.create(HOST);
  const begun = (await svc.beginRegistration({ identityRef: IDREF, ticketHash, rpID: HOST, userName: "alice@example.test" })) as { ok: true; nonce: string; options: { challenge: string; user: { id: string } } };
  expect(begun.ok).toBe(true);
  const response = await auth.register({ challenge: begun.options.challenge, origin: ORIGIN, userId: b64urlDecode(begun.options.user.id), uv: true, fmt: "none" });
  const r = await svc.commitRegistration({ identityRef: IDREF, ticketHash, kind, nonce: begun.nonce, response, rpID: HOST, origin: ORIGIN, label: "Phone" });
  expect(r).toMatchObject({ ok: true });
}

describe("a waiting digest and the end of a user (SA-R40)", () => {
  it("deprovision clears a waiting digest", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        await notifyStandingUse(s, { approvalId: "AbCdEfGhIjKlMnOpQrStUv", notify: "digest" }, HOST, { auditPort: recordingPort() });
        expect(digestPendingSince(s.storage.sql)).toBe(c.now());
        await deprovision(s, { fetch: fakePush().fetch, auditPort: recordingPort() });
        expect(digestPendingSince(s.storage.sql)).toBeNull();
        expect(nextDigestDeadline(s.storage.sql)).toBeNull();
      },
      { clock: c },
    );
  });

  it("recovery keeps a waiting digest (the recovered owner still learns of the uses)", async () => {
    const stub = newHarnessStub();
    const c = testClock();
    const svc = enrolService(stub, c);
    await register(svc, "enrol", "a".repeat(64));
    const t0 = c.now();
    await inUserDo(
      async (s) => {
        await notifyStandingUse(s, { approvalId: "AbCdEfGhIjKlMnOpQrStUv", notify: "digest" }, HOST, { auditPort: recordingPort() });
        expect(digestPendingSince(s.storage.sql)).toBe(t0);
      },
      { stub, clock: c },
    );
    await register(svc, "recover", "d".repeat(64));
    await inUserDo(
      (s) => {
        expect(digestPendingSince(s.storage.sql)).toBe(t0);
      },
      { stub, clock: c },
    );
  });
});

// ---- SA-R41 (review rev-i H1): a standing notice that reaches no subscription leaves one fixed-text line

const UNDELIVERED = "standing.notice-undelivered";
const ID = "AbCdEfGhIjKlMnOpQrStUv";
const lines = (s: UserState) => listHistory(s, 500).filter((h) => h.event === UNDELIVERED);

/** A fetch answering `statuses` in order (then 201), recording every request. */
function scripted(statuses: number[]) {
  const sent: Request[] = [];
  const fetch = async (r: Request): Promise<Response> => {
    sent.push(r);
    return new Response(null, { status: statuses[sent.length - 1] ?? 201 });
  };
  return { sent, fetch };
}

/** Captures `console.log` (the AUDIT lines). */
function captureLog(): string[] {
  const out: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => void out.push(a.map(String).join(" ")));
  return out;
}

describe("undelivered standing notices (SA-R41)", () => {
  it("no subscription: exactly one line, kind use, with the approval id in the owner's history only", async () => {
    await inUserDo(async (s) => {
      await enrolled(s);
      await deleteAllSubscriptions(s);
      const port = recordingPort();
      const log = captureLog();
      await notifyStandingUse(s, { approvalId: ID, notify: "push" }, HOST, { fetch: fakePush().fetch, auditPort: port });
      const l = lines(s);
      expect(l).toHaveLength(1);
      expect(l[0]!.entry).toMatchObject({ event: UNDELIVERED, state: "use", approvalId: ID, approvalRef: ref12Sync(ID) });
      // the tenant chain gets the kind and the approval's ref, never the id
      const rows = port.rows.filter((r) => r.event === UNDELIVERED);
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ state: "use", approvalRef: ref12Sync(ID) });
      expect(rows[0]).not.toHaveProperty("approvalId");
      // the AUDIT line is formatted asynchronously after the commit
      await vi.waitFor(() => expect(log.filter((x) => x.includes(UNDELIVERED))).toHaveLength(1));
      const audit = log.filter((x) => x.includes(UNDELIVERED));
      expect(Object.keys(JSON.parse(audit[0]!.slice("AUDIT ".length))).sort()).toStrictEqual(["deployment", "event", "state", "tenant", "ts", "userRef"]);
    });
  });

  it("digest with no subscription: exactly one line, kind digest", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        await deleteAllSubscriptions(s);
        const d = { fetch: fakePush().fetch, auditPort: recordingPort() };
        await notifyStandingUse(s, { approvalId: ID, notify: "digest" }, HOST, d);
        expect(lines(s)).toHaveLength(0);
        c.advance(DAY);
        await runUserAlarm(s, d);
        const l = lines(s);
        expect(l).toHaveLength(1);
        expect(l[0]!.entry.state).toBe("digest");
        expect(l[0]!.entry).not.toHaveProperty("approvalId");
        expect(l[0]!.entry).not.toHaveProperty("approvalRef");
      },
      { clock: c },
    );
  });

  it("all sends 503 twice: one line after the resend, not before; 503 then 201, or one of two delivered: no line", async () => {
    for (const [subs, statuses, expected] of [
      [1, [503, 503], 1],
      [1, [503, 201], 0],
      [2, [201, 503, 503], 0],
      [2, [503, 503, 503, 503], 1],
    ] as const) {
      await inUserDo(async (s, tools) => {
        await enrolled(s, subs);
        const f = scripted([...statuses]);
        const name = `${subs} subs, ${statuses.join(",")}`;
        await notifyStandingUse(s, { approvalId: ID, notify: "push" }, HOST, { fetch: f.fetch, auditPort: recordingPort() });
        // a resend is pending: nothing is written yet
        expect(lines(s), name).toHaveLength(0);
        await tools.settle();
        expect(lines(s), name).toHaveLength(expected);
        await tools.settle();
        expect(lines(s), name).toHaveLength(expected);
      });
    }
  });

  it("a 410 that removes the only subscription: one line for that auto-approval, and no request text", async () => {
    await inUserDo(async (s) => {
      await enrolled(s);
      await row(s, "push");
      const port = recordingPort();
      const log = captureLog();
      const f = scripted([410]);
      const r = await createApprovalDecided(s, await input("history"), { fetch: f.fetch, auditPort: port });
      const approvalId = r.autoApproved!.approvalId;
      expect(rowById(s.storage.sql, approvalId)!.state).toBe("approved");
      expect(listSubscriptions(s)).toHaveLength(0);
      const l = lines(s);
      expect(l).toHaveLength(1);
      expect(l[0]!.entry).toMatchObject({ state: "use", approvalId, approvalRef: ref12Sync(approvalId) });
      await vi.waitFor(() => expect(log.filter((x) => x.includes(UNDELIVERED))).toHaveLength(1));
      const texts = [JSON.stringify(l[0]!.entry), ...port.rows.filter((x) => x.event === UNDELIVERED).map((x) => JSON.stringify(x)), ...log.filter((x) => x.includes(UNDELIVERED))];
      expect(texts.length).toBe(3);
      for (const t of texts) {
        for (const m of [...MARKERS, "msg-1", "gmail.messages.delete", PRINCIPAL, "fcm.googleapis.com", r.autoApproved!.standingId]) expect(t, m).not.toContain(m);
      }
    });
  });

  it("a throw while writing the line changes nothing else", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        await row(s, "push");
        const real = (await vi.importActual<typeof import("../../src/user/history")>("../../src/user/history")).recordEvent;
        recordEventSpy.mockImplementation((sql, ev) => {
          if (ev.event === UNDELIVERED) throw new Error("storage fault");
          return real(sql, ev);
        });
        const f = scripted([410]);
        const r = await createApprovalDecided(s, await input("history"), { fetch: f.fetch, auditPort: recordingPort() });
        expect(r.result).toMatchObject({ status: "pending", notified: 0 });
        expect(rowById(s.storage.sql, r.autoApproved!.approvalId)!.state).toBe("approved");
        expect(listSubscriptions(s)).toHaveLength(0);
        expect(listHistory(s, 100).some((h) => h.event === "subscription.removed")).toBe(true);
        expect(lines(s)).toHaveLength(0);
        // the digest step too: it never throws into the alarm, and the alarm's other duties still run
        await notifyStandingUse(s, { approvalId: ID, notify: "digest" }, HOST, {});
        c.advance(DAY);
        expect(await runDigest(s, { fetch: f.fetch, auditPort: recordingPort() })).toBe(true);
        expect(digestPendingSince(s.storage.sql)).toBeNull();
        recordEventSpy.mockImplementation(real);
      },
      { clock: c },
    );
  });

  // ---- SA-R41 fix round (review rev-i, finding 1 and nit 3)

  it("a due digest with an unreadable tenant host: the mark is cleared once, one `digest` line, a second alarm writes nothing", async () => {
    const c = clock();
    await inUserDo(
      async (s) => {
        await enrolled(s);
        const f = scripted([]);
        const d = { fetch: f.fetch, auditPort: recordingPort() };
        await notifyStandingUse(s, { approvalId: ID, notify: "digest" }, HOST, d);
        expect(digestPendingSince(s.storage.sql)).toBe(c.now());
        c.advance(DAY);
        expect(await runDigest(s, d)).toBe(true);
        expect(digestPendingSince(s.storage.sql)).toBeNull();
        expect(f.sent).toHaveLength(0);
        const l = lines(s);
        expect(l).toHaveLength(1);
        expect(l[0]!.entry.state).toBe("digest");
        expect(await runDigest(s, d)).toBe(false);
        await runUserAlarm(s, d);
        expect(lines(s)).toHaveLength(1);
      },
      { clock: c, env: testEnv({ TENANTS: "{" } as never) },
    );
  });

  it("a `use` notice with a host that is not a tenant host, or an id that is not an id: one line each, nothing sent", async () => {
    await inUserDo(async (s) => {
      await enrolled(s);
      const f = scripted([]);
      const d = { fetch: f.fetch, auditPort: recordingPort() };
      await notifyStandingUse(s, { approvalId: ID, notify: "push" }, "not a host", d);
      expect(lines(s)).toHaveLength(1);
      expect(lines(s)[0]!.entry).toMatchObject({ state: "use", approvalId: ID, approvalRef: ref12Sync(ID) });
      await notifyStandingUse(s, { approvalId: "../admin", notify: "push" }, HOST, d);
      const l = lines(s);
      expect(l).toHaveLength(2);
      const bad = l.find((h) => h.entry.approvalId !== ID)!;
      expect(bad.entry.state).toBe("use");
      expect(bad.entry).not.toHaveProperty("approvalId");
      expect(bad.entry).not.toHaveProperty("approvalRef");
      expect(f.sent).toHaveLength(0);
    });
  });

  it("`createNotifier` throwing (a broken VAPID config): one line, nothing thrown", async () => {
    await inUserDo(async (s) => {
      await enrolled(s);
      const f = scripted([]);
      createNotifierSpy.mockRejectedValueOnce(new Error("vapid broken"));
      await notifyStandingUse(s, { approvalId: ID, notify: "push" }, HOST, { fetch: f.fetch, auditPort: recordingPort() });
      expect(f.sent).toHaveLength(0);
      expect(lines(s)).toHaveLength(1);
      expect(lines(s)[0]!.entry.state).toBe("use");
    });
  });

  it("one subscription gone and one `retry`, then `retry` again: one line, after the resend", async () => {
    await inUserDo(async (s, tools) => {
      await enrolled(s, 2);
      const push = fakePush({ "https://fcm.googleapis.com/fcm/send/device-1": 410, "https://fcm.googleapis.com/fcm/send/device-2": 503 });
      await notifyStandingUse(s, { approvalId: ID, notify: "push" }, HOST, { fetch: push.fetch, auditPort: recordingPort() });
      expect(push.requests).toHaveLength(2);
      expect(listSubscriptions(s)).toHaveLength(1);
      expect(lines(s)).toHaveLength(0);
      await tools.settle();
      expect(push.requests).toHaveLength(3);
      expect(lines(s)).toHaveLength(1);
      await tools.settle();
      expect(lines(s)).toHaveLength(1);
    });
  });

  it("a throw inside the resend round: one line", async () => {
    await inUserDo(async (s, tools) => {
      await enrolled(s);
      const f = scripted([503, 503]);
      const real = (await vi.importActual<typeof import("../../src/user/subscriptions")>("../../src/user/subscriptions")).applyPushOutcomesInTx;
      let calls = 0;
      applyOutcomesSpy.mockImplementation((...a) => {
        calls++;
        if (calls === 2) throw new Error("storage fault in the resend");
        return real(...a);
      });
      await notifyStandingUse(s, { approvalId: ID, notify: "push" }, HOST, { fetch: f.fetch, auditPort: recordingPort() });
      expect(lines(s)).toHaveLength(0);
      await tools.settle();
      applyOutcomesSpy.mockImplementation(real);
      expect(f.sent).toHaveLength(2);
      expect(calls).toBe(2);
      expect(lines(s)).toHaveLength(1);
    });
  });

  it("a `waitUntil` that throws never writes two lines (nit 3)", async () => {
    await inUserDo(async (s) => {
      await enrolled(s);
      const f = scripted([503, 503]);
      const throwing: UserState = {
        ...s,
        waitUntil: () => {
          throw new Error("waitUntil refused");
        },
      };
      await notifyStandingUse(throwing, { approvalId: ID, notify: "push" }, HOST, { fetch: f.fetch, auditPort: recordingPort() });
      // the resend already started runs on: let it finish, then exactly one line
      await vi.waitFor(() => expect(f.sent).toHaveLength(2));
      await vi.waitFor(() => expect(lines(s).length).toBeGreaterThanOrEqual(1));
      for (let i = 0; i < 20; i++) await new Promise((r) => setTimeout(r, 0));
      expect(lines(s)).toHaveLength(1);
    });
  });
});
