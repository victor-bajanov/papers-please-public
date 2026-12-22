// SPDX-License-Identifier: BUSL-1.1
/**
 * Script review card S3, integration (script-review plan SR-D12, SR-D14,
 * SR-D15, SR-D19, SR-D21, SR-D25): through the real entry module, a provider
 * request a standing row matches, with the review on and the standing gate
 * on, is answered `pending` with `notified: 0`; the UserDO calls the REVIEW
 * binding (the test-only stub-review.mjs over a real service binding, no
 * model), and on `matches` the first reads answer `approved`; on any other
 * result the row is excluded and the owner gets one push. The tenant chain
 * then holds the review facts and never the intent text.
 */
import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { tenantStub, userStub } from "../../src/naming";
import { specDigest, validateSpec, type StandingCeilings } from "../../src/standing/spec";
import { DEFAULT_POLICY } from "../../src/tenant/policy";
import { effects } from "../../src/user/approvals";
import { usableCredentialIds } from "../../src/user/credentials";
import { createStandingInTx } from "../../src/user/standing";
import { userState } from "../../src/user/state";
import { ref12Sync } from "../../src/util/lp";
import { request } from "../rpc/support";
import { acmeTenant, callOk, enrolThroughSite, linkThroughSite, subscribeThroughSite, useFakeNet, type Enrolled } from "./support";

const PRINCIPAL = "review-user@example.com";
const SESSION = "0123456789abcdef";
const caller = { principal: PRINCIPAL, sessionRef: SESSION };
const CEIL: StandingCeilings = { maxDays: 90, minNotify: "history", usesPerHour: 30 };
const CAP = "gmail:gmail.users.messages.delete";

type Pending = { status: "pending"; approvalId: string; notified: number };

async function reviewOn(): Promise<void> {
  await acmeTenant().setPolicy(
    {
      ...structuredClone(DEFAULT_POLICY),
      limits: { ...DEFAULT_POLICY.limits, openPerUser: 50, createdPer10Min: 50, createdPerDay: 500, createdPerDeploymentPer10Min: 50 },
      standing: { ...DEFAULT_POLICY.standing, enabled: true, minNotify: "history", minAssurance: "tpm" },
      review: { ...structuredClone(DEFAULT_POLICY.review), enabled: true, standingGate: true, providerCapabilities: [CAP] },
    },
    "integration-test",
  );
}

async function storeRow(userId: string): Promise<string> {
  const now = Date.now();
  const matcher = { callerKind: "provider", deployment: "gmail-test", principal: PRINCIPAL, capability: { eq: CAP }, targetKind: "message", targetValue: { eq: "msg-1" } };
  const spec = validateSpec({ kind: "configured", matcher, life: { days: 7 }, limits: { usesPerHour: 10, notify: "history" } }, CEIL, now);
  const digest = await specDigest(spec);
  return runInDurableObject(userStub(env as never, "acme", userId), async (_o, ctx) => {
    const state = userState({ ctx, env: env as never, who: { tenant: "acme", userId }, now: () => now });
    const credentialRef = ref12Sync(usableCredentialIds(state)[0]!);
    const r = ctx.storage.transactionSync(() => createStandingInTx(state, effects(), { spec, specDigest: digest, ceilings: CEIL, now, credentialRef, policyVersion: 1 }));
    if (!r.ok) throw new Error(r.reason);
    return r.standingId;
  });
}

async function linkedUser(): Promise<Enrolled> {
  const u = await enrolThroughSite({ subject: "sub-review", email: "review@example.test" });
  await subscribeThroughSite(u.tok);
  const first = await callOk<{ status: string; userCode: string }>("STUB_GMAIL", "requestApproval", await request({ principal: PRINCIPAL, requestDigest: "7".repeat(64) }));
  expect(first.status).toBe("link_required");
  expect((await linkThroughSite(u, first.userCode)).status).toBe(200);
  return u;
}

/** Reads the approval until it is no longer pending (the review completes in the UserDO's own time), at most ~5 s. */
async function settled(approvalId: string): Promise<string> {
  let status = "pending";
  for (let i = 0; i < 25 && status === "pending"; i++) {
    status = (await callOk<{ status: string }>("STUB_GMAIL", "getApproval", { caller, approvalId, waitMs: 200 })).status;
  }
  return status;
}

async function userRows(userId: string, q: string): Promise<Record<string, unknown>[]> {
  return runInDurableObject(userStub(env as never, "acme", userId), async (_o, ctx) => ctx.storage.sql.exec(q).toArray() as Record<string, unknown>[]);
}

describe("script review through the real Worker (card S3)", () => {
  const net = useFakeNet();

  it("gate on: matches is approved by the row; incomplete, dangerous, malformed, a Worker-only why and a throw are excluded with one push; the chain holds facts, never the intent", async () => {
    await reviewOn();
    const user = await linkedUser();
    const standingId = await storeRow(user.userId);
    let seq = 0x100;
    const ask = async (intent: string) => {
      const before = net.pushes.length;
      const r = await callOk<Pending>("STUB_GMAIL", "requestApproval", await request({ principal: PRINCIPAL, requestDigest: (++seq).toString(16).padStart(64, "0"), reason: intent }));
      expect(r).toMatchObject({ status: "pending", notified: 0 });
      // held: the create itself pushes nothing (notified 0); a fallback push may already have followed from the completion
      return { id: r.approvalId, before };
    };

    const ok = await ask("Delete the message the user named");
    expect(await settled(ok.id)).toBe("approved");
    expect(net.pushes.length).toBe(ok.before);

    const cases: [string, string, string][] = [
      ["Delete it [incomplete]", "reviewMismatch", "reviewed"],
      ["Delete it [dangerous]", "reviewDangerous", "reviewed"],
      // the amber caution box (a secret it never uses) is not decided by the row: a person decides
      ["Delete it [unused-secret]", "reviewMismatch", "reviewed"],
      ["Delete it [malformed]", "reviewUnavailable", "malformed"],
      ["Delete it [budget]", "reviewUnavailable", "malformed"],
      ["Delete it [throw]", "reviewUnavailable", "unavailable"],
    ];
    for (const [intent, state, outcome] of cases) {
      const a = await ask(intent);
      // the review completes and the row falls back: one push, still pending
      let rows: Record<string, unknown>[] = [];
      for (let i = 0; i < 50; i++) {
        rows = await userRows(user.userId, `SELECT status, why FROM review WHERE approvalId = '${a.id}' AND state = 'done'`);
        if (rows.length > 0 && net.pushes.length > a.before) break;
        await new Promise((r) => setTimeout(r, 100));
      }
      expect(rows[0], intent).toMatchObject(outcome === "reviewed" ? { status: "reviewed" } : { status: "not-reviewed", why: outcome });
      expect(net.pushes.length, intent).toBe(a.before + 1);
      expect((await callOk<{ status: string }>("STUB_GMAIL", "getApproval", { caller, approvalId: a.id })).status, intent).toBe("pending");
      const ex = await userRows(user.userId, `SELECT entry FROM history WHERE event = 'standing.excluded' ORDER BY seq DESC LIMIT 1`);
      expect(JSON.parse(ex[0]!.entry as string), intent).toMatchObject({ state, actor: { subject: standingId } });
    }

    // the tenant chain: review facts on review.completed; no intent text in any column
    await new Promise((r) => setTimeout(r, 300));
    const chain = await runInDurableObject(tenantStub(env as never, "acme"), async (_o, ctx) => ctx.storage.sql.exec("SELECT * FROM audit").toArray());
    const dump = JSON.stringify(chain);
    expect(dump).toContain("review.completed");
    for (const marker of ["Delete the message the user named", "Delete it [incomplete]", "It also forwards the message.", "Deletes the one message named"]) expect(dump, marker).not.toContain(marker);
  });
});
