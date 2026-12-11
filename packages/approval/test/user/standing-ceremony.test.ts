// SPDX-License-Identifier: BUSL-1.1
/**
 * Card G1: the configured standing approval ceremony on `/grants`
 * (`beginStandingCreate` → passkey → `finishStandingCreate`), S5, §4.3.
 */
import { describe, expect, it } from "vitest";
import { purposeChallenge, standingChallenge } from "../../src/passkeys/challenge";
import { identityRefOf } from "../../src/site/csrf";
import { canonicalSpec, specDigest, validateSpec } from "../../src/standing/spec";
import { DEFAULT_POLICY, type TenantPolicy } from "../../src/tenant/policy";
import { ref12 } from "../../src/util/lp";
import { ADMIN_ID, AdminWorld, ALICE, BOB } from "../site/routes/admin-support";
import { seedSubscriptions } from "./approval-fixtures";
import { deleteAllSubscriptions } from "../../src/user/subscriptions";
import { subscriptionNeeded } from "../../src/user/standing-ceremony";
import type { UserState } from "../../src/user/state";
import { list as listCredentials } from "../../src/user/credentials";
import { configuredRaw, deviceMatcher, insertDeviceRow, makeRow, newDeviceKey, providerMatcher, timedRaw } from "./standing-fixtures";

const RP = { rpID: "approve-acme.example.test", origin: "https://approve-acme.example.test" };

/** The default policy with standing approvals on (`enabled` false is the default, S11). */
export function standingPolicy(o: Partial<TenantPolicy["standing"]> = {}, version = 7): TenantPolicy {
  const p = structuredClone(DEFAULT_POLICY) as TenantPolicy;
  return { ...p, version, standing: { ...p.standing, enabled: true, minNotify: "history", ...o } };
}

async function world() {
  const w = new AdminWorld();
  const alice = await w.enrol(ALICE, "user");
  // S16: a push-level standing approval needs a stored subscription; the S16 tests remove it
  await w.inUser(alice.userId, (s) => seedSubscriptions(s));
  const identityRef = await identityRefOf(ALICE);
  return { w, alice, identityRef, u: w.user(alice.userId) };
}

const RAW = configuredRaw(providerMatcher(), { notify: "push" });

describe("standing ceremony: begin", () => {
  it("stages the validated spec under a standing-create nonce and answers the standing challenge over its digest", async () => {
    const { w, alice, identityRef, u } = await world();
    const policy = standingPolicy();
    const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy });
    expect(begun.ok).toBe(true);
    if (!begun.ok) return;
    const digest = await specDigest(validateSpec(RAW, policy.standing, w.clock.now()));
    expect(begun.specDigest).toBe(digest);
    const c = await standingChallenge(begun.nonce, "acme", alice.userId, digest);
    expect(begun.options.challenge).toBe(c.b64url);
    expect(begun.options.userVerification).toBe("required");
  });

  it("refuses when standing approvals are disabled, for a timed spec, and for a spec the current policy refuses (never clamped)", async () => {
    const { identityRef, u } = await world();
    const off = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy: standingPolicy({ enabled: false }) });
    expect(off).toEqual({ ok: false, reason: "disabled" });
    const timed = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: timedRaw(), policy: standingPolicy() });
    expect(timed).toEqual({ ok: false, reason: "invalid_spec" });
    const tooFast = configuredRaw(providerMatcher(), { usesPerHour: 31 });
    expect(await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: tooFast, policy: standingPolicy({ usesPerHour: 30 }) })).toEqual({ ok: false, reason: "invalid_spec" });
    const tooLong = configuredRaw(providerMatcher(), {}, { days: 8 });
    expect(await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: tooLong, policy: standingPolicy({ maxDays: 7 }) })).toEqual({ ok: false, reason: "invalid_spec" });
    const quiet = configuredRaw(providerMatcher(), { notify: "history" });
    expect(await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: quiet, policy: standingPolicy({ minNotify: "push" }) })).toEqual({ ok: false, reason: "invalid_spec" });
  });

  it("a malformed policy section is unavailable, and a user with no usable passkey gets no_passkey", async () => {
    const { identityRef, u } = await world();
    const bad = { ...standingPolicy(), standing: { enabled: true } } as unknown as TenantPolicy;
    expect(await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy: bad })).toEqual({ ok: false, reason: "unavailable" });
    const w2 = new AdminWorld();
    const userId = (await w2.tenantDo.createUser({ email: "x@example.test", role: "user" })).userId;
    expect(await w2.user(userId).beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy: standingPolicy() })).toEqual({ ok: false, reason: "no_passkey" });
  });

  it("a device spec must name this user's own active device", async () => {
    const { w, identityRef, u, alice } = await world();
    const bob = await w.enrol(BOB, "user");
    const bobs = await newDeviceKey();
    await w.inUser(bob.userId, (s) => insertDeviceRow(s, bobs));
    const foreign = configuredRaw(deviceMatcher(bobs.deviceId));
    expect(await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: foreign, policy: standingPolicy() })).toEqual({ ok: false, reason: "invalid_spec" });
    const mine = await newDeviceKey();
    await w.inUser(alice.userId, (s) => insertDeviceRow(s, mine));
    const ok = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: configuredRaw(deviceMatcher(mine.deviceId)), policy: standingPolicy() });
    expect(ok.ok).toBe(true);
  });
});

describe("standing ceremony: the 50-row cap at begin (SA-R34, item 11)", () => {
  it("begin refuses when the user already has 50 live rows, before any nonce is minted or spec staged", async () => {
    const { w, alice, identityRef, u } = await world();
    await w.inUser(alice.userId, async (s) => {
      const first = await makeRow(s, configuredRaw(providerMatcher()));
      // 49 more live rows by SQL, copies of the first with fresh ids
      for (let i = 1; i < 50; i++) {
        s.storage.sql.exec(
          "INSERT INTO standing SELECT ? AS standingId, kind, callerKind, deviceId, deployment, label, spec, specDigest, createdAt, notAfter, fromApprovalId, credentialRef, policyVersion, uses, lastUsedAt, revokedAt, revokedBy, expiredAt FROM standing WHERE standingId = ?",
          `CAP${String(i).padStart(19, "0")}`,
          first.standingId,
        );
      }
    });
    const r = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy: standingPolicy() });
    expect(r).toEqual({ ok: false, reason: "too_many" });
    const counts = await w.inUser(alice.userId, (s) => {
      const has = (t: string) => s.storage.sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", t).toArray().length > 0;
      return {
        nonce: has("nonce") ? s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM nonce").one().n : 0,
        staged: has("standing_begin") ? s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_begin").one().n : 0,
      };
    });
    expect(counts).toEqual({ nonce: 0, staged: 0 });
  });
});

describe("standing ceremony: create", () => {
  it("create needs a fresh assertion over this spec digest", async () => {
    const { w, alice, identityRef, u } = await world();
    const policy = standingPolicy();
    const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy });
    if (!begun.ok) throw new Error(begun.reason);
    const finish = (nonce: string, assertion: unknown, p: TenantPolicy = policy) =>
      u.finishStandingCreate({ identityRef, ...RP, nonce, assertion: assertion as never, policy: p, label: "nightly deploy" });

    // an assertion over another challenge (the purpose formula over the same digest, or the standing one over another digest) is refused
    const purpose = await purposeChallenge("admin", begun.nonce, "acme", alice.userId, begun.specDigest);
    const wrong1 = await alice.auth.assert({ challenge: purpose.b64url, origin: RP.origin, uv: true });
    expect(await finish(begun.nonce, wrong1)).toMatchObject({ ok: false });
    const other = await standingChallenge(begun.nonce, "acme", alice.userId, "e".repeat(64));
    const wrong2 = await alice.auth.assert({ challenge: other.b64url, origin: RP.origin, uv: true });
    expect(await finish(begun.nonce, wrong2)).toMatchObject({ ok: false });
    // without user verification: refused
    const noUv = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: false });
    expect(await finish(begun.nonce, noUv)).toMatchObject({ ok: false });
    expect(await u.listStanding(policy.standing)).toEqual([]);

    // the assertion over this spec's standing challenge creates exactly the staged spec
    const good = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });
    const r = await finish(begun.nonce, good);
    expect(r.ok).toBe(true);
    const rows = await u.listStanding(policy.standing);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.specDigest).toBe(begun.specDigest);
    expect(rows[0]!.label).toBe("nightly deploy");
    expect(rows[0]!.kind).toBe("configured");
    expect(canonicalSpec(validateSpec(rows[0]!.spec, policy.standing, w.clock.now()))).toBe(canonicalSpec(validateSpec(RAW, policy.standing, w.clock.now())));
    // the creating credential is recorded (ref12), the policy version too (in the tenant line)
    await w.flushAudit();
    const audit = (await w.tenantDo.readAudit({ after: 0, limit: 500, redactForAdmin: false })).rows.filter((x) => x.event === "standing.created");
    expect(audit).toHaveLength(1);
    expect(audit[0]!.policyVersion).toBe(7);
    expect(JSON.stringify(audit[0])).toContain(await ref12(alice.auth.id));

    // a replayed create (same nonce and assertion) is refused and creates nothing more
    expect(await finish(begun.nonce, good)).toMatchObject({ ok: false });
    // a create with no begin at all is refused
    expect(await finish("n".repeat(43), good)).toMatchObject({ ok: false });
    expect(await u.listStanding(policy.standing)).toHaveLength(1);
  });

  it("a spec edited after begin is refused", async () => {
    const { w, alice, identityRef, u } = await world();
    const policy = standingPolicy();
    const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy });
    if (!begun.ok) throw new Error(begun.reason);
    const assertion = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });

    // the staged row is rewritten in storage to a wider spec (with its own, correct digest)
    const wider = validateSpec(configuredRaw(providerMatcher({ targetValue: { re: ".*" } })), policy.standing, w.clock.now());
    const widerDigest = await specDigest(wider);
    await w.inUser(alice.userId, (s) => {
      s.storage.sql.exec("UPDATE standing_begin SET spec = ?, specDigest = ? WHERE nonce = ?", canonicalSpec(wider), widerDigest, begun.nonce);
    });
    const r = await u.finishStandingCreate({ identityRef, ...RP, nonce: begun.nonce, assertion: assertion as never, policy, label: "x" });
    expect(r.ok).toBe(false);
    expect(await u.listStanding(policy.standing)).toEqual([]);

    // a second begin with another spec supersedes the first: the first ceremony's assertion no longer creates anything
    const first = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy });
    if (!first.ok) throw new Error(first.reason);
    const a1 = await alice.auth.assert({ challenge: first.options.challenge, origin: RP.origin, uv: true });
    const second = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: configuredRaw(providerMatcher({ principal: "other" })), policy });
    expect(second.ok).toBe(true);
    expect((await u.finishStandingCreate({ identityRef, ...RP, nonce: first.nonce, assertion: a1 as never, policy, label: "x" })).ok).toBe(false);
    expect(await u.listStanding(policy.standing)).toEqual([]);
  });

  it("validates again against the current policy at create: disabled or tightened since begin creates nothing", async () => {
    const { alice, identityRef, u } = await world();
    const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy: standingPolicy() });
    if (!begun.ok) throw new Error(begun.reason);
    const assertion = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });
    const off = await u.finishStandingCreate({ identityRef, ...RP, nonce: begun.nonce, assertion: assertion as never, policy: standingPolicy({ enabled: false }), label: "x" });
    expect(off).toEqual({ ok: false, reason: "disabled" });
    const tight = await u.finishStandingCreate({ identityRef, ...RP, nonce: begun.nonce, assertion: assertion as never, policy: standingPolicy({ usesPerHour: 5 }), label: "x" });
    expect(tight.ok).toBe(false);
    expect(await u.listStanding(standingPolicy().standing)).toEqual([]);
  });

  it("another identity's ceremony is refused, a bad label is refused, and a fromApprovalId must be this user's", async () => {
    const { alice, identityRef, u } = await world();
    const policy = standingPolicy();
    const run = async (o: { label?: string; fromApprovalId?: string; who?: string }) => {
      const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy });
      if (!begun.ok) throw new Error(begun.reason);
      const assertion = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });
      return u.finishStandingCreate({ identityRef: o.who ?? identityRef, ...RP, nonce: begun.nonce, assertion: assertion as never, policy, label: o.label ?? "ok", ...(o.fromApprovalId ? { fromApprovalId: o.fromApprovalId } : {}) });
    };
    expect((await run({ who: await identityRefOf(ADMIN_ID) })).ok).toBe(false);
    expect((await run({ label: "bad‮label" })).ok).toBe(false);
    expect((await run({ fromApprovalId: "Q".repeat(22) })).ok).toBe(false);
    expect(await u.listStanding(policy.standing)).toEqual([]);
  });

  it("fromApprovalId at create must be the owner's own approved approval; any other state is rejected like an unknown id (SA-R46)", async () => {
    const { w, alice, identityRef, u } = await world();
    const policy = standingPolicy();
    const { createApproval } = await import("../../src/user/create-service");
    const { APPROVER, makeInput, seedSubscriptions } = await import("./approval-fixtures");
    for (const state of ["pending", "denied", "expired", "cancelled", "failed", "approved"]) {
      const id = await w.inUser(alice.userId, async (s) => {
        await seedSubscriptions(s, 1);
        const r = await createApproval(s, await makeInput({ approver: { ...APPROVER, userId: alice.userId }, targetValue: `msg-${state}` }), w.deps);
        if (r.status !== "pending") throw new Error(r.status);
        s.storage.sql.exec("UPDATE approval SET state = ? WHERE approvalId = ?", state, r.approvalId);
        return r.approvalId;
      });
      const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy });
      if (!begun.ok) throw new Error(begun.reason);
      const assertion = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });
      const r = await u.finishStandingCreate({ identityRef, ...RP, nonce: begun.nonce, assertion: assertion as never, policy, label: `from ${state}`, fromApprovalId: id });
      if (state === "approved") expect(r.ok, state).toBe(true);
      else expect(r, state).toEqual({ ok: false, reason: "rejected" });
    }
    expect((await u.listStanding(policy.standing)).map((x) => x.label)).toEqual(["from approved"]);
  });

  it("arms the alarm after the row commits (no later than its notAfter)", async () => {
    const { w, alice, identityRef, u } = await world();
    const policy = standingPolicy();
    const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy });
    if (!begun.ok) throw new Error(begun.reason);
    const assertion = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });
    const r = await u.finishStandingCreate({ identityRef, ...RP, nonce: begun.nonce, assertion: assertion as never, policy, label: "x" });
    if (!r.ok) throw new Error(r.reason);
    const alarm = await w.inUser(alice.userId, (s) => s.storage.getAlarm());
    expect(alarm).not.toBeNull();
    expect(alarm!).toBeLessThanOrEqual(r.notAfter);
  });
});

// ---------------------------------------------------------------------------
// S16 (owner decision, 2026-12-09): no standing approval whose notify level in force needs a push without a
// stored subscription; `history` is unaffected. Decided in the owner's object, never from the request.

describe("standing ceremony: a stored subscription is needed when the level in force needs a push (S16)", () => {
  /** The begin's nonce and staged rows for `nonce`, and the passkey's stored counter. */
  const ceremonyState = (s: UserState, nonce: string) => ({
    nonce: s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM nonce WHERE nonce = ?", nonce).one().n,
    staged: s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_begin WHERE nonce = ?", nonce).one().n,
    signCount: listCredentials(s).map((c) => c.signCount),
  });
  const counts = (s: UserState) => {
    const has = (t: string) => s.storage.sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", t).toArray().length > 0;
    return {
      nonce: has("nonce") ? s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM nonce").one().n : 0,
      staged: has("standing_begin") ? s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_begin").one().n : 0,
    };
  };

  it("subscriptionNeeded: the louder of the spec's notify and the tenant minimum; history needs none; bad ceilings fail closed", async () => {
    const { w, alice } = await world();
    await w.inUser(alice.userId, (s) => {
      const now = s.now();
      const spec = (notify: string) => validateSpec(configuredRaw(providerMatcher(), { notify }), { maxDays: 90, minNotify: "history", usesPerHour: 30 }, now);
      const ceil = (minNotify: string) => ({ maxDays: 90, minNotify, usesPerHour: 30 }) as never;
      // with a subscription: never needed
      for (const n of ["history", "digest", "push"]) for (const m of ["history", "digest", "push"]) expect(subscriptionNeeded(s, spec(n), ceil(m)), `${n}/${m}`).toBe(false);
      deleteAllSubscriptions(s);
      expect(subscriptionNeeded(s, spec("history"), ceil("history"))).toBe(false);
      expect(subscriptionNeeded(s, spec("digest"), ceil("history"))).toBe(true);
      expect(subscriptionNeeded(s, spec("push"), ceil("history"))).toBe(true);
      // the tenant minimum is louder than the spec: it is the level in force (S7)
      expect(subscriptionNeeded(s, spec("history"), ceil("push"))).toBe(true);
      expect(subscriptionNeeded(s, spec("history"), ceil("digest"))).toBe(true);
      // ceilings that cannot be read: needed (fail closed)
      expect(subscriptionNeeded(s, spec("history"), ceil("loud"))).toBe(true);
      expect(subscriptionNeeded(s, spec("history"), null as never)).toBe(true);
    });
  });

  it("begin with a push or digest spec and no subscription is refused no_subscription before any nonce or staging", async () => {
    const { w, alice, identityRef, u } = await world();
    await w.inUser(alice.userId, (s) => void deleteAllSubscriptions(s));
    for (const notify of ["push", "digest"]) {
      const r = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: configuredRaw(providerMatcher(), { notify }), policy: standingPolicy() });
      expect(r, notify).toEqual({ ok: false, reason: "no_subscription" });
    }
    // no notify in the spec under a louder tenant minimum: refused too (the minimum is in force)
    const quiet = configuredRaw(providerMatcher(), { notify: "digest" });
    expect(await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: quiet, policy: standingPolicy({ minNotify: "digest" }) })).toEqual({ ok: false, reason: "no_subscription" });
    expect(await w.inUser(alice.userId, counts)).toEqual({ nonce: 0, staged: 0 });
  });

  it("a history spec under a history minimum needs no subscription: begin and create make the row", async () => {
    const { w, alice, identityRef, u } = await world();
    await w.inUser(alice.userId, (s) => void deleteAllSubscriptions(s));
    const policy = standingPolicy();
    const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: configuredRaw(providerMatcher(), { notify: "history" }), policy });
    if (!begun.ok) throw new Error(begun.reason);
    const assertion = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });
    const r = await u.finishStandingCreate({ identityRef, ...RP, nonce: begun.nonce, assertion: assertion as never, policy, label: "quiet" });
    expect(r).toMatchObject({ ok: true });
  });

  it("the subscription removed between begin and create: create answers no_subscription and nothing is created", async () => {
    const { w, alice, identityRef, u } = await world();
    const policy = standingPolicy();
    const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy });
    if (!begun.ok) throw new Error(begun.reason);
    const before = await w.inUser(alice.userId, (s) => ceremonyState(s, begun.nonce));
    await w.inUser(alice.userId, (s) => void deleteAllSubscriptions(s));
    const assertion = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });
    const r = await u.finishStandingCreate({ identityRef, ...RP, nonce: begun.nonce, assertion: assertion as never, policy, label: "nightly deploy" });
    expect(r).toEqual({ ok: false, reason: "no_subscription" });
    expect(await u.listStanding(policy.standing)).toEqual([]);
    // SF2: the transaction rolled back whole: the nonce unconsumed, the staged spec kept, the counter unchanged
    expect(await w.inUser(alice.userId, (s) => ceremonyState(s, begun.nonce))).toEqual(before);
    expect(before).toMatchObject({ nonce: 1, staged: 1 });
  });

  it("SF2: the same assertion posted again after a subscription is re-added creates exactly one row, once", async () => {
    const { w, alice, identityRef, u } = await world();
    const policy = standingPolicy();
    const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy });
    if (!begun.ok) throw new Error(begun.reason);
    const assertion = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });
    await w.inUser(alice.userId, (s) => void deleteAllSubscriptions(s));
    const finish = () => u.finishStandingCreate({ identityRef, ...RP, nonce: begun.nonce, assertion: assertion as never, policy, label: "nightly deploy" });
    expect(await finish()).toEqual({ ok: false, reason: "no_subscription" });
    await w.inUser(alice.userId, (s) => seedSubscriptions(s));
    expect(await finish()).toMatchObject({ ok: true });
    expect(await u.listStanding(policy.standing)).toHaveLength(1);
    expect(await finish()).toMatchObject({ ok: false });
    expect(await u.listStanding(policy.standing)).toHaveLength(1);
  });

  it("the tenant minimum raised to push between begin and create with no subscription: refused, nothing is created", async () => {
    const { w, alice, identityRef, u } = await world();
    await w.inUser(alice.userId, (s) => void deleteAllSubscriptions(s));
    const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: configuredRaw(providerMatcher(), { notify: "history" }), policy: standingPolicy() });
    if (!begun.ok) throw new Error(begun.reason);
    const assertion = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });
    const louder = standingPolicy({ minNotify: "push" }, 8);
    const r = await u.finishStandingCreate({ identityRef, ...RP, nonce: begun.nonce, assertion: assertion as never, policy: louder, label: "quiet" });
    expect(r).toMatchObject({ ok: false });
    expect(await u.listStanding(louder.standing)).toEqual([]);
  });
});
