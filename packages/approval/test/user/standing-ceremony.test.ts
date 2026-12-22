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
import type { ReviewOutcome } from "../../src/user/review-store";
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
          "INSERT INTO standing SELECT ? AS standingId, kind, callerKind, deviceId, deployment, label, spec, specDigest, createdAt, notAfter, fromApprovalId, credentialRef, policyVersion, uses, lastUsedAt, revokedAt, revokedBy, expiredAt, matcherKind, allowUnusedSecrets FROM standing WHERE standingId = ?",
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

// ---------------------------------------------------------------------------
// #72 SR10: site release set rows on the /grants form, and the prefill from a set approval

import { RELEASE_SET_LIMITS, SITE_TARGET_KIND, type SiteReleaseEntry } from "@papers-please/contract";
import { configuredSpecFromForm } from "../../src/user/standing-ceremony";
import { isRefusal } from "../../src/util/errors";
import { createApproval } from "../../src/user/create-service";
import { APPROVER, makeInput } from "./approval-fixtures";

describe("configuredSpecFromForm: site release set rows (SR10)", () => {
  const CEIL = { maxDays: 90, minNotify: "history", usesPerHour: 30 } as const;
  const NOW = Date.UTC(2099, 0, 1);
  type SetRow = [host: string, ref: string, mode: string, version: string];
  const BLANK: SetRow = ["", "", "exact", ""];
  /** The four set arrays as admin.js posts them: one item per rendered row (16), in row order. */
  const arrays = (rows: SetRow[], total = 16) => {
    const all = [...rows, ...Array.from({ length: Math.max(0, total - rows.length) }, () => BLANK)];
    return {
      standingSetHost: all.map((r) => r[0]),
      standingSetRef: all.map((r) => r[1]),
      standingSetRefMode: all.map((r) => r[2]),
      standingSetVersion: all.map((r) => r[3]),
    };
  };
  const form = (rows: SetRow[], o: Record<string, unknown> = {}) => ({
    standingLabel: "sign in",
    standingCallerKind: "provider",
    standingDeployment: "browser-test",
    standingPrincipal: "browser:alice",
    standingCapability: "browser:credentials.release",
    standingCapabilityMode: "exact",
    standingTargetKind: "site",
    standingTargetValue: "example.com",
    standingTargetValueMode: "exact",
    standingLifeDays: "7",
    standingTz: "UTC",
    ...arrays(rows),
    ...o,
  });
  const parse = (f: unknown) => configuredSpecFromForm(f, { now: NOW, ceilings: CEIL });
  const TWO: SetRow[] = [
    ["example.com", "ppdevitem00000000000000001", "exact", ""],
    ["login.example.com", "signin-[0-9]+", "regex", "3"],
  ];

  it("configuredSpecFromForm: target kind site with two rows gives releases in posted order, eq and regex refs, optional versions; the result passes validateSpec", () => {
    const r = parse(form(TWO));
    if (!r.ok) throw new Error(JSON.stringify(r.problems));
    const m = r.spec.matcher as Record<string, unknown>;
    expect(m.targetKind).toBe(SITE_TARGET_KIND);
    expect(m.targetValue).toEqual({ eq: "example.com" });
    expect(m.releases).toEqual([
      { host: "example.com", ref: { eq: "ppdevitem00000000000000001" } },
      { host: "login.example.com", ref: { re: "signin-[0-9]+" }, version: "3" },
    ]);
    expect(Object.hasOwn(m, "release")).toBe(false);
    const spec = validateSpec(r.spec, CEIL, NOW);
    expect(spec.matcher.callerKind === "provider" && spec.matcher.releases?.map((e) => e.host)).toEqual(["example.com", "login.example.com"]);
    // blank rows between filled ones keep the filled rows' order
    const gaps = parse(form([BLANK, TWO[0]!, BLANK, BLANK, TWO[1]!]));
    expect(gaps.ok && (gaps.spec.matcher as { releases: unknown }).releases).toEqual(m.releases);
  });

  it("blank rows are skipped; a half-filled row, a bad mode, a non-array or uneven arrays, more than 16 rows: a problem on the field name with a fixed code, never the value", () => {
    const MARK = "MARKSETVALUE";
    const problems = (f: unknown) => {
      const r = parse(f);
      if (r.ok) throw new Error("accepted");
      expect(JSON.stringify(r.problems)).not.toContain(MARK);
      return r.problems;
    };
    // a row with only some of host, ref and version filled
    expect(problems(form([TWO[0]!, [`sub-${MARK}.example.com`, "", "exact", ""]]))).toEqual({ standingSetRef: "required" });
    expect(problems(form([TWO[0]!, ["", `${MARK}-ref`, "exact", ""]]))).toEqual({ standingSetHost: "required" });
    expect(problems(form([TWO[0]!, ["", "", "exact", "3"]]))).toEqual({ standingSetHost: "required", standingSetRef: "required" });
    // a mode other than exact or regex; a regex that does not compile
    expect(problems(form([TWO[0]!, ["login.example.com", "r", MARK, ""]]))).toEqual({ standingSetRefMode: "invalid" });
    expect(problems(form([TWO[0]!, ["login.example.com", `${MARK}(`, "regex", ""]]))).toEqual({ standingSetRef: "invalid" });
    // not an array, or an item that is not a string
    expect(problems(form(TWO, { standingSetHost: MARK }))).toEqual({ standingSetHost: "invalid" });
    expect(problems(form(TWO, { standingSetRef: { 0: MARK } }))).toEqual({ standingSetRef: "invalid" });
    const a = arrays(TWO);
    expect(problems(form(TWO, { standingSetVersion: [7, ...a.standingSetVersion.slice(1)] }))).toEqual({ standingSetVersion: "invalid" });
    // uneven arrays: a row would be read from two different posts
    expect(problems(form(TWO, { standingSetRef: a.standingSetRef.slice(0, 15) }))).toEqual({ standingSetRef: "invalid" });
    expect(problems(form(TWO, { standingSetRefMode: [...a.standingSetRefMode, "exact"] }))).toEqual({ standingSetRefMode: "invalid" });
    // more than the 16 rows the page renders
    expect(problems(form([], arrays(TWO, 17)))).toEqual({ standingSetHost: "out_of_range" });
    // all four absent: no rows at all (a site spec then needs one)
    const { standingSetHost: _h, standingSetRef: _r, standingSetRefMode: _m, standingSetVersion: _v, ...none } = form(TWO);
    expect(problems(none)).toEqual({ standingSetHost: "required" });
  });

  it("site with a single release field filled, or with target mode regex, is a problem; set rows with another target kind are a problem", () => {
    const problems = (f: unknown) => {
      const r = parse(f);
      return r.ok ? null : r.problems;
    };
    expect(problems(form(TWO, { standingReleaseRef: "vault-ref" }))).toEqual({ standingReleaseRef: "invalid" });
    expect(problems(form(TWO, { standingReleaseRef: "vault-ref", standingReleaseVersion: "3" }))).toEqual({ standingReleaseRef: "invalid", standingReleaseVersion: "invalid" });
    expect(problems(form(TWO, { standingTargetValueMode: "regex", standingTargetValue: "example\\.com" }))).toEqual({ standingTargetValueMode: "invalid" });
    // site with every row blank
    expect(problems(form([]))).toEqual({ standingSetHost: "required" });
    // another target kind: any non-empty set row is a problem, keyed by the row's first filled field
    const other = { standingTargetKind: "mailbox", standingTargetValue: "ops@example.test" };
    expect(problems(form(TWO, other))).toEqual({ standingSetHost: "invalid" });
    expect(problems(form([["", "ppdevitem1", "exact", ""]], other))).toEqual({ standingSetRef: "invalid" });
    expect(problems(form([["", "", "exact", "3"]], other))).toEqual({ standingSetVersion: "invalid" });
    // another target kind with every row blank: a plain provider spec, no releases
    const plain = parse(form([], other));
    if (!plain.ok) throw new Error(JSON.stringify(plain.problems));
    expect(Object.hasOwn(plain.spec.matcher as object, "releases")).toBe(false);
    expect(() => validateSpec(plain.spec, CEIL, NOW)).not.toThrow();
  });

  it("rows are never sorted: an out-of-order or repeated host list is a problem on standingSetHost with the fixed code order, never the value", () => {
    const MARK = "markorder";
    const problems = (f: unknown) => {
      const r = parse(f);
      if (r.ok) throw new Error("accepted");
      expect(JSON.stringify(r.problems)).not.toContain(MARK);
      return r.problems;
    };
    expect(problems(form([TWO[1]!, TWO[0]!]))).toEqual({ standingSetHost: "order" });
    // strictly ascending UTF-8 byte order: a repeated host is refused too, as is a later row out of order
    expect(problems(form([TWO[0]!, TWO[0]!]))).toEqual({ standingSetHost: "order" });
    expect(problems(form([TWO[0]!, [`${MARK}.example.com`, "r", "exact", ""], ["login.example.com", "r", "exact", ""]]))).toEqual({ standingSetHost: "order" });
    // byte order, not code-unit order: U+FF61 (EF BD A1) sorts before U+10000 (F0 90 80 80) in UTF-8, after it in UTF-16
    const bytes = parse(form([["a.example.com", "r", "exact", ""], ["｡.example.com", "r", "exact", ""], ["\u{10000}.example.com", "r", "exact", ""]]));
    expect(bytes.ok).toBe(true);
    // the same rows in order pass the form and validate
    const sorted = parse(form(TWO));
    expect(sorted.ok && (() => validateSpec(sorted.spec, CEIL, NOW))()).toBeTruthy();
  });

  it("fewer than two non-blank rows is out_of_range on standingSetHost; a version outside the version grammar is invalid on standingSetVersion; neither carries the value", () => {
    const MARK = "MARKCOUNT";
    const problems = (f: unknown) => {
      const r = parse(f);
      if (r.ok) throw new Error("accepted");
      expect(JSON.stringify(r.problems)).not.toContain(MARK);
      return r.problems;
    };
    expect(RELEASE_SET_LIMITS.minEntries).toBe(2);
    expect(problems(form([[`${MARK}.example.com`, `${MARK}-ref`, "exact", ""]]))).toEqual({ standingSetHost: "out_of_range" });
    expect(problems(form([BLANK, BLANK, ["example.com", `${MARK}-ref`, "exact", "3"], BLANK]))).toEqual({ standingSetHost: "out_of_range" });
    for (const v of [`${MARK} 1`, "..", "x".repeat(65), `${MARK}/1`]) {
      expect(problems(form([TWO[0]!, ["login.example.com", "r", "exact", v]])), v).toEqual({ standingSetVersion: "invalid" });
    }
    // a good version passes
    const ok = parse(form([TWO[0]!, ["login.example.com", "r", "exact", "v1.2-rc_3"]]));
    expect(ok.ok).toBe(true);
  });

  it("whatever passes the form is still for validateSpec: a host outside the site is refused there, never by the form", () => {
    const r = parse(form([["example.com", "a", "exact", ""], ["other.example.org", "b", "exact", ""]]));
    if (!r.ok) throw new Error(JSON.stringify(r.problems));
    let err: unknown;
    try {
      validateSpec(r.spec, CEIL, NOW);
    } catch (e) {
      err = e;
    }
    expect(isRefusal(err, "invalid_request")).toBe(true);
  });

  it("fields the page script hides are not posted, and their absence never widens the spec", () => {
    // a set row filled then hidden (target kind changed): no set fields at all, a plain provider spec without releases
    const { standingSetHost: _h, standingSetRef: _r, standingSetRefMode: _m, standingSetVersion: _v, ...noSet } = form(TWO, { standingTargetKind: "mailbox", standingTargetValue: "ops@example.test" });
    const plain = parse(noSet);
    if (!plain.ok) throw new Error(JSON.stringify(plain.problems));
    expect(Object.hasOwn(plain.spec.matcher as object, "releases")).toBe(false);
    expect(Object.hasOwn(plain.spec.matcher as object, "release")).toBe(false);
    // a single release filled then hidden (target kind site): no release fields, the set exactly as its rows
    const set = parse(form(TWO));
    if (!set.ok) throw new Error(JSON.stringify(set.problems));
    expect(Object.hasOwn(set.spec.matcher as object, "release")).toBe(false);
    expect((set.spec.matcher as { releases: unknown[] }).releases).toHaveLength(2);
  });
});

describe("standingPrefill: a site release set approval (SR10)", () => {
  const SITE = "example.com";
  const ENTRIES: SiteReleaseEntry[] = [
    { host: "example.com", ref: "ppdevitem00000000000000001" },
    { host: "login.example.com", ref: "ppdevitem00000000000000002", version: "3" },
  ];
  /** A pending set approval in `userId`'s object (a set request as `validateRequest` passes it), then put in `state`. */
  async function setApproval(w: AdminWorld, userId: string, state: string): Promise<string> {
    return w.inUser(userId, async (s) => {
      await seedSubscriptions(s, 1);
      const base = await makeInput({ approver: { ...APPROVER, userId }, targetValue: SITE });
      const input = { ...base, request: { ...base.request, target: { kind: SITE_TARGET_KIND, value: SITE }, display: { headline: `Sign in to ${SITE}`, facts: {}, items: ENTRIES.map((e) => e.host) }, releases: ENTRIES } };
      const r = await createApproval(s, input, w.deps);
      if (r.status !== "pending") throw new Error(r.status);
      s.storage.sql.exec("UPDATE approval SET state = ? WHERE approvalId = ?", state, r.approvalId);
      return r.approvalId;
    });
  }

  it("standingPrefill from an approved set approval gives kind provider, target kind site, the site, and standingSetHost<i>/Ref<i>/Version<i> for each stored entry; another user's or a pending approval is null as before", async () => {
    const { w, alice, u } = await world();
    const id = await setApproval(w, alice.userId, "approved");
    const p = await u.standingPrefill(id);
    expect(p).toMatchObject({ standingCallerKind: "provider", standingTargetKind: SITE_TARGET_KIND, standingTargetValue: SITE });
    expect(p).toMatchObject({
      standingSetHost0: "example.com",
      standingSetRef0: "ppdevitem00000000000000001",
      standingSetHost1: "login.example.com",
      standingSetRef1: "ppdevitem00000000000000002",
      standingSetVersion1: "3",
    });
    expect(Object.hasOwn(p!, "standingSetVersion0")).toBe(false);
    expect(Object.keys(p!).filter((k) => k.startsWith("standingSet")).sort()).toEqual(["standingSetHost0", "standingSetHost1", "standingSetRef0", "standingSetRef1", "standingSetVersion1"]);
    // a set approval has no single release entry to prefill
    expect(Object.hasOwn(p!, "standingReleaseRef")).toBe(false);
    for (const v of Object.values(p!)) expect(typeof v).toBe("string");
    // a pending one, and another user's approved one: null, as for any other approval
    expect(await u.standingPrefill(await setApproval(w, alice.userId, "pending"))).toBeNull();
    const bob = await w.enrol(BOB, "user");
    expect(await u.standingPrefill(await setApproval(w, bob.userId, "approved"))).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Signing standing approvals (plan P10; SB17, SB19, SB20)

describe("standing ceremony: signing rows (plan P10)", () => {
  const FP = (c: string) => `SHA256:${c.repeat(42)}A`;
  /** Standing approvals and signing on: the standing rate 30, the sign rate 100 (SB20: the sign one applies). */
  const signOn = (sign: Partial<TenantPolicy["sign"]> = {}): TenantPolicy => {
    const p = standingPolicy({ usesPerHour: 30 });
    return { ...p, sign: { ...p.sign, enabled: true, usesPerHour: 100, minAssurance: "software", ...sign } };
  };
  const signLogin = (deviceId: string) => ({
    callerKind: "sign",
    deviceId,
    entryRef: "ssh-key-ref",
    keyFingerprint: FP("K"),
    purpose: "login",
    login: { user: "git", destinations: [FP("A"), FP("B"), FP("C")], hops: [] },
  });
  const signGit = (deviceId: string) => ({ callerKind: "sign", deviceId, entryRef: "ssh-key-ref", keyFingerprint: FP("K"), purpose: "sshsig", sshsig: { namespace: "git", repo: { root: "/home/u/repo" } } });

  async function signWorld() {
    const ww = await world();
    const mine = await newDeviceKey();
    await ww.w.inUser(ww.alice.userId, (s) => insertDeviceRow(s, mine));
    return { ...ww, deviceId: mine.deviceId };
  }

  const staged = (w: AdminWorld, userId: string) =>
    w.inUser(userId, (s) => (s.storage.sql.exec("SELECT 1 FROM sqlite_master WHERE name = 'standing_begin'").toArray().length === 0 ? 0 : s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_begin").one().n));

  it("begin: a signing spec must name this user's own active device (checked before any nonce or staging)", async () => {
    const { w, alice, identityRef, u } = await signWorld();
    const bob = await w.enrol(BOB, "user");
    const bobs = await newDeviceKey();
    await w.inUser(bob.userId, (s) => insertDeviceRow(s, bobs));
    for (const deviceId of [bobs.deviceId, (await newDeviceKey()).deviceId]) {
      expect(await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: configuredRaw(signLogin(deviceId)), policy: signOn() })).toEqual({ ok: false, reason: "invalid_spec" });
    }
    expect(await staged(w, alice.userId)).toBe(0);
  });

  it("begin validates a signing spec against the sign ceilings: sign.usesPerHour, not the standing rate; signing off or a bad sign section refuses", async () => {
    const { identityRef, u, deviceId } = await signWorld();
    const at = (usesPerHour: number) => configuredRaw(signLogin(deviceId), { usesPerHour });
    expect((await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: at(80), policy: signOn() })).ok).toBe(true);
    expect(await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: at(101), policy: signOn() })).toEqual({ ok: false, reason: "invalid_spec" });
    expect(await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: at(20), policy: signOn({ usesPerHour: 10 }) })).toEqual({ ok: false, reason: "invalid_spec" });
    expect(await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: at(10), policy: signOn({ enabled: false }) })).toEqual({ ok: false, reason: "invalid_spec" });
    const bad = { ...signOn(), sign: { enabled: true } } as unknown as TenantPolicy;
    expect(await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: at(10), policy: bad })).toEqual({ ok: false, reason: "unavailable" });
    // a non-signing spec is unaffected by the sign section
    expect((await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: configuredRaw(providerMatcher(), { usesPerHour: 30 }), policy: signOn({ enabled: false }) })).ok).toBe(true);
  });

  it("a hash-only SSHSIG can never become a signing row (SB28a): a spec naming one, or a namespace other than git, or no repo, is invalid_spec at begin; nothing staged", async () => {
    const { w, alice, identityRef, u, deviceId } = await signWorld();
    const sshsig = (x: Record<string, unknown>) => configuredRaw({ ...signGit(deviceId), sshsig: x }, { usesPerHour: 80 });
    for (const x of [
      { namespace: "git", repo: { root: "/home/u/repo" }, hashOnly: true },
      { namespace: "git", hashOnly: true },
      { namespace: "git", hash: "ab".repeat(32) },
      { namespace: "file", repo: { root: "/home/u/repo" } },
      { namespace: "git" },
    ]) {
      expect(await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: sshsig(x), policy: signOn() }), JSON.stringify(x)).toEqual({ ok: false, reason: "invalid_spec" });
    }
    expect(await staged(w, alice.userId)).toBe(0);
  });

  it("create stores a login row with three destinations and a git row, each under the sign ceilings, listed with them", async () => {
    const { w, alice, identityRef, u, deviceId } = await signWorld();
    const policy = signOn();
    const ids: string[] = [];
    for (const m of [signLogin(deviceId), signGit(deviceId)]) {
      const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: configuredRaw(m, { usesPerHour: 80 }), policy });
      if (!begun.ok) throw new Error(begun.reason);
      const assertion = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });
      const r = await u.finishStandingCreate({ identityRef, ...RP, nonce: begun.nonce, assertion, policy, label: "signing" });
      if (!r.ok) throw new Error(r.reason);
      ids.push(r.standingId);
    }
    const { signCeilingsOf } = await import("../../src/user/sign-service");
    const rows = await u.listStanding(policy.standing, signCeilingsOf(policy));
    expect(rows.map((r) => r.standingId).sort()).toEqual([...ids].sort());
    for (const r of rows) {
      expect(r.effective?.usesPerHour).toBe(80);
      expect(r.deviceId).toBe(deviceId);
    }
    const stored = await w.inUser(alice.userId, (s) => s.storage.sql.exec<{ callerKind: string; matcherKind: string }>("SELECT callerKind, matcherKind FROM standing").toArray());
    expect(stored).toEqual([
      { callerKind: "device", matcherKind: "sign" },
      { callerKind: "device", matcherKind: "sign" },
    ]);
  });

  it("finish re-checks against the CURRENT sign ceilings: the sign rate lowered since begin rejects, nothing is created", async () => {
    const { identityRef, u, alice, deviceId } = await signWorld();
    const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: configuredRaw(signLogin(deviceId), { usesPerHour: 80 }), policy: signOn() });
    if (!begun.ok) throw new Error(begun.reason);
    const assertion = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });
    const r = await u.finishStandingCreate({ identityRef, ...RP, nonce: begun.nonce, assertion, policy: signOn({ usesPerHour: 50 }), label: "signing" });
    expect(r).toEqual({ ok: false, reason: "rejected" });
    expect(await u.listStanding(signOn().standing)).toEqual([]);
  });
});

describe("configuredSpecFromForm: signing rows (plan P10, SB19)", () => {
  const NOW = Date.UTC(2026, 11, 15, 9, 0, 0);
  const CEIL = { maxDays: 30, minNotify: "history" as const, usesPerHour: 30 };
  const SIGN_CEIL = { ...CEIL, usesPerHour: 100 };
  const FP = (c: string) => `SHA256:${c.repeat(42)}A`;
  const DEVICE = `ppd_${"Q".repeat(42)}A`;
  const base = (o: Record<string, unknown> = {}) => ({
    standingLabel: "ssh to the build hosts",
    standingCallerKind: "sign",
    standingSignDeviceId: DEVICE,
    standingSignEntryRef: "ssh-key-ref",
    standingSignKeyFingerprint: FP("K"),
    standingLifeDays: "7",
    standingTz: "UTC",
    ...o,
  });
  const parse = (f: unknown, signCeilings: typeof SIGN_CEIL | null = SIGN_CEIL) => configuredSpecFromForm(f, { now: NOW, ceilings: CEIL, signCeilings });

  it("a login row with three destinations (sorted, one per line) and a hop chain in order; the result passes validateSpec under the sign ceilings", () => {
    const r = parse(base({ standingSignPurpose: "login", standingSignUser: "git", standingSignDestinations: `${FP("C")}\n${FP("A")}\r\n\n${FP("B")}\n`, standingSignHops: `${FP("J")}\n${FP("H")}`, standingSignUsesPerHour: "80" }));
    if (!r.ok) throw new Error(JSON.stringify(r.problems));
    expect(r.spec.matcher).toEqual({
      callerKind: "sign",
      deviceId: DEVICE,
      entryRef: "ssh-key-ref",
      keyFingerprint: FP("K"),
      purpose: "login",
      login: { user: "git", destinations: [FP("A"), FP("B"), FP("C")], hops: [FP("J"), FP("H")] },
    });
    expect((r.spec.limits as { usesPerHour: number }).usesPerHour).toBe(80);
    const spec = validateSpec(r.spec, SIGN_CEIL, NOW);
    expect(spec.kind).toBe("configured");
    // an empty hop list is "direct only"; the rate defaults to the sign ceiling
    const direct = parse(base({ standingSignPurpose: "login", standingSignUser: "git", standingSignDestinations: FP("A") }));
    if (!direct.ok) throw new Error(JSON.stringify(direct.problems));
    expect((direct.spec.matcher as { login: { hops: unknown[] } }).login.hops).toEqual([]);
    expect((direct.spec.limits as { usesPerHour: number }).usesPerHour).toBe(100);
  });

  it("a signing row's rate is its own field (standingSignUsesPerHour) under sign.usesPerHour; the standing rate field is ignored for it (review F1)", () => {
    const login = { standingSignPurpose: "login", standingSignUser: "git", standingSignDestinations: FP("A") };
    const rate = (f: unknown, sc: typeof SIGN_CEIL) => {
      const r = parse(f, sc);
      if (!r.ok) throw new Error(JSON.stringify(r.problems));
      return (r.spec.limits as { usesPerHour: number }).usesPerHour;
    };
    // left out: D16's default, sign.usesPerHour, whatever the standing box says (admin.js always posts it)
    expect(rate(base({ ...login }), SIGN_CEIL)).toBe(100);
    expect(rate(base({ ...login, standingUsesPerHour: "30" }), SIGN_CEIL)).toBe(100);
    expect(rate(base({ ...login, standingSignUsesPerHour: "80" }), SIGN_CEIL)).toBe(80);
    // a tenant whose sign.usesPerHour (10) is below the standing one (30): the page's untouched defaults are accepted
    const low = { ...SIGN_CEIL, usesPerHour: 10 };
    expect(rate(base({ ...login, standingUsesPerHour: "30", standingSignUsesPerHour: "10" }), low)).toBe(10);
    // above the sign ceiling: out_of_range by field name
    const over = parse(base({ ...login, standingSignUsesPerHour: "11" }), low);
    expect(over.ok).toBe(false);
    if (!over.ok) expect(over.problems).toEqual({ standingSignUsesPerHour: "out_of_range" });
    const zero = parse(base({ ...login, standingSignUsesPerHour: "0" }), low);
    if (!zero.ok) expect(zero.problems).toEqual({ standingSignUsesPerHour: "out_of_range" });
    expect(zero.ok).toBe(false);
  });

  it("a git row: namespace git, the repo root and origin (origin optional)", () => {
    const r = parse(base({ standingSignPurpose: "sshsig", standingSignRepoRoot: "/home/u/repo", standingSignRepoOrigin: "git@example.invalid:o/r.git" }));
    if (!r.ok) throw new Error(JSON.stringify(r.problems));
    expect(r.spec.matcher).toMatchObject({ purpose: "sshsig", sshsig: { namespace: "git", repo: { root: "/home/u/repo", origin: "git@example.invalid:o/r.git" } } });
    expect(validateSpec(r.spec, SIGN_CEIL, NOW).kind).toBe("configured");
    const noOrigin = parse(base({ standingSignPurpose: "sshsig", standingSignRepoRoot: "/home/u/repo" }));
    if (!noOrigin.ok) throw new Error(JSON.stringify(noOrigin.problems));
    expect(noOrigin.spec.matcher).toMatchObject({ sshsig: { namespace: "git", repo: { root: "/home/u/repo" } } });
    expect(Object.hasOwn((noOrigin.spec.matcher as { sshsig: { repo: object } }).sshsig.repo, "origin")).toBe(false);
  });

  it("invalid forms answer field names and fixed codes only, never a value", () => {
    const secret = "value-marker";
    const cases: [Record<string, unknown>, Record<string, string>][] = [
      [{ standingSignPurpose: "login", standingSignUser: "", standingSignDestinations: "" }, { standingSignUser: "required", standingSignDestinations: "required" }],
      [{ standingSignPurpose: "login", standingSignUser: "git", standingSignDestinations: `${FP("A")}\n${secret}` }, { standingSignDestinations: "invalid" }],
      [{ standingSignPurpose: "login", standingSignUser: `a\u0007${secret}`, standingSignDestinations: FP("A"), standingSignHops: secret }, { standingSignUser: "invalid", standingSignHops: "invalid" }],
      [{ standingSignPurpose: "login", standingSignUser: "git", standingSignDestinations: Array.from({ length: 17 }, (_, i) => `SHA256:${String.fromCharCode(65 + i).repeat(42)}A`).join("\n") }, { standingSignDestinations: "out_of_range" }],
      [{ standingSignPurpose: "sshsig", standingSignRepoRoot: `relative/${secret}`, standingSignRepoOrigin: `x\u0001${secret}` }, { standingSignRepoRoot: "invalid", standingSignRepoOrigin: "invalid" }],
      [{ standingSignPurpose: "sshsig", standingSignRepoRoot: "" }, { standingSignRepoRoot: "required" }],
      [{ standingSignPurpose: secret }, { standingSignPurpose: "invalid" }],
      // SB28a: no hash-only purpose (a hash-only SSHSIG is never standing)
      [{ standingSignPurpose: "hash", standingSignHash: "ab".repeat(32) }, { standingSignPurpose: "invalid" }],
      [{ standingSignPurpose: "hashOnly" }, { standingSignPurpose: "invalid" }],
      [{ standingSignPurpose: "login", standingSignUser: "git", standingSignDestinations: FP("A"), standingSignKeyFingerprint: secret, standingSignEntryRef: `../${secret}`, standingSignDeviceId: secret }, { standingSignKeyFingerprint: "invalid", standingSignEntryRef: "invalid", standingSignDeviceId: "invalid" }],
      [{ standingSignPurpose: "login", standingSignUser: "git", standingSignDestinations: FP("A"), standingSignUsesPerHour: "101" }, { standingSignUsesPerHour: "out_of_range" }],
    ];
    for (const [o, problems] of cases) {
      const r = parse(base(o));
      expect(r, JSON.stringify(o).slice(0, 80)).toEqual({ ok: false, problems });
      expect(JSON.stringify(r)).not.toContain(secret);
    }
    // without the sign ceilings (signing off or unreadable) the kind itself is refused
    expect(parse(base({ standingSignPurpose: "login", standingSignUser: "git", standingSignDestinations: FP("A") }), null)).toEqual({ ok: false, problems: { standingCallerKind: "invalid" } });
  });
});

// ---------------------------------------------------------------------------
// #77 NM9: `pp run --no-masking` on the /grants form, and the prefill from an unmasked approval

import { devicePending } from "../site/routes/approvals-support";
import { HOST } from "./approval-fixtures";

describe("configuredSpecFromForm and standingPrefill: unmasked output (#77 NM9)", () => {
  const NOW = Date.UTC(2099, 0, 1);
  const CEIL = { maxDays: 90, minNotify: "history" as const, usesPerHour: 30 };
  const DEVICE = `ppd_${"Q".repeat(42)}A`;
  const deviceForm = (o: Record<string, unknown> = {}) => ({
    standingLabel: "gh token",
    standingCallerKind: "device",
    standingDeviceId: DEVICE,
    standingCwd: "/home/u/p",
    standingProgram: "/usr/bin/gh",
    standingRequestLine: "gh auth token",
    standingEnv: "GH_TOKEN=gh-ro#token",
    standingLifeDays: "7",
    standingTz: "UTC",
    ...o,
  });
  const parse = (f: unknown, signCeilings: typeof CEIL | null = null) => configuredSpecFromForm(f, { now: NOW, ceilings: CEIL, signCeilings });

  it("configuredSpecFromForm with standingNoMasking on gives masking off, and the spec passes validateSpec; absent or off gives no key", () => {
    // one spelling per meaning (SEC N2): "on", what admin-js collect() posts for a ticked checkbox
    for (const on of ["on"]) {
      const r = parse(deviceForm({ standingNoMasking: on }));
      if (!r.ok) throw new Error(JSON.stringify(r.problems));
      expect((r.spec.matcher as Record<string, unknown>).masking).toBe("off");
      const spec = validateSpec(r.spec, CEIL, NOW);
      expect(spec.matcher.callerKind === "device" && spec.matcher.masking).toBe("off");
    }
    for (const off of [undefined, "", "off"]) {
      const r = parse(deviceForm(off === undefined ? {} : { standingNoMasking: off }));
      if (!r.ok) throw new Error(JSON.stringify(r.problems));
      expect(Object.hasOwn(r.spec.matcher as object, "masking"), String(off)).toBe(false);
      // a masked spec is byte-identical to one built before #77
      const { standingNoMasking: _n, ...without } = deviceForm({ standingNoMasking: off }) as Record<string, unknown>;
      const before = parse(without);
      if (!before.ok) throw new Error("before");
      expect(canonicalSpec(validateSpec(r.spec, CEIL, NOW))).toBe(canonicalSpec(validateSpec(before.spec, CEIL, NOW)));
    }
    // any other value is a field problem, by name and fixed code
    for (const bad of ["OFF", "1", "yes", ["on"], { on: true }, 1, null, true, "true", false, "false", "On", "ON", " on", "on "]) {
      const r = parse(deviceForm({ standingNoMasking: bad }));
      expect(r.ok, JSON.stringify(bad)).toBe(false);
      if (!r.ok) expect(r.problems.standingNoMasking).toBe("invalid");
    }
  });

  it("standingNoMasking with a provider or sign kind is a field problem", () => {
    const provider = {
      standingLabel: "mail",
      standingCallerKind: "provider",
      standingDeployment: "codemode",
      standingPrincipal: "p",
      standingCapability: "gmail.send",
      standingTargetKind: "mailbox",
      standingTargetValue: "ops@example.test",
      standingLifeDays: "7",
      standingTz: "UTC",
    };
    const sign = {
      standingLabel: "ssh",
      standingCallerKind: "sign",
      standingSignDeviceId: DEVICE,
      standingSignEntryRef: "ssh-key-ref",
      standingSignKeyFingerprint: `SHA256:${"K".repeat(42)}A`,
      standingSignPurpose: "login",
      standingSignUser: "git",
      standingSignDestinations: `SHA256:${"A".repeat(42)}A`,
      standingLifeDays: "7",
      standingTz: "UTC",
    };
    // controls: both parse without the box
    expect(parse(provider).ok).toBe(true);
    expect(parse(sign, CEIL).ok).toBe(true);
    for (const [f, sc] of [[provider, null], [sign, CEIL]] as const) {
      const r = parse({ ...f, standingNoMasking: "on" }, sc);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.problems).toEqual({ standingNoMasking: "invalid" });
      // unchecked (absent or "off") is no problem
      expect(parse({ ...f, standingNoMasking: "off" }, sc).ok).toBe(true);
    }
  });

  it("standingPrefill from an unmasked approval sets standingNoMasking on; a masked one leaves it out", async () => {
    const { w, alice, u } = await world();
    const approved = (masking?: "off") =>
      w.inUser(alice.userId, async (s) => {
        const d = await devicePending(s, { tenant: "acme", host: HOST, deps: w.deps as never, ...(masking !== undefined ? { masking } : {}) });
        s.storage.sql.exec("UPDATE approval SET state = 'approved' WHERE approvalId = ?", d.approvalId);
        return d.approvalId;
      });
    const off = await u.standingPrefill(await approved("off"));
    expect(off).toMatchObject({ standingCallerKind: "device", standingNoMasking: "on" });
    const on = await u.standingPrefill(await approved());
    expect(on).toMatchObject({ standingCallerKind: "device" });
    expect(Object.hasOwn(on!, "standingNoMasking")).toBe(false);
  });

  it("standingPrefill checks the box only when the binding and the stored masking column both say off (review S4)", async () => {
    const { w, alice, u } = await world();
    const id = await w.inUser(alice.userId, async (s) => {
      const d = await devicePending(s, { tenant: "acme", host: HOST, deps: w.deps as never, masking: "off" });
      s.storage.sql.exec("UPDATE approval SET state = 'approved', masking = NULL WHERE approvalId = ?", d.approvalId);
      return d.approvalId;
    });
    const p = await u.standingPrefill(id);
    expect(p).toMatchObject({ standingCallerKind: "device" });
    expect(Object.hasOwn(p!, "standingNoMasking")).toBe(false);
  });

  it("standingPrefill from a stored binding with masking other than off leaves it out (never checks the box)", async () => {
    const { w, alice, u } = await world();
    for (const bad of ["on", "OFF", true, null]) {
      const id = await w.inUser(alice.userId, async (s) => {
        const d = await devicePending(s, { tenant: "acme", host: HOST, deps: w.deps as never });
        s.storage.sql.exec("UPDATE approval SET state = 'approved' WHERE approvalId = ?", d.approvalId);
        const row = s.storage.sql.exec<{ binding: string }>("SELECT binding FROM device_binding WHERE approvalId = ?", d.approvalId).one();
        s.storage.sql.exec("UPDATE device_binding SET binding = ? WHERE approvalId = ?", JSON.stringify({ ...(JSON.parse(row.binding) as object), masking: bad }), d.approvalId);
        return d.approvalId;
      });
      const p = await u.standingPrefill(id);
      expect(p).not.toBeNull();
      expect(Object.hasOwn(p!, "standingNoMasking")).toBe(false);
    }
  });
});

// ---------------------------------------------------------------------------
// Script review (card UI, SR-D23): no standing approval from an approval whose review is red, dangerous or running

describe("standing ceremony: an approval with a red, dangerous or running review offers nothing (card UI, SR-D23)", () => {
  type Seed = "reviewing" | "incomplete" | "contradicts" | "dangerous" | "matches" | "not-reviewed" | "out-of-scope";

  /** An approved provider approval of Alice's with a review row in state `seed` (none for "none"). */
  async function approvedWith(w: AdminWorld, userId: string, seed: Seed | "none"): Promise<string> {
    const { createApproval } = await import("../../src/user/create-service");
    const { APPROVER, makeInput } = await import("./approval-fixtures");
    const { completeReviewInTx, insertReviewInTx } = await import("../../src/user/review-store");
    return w.inUser(userId, async (s) => {
      await seedSubscriptions(s, 1);
      const r = await createApproval(s, await makeInput({ approver: { ...APPROVER, userId }, targetValue: `msg-${seed}-${Math.random()}` }), w.deps);
      if (r.status !== "pending") throw new Error(r.status);
      const sql = s.storage.sql;
      sql.exec("UPDATE approval SET state = 'approved' WHERE approvalId = ?", r.approvalId);
      sql.exec("DELETE FROM review_content WHERE approvalId = ?", r.approvalId);
      sql.exec("DELETE FROM review WHERE approvalId = ?", r.approvalId);
      if (seed === "none") return r.approvalId;
      const now = s.now();
      const oos = seed === "out-of-scope";
      s.storage.transactionSync(() =>
        insertReviewInTx(sql, {
          approvalId: r.approvalId,
          kind: "provider",
          state: oos ? "out-of-scope" : "reviewing",
          intentDigest: null,
          files: [],
          inline: [],
          unresolved: [],
          remote: [],
          contents: [],
          inputBytes: 0,
          deviceId: null,
          standingHold: null,
          deadline: oos ? null : now + 75_000,
          createdAt: now,
        }),
      );
      if (seed === "reviewing" || oos) return r.approvalId;
      const outcome: ReviewOutcome =
        seed === "not-reviewed"
          ? { status: "not-reviewed", why: "timeout" }
          : {
              status: "reviewed",
              description: "Sends one message.",
              accuracy: seed === "dangerous" ? "matches" : seed,
              dangerous: seed === "dangerous",
              reasons: seed === "dangerous" ? [{ code: "destruction", text: "Deletes data." }] : [],
              remoteSeen: [],
              model: "test-model",
              promptVersion: "rv1",
              cacheHit: false,
            };
      s.storage.transactionSync(() => completeReviewInTx(sql, r.approvalId, outcome, now));
      return r.approvalId;
    });
  }

  async function finishFrom(u: Awaited<ReturnType<typeof world>>["u"], alice: Awaited<ReturnType<typeof world>>["alice"], identityRef: string, id: string, label: string) {
    const policy = standingPolicy();
    const begun = await u.beginStandingCreate({ identityRef, rpID: RP.rpID, spec: RAW, policy });
    if (!begun.ok) throw new Error(begun.reason);
    const assertion = await alice.auth.assert({ challenge: begun.options.challenge, origin: RP.origin, uv: true });
    return u.finishStandingCreate({ identityRef, ...RP, nonce: begun.nonce, assertion: assertion as never, policy, label, fromApprovalId: id });
  }

  it("finish with fromApprovalId of a red, dangerous or running review is rejected and nothing is created", async () => {
    const { w, alice, identityRef, u } = await world();
    for (const seed of ["incomplete", "contradicts", "dangerous", "reviewing"] as const) {
      const id = await approvedWith(w, alice.userId, seed);
      expect(await finishFrom(u, alice, identityRef, id, `from ${seed}`), seed).toEqual({ ok: false, reason: "rejected" });
    }
    expect(await u.listStanding(standingPolicy().standing)).toEqual([]);
  });

  it("green, amber, grey and no review: created as before", async () => {
    const { w, alice, identityRef, u } = await world();
    for (const seed of ["matches", "not-reviewed", "out-of-scope", "none"] as const) {
      const id = await approvedWith(w, alice.userId, seed);
      expect((await finishFrom(u, alice, identityRef, id, `from ${seed}`)).ok, seed).toBe(true);
    }
  });

  it("standingPrefill of such an approval is null (the /grants?from= page is the one 404); green is prefilled", async () => {
    const red = await world();
    for (const seed of ["incomplete", "contradicts", "dangerous", "reviewing"] as const) expect(await red.u.standingPrefill(await approvedWith(red.w, red.alice.userId, seed)), seed).toBeNull();
    const ok = await world();
    for (const seed of ["matches", "not-reviewed", "out-of-scope", "none"] as const) expect(await ok.u.standingPrefill(await approvedWith(ok.w, ok.alice.userId, seed)), seed).not.toBeNull();
  });
});
