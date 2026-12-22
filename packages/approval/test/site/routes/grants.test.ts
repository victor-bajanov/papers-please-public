// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { adminGrantsPage } from "../../../src/site/routes/admin";
import { grantsPage, grantsRevoke, grantsStandingBegin, grantsStandingCreate, grantsStandingRevoke } from "../../../src/site/routes/grants";
import { DEFAULT_POLICY, type TenantPolicy } from "../../../src/tenant/policy";
import { configuredRaw, FAKE_DEVICE_ID, makeRow, providerMatcher } from "../../user/standing-fixtures";
import { configuredSpecFromForm } from "../../../src/user/standing-ceremony";
import { testClock } from "../../user/support";
import { createApproval } from "../../../src/user/create-service";
import { recordEvent } from "../../../src/user/history";
import { NOTICE_UNDELIVERED_LINE } from "../../../src/site/pages/grants-page";
import { NO_SUBSCRIPTION_LINE, noSubscriptionPrompt } from "../../../src/site/pages/approval-blocks";
import { deleteAllSubscriptions } from "../../../src/user/subscriptions";
import { list as listCredentials } from "../../../src/user/credentials";
import type { UserState } from "../../../src/user/state";
import { writeGrant } from "../../../src/user/grants";
import { APPROVER, makeInput, seedSubscriptions } from "../../user/approval-fixtures";
import { ADMIN_ID, ALICE, AdminWorld, BETA, BOB, identity, readJson } from "./admin-support";

let approvalSeq = 0;

async function grantFor(w: AdminWorld, userId: string, capability: string): Promise<string> {
  approvalSeq++;
  const approvalId = `G${String(approvalSeq).padStart(21, "0")}`;
  return w.inUser(userId, (s) =>
    writeGrant(s.storage, {
      approvalId,
      deployment: "gmail-test",
      principal: "gmail:someone",
      sessionRef: "0123456789abcdef",
      capability,
      targetKey: "a".repeat(64),
      requestDigest: "1".repeat(64),
      displayDigest: "2".repeat(64),
      grant: { reuseSeconds: 3600 },
      approvedAt: w.clock.now(),
    }).grantId,
  );
}

async function world() {
  const w = new AdminWorld();
  const admin = await w.enrol(ADMIN_ID, "tenant_admin");
  const alice = await w.enrol(ALICE, "user");
  const bob = await w.enrol(BOB, "user");
  const aliceGrant = await grantFor(w, alice.userId, "alice.cap");
  const bobGrant = await grantFor(w, bob.userId, "bob.cap");
  return { w, admin, alice, bob, aliceGrant, bobGrant };
}

describe("/grants", () => {
  it("a user's /grants lists only their grants (I13)", async () => {
    const { w } = await world();
    const res = await grantsPage(w.get("/grants"), await w.ctx(ALICE, "/grants"));
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain("alice.cap");
    expect(html).not.toContain("bob.cap");
    expect(html).not.toContain('href="/admin/grants"');
  });

  it("shows an admin the way to the tenant's grants", async () => {
    const { w } = await world();
    const html = await (await grantsPage(w.get("/grants"), await w.ctx(ADMIN_ID, "/grants"))).text();
    expect(html).toContain('href="/admin/grants"');
  });

  it("a tenant_admin whose directory row is not active is not shown the tenant's grants (S3-c reuse-11)", async () => {
    const { w } = await world();
    const ctx = await w.ctx(ADMIN_ID, "/grants");
    const getUser = ctx.tenantDo.getUser.bind(ctx.tenantDo);
    const removed = { ...ctx, tenantDo: Object.assign(Object.create(ctx.tenantDo), { getUser: async (id: string) => { const row = await getUser(id); return row === null ? null : { ...row, status: "removed" as const }; } }) };
    const res = await grantsPage(w.get("/grants"), removed);
    expect(res.status).toBe(200);
    expect(await res.text()).not.toContain('href="/admin/grants"');
    // a missing directory row likewise
    const missing = { ...ctx, tenantDo: Object.assign(Object.create(ctx.tenantDo), { getUser: async () => null }) };
    expect(await (await grantsPage(w.get("/grants"), missing)).text()).not.toContain('href="/admin/grants"');
  });

  it("/admin/grants lists the tenant's grants and only that tenant's (I13)", async () => {
    const { w } = await world();
    const other = new AdminWorld(BETA);
    const carol = identity("sub-carol", "carol@example.test");
    const c = await other.enrol(carol, "user");
    await grantFor(other, c.userId, "beta.cap");

    const html = await (await adminGrantsPage(w.get("/admin/grants"), await w.ctx(ADMIN_ID, "/admin/grants"))).text();
    expect(html).toContain("alice.cap");
    expect(html).toContain("bob.cap");
    expect(html).not.toContain("beta.cap");
    expect(html).toContain(ALICE.email!);
  });

  it("revoking another user's grant from /grants is refused", async () => {
    const { w, bob, bobGrant } = await world();
    const res = await grantsRevoke(await w.post(ALICE, "/grants/revoke", "grants", { grantId: bobGrant }), await w.ctx(ALICE));
    expect(res.status).toBe(404);
    expect((await w.user(bob.userId).listGrants()).map((g) => g.grantId)).toEqual([bobGrant]);
  });

  it("an unknown grant id gets the same answer as another user's", async () => {
    const { w, bobGrant } = await world();
    const a = await grantsRevoke(await w.post(ALICE, "/grants/revoke", "grants", { grantId: bobGrant }), await w.ctx(ALICE));
    const b = await grantsRevoke(await w.post(ALICE, "/grants/revoke", "grants", { grantId: "Z".repeat(22) }), await w.ctx(ALICE));
    expect([a.status, await a.text()]).toEqual([b.status, await b.text()]);
  });

  it("revokes an own grant and audits it", async () => {
    const { w, alice, aliceGrant } = await world();
    const res = await grantsRevoke(await w.post(ALICE, "/grants/revoke", "grants", { grantId: aliceGrant }), await w.ctx(ALICE));
    expect(res.status).toBe(200);
    expect(await readJson(res)).toEqual({ ok: true });
    expect(await w.user(alice.userId).listGrants()).toEqual([]);
    const rows = (await w.tenantDo.readAudit({ after: 0, limit: 500, redactForAdmin: true })).rows;
    expect(rows.some((r) => r.event === "grant.revoked" && r.userId === alice.userId && r.capability === "alice.cap")).toBe(true);
  });

  it("refuses a revoke without a CSRF token, from another origin, or by GET", async () => {
    const { w, alice, aliceGrant } = await world();
    const noCsrf = await grantsRevoke(await w.post(ALICE, "/grants/revoke", "grants", { grantId: aliceGrant }, { csrf: null }), await w.ctx(ALICE));
    expect(noCsrf.status).toBe(403);
    const wrongPurpose = await grantsRevoke(await w.post(ALICE, "/grants/revoke", "grants", { grantId: aliceGrant, csrf: await w.csrf(ALICE, "admin") }, { csrf: null }), await w.ctx(ALICE));
    expect(wrongPurpose.status).toBe(403);
    const req = await w.post(ALICE, "/grants/revoke", "grants", { grantId: aliceGrant });
    const cross = new Request(req, { headers: { "Content-Type": "application/json", Origin: "https://evil.example", "Sec-Fetch-Site": "cross-site" } });
    expect((await grantsRevoke(cross, await w.ctx(ALICE))).status).toBe(403);
    expect((await grantsRevoke(w.get("/grants/revoke"), await w.ctx(ALICE))).status).toBe(405);
    expect(await w.user(alice.userId).listGrants()).toHaveLength(1);
  });

  it("an identity with no directory link gets 403", async () => {
    const { w } = await world();
    const stranger = identity("sub-stranger", "stranger@example.test");
    expect((await grantsPage(w.get("/grants"), await w.ctx(stranger))).status).toBe(403);
  });

  it("shows each grant's target in plain text from its approval, on /grants and /admin/grants", async () => {
    const { w, alice } = await world();
    await w.inUser(alice.userId, async (s) => {
      await seedSubscriptions(s, 1);
      const r = await createApproval(s, await makeInput({ approver: { ...APPROVER, userId: alice.userId }, targetValue: "msg-<42>" }), w.deps);
      if (r.status !== "pending") throw new Error(r.status);
      writeGrant(s.storage, {
        approvalId: r.approvalId,
        deployment: "gmail-test",
        principal: "gmail:alice",
        sessionRef: "0123456789abcdef",
        capability: "joined.cap",
        targetKey: "f".repeat(64),
        requestDigest: "1".repeat(64),
        displayDigest: "2".repeat(64),
        grant: "once",
        approvedAt: w.clock.now(),
      });
    });
    const target = '<bdi>message</bdi>: <span class="literal">&quot;msg-&lt;42&gt;&quot;</span>';
    const own = await (await grantsPage(w.get("/grants"), await w.ctx(ALICE, "/grants"))).text();
    expect(own).toContain(target);
    const all = await (await adminGrantsPage(w.get("/admin/grants"), await w.ctx(ADMIN_ID, "/admin/grants"))).text();
    expect(all).toContain(target);
    // the grant without an approval row falls back to the digest
    expect(own).toContain("<code>aaaaaaaaaaaa</code>");
  });

  it("escapes every value it shows (G7)", async () => {
    const { w, alice } = await world();
    await grantFor(w, alice.userId, "<script>x</script>");
    const html = await (await grantsPage(w.get("/grants"), await w.ctx(ALICE, "/grants"))).text();
    expect(html).not.toContain("<script>x");
    expect(html).toContain("&lt;script&gt;x&lt;/script&gt;");
  });
});

// ---------------------------------------------------------------------------
// Card G1: configured standing approvals on /grants

describe("/grants standing approvals (Card G1)", () => {
  const RP_ORIGIN = "https://approve-acme.example.test";

  async function standingWorld(o: Partial<TenantPolicy["standing"]> = {}, clock?: number) {
    const w = new AdminWorld(undefined, clock === undefined ? {} : { clock: testClock(clock) });
    const admin = await w.enrol(ADMIN_ID, "tenant_admin");
    const alice = await w.enrol(ALICE, "user");
    const bob = await w.enrol(BOB, "user");
    const base = structuredClone(DEFAULT_POLICY) as TenantPolicy;
    await w.tenantDo.setPolicy({ ...base, standing: { ...base.standing, enabled: true, minNotify: "history", ...o } }, admin.userId);
    return { w, admin, alice, bob };
  }

  function providerForm(o: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      standingLabel: "deploy mail",
      standingCallerKind: "provider",
      standingDeployment: "codemode",
      standingPrincipal: "gmail:alice",
      standingCapability: "gmail.send",
      standingCapabilityMode: "exact",
      standingTargetKind: "mailbox",
      standingTargetValue: "ops@example.test",
      standingTargetValueMode: "exact",
      standingLifeDays: "7",
      standingTz: "UTC",
      ...o,
    };
  }

  const begin = async (w: AdminWorld, form: Record<string, unknown>) => grantsStandingBegin(await w.post(ALICE, "/standing/begin", "grants", { form }), await w.ctx(ALICE));

  it("begin, passkey, create makes a row; the create never reads a re-posted spec", async () => {
    const { w, alice } = await standingWorld();
    const b = await begin(w, providerForm());
    expect(b.status).toBe(200);
    const { nonce, options } = (await readJson(b)) as { nonce: string; options: { challenge: string } };
    const response = await alice.auth.assert({ challenge: options.challenge, origin: RP_ORIGIN, uv: true });
    // a wider spec sent along with the create is ignored: what was staged at begin is created
    const c = await grantsStandingCreate(
      await w.post(ALICE, "/standing/create", "grants", { nonce, response, label: "deploy mail", form: providerForm({ standingTargetValue: ".*", standingTargetValueMode: "regex" }), spec: { kind: "configured" } }),
      await w.ctx(ALICE),
    );
    expect(c.status).toBe(200);
    const rows = await w.user(alice.userId).listStanding({ maxDays: 90, minNotify: "history", usesPerHour: 30 });
    expect(rows).toHaveLength(1);
    expect(JSON.stringify(rows[0]!.spec)).toContain('"eq":"ops@example.test"');
    // a replayed create is refused
    const again = await grantsStandingCreate(await w.post(ALICE, "/standing/create", "grants", { nonce, response, label: "deploy mail" }), await w.ctx(ALICE));
    expect(again.status).toBe(403);
    expect(await w.user(alice.userId).listStanding({ maxDays: 90, minNotify: "history", usesPerHour: 30 })).toHaveLength(1);
  });

  it("begin is refused when standing approvals are disabled, and needs CSRF and same origin", async () => {
    const { w } = await standingWorld({ enabled: false });
    const off = await begin(w, providerForm());
    expect(off.status).toBe(409);
    expect(await readJson(off)).toEqual({ error: "standing_disabled" });
    const noCsrf = await grantsStandingBegin(await w.post(ALICE, "/standing/begin", "grants", { form: providerForm() }, { csrf: null }), await w.ctx(ALICE));
    expect(noCsrf.status).toBe(403);
    const req = await w.post(ALICE, "/standing/begin", "grants", { form: providerForm() });
    const cross = new Request(req, { headers: { "Content-Type": "application/json", Origin: "https://evil.example", "Sec-Fetch-Site": "cross-site" } });
    expect((await grantsStandingBegin(cross, await w.ctx(ALICE))).status).toBe(403);
  });

  it("reports a bad regex as invalid or too complex, by field name only, never echoing the pattern", async () => {
    const { w } = await standingWorld();
    const bad = await begin(w, providerForm({ standingTargetValue: "MARKBAD(", standingTargetValueMode: "regex", standingCapability: "a{1000}", standingCapabilityMode: "regex" }));
    expect(bad.status).toBe(400);
    const body = await bad.text();
    expect(JSON.parse(body)).toEqual({ error: "invalid_form", fields: { standingTargetValue: "invalid", standingCapability: "too_complex" } });
    expect(body).not.toContain("MARKBAD");
  });

  it("a label D1 would refuse is refused at begin, before any nonce is minted (review finding 2)", async () => {
    const { w, alice } = await standingWorld();
    for (const label of ["deploy ", " x", "bad\u202elabel", "l".repeat(61)]) {
      const r = await begin(w, providerForm({ standingLabel: label }));
      expect(r.status, label).toBe(400);
      expect(await readJson(r), label).toEqual({ error: "invalid_form", fields: { standingLabel: "invalid" } });
    }
    const nonces = await w.inUser(alice.userId, (s) =>
      s.storage.sql.exec("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'nonce'").toArray().length === 0
        ? 0
        : s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM nonce").one().n,
    );
    expect(nonces).toBe(0);
    expect((await begin(w, providerForm({ standingLabel: "l".repeat(60) }))).status).toBe(200);
  });

  it("the signing rate box is ignored for a device or provider row: an invalid standingSignUsesPerHour is still accepted (re-check 2, R2-2)", async () => {
    const { w } = await standingWorld({ usesPerHour: 30 });
    for (const bad of ["999999", "0", "x", "-1", ""]) {
      const r = await begin(w, providerForm({ standingUsesPerHour: "20", standingSignUsesPerHour: bad }));
      expect(r.status, bad).toBe(200);
      const device = configuredSpecFromForm(
        { standingLabel: "x", standingCallerKind: "device", standingDeviceId: FAKE_DEVICE_ID, standingCwd: "/w", standingProgram: "/bin/p", standingRequestLine: "p", standingEnv: "TOKEN=ref#field", standingLifeDays: "1", standingUsesPerHour: "20", standingSignUsesPerHour: bad },
        { now: Date.UTC(2099, 0, 1), ceilings: { maxDays: 90, minNotify: "history", usesPerHour: 30 }, signCeilings: { maxDays: 90, minNotify: "history", usesPerHour: 10 } },
      );
      if (!device.ok) throw new Error(`${bad}: ${JSON.stringify(device.problems)}`);
      // the standing box decides the rate
      expect((device.spec.limits as { usesPerHour: number }).usesPerHour, bad).toBe(20);
    }
  });

  it("the git-clean box together with a typed git tree condition is refused, never silently dropped (review finding 5)", async () => {
    const f = (o: Record<string, unknown>) =>
      configuredSpecFromForm(
        {
          standingLabel: "x",
          standingCallerKind: "device",
          standingDeviceId: FAKE_DEVICE_ID,
          standingCwd: "/w",
          standingProgram: "/bin/p",
          standingRequestLine: "p",
          standingEnv: "TOKEN=ref#field",
          standingLifeDays: "1",
          ...o,
        },
        { now: Date.UTC(2099, 0, 1), ceilings: { maxDays: 90, minNotify: "history", usesPerHour: 30 } },
      );
    expect(f({ standingConditions: "git tree: .*", standingGitClean: "on" })).toEqual({ ok: false, problems: { standingGitClean: "invalid" } });
    const box = f({ standingGitClean: "on" });
    expect(box.ok && (box.spec.matcher as { conditions: unknown }).conditions).toEqual([{ label: "git tree", re: "clean" }]);
    const typed = f({ standingConditions: "git tree: .*" });
    expect(typed.ok && (typed.spec.matcher as { conditions: unknown }).conditions).toEqual([{ label: "git tree", re: ".*" }]);
  });

  it("a condition pattern with leading or trailing whitespace is refused, never trimmed (CR-3)", () => {
    const f = (conditions: string) =>
      configuredSpecFromForm(
        {
          standingLabel: "x",
          standingCallerKind: "device",
          standingDeviceId: FAKE_DEVICE_ID,
          standingCwd: "/w",
          standingProgram: "/bin/p",
          standingRequestLine: "p",
          standingEnv: "TOKEN=ref#field",
          standingLifeDays: "1",
          standingConditions: conditions,
        },
        { now: Date.UTC(2099, 0, 1), ceilings: { maxDays: 90, minNotify: "history", usesPerHour: 30 } },
      );
    // anchored (S8), so a pattern with a space at either end could never match the fact it names
    for (const bad of ["git tree: clean ", "git tree:  clean", "git tree: clean\t"]) {
      expect(f(bad), JSON.stringify(bad)).toEqual({ ok: false, problems: { standingConditions: "invalid" } });
    }
    // the fact label is trimmed as before
    for (const ok of ["git tree: clean", " git tree : clean"]) {
      const r = f(ok);
      expect(r.ok && (r.spec.matcher as { conditions: unknown }).conditions, JSON.stringify(ok)).toEqual([{ label: "git tree", re: "clean" }]);
    }
  });

  it("begin at the 50-row cap answers 409 too_many (SA-R34)", async () => {
    const { w, alice } = await standingWorld();
    await w.inUser(alice.userId, async (s) => {
      const first = await makeRow(s, configuredRaw(providerMatcher()));
      for (let i = 1; i < 50; i++) {
        s.storage.sql.exec(
          "INSERT INTO standing SELECT ? AS standingId, kind, callerKind, deviceId, deployment, label, spec, specDigest, createdAt, notAfter, fromApprovalId, credentialRef, policyVersion, uses, lastUsedAt, revokedAt, revokedBy, expiredAt, matcherKind, allowUnusedSecrets FROM standing WHERE standingId = ?",
          `CAP${String(i).padStart(19, "0")}`,
          first.standingId,
        );
      }
    });
    const r = await begin(w, providerForm());
    expect(r.status).toBe(409);
    expect(await readJson(r)).toEqual({ error: "too_many" });
  });

  it("a rate above the ceiling is refused, not clamped", async () => {
    const { w } = await standingWorld({ usesPerHour: 10 });
    const r = await begin(w, providerForm({ standingUsesPerHour: "11" }));
    expect(r.status).toBe(400);
    expect(await readJson(r)).toEqual({ error: "invalid_form", fields: { standingUsesPerHour: "out_of_range" } });
  });

  it("a posted value outside them, malformed, in the DST gap or in the repeated hour is refused server-side", async () => {
    const sundayOf = (y: number, month: number, nth: number) => {
      let seen = 0;
      for (let d = 1; d <= 31; d++) if (new Date(Date.UTC(y, month, d)).getUTCDay() === 0 && ++seen === nth) return d;
      throw new Error("no sunday");
    };
    const pad = (n: number) => String(n).padStart(2, "0");
    const ny = { standingTz: "America/New_York" };
    // spring forward: the second Sunday of March 2099, 02:30 does not exist in New York
    const march = await standingWorld({}, Date.UTC(2099, 1, 20, 12));
    const gap = await begin(march.w, providerForm({ ...ny, standingLifeDays: "60", standingNotBefore: `2099-03-${pad(sundayOf(2099, 2, 2))}T02:30` }));
    expect(await readJson(gap)).toEqual({ error: "invalid_form", fields: { standingNotBefore: "gap" } });
    // fall back: the first Sunday of November 2099, 01:30 happens twice
    const oct = await standingWorld({}, Date.UTC(2099, 9, 20, 12));
    const twice = await begin(oct.w, providerForm({ ...ny, standingLifeDays: "60", standingNotBefore: `2099-11-${pad(sundayOf(2099, 10, 1))}T01:30` }));
    expect(await readJson(twice)).toEqual({ error: "invalid_form", fields: { standingNotBefore: "repeated" } });
    // malformed, before now, beyond maxDays, past the chosen life
    const { w } = await standingWorld({ maxDays: 30 });
    for (const [v, days] of [["2099-13-01T00:00", "7"], ["yesterday", "7"], ["2098-12-31T00:00", "7"], ["2099-03-01T00:00", "30"], ["2099-01-20T00:00", "7"]] as const) {
      const r = await begin(w, providerForm({ standingNotBefore: v, standingLifeDays: days }));
      expect(r.status, v).toBe(400);
      const want = v === "2099-13-01T00:00" || v === "yesterday" ? "malformed" : "out_of_range";
      expect(await readJson(r), v).toEqual({ error: "invalid_form", fields: { standingNotBefore: want } });
    }
    // life above maxDays, an unknown zone, a malformed window time
    expect(await readJson(await begin(w, providerForm({ standingLifeDays: "31" })))).toEqual({ error: "invalid_form", fields: { standingLifeDays: "out_of_range" } });
    expect(await readJson(await begin(w, providerForm({ standingTz: "Mars/Base", standingWindowStart: "09:00", standingWindowEnd: "17:00" })))).toEqual({
      error: "invalid_form",
      fields: { standingTz: "zone" },
    });
    expect(await readJson(await begin(w, providerForm({ standingWindowStart: "9am", standingWindowEnd: "17:00" })))).toEqual({
      error: "invalid_form",
      fields: { standingWindowStart: "malformed" },
    });
    // a good local time is converted with its zone
    const ok = await begin(w, providerForm({ standingTz: "Australia/Sydney", standingNotBefore: "2099-01-03T09:00", standingWindowStart: "22:00", standingWindowEnd: "02:00", standingWindowDays: ["Fri", "Sat"] }));
    expect(ok.status).toBe(200);
  });

  it("revoke without passkey but with CSRF/same-origin", async () => {
    const { w, alice } = await standingWorld();
    const made = await w.inUser(alice.userId, (s) => makeRow(s, configuredRaw(providerMatcher())));
    const noCsrf = await grantsStandingRevoke(await w.post(ALICE, "/standing/revoke", "grants", { standingId: made.standingId }, { csrf: null }), await w.ctx(ALICE));
    expect(noCsrf.status).toBe(403);
    const req = await w.post(ALICE, "/standing/revoke", "grants", { standingId: made.standingId });
    const cross = new Request(req, { headers: { "Content-Type": "application/json", Origin: "https://evil.example", "Sec-Fetch-Site": "cross-site" } });
    expect((await grantsStandingRevoke(cross, await w.ctx(ALICE))).status).toBe(403);
    expect((await w.user(alice.userId).listStanding({ maxDays: 90, minNotify: "history", usesPerHour: 30 }))[0]!.state).toBe("active");
    const ok = await grantsStandingRevoke(await w.post(ALICE, "/standing/revoke", "grants", { standingId: made.standingId }), await w.ctx(ALICE));
    expect(ok.status).toBe(200);
    expect((await w.user(alice.userId).listStanding({ maxDays: 90, minNotify: "history", usesPerHour: 30 }))[0]!.state).toBe("revoked");
  });

  it("another user's standingId is the same 404 as an unknown id (I1)", async () => {
    const { w, bob } = await standingWorld();
    const made = await w.inUser(bob.userId, (s) => makeRow(s, configuredRaw(providerMatcher())));
    const a = await grantsStandingRevoke(await w.post(ALICE, "/standing/revoke", "grants", { standingId: made.standingId }), await w.ctx(ALICE));
    const b = await grantsStandingRevoke(await w.post(ALICE, "/standing/revoke", "grants", { standingId: "Z".repeat(22) }), await w.ctx(ALICE));
    const c = await grantsStandingRevoke(await w.post(ALICE, "/standing/revoke", "grants", { standingId: "not an id" }), await w.ctx(ALICE));
    expect(a.status).toBe(404);
    expect([a.status, await a.text()]).toEqual([b.status, await b.text()]);
    expect([c.status, await c.text()]).toEqual([404, await (await grantsStandingRevoke(await w.post(ALICE, "/standing/revoke", "grants", { standingId: "Z".repeat(22) }), await w.ctx(ALICE))).text()]);
    expect((await w.user(bob.userId).listStanding({ maxDays: 90, minNotify: "history", usesPerHour: 30 }))[0]!.state).toBe("active");
  });

  it("one fixed line tells the owner standing notices were not delivered in the last day (SA-R43)", async () => {
    const HOUR = 3_600_000;
    /** A `standing.notice-undelivered` line `ago` ms old in `userId`'s own history, with hostile text in every free field. */
    const undelivered = (w: Awaited<ReturnType<typeof standingWorld>>["w"], userId: string, ago: number) =>
      w.inUser(userId, (s) =>
        s.storage.transactionSync(() =>
          recordEvent(s.storage.sql, {
            event: "standing.notice-undelivered",
            ts: s.now() - ago,
            actor: { issuer: "papers-please:standing", subject: "S".repeat(22) },
            state: "use",
            displaySnapshot: { label: "<script>MARKHOSTILE</script>", requestLine: "MARKHOSTILE" },
            detail: "MARKHOSTILE",
          }),
        ),
      );
    const page = async (w: Awaited<ReturnType<typeof standingWorld>>["w"]) => (await grantsPage(w.get("/grants"), await w.ctx(ALICE, "/grants"))).text();
    const count = (html: string) => html.split(NOTICE_UNDELIVERED_LINE).length - 1;

    // none: no line
    const a = await standingWorld();
    expect(count(await page(a.w))).toBe(0);
    // one an hour old: the line, once, as fixed text, and nothing of the history entry
    await undelivered(a.w, a.alice.userId, HOUR);
    await undelivered(a.w, a.alice.userId, 2 * HOUR);
    const shown = await page(a.w);
    expect(count(shown)).toBe(1);
    expect(shown).toContain('data-fixed="notice-undelivered"');
    expect(shown).not.toContain("MARKHOSTILE");
    // 25 hours old: no line
    const b = await standingWorld();
    await undelivered(b.w, b.alice.userId, 25 * HOUR);
    expect(count(await page(b.w))).toBe(0);
    // another user's line: not on alice's page
    const c = await standingWorld();
    await undelivered(c.w, c.bob.userId, HOUR);
    expect(count(await page(c.w))).toBe(0);
  });

  it("a `notBefore` row is listed as not yet active", async () => {
    const { w, alice } = await standingWorld();
    await w.inUser(alice.userId, (s) => makeRow(s, configuredRaw(providerMatcher(), { notBefore: s.now() + 3 * 86_400_000 })));
    const html = await (await grantsPage(w.get("/grants"), await w.ctx(ALICE, "/grants"))).text();
    expect(html).toContain("Not yet active");
    expect(html).toContain("MARKLABEL nightly");
  });

  it("lists a row as policy unavailable when the policy section cannot be read, and still offers revoke", async () => {
    const { w, alice } = await standingWorld();
    const made = await w.inUser(alice.userId, (s) => makeRow(s, configuredRaw(providerMatcher())));
    const ctx = await w.ctx(ALICE, "/grants");
    const broken = { ...ctx, tenantDo: Object.assign(Object.create(ctx.tenantDo), { currentPolicy: async () => { throw new Error("unavailable"); } }) };
    const html = await (await grantsPage(w.get("/grants"), broken)).text();
    expect(html).toContain("Policy unavailable");
    expect(html).toContain(`data-revoke-standing="${made.standingId}"`);
  });

  it("?from= of another user's approval is the same 404", async () => {
    const { w, alice, bob } = await standingWorld();
    const make = (userId: string) =>
      w.inUser(userId, async (s) => {
        await seedSubscriptions(s, 1);
        const r = await createApproval(s, await makeInput({ approver: { ...APPROVER, userId }, targetValue: "msg-FROM" }), w.deps);
        if (r.status !== "pending") throw new Error(r.status);
        return r.approvalId;
      });
    const mine = await make(alice.userId);
    const theirs = await make(bob.userId);
    // SA-R46: only an approved approval prefills
    await w.inUser(alice.userId, (s) => void s.storage.sql.exec("UPDATE approval SET state = 'approved' WHERE approvalId = ?", mine));
    const own = await grantsPage(w.get(`/grants?from=${mine}`), await w.ctx(ALICE, `/grants?from=${mine}`));
    expect(own.status).toBe(200);
    expect(await own.text()).toContain('value="msg-FROM"');
    const other = await grantsPage(w.get(`/grants?from=${theirs}`), await w.ctx(ALICE, `/grants?from=${theirs}`));
    const unknown = await grantsPage(w.get(`/grants?from=${"Z".repeat(22)}`), await w.ctx(ALICE, `/grants?from=${"Z".repeat(22)}`));
    const junk = await grantsPage(w.get("/grants?from=../x"), await w.ctx(ALICE, "/grants?from=../x"));
    expect(other.status).toBe(404);
    expect([other.status, await other.text()]).toEqual([unknown.status, await unknown.text()]);
    expect(junk.status).toBe(404);
  });

  it("?from= prefills only from the owner's own approved approval; every other state is the same 404 as an unknown id (SA-R46)", async () => {
    const { w, alice } = await standingWorld();
    const unknown = await grantsPage(w.get(`/grants?from=${"Z".repeat(22)}`), await w.ctx(ALICE, `/grants?from=${"Z".repeat(22)}`));
    const notFound = [unknown.status, await unknown.text()];
    expect(notFound[0]).toBe(404);
    for (const state of ["pending", "denied", "expired", "cancelled", "failed", "approved"]) {
      const id = await w.inUser(alice.userId, async (s) => {
        await seedSubscriptions(s, 1);
        const r = await createApproval(s, await makeInput({ approver: { ...APPROVER, userId: alice.userId }, targetValue: `msg-${state}` }), w.deps);
        if (r.status !== "pending") throw new Error(r.status);
        s.storage.sql.exec("UPDATE approval SET state = ? WHERE approvalId = ?", state, r.approvalId);
        return r.approvalId;
      });
      const res = await grantsPage(w.get(`/grants?from=${id}`), await w.ctx(ALICE, `/grants?from=${id}`));
      if (state === "approved") {
        expect(res.status).toBe(200);
        expect(await res.text()).toContain(`value="msg-${state}"`);
      } else {
        expect([res.status, await res.text()], state).toEqual(notFound);
      }
    }
  });
});

// ---------------------------------------------------------------------------
// S16 (owner decision, 2026-12-09): no standing approval whose level in force needs a push without a stored
// subscription; /grants shows a fixed prompt linking to /devices while the owner has none.

describe("/grants standing approvals need a stored subscription (S16)", () => {
  const RP_ORIGIN = "https://approve-acme.example.test";
  const PROMPT = noSubscriptionPrompt('class="fixed-line" data-fixed="no-subscription"');

  async function s16World(o: Partial<TenantPolicy["standing"]> = {}, subscribed = true) {
    const w = new AdminWorld();
    const admin = await w.enrol(ADMIN_ID, "tenant_admin");
    const alice = await w.enrol(ALICE, "user");
    if (subscribed) await w.inUser(alice.userId, (s) => seedSubscriptions(s));
    const base = structuredClone(DEFAULT_POLICY) as TenantPolicy;
    await w.tenantDo.setPolicy({ ...base, standing: { ...base.standing, enabled: true, minNotify: "history", ...o } }, admin.userId);
    return { w, alice };
  }
  const form = (o: Record<string, unknown> = {}) => ({
    standingLabel: "deploy mail",
    standingCallerKind: "provider",
    standingDeployment: "codemode",
    standingPrincipal: "gmail:alice",
    standingCapability: "gmail.send",
    standingCapabilityMode: "exact",
    standingTargetKind: "mailbox",
    standingTargetValue: "ops@example.test",
    standingTargetValueMode: "exact",
    standingLifeDays: "7",
    standingTz: "UTC",
    ...o,
  });
  const begin = async (w: AdminWorld, f: Record<string, unknown>) => grantsStandingBegin(await w.post(ALICE, "/standing/begin", "grants", { form: f }), await w.ctx(ALICE));
  const page = async (w: AdminWorld) => (await grantsPage(w.get("/grants"), await w.ctx(ALICE, "/grants"))).text();
  const counts = (w: AdminWorld, userId: string) =>
    w.inUser(userId, (s) => {
      const has = (t: string) => s.storage.sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", t).toArray().length > 0;
      return {
        nonce: has("nonce") ? s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM nonce").one().n : 0,
        staged: has("standing_begin") ? s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_begin").one().n : 0,
      };
    });

  it("begin with a push or digest level and no subscription answers 409 no_subscription before any nonce or staging; history is unaffected", async () => {
    const { w, alice } = await s16World({}, false);
    for (const notify of ["push", "digest"]) {
      const r = await begin(w, form({ standingNotify: notify }));
      expect(r.status, notify).toBe(409);
      expect(await readJson(r)).toEqual({ error: "no_subscription" });
    }
    expect(await counts(w, alice.userId)).toEqual({ nonce: 0, staged: 0 });
    expect((await begin(w, form({ standingNotify: "history" }))).status).toBe(200);
  });

  it("the louder of the form's level and the tenant minimum: no level posted under minNotify digest is refused", async () => {
    const { w, alice } = await s16World({ minNotify: "digest" }, false);
    const r = await begin(w, form());
    expect(r.status).toBe(409);
    expect(await readJson(r)).toEqual({ error: "no_subscription" });
    expect(await counts(w, alice.userId)).toEqual({ nonce: 0, staged: 0 });
  });

  it("the subscription removed between begin and create: create answers 409 no_subscription and creates nothing", async () => {
    const { w, alice } = await s16World();
    const b = await begin(w, form({ standingNotify: "push" }));
    expect(b.status).toBe(200);
    const { nonce, options } = (await readJson(b)) as { nonce: string; options: { challenge: string } };
    const state = (s: UserState) => ({
      nonce: s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM nonce WHERE nonce = ?", nonce).one().n,
      staged: s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_begin WHERE nonce = ?", nonce).one().n,
      signCount: listCredentials(s).map((x) => x.signCount),
    });
    const before = await w.inUser(alice.userId, state);
    await w.inUser(alice.userId, (s) => void deleteAllSubscriptions(s));
    const response = await alice.auth.assert({ challenge: options.challenge, origin: RP_ORIGIN, uv: true });
    const c = await grantsStandingCreate(await w.post(ALICE, "/standing/create", "grants", { nonce, response, label: "deploy mail" }), await w.ctx(ALICE));
    expect(c.status).toBe(409);
    expect(await readJson(c)).toEqual({ error: "no_subscription" });
    expect(await w.user(alice.userId).listStanding({ maxDays: 90, minNotify: "history", usesPerHour: 30 })).toEqual([]);
    // SF2: the transaction rolled back whole: the nonce unconsumed, the staged spec kept, the counter unchanged
    expect(await w.inUser(alice.userId, state)).toEqual(before);
    expect(before).toMatchObject({ nonce: 1, staged: 1 });
  });

  it("the page shows the fixed prompt in the standing section, before the list and the New form, only without a subscription", async () => {
    const { w, alice } = await s16World();
    // a row with hostile text in every free field: none of it reaches the prompt, which is a constant
    await w.inUser(alice.userId, (s) => makeRow(s, configuredRaw(providerMatcher()), { label: "<b>MARKHOSTILE</b>" }));
    const withSub = await page(w);
    expect(withSub).not.toContain(NO_SUBSCRIPTION_LINE);
    expect(withSub).not.toContain('data-fixed="no-subscription"');
    await w.inUser(alice.userId, (s) => void deleteAllSubscriptions(s));
    const html = await page(w);
    expect(html.split(PROMPT).length - 1).toBe(1);
    const section = html.slice(html.indexOf('<section id="standing"'));
    expect(section.indexOf(PROMPT)).toBeGreaterThan(0);
    expect(section.indexOf(PROMPT)).toBeLessThan(section.indexOf('<ul class="list">'));
    expect(section.indexOf(PROMPT)).toBeLessThan(section.indexOf('id="standing-form"'));
    expect(PROMPT).toContain('<a href="/devices">Devices</a>');
    expect(PROMPT).not.toContain("MARKHOSTILE");
    // otherwise the page is exactly the page with a subscription
    expect(html.replace(PROMPT, "")).toBe(withSub);
  });
});

// ---------------------------------------------------------------------------
// #72 SR10: a site release set from the /grants form, and the prefill from a set approval

import { SITE_TARGET_KIND, type SiteReleaseEntry } from "@papers-please/contract";

describe("/grants standing approvals: site release sets (SR10)", () => {
  const RP_ORIGIN = "https://approve-acme.example.test";
  const CEIL = { maxDays: 90, minNotify: "history", usesPerHour: 30 } as const;

  async function setWorld() {
    const w = new AdminWorld();
    const admin = await w.enrol(ADMIN_ID, "tenant_admin");
    const alice = await w.enrol(ALICE, "user");
    const base = structuredClone(DEFAULT_POLICY) as TenantPolicy;
    await w.tenantDo.setPolicy({ ...base, standing: { ...base.standing, enabled: true, minNotify: "history" } }, admin.userId);
    return { w, alice };
  }
  /** The form admin.js posts: the provider fields with target kind site and the 16 set rows as four arrays. */
  function setForm(rows: [string, string, string, string][], o: Record<string, unknown> = {}): Record<string, unknown> {
    const all = [...rows, ...Array.from({ length: 16 - rows.length }, (): [string, string, string, string] => ["", "", "exact", ""])];
    return {
      standingLabel: "sign in",
      standingCallerKind: "provider",
      standingDeployment: "browser-test",
      standingPrincipal: "browser:alice",
      standingCapability: "browser:credentials.release",
      standingCapabilityMode: "exact",
      standingTargetKind: SITE_TARGET_KIND,
      standingTargetValue: "example.com",
      standingTargetValueMode: "exact",
      standingReleaseRef: "",
      standingReleaseRefMode: "exact",
      standingReleaseVersion: "",
      standingLifeDays: "7",
      standingTz: "UTC",
      standingNotify: "history",
      standingSetHost: all.map((r) => r[0]),
      standingSetRef: all.map((r) => r[1]),
      standingSetRefMode: all.map((r) => r[2]),
      standingSetVersion: all.map((r) => r[3]),
      ...o,
    };
  }
  const begin = async (w: AdminWorld, form: Record<string, unknown>) => grantsStandingBegin(await w.post(ALICE, "/standing/begin", "grants", { form }), await w.ctx(ALICE));

  it("POST /standing/begin with a set form stages a spec with releases; GET /grants?from=<set approval> prefills the rows; an invalid set form answers invalid_form with field names only", async () => {
    const { w, alice } = await setWorld();
    const b = await begin(w, setForm([["example.com", "ppdevitem00000000000000001", "exact", ""], ["login.example.com", "signin-[0-9]+", "regex", "3"]]));
    expect(b.status).toBe(200);
    const { nonce, options } = (await readJson(b)) as { nonce: string; options: { challenge: string } };
    const staged = await w.inUser(alice.userId, (s) => s.storage.sql.exec<{ spec: string }>("SELECT spec FROM standing_begin WHERE nonce = ?", nonce).one().spec);
    expect((JSON.parse(staged) as { matcher: { releases: unknown } }).matcher.releases).toEqual([
      { host: "example.com", ref: { eq: "ppdevitem00000000000000001" } },
      { host: "login.example.com", ref: { re: "signin-[0-9]+" }, version: "3" },
    ]);
    // the passkey step creates exactly what was staged, and /grants lists it as one release set
    const response = await alice.auth.assert({ challenge: options.challenge, origin: RP_ORIGIN, uv: true });
    const c = await grantsStandingCreate(await w.post(ALICE, "/standing/create", "grants", { nonce, response, label: "sign in" }), await w.ctx(ALICE));
    expect(c.status).toBe(200);
    const rows = await w.user(alice.userId).listStanding(CEIL);
    expect((rows[0]!.spec as { matcher: { releases: unknown[] } }).matcher.releases).toHaveLength(2);
    const listed = await (await grantsPage(w.get("/grants"), await w.ctx(ALICE, "/grants"))).text();
    expect(listed).toContain("<dt>Release set</dt>");

    // the prefill from an approved set approval fills the rows in order
    const SITE = "example.com";
    const ENTRIES: SiteReleaseEntry[] = [
      { host: "example.com", ref: "ppdevitem00000000000000001" },
      { host: "login.example.com", ref: "ppdevitem00000000000000002", version: "3" },
    ];
    const id = await w.inUser(alice.userId, async (s) => {
      await seedSubscriptions(s, 1);
      const base = await makeInput({ approver: { ...APPROVER, userId: alice.userId }, targetValue: SITE });
      const r = await createApproval(s, { ...base, request: { ...base.request, target: { kind: SITE_TARGET_KIND, value: SITE }, display: { headline: `Sign in to ${SITE}`, facts: {}, items: ENTRIES.map((e) => e.host) }, releases: ENTRIES } }, w.deps);
      if (r.status !== "pending") throw new Error(r.status);
      s.storage.sql.exec("UPDATE approval SET state = 'approved' WHERE approvalId = ?", r.approvalId);
      return r.approvalId;
    });
    const pre = await grantsPage(w.get(`/grants?from=${id}`), await w.ctx(ALICE, `/grants?from=${id}`));
    expect(pre.status).toBe(200);
    const html = await pre.text();
    expect(html).toContain('id="standingTargetKind" name="standingTargetKind" type="text" autocomplete="off" spellcheck="false" maxlength="1024" value="site"');
    expect(html).toMatch(/id="standingSetHost-0"[^>]* value="example\.com"/);
    expect(html).toMatch(/id="standingSetRef-0"[^>]* value="ppdevitem00000000000000001"/);
    expect(html).toMatch(/id="standingSetHost-1"[^>]* value="login\.example\.com"/);
    expect(html).toMatch(/id="standingSetRef-1"[^>]* value="ppdevitem00000000000000002"/);
    expect(html).toMatch(/id="standingSetVersion-1"[^>]* value="3"/);
    expect(html).not.toMatch(/id="standingSetVersion-0"[^>]* value=/);
    expect(html).not.toMatch(/id="standingSetHost-2"[^>]* value=/);

    // invalid set forms: field names and fixed codes only, never a value
    const MARK = "MARKSETFORM";
    const bad = async (form: Record<string, unknown>) => {
      const r = await begin(w, form);
      expect(r.status).toBe(400);
      const body = await r.text();
      expect(body).not.toContain(MARK);
      return JSON.parse(body) as unknown;
    };
    expect(await bad(setForm([["example.com", `${MARK}(`, "regex", ""], ["login.example.com", "r", "exact", ""]]))).toEqual({ error: "invalid_form", fields: { standingSetRef: "invalid" } });
    expect(await bad(setForm([["example.com", "r", "exact", ""], [`sub-${MARK}.example.com`, "", "exact", ""]]))).toEqual({ error: "invalid_form", fields: { standingSetRef: "required" } });
    expect(await bad(setForm([], { standingSetHost: MARK }))).toEqual({ error: "invalid_form", fields: { standingSetHost: "invalid" } });
    expect(await bad(setForm([[`${MARK}.example.com`, "r", "exact", ""]], { standingTargetKind: "mailbox" }))).toEqual({ error: "invalid_form", fields: { standingSetHost: "invalid" } });
    // the common editor mistakes name their field (never sorted, never a value): out of order or repeated, one row only, a bad version
    const m = MARK.toLowerCase();
    expect(await bad(setForm([[`${m}.example.com`, "a", "exact", ""], ["example.com", "b", "exact", ""]]))).toEqual({ error: "invalid_form", fields: { standingSetHost: "order" } });
    expect(await bad(setForm([[`${m}.example.com`, "a", "exact", ""], [`${m}.example.com`, "b", "exact", ""]]))).toEqual({ error: "invalid_form", fields: { standingSetHost: "order" } });
    expect(await bad(setForm([[`${m}.example.com`, "a", "exact", ""]]))).toEqual({ error: "invalid_form", fields: { standingSetHost: "out_of_range" } });
    expect(await bad(setForm([["example.com", "a", "exact", ""], ["login.example.com", "b", "exact", `${MARK} 1`]]))).toEqual({ error: "invalid_form", fields: { standingSetVersion: "invalid" } });
    // rows the form passes but validateSpec refuses (a host on another site): invalid_spec, no value either
    {
      const r = await begin(w, setForm([["example.com", "a", "exact", ""], [`${m}.example.org`, "b", "exact", ""]]));
      expect(r.status).toBe(400);
      const body = await r.text();
      expect(body).not.toContain(m);
      expect(JSON.parse(body)).toEqual({ error: "invalid_spec" });
    }
  });
});

describe("/grants signing standing approvals (plan P10, SB19, SB20)", async () => {
  const { newDeviceKey, insertDeviceRow } = await import("../../user/standing-fixtures");
  const { parsePage, select, textOf } = await import("../page-dom");
  const FP = (c: string) => `SHA256:${c.repeat(42)}A`;
  const RP = "https://approve-acme.example.test";

  async function signWorld(sign: Partial<TenantPolicy["sign"]> = {}) {
    const w = new AdminWorld();
    const admin = await w.enrol(ADMIN_ID, "tenant_admin");
    const alice = await w.enrol(ALICE, "user");
    const base = structuredClone(DEFAULT_POLICY) as TenantPolicy;
    await w.tenantDo.setPolicy(
      { ...base, standing: { ...base.standing, enabled: true, minNotify: "history", usesPerHour: 30 }, sign: { ...base.sign, enabled: true, usesPerHour: 100, minAssurance: "software", ...sign } },
      admin.userId,
    );
    const key = await newDeviceKey();
    await w.inUser(alice.userId, (s) => insertDeviceRow(s, key));
    return { w, alice, deviceId: key.deviceId };
  }
  const signForm = (deviceId: string, o: Record<string, unknown>) => ({
    standingLabel: "ssh to the build hosts",
    standingCallerKind: "sign",
    standingSignDeviceId: deviceId,
    standingSignEntryRef: "ssh-key-ref",
    standingSignKeyFingerprint: FP("K"),
    standingLifeDays: "7",
    standingTz: "UTC",
    ...o,
  });
  const begin = async (w: AdminWorld, form: Record<string, unknown>) => grantsStandingBegin(await w.post(ALICE, "/standing/begin", "grants", { form }), await w.ctx(ALICE));
  async function create(w: AdminWorld, alice: { auth: { assert(o: unknown): Promise<unknown> } }, form: Record<string, unknown>) {
    const b = await begin(w, form);
    expect(b.status, await b.clone().text()).toBe(200);
    const { nonce, options } = (await readJson(b)) as { nonce: string; options: { challenge: string } };
    const response = await alice.auth.assert({ challenge: options.challenge, origin: RP, uv: true });
    const c = await grantsStandingCreate(await w.post(ALICE, "/standing/create", "grants", { nonce, response, label: form.standingLabel }), await w.ctx(ALICE));
    expect(c.status).toBe(200);
  }

  it("the New form creates a login row with three destinations and a git row; /grants lists both under the sign ceilings", async () => {
    const { w, alice, deviceId } = await signWorld();
    await create(w, alice, signForm(deviceId, { standingSignPurpose: "login", standingSignUser: "git", standingSignDestinations: [FP("C"), FP("A"), FP("B")].join("\n"), standingSignUsesPerHour: "80" }));
    await create(w, alice, signForm(deviceId, { standingLabel: "sign in the repo", standingSignPurpose: "sshsig", standingSignRepoRoot: "/home/u/repo-root-marker", standingSignRepoOrigin: "git@example.invalid:o/r.git" }));
    const res = await grantsPage(w.get("/grants"), await w.ctx(ALICE, "/grants"));
    expect(res.status).toBe(200);
    const dom = await parsePage(await res.text());
    const items = select(dom, "#standing ul.list li");
    expect(items).toHaveLength(2);
    // both rows may share a creation instant, so they are found by what they sign, not by position
    const texts = items.map((i) => textOf(i));
    const login = texts.find((t) => t.includes("SSH logins"))!;
    for (const fp of [FP("A"), FP("B"), FP("C"), FP("K")]) expect(login).toContain(fp);
    expect(login).toContain("direct only");
    // 80 per hour stands: listed under sign.usesPerHour (100), not the standing section's 30
    expect(login).toContain("at most 80 per hour");
    expect(login).not.toContain("Policy unavailable");
    const git = texts.find((t) => t.includes("git commits and tags"))!;
    expect(git).toContain("repo-root-marker");
    expect(git).toContain("at most 100 per hour");
  });

  it("the Signing kind's own rate control carries sign.usesPerHour (D16); the page's untouched defaults create a row at the sign rate even below the standing one (review F1)", async () => {
    const { w, alice, deviceId } = await signWorld({ usesPerHour: 10 });
    const dom = await parsePage(await (await grantsPage(w.get("/grants"), await w.ctx(ALICE, "/grants"))).text());
    const signRate = select(dom, 'fieldset[data-kind="sign"] input[name="standingSignUsesPerHour"]');
    expect(signRate).toHaveLength(1);
    expect(signRate[0]!.attrs.get("max")).toBe("10");
    expect(signRate[0]!.attrs.get("value")).toBe("10");
    const label = select(dom, 'label[for="standingSignUsesPerHour"]');
    expect(textOf(label[0]!)).toContain("1 to 10");
    // admin.js posts every rate box; the standing one (30) is ignored for a signing row
    const standingRate = select(dom, 'input[name="standingUsesPerHour"]')[0]!.attrs.get("value");
    expect(standingRate).toBe("30");
    await create(w, alice, signForm(deviceId, { standingSignPurpose: "login", standingSignUser: "git", standingSignDestinations: FP("A"), standingUsesPerHour: standingRate, standingSignUsesPerHour: "10" }));
    const listed = textOf(select(await parsePage(await (await grantsPage(w.get("/grants"), await w.ctx(ALICE, "/grants"))).text()), "#standing ul.list li")[0]!);
    expect(listed).toContain("at most 10 per hour");
  });

  it("invalid sign forms answer 400 with field names and fixed codes only", async () => {
    const { w, deviceId } = await signWorld();
    const r = await begin(w, signForm(deviceId, { standingSignPurpose: "login", standingSignUser: "", standingSignDestinations: "value-marker", standingSignUsesPerHour: "101" }));
    expect(r.status).toBe(400);
    const body = await r.text();
    expect(JSON.parse(body)).toEqual({ error: "invalid_form", fields: { standingSignUser: "required", standingSignDestinations: "invalid", standingSignUsesPerHour: "out_of_range" } });
    expect(body).not.toContain("value-marker");
  });

  it("with signing off the Signing kind is not offered on the page and a posted sign form is refused by field name", async () => {
    const { w, deviceId } = await signWorld({ enabled: false });
    const html = await (await grantsPage(w.get("/grants"), await w.ctx(ALICE, "/grants"))).text();
    const dom = await parsePage(html);
    expect(select(dom, 'input[name="standingCallerKind"][value="sign"]')).toHaveLength(0);
    expect(select(dom, 'fieldset[data-kind="sign"]')).toHaveLength(0);
    const r = await begin(w, signForm(deviceId, { standingSignPurpose: "login", standingSignUser: "git", standingSignDestinations: FP("A") }));
    expect(r.status).toBe(400);
    expect(await readJson(r)).toEqual({ error: "invalid_form", fields: { standingCallerKind: "invalid" } });
  });
});
