// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it, vi } from "vitest";
import { ADMIN_ROUTES, adminAuditPage, adminHome, adminPolicyPage } from "../../../src/site/routes/admin";
import type { SiteHandler } from "../../../src/site/context";
import { DEFAULT_POLICY } from "../../../src/tenant/policy";
import { writeGrant } from "../../../src/user/grants";
import { decrypt, UA } from "../../support/push-receiver";
import type { SoftAuthenticator } from "../../support/softauth";
import { ACTION, APPROVER, DISPLAY, makeInput, seedSubscriptions } from "../../user/approval-fixtures";
import { createApproval } from "../../../src/user/create-service";
import { ADMIN_ID, ALICE, AdminWorld, BOB, identity, readJson } from "./admin-support";
import { approverRefOf } from "../../../src/user/approver-ref";
import { adminAuditResponse, adminGrantsResponse, adminHomeResponse, adminPolicyResponse } from "../../../src/site/pages/admin-page";
import type { AuditRow } from "../../../src/tenant/audit-chain";
import { formatMinute } from "../../../src/site/pages/devices-page";
import { grantsStandingBegin, grantsStandingCreate } from "../../../src/site/routes/grants";
import { ref12Sync } from "../../../src/util/lp";
import { configuredRaw, makeRow, providerMatcher } from "../../user/standing-fixtures";

const DAY = 86_400_000;

function handler(path: string): SiteHandler {
  const r = ADMIN_ROUTES.find((x) => x.path === path);
  if (!r || r.access !== "authenticated") throw new Error(`no route ${path}`);
  return r.handler as SiteHandler;
}

/** begin → sign → finish, as admin.js does. `finishBody` defaults to `body`. */
async function act(
  w: AdminWorld,
  who: typeof ADMIN_ID,
  auth: SoftAuthenticator,
  action: string,
  body: Record<string, unknown>,
  opts: { finishBody?: Record<string, unknown>; before?: () => Promise<void> } = {},
): Promise<Response> {
  const begin = await handler(`/admin/${action}/begin`)(await w.post(who, `/admin/${action}/begin`, "admin", { body }), (await w.ctx(who)) as never);
  if (begin.status !== 200) return begin;
  const b = await readJson(begin);
  const response = await auth.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true });
  if (opts.before) await opts.before();
  return handler(`/admin/${action}/finish`)(
    await w.post(who, `/admin/${action}/finish`, "admin", { body: opts.finishBody ?? body, nonce: b.nonce, response }),
    (await w.ctx(who)) as never,
  );
}

async function world() {
  const w = new AdminWorld();
  const admin = await w.enrol(ADMIN_ID, "tenant_admin");
  const alice = await w.enrol(ALICE, "user");
  return { w, admin, alice };
}

describe("/admin authorisation (§3.5)", () => {
  it("a non-admin gets 403 on every /admin route", async () => {
    const { w } = await world();
    const stranger = identity("sub-stranger", "stranger@example.test");
    expect(ADMIN_ROUTES.length).toBeGreaterThan(10);
    for (const r of ADMIN_ROUTES) {
      if (r.access !== "authenticated" || r.path === undefined) throw new Error("admin routes are exact, authenticated paths");
      for (const who of [ALICE, stranger]) {
        const req = r.method === "GET" ? w.get(r.path) : await w.post(who, r.path, "admin", { body: { userId: "A".repeat(22) } });
        const res = await (r.handler as SiteHandler)(req, (await w.ctx(who, r.path)) as never);
        expect([r.path, res.status]).toEqual([r.path, 403]);
      }
    }
  });

  it("a removed admin is refused at finish even with a valid assertion (role re-read at finish)", async () => {
    const { w, admin } = await world();
    const second = await w.enrol(identity("sub-admin2", "admin2@example.test"), "tenant_admin");
    const res = await act(w, ADMIN_ID, admin.auth, "user-create", { email: "new@example.test", role: "user" }, {
      before: async () => {
        expect(await w.tenantDo.setRole(admin.userId, "user")).toEqual({ ok: true, changed: true });
      },
    });
    expect(res.status).toBe(403);
    expect((await w.tenantDo.listUsers()).some((u) => u.email === "new@example.test")).toBe(false);
    expect(second.userId).toBeTruthy();
  });

  it("an admin POST without a fresh assertion is refused", async () => {
    const { w } = await world();
    const ctx = await w.ctx(ADMIN_ID);
    const body = { email: "new@example.test", role: "user" };
    // no ceremony at all
    const bare = await handler("/admin/user-create/finish")(await w.post(ADMIN_ID, "/admin/user-create/finish", "admin", { body }), ctx as never);
    expect(bare.status).toBe(403);
    // a ceremony begun but answered with a made-up assertion
    const b = await readJson(await handler("/admin/user-create/begin")(await w.post(ADMIN_ID, "/admin/user-create/begin", "admin", { body }), ctx as never));
    const forged = await handler("/admin/user-create/finish")(
      await w.post(ADMIN_ID, "/admin/user-create/finish", "admin", { body, nonce: b.nonce, response: { id: "AAAA", type: "public-key", response: {} } }),
      ctx as never,
    );
    expect(forged.status).toBe(403);
    expect((await w.tenantDo.listUsers()).some((u) => u.email === "new@example.test")).toBe(false);
  });

  it("a replayed finish is refused and the action happens once", async () => {
    const { w, admin } = await world();
    const ctx = await w.ctx(ADMIN_ID);
    const body = { email: "once@example.test", role: "user" };
    const b = await readJson(await handler("/admin/user-create/begin")(await w.post(ADMIN_ID, "/admin/user-create/begin", "admin", { body }), ctx as never));
    const response = await admin.auth.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true });
    const fin = async () => handler("/admin/user-create/finish")(await w.post(ADMIN_ID, "/admin/user-create/finish", "admin", { body, nonce: b.nonce, response }), ctx as never);
    expect((await fin()).status).toBe(200);
    expect((await fin()).status).toBe(403);
    expect((await w.tenantDo.listUsers()).filter((u) => u.email === "once@example.test")).toHaveLength(1);
    expect((await w.user(admin.userId).listCredentials())[0]!.suspendedAt).toBeNull();
  });

  it("a validly signed assertion with a regressed counter suspends that passkey, is audited, and does nothing", async () => {
    const { w, admin } = await world();
    await w.inUser(admin.userId, (s) => void s.storage.sql.exec("UPDATE credential SET signCount = 1000"));
    const res = await act(w, ADMIN_ID, admin.auth, "user-create", { email: "clone@example.test", role: "user" });
    expect(res.status).toBe(403);
    expect(await readJson(res)).toEqual({ error: "assertion_refused", reason: "counter" });
    expect((await w.user(admin.userId).listCredentials())[0]!.suspendedAt).not.toBeNull();
    expect((await w.tenantDo.getUser(admin.userId))?.credentialCount).toBe(0);
    const events = (await w.tenantDo.readAudit({ after: 0, limit: 500, redactForAdmin: true })).rows.map((r) => r.event);
    expect(events).toContain("credential.suspended");
    expect((await w.tenantDo.listUsers()).some((u) => u.email === "clone@example.test")).toBe(false);
  });

  it("an admin-path suspension notifies the suspended admin and the other admins (decision 37)", async () => {
    const { w, admin } = await world();
    const other = await w.enrol(identity("sub-admin2", "admin2@example.test"), "tenant_admin");
    const sub = (n: string) => ({ endpoint: `https://fcm.googleapis.com/fcm/send/${n}`, keys: { p256dh: UA.publicKey, auth: UA.auth } });
    const meta = { vapidKeyId: "0123456789abcdef", userAgentLabel: "Phone" };
    await w.user(admin.userId).addSubscription(sub("admin-1"), meta);
    await w.user(other.userId).addSubscription(sub("admin-2"), meta);
    await w.inUser(admin.userId, (s) => void s.storage.sql.exec("UPDATE credential SET signCount = 1000"));
    const res = await act(w, ADMIN_ID, admin.auth, "user-create", { email: "clone2@example.test", role: "user" });
    expect(res.status).toBe(403);
    const titles = new Map<string, string>();
    for (const s of w.push.sent) {
      const plain = JSON.parse(new TextDecoder().decode(await decrypt(s.body, UA.publicKey, UA.privateD, UA.auth)));
      titles.set(s.url.split("/").pop()!, plain.notification.title);
    }
    expect([...titles.keys()].sort()).toEqual(["admin-1", "admin-2"]);
    expect(titles.get("admin-1")).not.toBe(titles.get("admin-2"));
  });

  it("an assertion bound to body A cannot authorise body B", async () => {
    const { w, admin } = await world();
    const res = await act(w, ADMIN_ID, admin.auth, "user-create", { email: "a@example.test", role: "user" }, {
      finishBody: { email: "b@example.test", role: "tenant_admin" },
    });
    expect(res.status).toBe(403);
    const emails = (await w.tenantDo.listUsers()).map((u) => u.email);
    expect(emails).not.toContain("a@example.test");
    expect(emails).not.toContain("b@example.test");
  });

  it("an assertion bound to one action cannot authorise another with the same body", async () => {
    const { w, admin, alice } = await world();
    const ctx = await w.ctx(ADMIN_ID);
    const body = { userId: alice.userId };
    const b = await readJson(await handler("/admin/ticket-enrol/begin")(await w.post(ADMIN_ID, "/admin/ticket-enrol/begin", "admin", { body }), ctx as never));
    const response = await admin.auth.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true });
    const res = await handler("/admin/deprovision/finish")(await w.post(ADMIN_ID, "/admin/deprovision/finish", "admin", { body, nonce: b.nonce, response }), ctx as never);
    expect(res.status).toBe(403);
    expect((await w.tenantDo.getUser(alice.userId))?.status).toBe("active");
  });

  it("requires same-origin and the admin CSRF token on begin and finish", async () => {
    const { w } = await world();
    const ctx = await w.ctx(ADMIN_ID);
    const noCsrf = await handler("/admin/user-create/begin")(await w.post(ADMIN_ID, "/admin/user-create/begin", "admin", { body: {} }, { csrf: null }), ctx as never);
    expect(noCsrf.status).toBe(403);
    const otherPurpose = await handler("/admin/user-create/begin")(
      await w.post(ADMIN_ID, "/admin/user-create/begin", "admin", { body: {}, csrf: await w.csrf(ADMIN_ID, "grants") }, { csrf: null }),
      ctx as never,
    );
    expect(otherPurpose.status).toBe(403);
    expect((await handler("/admin/user-create/begin")(w.get("/admin/user-create/begin"), ctx as never)).status).toBe(405);
  });
});

describe("/admin data exposure (I12, Q16)", () => {
  it("an admin cannot read the display or reason of another user's approval through any admin route, including audit (I12)", async () => {
    const { w, admin } = await world();
    const bob = await w.enrol(BOB, "user");
    const secretReason = "Because the invoice INV-SECRET-REASON is overdue";
    await w.inUser(bob.userId, async (s) => {
      await seedSubscriptions(s, 1);
      const r = await createApproval(s, await makeInput({ approver: { ...APPROVER, userId: bob.userId }, reason: secretReason }), w.deps);
      expect(r.status).toBe("pending");
    });
    await w.flushAudit();
    await w.inUser(bob.userId, (s) =>
      writeGrant(s.storage, {
        approvalId: "H".repeat(22),
        deployment: "gmail-test",
        principal: "gmail:bob",
        sessionRef: "0123456789abcdef",
        capability: "gmail.messages.delete",
        targetKey: "a".repeat(64),
        requestDigest: "1".repeat(64),
        displayDigest: "2".repeat(64),
        grant: "once",
        approvedAt: w.clock.now(),
      }),
    );
    // the snapshot and reason really are in the tenant audit
    const full = JSON.stringify((await w.tenantDo.readAudit({ after: 0, limit: 500, redactForAdmin: false })).rows);
    expect(full).toContain(DISPLAY.headline);
    expect(full).toContain(secretReason);

    const secrets = [DISPLAY.headline, "alice@example.com", ACTION, secretReason, "INV-SECRET"];
    const bodies: string[] = [];
    for (const r of ADMIN_ROUTES) {
      if (r.method !== "GET" || r.access !== "authenticated") continue;
      const res = await (r.handler as SiteHandler)(w.get(r.path!), (await w.ctx(ADMIN_ID, r.path!)) as never);
      expect(res.status).toBe(200);
      bodies.push(await res.text());
    }
    // every page of the audit view too
    bodies.push(await (await adminAuditPage(w.get("/admin/audit?after=1"), (await w.ctx(ADMIN_ID, "/admin/audit?after=1")) as never)).text());
    // and every admin action's JSON answer
    bodies.push(await (await act(w, ADMIN_ID, admin.auth, "ticket-enrol", { userId: (await w.tenantDo.createUser({ email: "z@example.test", role: "user" })).userId })).text());
    const joined = bodies.join("\n");
    expect(joined).toContain("approval.created");
    for (const s of secrets) expect(joined).not.toContain(s);
    expect(joined).not.toContain("displaySnapshot");
  });
});

describe("/admin actions", () => {
  it("creates a user, then sets their role, refusing to demote the last admin", async () => {
    const { w, admin } = await world();
    const created = await act(w, ADMIN_ID, admin.auth, "user-create", { email: "new@example.test", role: "user" });
    expect(created.status).toBe(200);
    const { userId } = await readJson(created);
    expect((await w.tenantDo.getUser(String(userId)))?.role).toBe("user");

    const promoted = await act(w, ADMIN_ID, admin.auth, "user-role", { userId, role: "tenant_admin" });
    expect(promoted.status).toBe(200);
    expect((await w.tenantDo.getUser(String(userId)))?.role).toBe("tenant_admin");
    expect((await act(w, ADMIN_ID, admin.auth, "user-role", { userId, role: "user" })).status).toBe(200);

    const self = await act(w, ADMIN_ID, admin.auth, "user-role", { userId: admin.userId, role: "user" });
    expect(self.status).toBe(409);
    expect(await readJson(self)).toEqual({ error: "last_admin" });
  });

  it("refuses a malformed or duplicate user", async () => {
    const { w, admin } = await world();
    expect((await act(w, ADMIN_ID, admin.auth, "user-create", { email: "not an email", role: "user" })).status).toBe(400);
    expect((await act(w, ADMIN_ID, admin.auth, "user-create", { email: ALICE.email!, role: "user" })).status).toBe(400);
    expect((await act(w, ADMIN_ID, admin.auth, "user-create", { email: "ok@example.test", role: "root" })).status).toBe(400);
  });

  it("an action naming a userId outside this tenant's directory is not found", async () => {
    const { w, admin } = await world();
    const res = await act(w, ADMIN_ID, admin.auth, "ticket-enrol", { userId: "Q".repeat(22) });
    expect(res.status).toBe(404);
  });

  it("adds and removes a principal link for a registered deployment of this tenant only", async () => {
    const { w, admin, alice } = await world();
    const add = await act(w, ADMIN_ID, admin.auth, "link-add", { userId: alice.userId, deployment: "gmail-test", principal: "gmail:alice" });
    expect(add.status).toBe(200);
    expect((await w.tenantDo.resolvePrincipal("gmail-test", "gmail:alice"))?.userId).toBe(alice.userId);
    const foreign = await act(w, ADMIN_ID, admin.auth, "link-add", { userId: alice.userId, deployment: "beta-mail", principal: "gmail:alice" });
    expect(foreign.status).toBe(400);
    expect(await readJson(foreign)).toEqual({ error: "unknown_deployment" });
    const remove = await act(w, ADMIN_ID, admin.auth, "link-remove", { deployment: "gmail-test", principal: "gmail:alice" });
    expect(await readJson(remove)).toEqual({ ok: true, removed: true });
    expect(await w.tenantDo.resolvePrincipal("gmail-test", "gmail:alice")).toBeNull();
  });

  it("issues an enrolment ticket as a URL fragment", async () => {
    const { w, admin } = await world();
    const userId = (await w.tenantDo.createUser({ email: "fresh@example.test", role: "user" })).userId;
    const res = await act(w, ADMIN_ID, admin.auth, "ticket-enrol", { userId });
    expect(res.status).toBe(200);
    const j = await readJson(res);
    expect(String(j.url)).toMatch(/^https:\/\/approve-acme\.example\.test\/enrol#[A-Za-z0-9_-]{43}$/);
    // an enrolled user cannot get another enrolment ticket
    expect((await act(w, ADMIN_ID, admin.auth, "ticket-enrol", { userId: (await w.tenantDo.resolveIdentity(ALICE.issuer, ALICE.subject))!.userId })).status).toBe(409);
  });

  it("issuing a recovery ticket pushes the recovery payload to that user's devices", async () => {
    const { w, admin, alice } = await world();
    await w.user(alice.userId).addSubscription(
      { endpoint: "https://fcm.googleapis.com/fcm/send/alice-1", keys: { p256dh: UA.publicKey, auth: UA.auth } },
      { vapidKeyId: "0123456789abcdef", userAgentLabel: "Phone" },
    );
    const res = await act(w, ADMIN_ID, admin.auth, "ticket-recover", { userId: alice.userId });
    expect(res.status).toBe(200);
    const j = await readJson(res);
    expect(String(j.url)).toMatch(/\/enrol#/);
    expect(j.notified).toBe(1);
    expect(w.push.sent.map((s) => s.url)).toEqual(["https://fcm.googleapis.com/fcm/send/alice-1"]);
    const plain = JSON.parse(new TextDecoder().decode(await decrypt(w.push.sent[0]!.body, UA.publicKey, UA.privateD, UA.auth)));
    expect(plain.notification).toEqual({ title: "Account recovery started", body: "Open to review.", navigate: "https://approve-acme.example.test/devices" });
  });

  it("a failed recovery push is audited as a push failure, not as a failed ticket (review N1)", async () => {
    const { w, admin, alice } = await world();
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => {
      lines.push(String(l));
    });
    try {
      const ctx = await w.ctx(ADMIN_ID);
      const real = ctx.user.forUser;
      ctx.user.forUser = (u: string) => ({ ...real(u), sendRecoveryNotice: async () => Promise.reject(new Error("unreachable")) }) as never;
      const begin = await handler("/admin/ticket-recover/begin")(await w.post(ADMIN_ID, "/admin/ticket-recover/begin", "admin", { body: { userId: alice.userId } }), ctx as never);
      const b = await readJson(begin);
      const response = await admin.auth.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true });
      const res = await handler("/admin/ticket-recover/finish")(
        await w.post(ADMIN_ID, "/admin/ticket-recover/finish", "admin", { body: { userId: alice.userId }, nonce: b.nonce, response }),
        ctx as never,
      );
      expect(res.status).toBe(200);
      expect((await readJson(res)).notified).toBe(0);
    } finally {
      spy.mockRestore();
    }
    const unavailable = lines.filter((l) => l.includes('"code":"unavailable"'));
    expect(unavailable).toHaveLength(1);
    expect(unavailable[0]).toContain('"event":"push.config-fault"');
    expect(lines.some((l) => l.includes('"event":"ticket.issued"') && l.includes("unavailable"))).toBe(false);
  });

  it("policy replace refuses an invalid document and bumps the version on a valid one", async () => {
    const { w, admin } = await world();
    const { version: _v, ...doc } = structuredClone(DEFAULT_POLICY) as typeof DEFAULT_POLICY & { version?: number };
    const bad = await act(w, ADMIN_ID, admin.auth, "policy-replace", { policy: { ...doc, staleAfterDays: "soon", extra: true } });
    expect(bad.status).toBe(400);
    expect(await readJson(bad)).toEqual({ error: "invalid_policy" });
    expect((await w.tenantDo.currentPolicy()).version).toBe(1);

    const good = await act(w, ADMIN_ID, admin.auth, "policy-replace", { policy: { ...doc, version: 1, staleAfterDays: 10 } });
    expect(good.status).toBe(200);
    expect(await readJson(good)).toEqual({ ok: true, version: 2 });
    const p = await w.tenantDo.currentPolicy();
    expect([p.version, p.staleAfterDays]).toEqual([2, 10]);
    const page = await (await adminPolicyPage(w.get("/admin/policy"), (await w.ctx(ADMIN_ID)) as never)).text();
    expect(page).toContain("Version 2");
  });

  it("a body nested 5 000 arrays deep is 400 invalid_request at begin and finish, not a thrown stack overflow (Q6)", async () => {
    const { w, admin } = await world();
    let deep: unknown = 1;
    for (let i = 0; i < 5_000; i++) deep = [deep];
    const body = { policy: deep };
    const ctx = await w.ctx(ADMIN_ID);
    const begin = await handler("/admin/policy-replace/begin")(await w.post(ADMIN_ID, "/admin/policy-replace/begin", "admin", { body }), ctx as never);
    expect(begin.status).toBe(400);
    expect(await readJson(begin)).toEqual({ error: "invalid_request" });
    const finish = await handler("/admin/policy-replace/finish")(
      await w.post(ADMIN_ID, "/admin/policy-replace/finish", "admin", { body, nonce: "x".repeat(43), response: {} }),
      ctx as never,
    );
    expect(finish.status).toBe(400);
    expect(await readJson(finish)).toEqual({ error: "invalid_request" });
    expect((await w.tenantDo.currentPolicy()).version).toBe(1);
    void admin;
  });

  it("the deepest legitimate admin body (policy-replace with a coApprover userIds rule) still begins and finishes under the depth cap (Q6)", async () => {
    const { w, admin, alice } = await world();
    const { version: _v, ...doc } = structuredClone(DEFAULT_POLICY) as typeof DEFAULT_POLICY & { version?: number };
    // root, body, policy, rules, rule, coApprover, userIds: 7 containers deep
    const policy = { ...doc, rules: [{ match: { deployment: "gmail-test" }, coApprover: { userIds: [alice.userId] } }] };
    const res = await act(w, ADMIN_ID, admin.auth, "policy-replace", { policy });
    expect(await readJson(res)).toEqual({ ok: true, version: 2 });
    expect((await w.tenantDo.currentPolicy()).rules).toEqual(policy.rules);
  });

  it("policy replace sets onceGrantSeconds through the JSON document; out of bounds or above the release window is invalid_policy (item 107)", async () => {
    const { w, admin } = await world();
    const { version: _v, ...doc } = structuredClone(DEFAULT_POLICY) as typeof DEFAULT_POLICY & { version?: number };
    for (const bad of [{ onceGrantSeconds: 59 }, { onceGrantSeconds: 901, releaseWindowSeconds: 900 }, { onceGrantSeconds: 700, releaseWindowSeconds: 600 }, { onceGrantSeconds: "120" }]) {
      const r = await act(w, ADMIN_ID, admin.auth, "policy-replace", { policy: { ...doc, ...bad } });
      expect(r.status, JSON.stringify(bad)).toBe(400);
      expect(await readJson(r)).toEqual({ error: "invalid_policy" });
    }
    expect((await w.tenantDo.currentPolicy()).version).toBe(1);
    const good = await act(w, ADMIN_ID, admin.auth, "policy-replace", { policy: { ...doc, onceGrantSeconds: 120 } });
    expect(await readJson(good)).toEqual({ ok: true, version: 2 });
    expect((await w.tenantDo.currentPolicy()).onceGrantSeconds).toBe(120);
    const page = await (await adminPolicyPage(w.get("/admin/policy"), (await w.ctx(ADMIN_ID)) as never)).text();
    expect(page).toContain("&quot;onceGrantSeconds&quot;: 120");
  });

  it("deprovisions a user, and shows the last-admin refusal (decision 33)", async () => {
    const { w, admin, alice } = await world();
    const res = await act(w, ADMIN_ID, admin.auth, "deprovision", { userId: alice.userId });
    expect(res.status).toBe(200);
    expect(await readJson(res)).toMatchObject({ ok: true, changed: true, credentials: 1 });
    expect(await w.tenantDo.resolveIdentity(ALICE.issuer, ALICE.subject)).toBeNull();

    const last = await act(w, ADMIN_ID, admin.auth, "deprovision", { userId: admin.userId });
    expect(last.status).toBe(409);
    expect(await readJson(last)).toEqual({ error: "last_admin" });
    expect((await w.tenantDo.getUser(admin.userId))?.status).toBe("active");
  });

  it("revokes any grant in the tenant with a fresh assertion", async () => {
    const { w, admin, alice } = await world();
    const grantId = await w.inUser(alice.userId, (s) =>
      writeGrant(s.storage, {
        approvalId: "R".repeat(22),
        deployment: "gmail-test",
        principal: "gmail:alice",
        sessionRef: "0123456789abcdef",
        capability: "alice.cap",
        targetKey: "a".repeat(64),
        requestDigest: "1".repeat(64),
        displayDigest: "2".repeat(64),
        grant: { reuseSeconds: 600 },
        approvedAt: w.clock.now(),
      }).grantId,
    );
    expect((await act(w, ADMIN_ID, admin.auth, "grant-revoke", { grantId: "Z".repeat(22) })).status).toBe(404);
    const res = await act(w, ADMIN_ID, admin.auth, "grant-revoke", { grantId });
    expect(res.status).toBe(200);
    expect(await w.user(alice.userId).listGrants()).toEqual([]);
  });
});

describe("/admin pages", () => {
  it("stale users are flagged", async () => {
    const { w } = await world();
    const quiet = (await w.tenantDo.createUser({ email: "quiet@example.test", role: "user" })).userId;
    w.clock.advance(31 * DAY);
    // the admin signs in again (refreshing their own last-seen); quiet never does
    const html = await (await adminHome(w.get("/admin"), (await w.ctx(ADMIN_ID, "/admin")) as never)).text();
    expect(html).toMatch(new RegExp(`data-user="${quiet}"[^>]*data-stale="true"`));
    const adminId = (await w.tenantDo.resolveIdentity(ADMIN_ID.issuer, ADMIN_ID.subject))!.userId;
    expect(html).toMatch(new RegExp(`data-user="${adminId}"[^>]*data-stale="false"`));
    expect(html).toContain("Stale");
  });

  it("the directory lists role, status and last seen, and escapes every value", async () => {
    const { w } = await world();
    await w.tenantDo.linkPrincipal({ deployment: "gmail-test", principal: "<b>p</b>", userId: (await w.tenantDo.resolveIdentity(ALICE.issuer, ALICE.subject))!.userId, via: "admin" });
    const html = await (await adminHome(w.get("/admin"), (await w.ctx(ADMIN_ID, "/admin")) as never)).text();
    expect(html).toContain(ALICE.email!);
    expect(html).toContain("tenant_admin");
    expect(html).not.toContain("<b>p</b>");
    expect(html).toContain("&lt;b&gt;p&lt;/b&gt;");
    expect(html).toContain('src="/assets/admin.js"');
  });

  it("each active user's vault pin (approverRef) is shown in its row, for the vault's SCOPES; a removed user has none (P3-14)", async () => {
    const { w } = await world();
    const aliceId = (await w.tenantDo.resolveIdentity(ALICE.issuer, ALICE.subject))!.userId;
    const gone = (await w.tenantDo.createUser({ email: "gone@example.test", role: "user" })).userId;
    expect(await w.tenantDo.markRemoved(gone)).toMatchObject({ ok: true });
    const html = await (await adminHome(w.get("/admin"), (await w.ctx(ADMIN_ID, "/admin")) as never)).text();
    const pin = await approverRefOf("acme", aliceId);
    const row = html.slice(html.indexOf(`data-user="${aliceId}"`), html.indexOf("</tr>", html.indexOf(`data-user="${aliceId}"`)));
    expect(row).toContain(`<code class="id" data-approver-ref>${pin}</code>`);
    expect(html).toContain("Vault pin");
    const goneRow = html.slice(html.indexOf(`data-user="${gone}"`), html.indexOf("</tr>", html.indexOf(`data-user="${gone}"`)));
    expect(goneRow).not.toContain("data-approver-ref");
    expect(goneRow).not.toContain(await approverRefOf("acme", gone));
  });

  it("the policy page says so when the stored policy no longer validates (decision 29)", async () => {
    const { w } = await world();
    await w.tenantDo.setPolicy({ ...structuredClone(DEFAULT_POLICY) }, "test");
    // signed in before the stored document went bad (afterwards every sign-in fails closed)
    const ctx = await w.ctx(ADMIN_ID);
    const { inTenantDo } = await import("../../tenant/support");
    await inTenantDo((s) => void s.storage.sql.exec("UPDATE policy SET doc = '{}'"), { stub: w.tenantStub, clock: w.clock });
    const res = await adminPolicyPage(w.get("/admin/policy"), ctx as never);
    expect(res.status).toBe(200);
    expect(await res.text()).toContain("does not validate");
  });

  it("the audit view pages with ?after and shows no snapshot or reason column", async () => {
    const { w } = await world();
    const html = await (await adminAuditPage(w.get("/admin/audit"), (await w.ctx(ADMIN_ID, "/admin/audit")) as never)).text();
    expect(html).toContain("ticket.issued");
    expect(html).not.toMatch(/snapshot|Reason/i);
    const bad = await adminAuditPage(w.get("/admin/audit?after=-5x"), (await w.ctx(ADMIN_ID, "/admin/audit?after=-5x")) as never);
    expect(bad.status).toBe(200);
  });
});

describe("admin page layout (plan 2026-12-05 §3.1, §3.2, §3.4)", () => {
  const ISSUER = "https://acme.authprovider.example/oidc-v1/tokens/";
  const SUBJECT = "3f2b8c1e-9d4a-4f6b-8e2c-1a7d5b9c0e3f";
  const DENSE: AuditRow = {
    seq: 41,
    ts: Date.UTC(2026, 11, 5, 9, 30),
    tenant: "acme",
    userId: "QUJDREVGR0hJSktMTU5PUA",
    actor: { issuer: ISSUER, subject: SUBJECT, credentialRef: "cred_0JqfrVnU6yR5y", ip: "2001:db8:85a3:8d3::/64" },
    event: "approval.approved",
    approvalRef: "0a1b2c3d4e5f",
    deployment: "xero-test",
    capability: "xero:payments.create",
    targetKey: "a".repeat(52) + "b".repeat(12),
    sessionRef: "0123456789abcdef",
    tier: 2,
    policyVersion: 7,
    state: "<b>approved</b>",
    source: "user:QUJDREVGR0hJSktMTU5PUA",
    sourceSeq: 3,
    prevHash: "c".repeat(12) + "d".repeat(52),
  };
  const SPARSE: AuditRow = { ...DENSE, seq: 42, userId: null, actor: null, approvalRef: null, deployment: null, capability: null, targetKey: null, sessionRef: null, tier: null, policyVersion: null, state: null, source: "tenant", sourceSeq: null };
  const emails = new Map([["QUJDREVGR0hJSktMTU5PUA", "alice@example.com"]]);
  const audit = (rows: AuditRow[]) => adminAuditResponse({ csrf: "c", rows, next: null, emails }).text();
  const rowsOf = (html: string) => html.slice(html.indexOf("<tbody>"), html.indexOf("</tbody>")).split("<tr>").slice(1);
  const heads = (html: string) => [...html.matchAll(/<th>([^<]*)<\/th>/g)].map((m) => m[1]);

  it("the audit page is wide, its table the only child of one labelled, focusable scroll region, with the seven columns", async () => {
    const html = await audit([DENSE, SPARSE]);
    expect(html).toMatch(/<main class="wide" data-page="admin" data-view="audit"/);
    expect(html.match(/class="table-scroll"/g)).toHaveLength(1);
    expect(html).toContain('<div class="table-scroll" role="region" aria-label="Audit events" tabindex="0"><table class="audit">');
    expect(html).toContain("</table></div>");
    expect(heads(html)).toEqual(["Seq", "Time", "Event", "User", "Details", "Source", "Chain"]);
  });

  it("a dense row shows every allow-listed field under its fixed label, in order, escaped; short cells do not wrap", async () => {
    const [row] = rowsOf(await audit([DENSE]));
    expect(row).toContain('<td class="nowrap">41</td>');
    expect(row).toContain('<td class="nowrap">approval.approved</td>');
    expect(row).toContain(`<td class="nowrap">${"c".repeat(12)}</td>`);
    expect(row).toContain('<td><div class="cell"><span class="id">alice@example.com</span></div></td>');
    const want: [string, string][] = [
      ["Signed in via", `<span class="id">${ISSUER}</span>`],
      ["Subject", `<span class="id">${SUBJECT}</span>`],
      ["Passkey", '<span class="id">cred_0JqfrVnU6yR5y</span>'],
      ["Address", '<span class="id">2001:db8:85a3:8d3::/64</span>'],
      ["Approval", '<span class="id">0a1b2c3d4e5f</span>'],
      ["Deployment", '<span class="id">xero-test</span>'],
      ["Capability", '<span class="id">xero:payments.create</span>'],
      ["Target", `<span class="id">${"a".repeat(12)}</span>`],
      ["Session", '<span class="id">0123456789abcdef</span>'],
      ["Tier", "2"],
      ["Policy", "7"],
      ["State", "&lt;b&gt;approved&lt;/b&gt;"],
    ];
    expect(row).toContain('<td><div class="cell details"><dl class="kv">' + want.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("") + "</dl></div></td>");
    expect(row).not.toContain("<dt>Source</dt>");
    expect(row).toContain(`<td class="nowrap">user:QUJDREVGR0hJSktMTU5PUA</td><td class="nowrap">${"c".repeat(12)}</td></tr>`);
    expect(row).not.toContain("b".repeat(12));
    expect(row).not.toContain("<b>");
  });

  it("a sparse row shows none of its empty fields; a user without a known email shows the user id", async () => {
    const [, row] = rowsOf(await audit([{ ...DENSE, userId: "Zz99999999999999999999" }, SPARSE]));
    expect(row).not.toContain("<dt>");
    expect(row).toContain('<td class="nowrap">approval.approved</td><td></td><td></td><td class="nowrap">tenant</td>');
    const [first] = rowsOf(await audit([{ ...DENSE, userId: "Zz99999999999999999999" }]));
    expect(first).toContain('<span class="id">Zz99999999999999999999</span>');
  });

  it("a page of bare rows has no User or Details column, and still shows each row's source in its own column (CR item 6)", async () => {
    const html = await audit([SPARSE, { ...SPARSE, seq: 43, source: "user:QUJDREVGR0hJSktMTU5PUA" }]);
    expect(heads(html)).toEqual(["Seq", "Time", "Event", "Source", "Chain"]);
    const [first, second] = rowsOf(html);
    expect(first).toContain('<td class="nowrap">tenant</td>');
    expect(second).toContain('<td class="nowrap">user:QUJDREVGR0hJSktMTU5PUA</td>');
    for (const row of [first, second]) expect(row!.match(/<td/g)).toHaveLength(5);
    expect(html).not.toContain('class="kv"');
  });

  it("a page whose rows have no user, no details and no source has none of those columns", async () => {
    const html = await audit([{ ...SPARSE, source: "" }, { ...SPARSE, seq: 43, source: "" }]);
    expect(heads(html)).toEqual(["Seq", "Time", "Event", "Chain"]);
    for (const row of rowsOf(html)) expect(row!.match(/<td/g)).toHaveLength(4);
    expect(html).not.toContain('class="kv"');
  });

  it("an empty page keeps the table in its region", async () => {
    const html = await audit([]);
    expect(html).toContain('<div class="table-scroll" role="region" aria-label="Audit events" tabindex="0"><table class="audit">');
  });

  it("the directory is wide and scrolls in its region; actions sit in a div, principals in ul.plain, the vault pin in code.id", () => {
    return (async () => {
      const html = await adminHomeResponse({
        csrf: "c",
        self: "QUJDREVGR0hJSktMTU5PUA",
        policyOk: true,
        deployments: ["gmail-test"],
        entries: [
          {
            user: { userId: "QUJDREVGR0hJSktMTU5PUA", email: "alice@example.com", role: "tenant_admin", status: "active", createdAt: 0, lastSeenAt: null, identityLastSeen: null, enrolled: true, credentialCount: 1 },
            stale: false,
            links: { identities: [], principals: [{ deployment: "gmail-test", principal: "gmail:alice", linkedAt: 0, linkedVia: "admin", emailLabel: null }] },
            approverRef: "0123456789abcdef0123456789abcdef",
          },
        ],
      }).text();
      expect(html).toMatch(/<main class="wide" data-page="admin" data-view="directory"/);
      expect(html).toContain('<div class="table-scroll" role="region" aria-label="Users" tabindex="0"><table class="directory">');
      expect(html).toContain("</table></div>");
      expect(html).not.toMatch(/<td[^>]*class="actions"/);
      expect(html).toMatch(/<td><div class="actions"><button/);
      expect(html).toContain('<ul class="plain"><li>');
      expect(html).toContain('<code class="id" data-approver-ref>0123456789abcdef0123456789abcdef</code>');
      expect(html).toContain('<div class="cell"><span class="id">alice@example.com</span> (you)</div>');
    })();
  });

  it("the directory's Last seen never wraps inside the timestamp, set or never (final review F1)", async () => {
    const seenAt = Date.UTC(2026, 11, 6, 0, 41);
    const user = (userId: string, email: string, lastSeenAt: number | null) => ({
      user: { userId, email, role: "user" as const, status: "active" as const, createdAt: 0, lastSeenAt, identityLastSeen: null, enrolled: true, credentialCount: 1 },
      stale: false,
      links: { identities: [], principals: [] },
    });
    const html = await adminHomeResponse({ csrf: "c", self: "QUJDREVGR0hJSktMTU5PUA", policyOk: true, deployments: [], entries: [user("QUJDREVGR0hJSktMTU5PUA", "alice@example.com", seenAt), user("QkNERUZHSElKS0xNTk9QUQ", "bob@example.com", null)] }).text();
    expect(html).toContain(`<td class="nowrap">${formatMinute(seenAt)}</td>`);
    expect(html).toContain('<td class="nowrap">never</td>');
  });

  it("an admin grant names its user's email as an identifier", async () => {
    const html = await adminGrantsResponse({
      csrf: "c",
      grants: [
        {
          user: { userId: "QUJDREVGR0hJSktMTU5PUA", email: "batch-11t8-3@example.test" },
          grant: { grantId: "G".repeat(22), approvalId: "A".repeat(22), deployment: "gmail-test", principal: "gmail:a", capability: "gmail:messages.batchDelete", targetKey: "a".repeat(64), sessionRef: "0123456789abcdef", mode: "once", createdAt: 0, expiresAt: 1, consumedAt: null, lastCheckedAt: null, outcome: null, upstreamStatus: null, targetKind: null, targetValue: null },
        },
      ],
    }).text();
    expect(html).toContain('<strong>gmail:messages.batchDelete</strong> for <span class="id">batch-11t8-3@example.test</span>');
  });

  it("every admin tab has the same wide main, so the nav and heading sit at the same place on each (CR item 5)", async () => {
    const mains = [
      await adminGrantsResponse({ csrf: "c", grants: [] }).text(),
      await adminPolicyResponse({ csrf: "c", policy: null, history: null }).text(),
      await audit([]),
      await adminHomeResponse({ csrf: "c", self: "x", policyOk: true, deployments: [], entries: [] }).text(),
    ].map((html) => /<main [^>]*>/.exec(html)?.[0]);
    expect(mains).toEqual([
      '<main class="wide" data-page="admin" data-view="grants" data-csrf="c">',
      '<main class="wide" data-page="admin" data-view="policy" data-csrf="c">',
      '<main class="wide" data-page="admin" data-view="audit" data-csrf="c">',
      '<main class="wide" data-page="admin" data-view="directory" data-csrf="c">',
    ]);
  });
});

// ---------------------------------------------------------------------------
// Card G1: an admin may revoke a user's standing approvals, never create one (S5)

describe("admin and standing approvals (Card G1, S5)", () => {
  const CEIL = { maxDays: 90, minNotify: "history", usesPerHour: 30 } as const;

  it("admin revoke-all for a user works; admin create is impossible", async () => {
    const { w, admin, alice } = await world();
    const bob = await w.enrol(BOB, "user");
    await w.inUser(alice.userId, async (s) => {
      await makeRow(s, configuredRaw(providerMatcher()));
      await makeRow(s, configuredRaw(providerMatcher({ principal: "p2" })));
    });
    await w.inUser(bob.userId, (s) => makeRow(s, configuredRaw(providerMatcher())));

    // through the existing admin assertion path
    const res = await act(w, ADMIN_ID, admin.auth, "standing-revoke-all", { userId: alice.userId });
    expect(res.status).toBe(200);
    expect(await readJson(res)).toEqual({ ok: true, revoked: 2 });
    const rows = await w.user(alice.userId).listStanding(CEIL);
    expect(rows.map((r) => [r.state, r.revokedBy])).toEqual([["revoked", "admin"], ["revoked", "admin"]]);
    // nobody else's rows changed; an unknown user is the 404
    expect((await w.user(bob.userId).listStanding(CEIL))[0]!.state).toBe("active");
    expect((await act(w, ADMIN_ID, admin.auth, "standing-revoke-all", { userId: "Z".repeat(22) })).status).toBe(404);
    // without a fresh assertion: refused, nothing revoked
    const noAssert = await handler("/admin/standing-revoke-all/finish")(
      await w.post(ADMIN_ID, "/admin/standing-revoke-all/finish", "admin", { body: { userId: bob.userId }, nonce: "n".repeat(43), response: {} }),
      (await w.ctx(ADMIN_ID)) as never,
    );
    expect(noAssert.status).toBe(403);
    expect((await w.user(bob.userId).listStanding(CEIL))[0]!.state).toBe("active");

    // admin create is impossible: no admin action, route or other-user method creates one
    const { ADMIN_ACTION_NAMES } = await import("../../../src/site/routes/admin");
    expect(ADMIN_ACTION_NAMES.filter((a) => a.includes("standing"))).toEqual(["standing-revoke-all"]);
    for (const r of ADMIN_ROUTES) expect(r.path ?? "", r.path).not.toMatch(/standing-(create|begin|add|new)/);
    const { OTHER_USER_METHODS } = await import("../../../src/site/router");
    expect((OTHER_USER_METHODS as readonly string[]).filter((m) => /standing/i.test(m))).toEqual(["revokeAllStanding"]);
    // and /standing/begin with another user's id in the body still reaches only the signed-in admin's own object
    const base = structuredClone(DEFAULT_POLICY);
    await w.tenantDo.setPolicy({ ...base, standing: { ...base.standing, enabled: true, minNotify: "history" } }, admin.userId);
    const form = {
      userId: alice.userId,
      standingLabel: "by admin",
      standingCallerKind: "provider",
      standingDeployment: "codemode",
      standingPrincipal: "gmail:alice",
      standingCapability: "gmail.send",
      standingTargetKind: "mailbox",
      standingTargetValue: "x@example.test",
      standingLifeDays: "1",
    };
    const b = await grantsStandingBegin(await w.post(ADMIN_ID, "/standing/begin", "grants", { form, userId: alice.userId }), (await w.ctx(ADMIN_ID)) as never);
    expect(b.status).toBe(200);
    const bj = (await readJson(b)) as { nonce: string; options: { challenge: string } };
    const response = await admin.auth.assert({ challenge: bj.options.challenge, origin: w.origin, uv: true });
    const c = await grantsStandingCreate(await w.post(ADMIN_ID, "/standing/create", "grants", { nonce: bj.nonce, response, label: "by admin", userId: alice.userId }), (await w.ctx(ADMIN_ID)) as never);
    expect(c.status).toBe(200);
    expect((await w.user(alice.userId).listStanding(CEIL)).filter((r) => r.state !== "revoked")).toEqual([]);
    expect(await w.user(admin.userId).listStanding(CEIL)).toHaveLength(1);
  });

  it("admin revoke-all writes one admin-actor line with the target user and the count only (SA-R37, review finding 4)", async () => {
    const { w, admin, alice } = await world();
    await w.inUser(alice.userId, async (s) => {
      await makeRow(s, configuredRaw(providerMatcher()));
      await makeRow(s, configuredRaw(providerMatcher({ principal: "MARKPRINCIPAL2" })));
    });
    const res = await act(w, ADMIN_ID, admin.auth, "standing-revoke-all", { userId: alice.userId });
    expect(res.status).toBe(200);
    await w.flushAudit();
    const rows = (await w.tenantDo.readAudit({ after: 0, limit: 500, redactForAdmin: false })).rows.filter((r) => r.event === "standing.revoked-all");
    expect(rows).toHaveLength(1);
    expect(rows[0]!.actor).toMatchObject({ issuer: ADMIN_ID.issuer, subject: ADMIN_ID.subject });
    expect(rows[0]!.userId).toBe(alice.userId);
    expect(rows[0]!.state).toBe("count:2");
    const text = JSON.stringify(rows[0]);
    for (const m of ["MARK", "nightly", "codemode"]) expect(text, m).not.toContain(m);
    // a second call with nothing left to revoke still records who acted, with count 0
    expect((await act(w, ADMIN_ID, admin.auth, "standing-revoke-all", { userId: alice.userId })).status).toBe(200);
    await w.flushAudit();
    const again = (await w.tenantDo.readAudit({ after: 0, limit: 500, redactForAdmin: false })).rows.filter((r) => r.event === "standing.revoked-all");
    expect(again.map((r) => r.state)).toEqual(["count:2", "count:0"]);
  });

  it("a successful admin revoke-all also writes exactly one AUDIT line: the target user and the count, no request text (item 10)", async () => {
    const { w, admin, alice } = await world();
    await w.inUser(alice.userId, async (s) => {
      await makeRow(s, configuredRaw(providerMatcher()));
      await makeRow(s, configuredRaw(providerMatcher({ principal: "MARKPRINCIPAL2" })));
    });
    const logged: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => void logged.push(a.map(String).join(" ")));
    try {
      expect((await act(w, ADMIN_ID, admin.auth, "standing-revoke-all", { userId: alice.userId })).status).toBe(200);
    } finally {
      spy.mockRestore();
    }
    const lines = logged.filter((l) => l.includes('"standing.revoked-all"')).map((l) => JSON.parse(l.slice(l.indexOf("{"))) as Record<string, unknown>);
    expect(lines).toHaveLength(1);
    expect(lines[0]!.userRef).toBe(ref12Sync(alice.userId));
    expect(lines[0]!.count).toBe(2);
    expect(lines[0]!.code).toBeUndefined();
    for (const m of ["MARK", "nightly", "codemode"]) expect(JSON.stringify(lines[0]), m).not.toContain(m);
  });

  it("the directory offers revoke-all for each active user", async () => {
    const { w, alice } = await world();
    const html = await (await adminHome(w.get("/admin"), (await w.ctx(ADMIN_ID, "/admin")) as never)).text();
    expect(html).toContain(`data-admin-action="standing-revoke-all" data-body="${JSON.stringify({ userId: alice.userId }).replace(/"/g, "&quot;")}"`);
  });

  it("an audit row decided by a standing approval names it and its creating passkey, never as a sign-in", async () => {
    const row: AuditRow = {
      seq: 9,
      ts: Date.UTC(2026, 11, 8),
      tenant: "acme",
      userId: null,
      actor: { issuer: "papers-please:standing", subject: "S".repeat(22), credentialRef: "abcdef012345" },
      event: "approval.approved",
      approvalRef: "0a1b2c3d4e5f",
      deployment: "codemode",
      capability: null,
      targetKey: null,
      sessionRef: null,
      tier: 2,
      policyVersion: 3,
      state: "approved",
      source: "user:x",
      sourceSeq: 1,
      prevHash: "c".repeat(64),
    };
    const html = await adminAuditResponse({ csrf: "c", rows: [row], next: null, emails: new Map() }).text();
    expect(html).not.toContain("Signed in via");
    expect(html).toContain("Standing approval");
    expect(html).toContain(ref12Sync("S".repeat(22)));
    expect(html).not.toContain("S".repeat(22));
    expect(html).toContain("Created with passkey");
    expect(html).toContain("abcdef012345");
  });
});
