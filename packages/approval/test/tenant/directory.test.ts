// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import {
  activeUser,
  addIdentityLink,
  bootstrapAdmin,
  createUser,
  directoryRpc,
  emailsMatch,
  isActiveAdmin,
  isEmail,
  getUser,
  isStale,
  linkPrincipal,
  listUsers,
  markEnrolled,
  markRemoved,
  normaliseEmail,
  resolveIdentity,
  resolvePrincipal,
  setCredentialCount,
  setRole,
  unlinkIdentity,
  unlinkPrincipal,
  type ResolvedUser,
} from "../../src/tenant/directory";
import { DEFAULT_POLICY, setPolicy } from "../../src/tenant/policy";
import { readAudit } from "../../src/tenant/audit-chain";
import { isRefusal } from "../../src/util/errors";
import { inTenantDo } from "./support";

const ISS = "https://team.example";
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const ID_A = { issuer: ISS, subject: "sub-a", email: "a@example.com" };
const ID_B = { issuer: ISS, subject: "sub-b", email: "b@example.com" };

function refusalOf(fn: () => unknown): unknown {
  try {
    fn();
  } catch (e) {
    return e;
  }
  return undefined;
}

describe("directory", () => {
  it("createUser stores a user with no links; bad email or role is invalid_request; a duplicate active email is refused", async () => {
    await inTenantDo((s) => {
      const u = createUser(s, { email: "Alice@Example.com", role: "user" });
      expect(u.userId).toMatch(/^[A-Za-z0-9_-]{22}$/);
      const row = getUser(s, u.userId)!;
      expect(row).toMatchObject({ email: "Alice@Example.com", role: "user", status: "active", lastSeenAt: null, identityLastSeen: null, enrolled: false, credentialCount: 0 });
      for (const bad of ["", "no-at-sign", "a b@example.com", "a@example.com\u202e", "x".repeat(250) + "@e.com"]) {
        expect(isRefusal(refusalOf(() => createUser(s, { email: bad, role: "user" })), "invalid_request"), bad).toBe(true);
      }
      expect(isRefusal(refusalOf(() => createUser(s, { email: "c@example.com", role: "root" as "user" })), "invalid_request")).toBe(true);
      expect(isRefusal(refusalOf(() => createUser(s, { email: "alice@EXAMPLE.com", role: "user" })), "invalid_request")).toBe(true);
    });
  });

  it("normaliseEmail is NFC and lower-case, nothing more", () => {
    expect(normaliseEmail("A\u0301@EXAMPLE.COM")).toBe("á@example.com");
    expect(normaliseEmail(" a@example.com")).toBe(" a@example.com");
    expect(normaliseEmail("\uff41@example.com")).not.toBe("a@example.com");
  });

  it("emailsMatch is case-insensitive and refuses anything NFC would change, controls, bidi and lone surrogates on either side", () => {
    expect(emailsMatch("Kate@Example.com", "kate@example.com")).toBe(true);
    expect(emailsMatch("jos\u00e9@example.com", "JOS\u00c9@example.com")).toBe(true);
    // NFC singletons and decompositions: KELVIN SIGN, ANGSTROM SIGN, OHM SIGN, combining accent
    expect(emailsMatch("\u212Aate@example.com", "kate@example.com")).toBe(false);
    expect(emailsMatch("kate@example.com", "\u212Aate@example.com")).toBe(false);
    expect(emailsMatch("\u212B@example.com", "\u00e5@example.com")).toBe(false);
    expect(emailsMatch("\u2126@example.com", "\u03c9@example.com")).toBe(false);
    expect(emailsMatch("jose\u0301@example.com", "jos\u00e9@example.com")).toBe(false);
    // compatibility forms never fold
    expect(emailsMatch("\uff4bate@example.com", "kate@example.com")).toBe(false);
    for (const c of ["\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069", "\u200b", "\u200e", "\u00ad", "\u0007", "\u007f", "\u0085", "\u2028", "\ud800"]) {
      const odd = `kate${c}@example.com`;
      expect(emailsMatch(odd, odd), JSON.stringify(c)).toBe(false);
      expect(emailsMatch(odd, "kate@example.com"), JSON.stringify(c)).toBe(false);
      expect(emailsMatch("kate@example.com", odd), JSON.stringify(c)).toBe(false);
      expect(isEmail(odd), JSON.stringify(c)).toBe(false);
    }
    expect(emailsMatch(undefined, "kate@example.com")).toBe(false);
    expect(isEmail("\u212Aate@example.com")).toBe(false);
  });

  it("removing the last active tenant_admin is refused", async () => {
    await inTenantDo(async (s, t) => {
      const a = createUser(s, { email: ID_A.email, role: "tenant_admin" });
      const u = createUser(s, { email: ID_B.email, role: "user" });
      expect(markRemoved(s, a.userId)).toEqual({ ok: false, reason: "last_admin" });
      expect(getUser(s, a.userId)!.status).toBe("active");
      expect(markRemoved(s, u.userId)).toEqual({ ok: true, changed: true });
      const b = createUser(s, { email: "c@example.com", role: "tenant_admin" });
      setCredentialCount(s, b.userId, 1);
      expect(markRemoved(s, a.userId)).toEqual({ ok: true, changed: true });
      expect(markRemoved(s, b.userId)).toEqual({ ok: false, reason: "last_admin" });
      expect(markRemoved(s, a.userId)).toEqual({ ok: true, changed: false });
      await t.settle();
    });
  });

  it("setRole promotes and demotes, audits each change, and a no-op writes nothing", async () => {
    await inTenantDo(async (s, t) => {
      const a = createUser(s, { email: ID_A.email, role: "tenant_admin" });
      const u = createUser(s, { email: ID_B.email, role: "user" });
      const actor = { issuer: ISS, subject: "sub-a" };
      expect(setRole(s, u.userId, "tenant_admin", actor)).toEqual({ ok: true, changed: true });
      expect(getUser(s, u.userId)!.role).toBe("tenant_admin");
      expect(setRole(s, u.userId, "tenant_admin", actor)).toEqual({ ok: true, changed: false });
      setCredentialCount(s, u.userId, 1);
      expect(setRole(s, a.userId, "user", actor)).toEqual({ ok: true, changed: true });
      expect(getUser(s, a.userId)!.role).toBe("user");
      const rows = readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows;
      expect(rows.map((r) => [r.event, r.userId, r.state])).toEqual([
        ["user.role-changed", u.userId, "tenant_admin"],
        ["user.role-changed", a.userId, "user"],
      ]);
      expect(rows[0]!.actor).toEqual(actor);
      expect(resolveIdentity(s, ISS, "nobody")).toBeNull();
      await t.settle();
    });
  });

  it("setRole refuses demoting the last active tenant_admin, shared with markRemoved", async () => {
    await inTenantDo(async (s, t) => {
      const a = createUser(s, { email: ID_A.email, role: "tenant_admin" });
      const b = createUser(s, { email: ID_B.email, role: "tenant_admin" });
      setCredentialCount(s, a.userId, 1);
      // a removed admin does not count
      expect(markRemoved(s, b.userId)).toEqual({ ok: true, changed: true });
      expect(setRole(s, a.userId, "user")).toEqual({ ok: false, reason: "last_admin" });
      expect(getUser(s, a.userId)!.role).toBe("tenant_admin");
      expect(readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows.map((r) => r.event)).toEqual(["user.deprovisioned"]);
      // re-promote someone, then the demotion is allowed, and the new last admin is protected both ways
      const c = createUser(s, { email: "c@example.com", role: "user" });
      expect(setRole(s, c.userId, "tenant_admin")).toEqual({ ok: true, changed: true });
      setCredentialCount(s, c.userId, 1);
      expect(setRole(s, a.userId, "user")).toEqual({ ok: true, changed: true });
      expect(setRole(s, c.userId, "user")).toEqual({ ok: false, reason: "last_admin" });
      expect(markRemoved(s, c.userId)).toEqual({ ok: false, reason: "last_admin" });
      await t.settle();
    });
  });

  it("demoting or removing the only admin with a passkey is refused while an unenrolled admin exists", async () => {
    await inTenantDo(async (s, t) => {
      const keyed = createUser(s, { email: ID_A.email, role: "tenant_admin" });
      const unenrolled = createUser(s, { email: ID_B.email, role: "tenant_admin" });
      setCredentialCount(s, keyed.userId, 1);
      // enrolled = 1 without a credential does not count either
      markEnrolled(s, unenrolled.userId);
      expect(setRole(s, keyed.userId, "user")).toEqual({ ok: false, reason: "last_admin" });
      expect(markRemoved(s, keyed.userId)).toEqual({ ok: false, reason: "last_admin" });
      expect(getUser(s, keyed.userId)).toMatchObject({ role: "tenant_admin", status: "active" });
      // the unenrolled admin can go: an admin with a passkey remains
      expect(setRole(s, unenrolled.userId, "user")).toEqual({ ok: true, changed: true });
      // a removed admin with a passkey does not count
      const gone = createUser(s, { email: "c@example.com", role: "tenant_admin" });
      setCredentialCount(s, gone.userId, 2);
      expect(markRemoved(s, gone.userId)).toEqual({ ok: true, changed: true });
      expect(setRole(s, keyed.userId, "user")).toEqual({ ok: false, reason: "last_admin" });
      // once a second admin has a passkey, the first may be demoted
      setRole(s, unenrolled.userId, "tenant_admin");
      setCredentialCount(s, unenrolled.userId, 1);
      expect(setRole(s, keyed.userId, "user")).toEqual({ ok: true, changed: true });
      await t.settle();
    });
  });

  it("setRole refuses a removed or unknown user and malformed input", async () => {
    await inTenantDo(async (s, t) => {
      createUser(s, { email: ID_A.email, role: "tenant_admin" });
      const u = createUser(s, { email: ID_B.email, role: "user" });
      markRemoved(s, u.userId);
      expect(setRole(s, u.userId, "tenant_admin")).toEqual({ ok: false, reason: "user_inactive" });
      expect(setRole(s, "ZZZZZZZZZZZZZZZZZZZZZZ", "tenant_admin")).toEqual({ ok: false, reason: "user_inactive" });
      expect(isRefusal(refusalOf(() => setRole(s, u.userId, "root" as "user")), "invalid_request")).toBe(true);
      expect(isRefusal(refusalOf(() => setRole(s, "short", "user")), "invalid_request")).toBe(true);
      expect(getUser(s, u.userId)!.role).toBe("user");
      await t.settle();
    });
  });

  it("the Rpc factory exposes setRole", async () => {
    await inTenantDo(async (s, t) => {
      const rpc = directoryRpc(s);
      await rpc.createUser({ email: ID_A.email, role: "tenant_admin" });
      const u = await rpc.createUser({ email: ID_B.email, role: "user" });
      expect(await rpc.setRole(u.userId, "tenant_admin")).toEqual({ ok: true, changed: true });
      await t.settle();
    });
  });

  it("resolveIdentity returns the linked user and null for an unknown subject", async () => {
    await inTenantDo((s) => {
      const u = createUser(s, { email: ID_A.email, role: "tenant_admin" });
      expect(addIdentityLink(s, u.userId, ID_A, "admin")).toEqual({ ok: true });
      expect(resolveIdentity(s, ISS, "sub-a")).toEqual({ userId: u.userId, role: "tenant_admin", status: "active", stale: false });
      expect(resolveIdentity(s, ISS, "sub-x")).toBeNull();
      expect(resolveIdentity(s, "https://other.example", "sub-a")).toBeNull();
    });
  });

  it("an identity cannot be linked to two users, nor a user twice at one issuer", async () => {
    await inTenantDo((s) => {
      const a = createUser(s, { email: ID_A.email, role: "user" });
      const b = createUser(s, { email: ID_B.email, role: "user" });
      expect(addIdentityLink(s, a.userId, ID_A, "admin")).toEqual({ ok: true });
      expect(addIdentityLink(s, b.userId, ID_A, "admin")).toEqual({ ok: false, reason: "identity_taken" });
      expect(addIdentityLink(s, a.userId, { ...ID_A, subject: "sub-a2" }, "admin")).toEqual({ ok: false, reason: "issuer_linked" });
      expect(addIdentityLink(s, a.userId, { ...ID_A, issuer: "https://new.example" }, "admin")).toEqual({ ok: true });
      expect(unlinkIdentity(s, a.userId, ISS)).toBe(true);
      expect(resolveIdentity(s, ISS, "sub-a")).toBeNull();
      expect(addIdentityLink(s, a.userId, { ...ID_A, subject: "sub-a2" }, "admin")).toEqual({ ok: true });
    });
  });

  it("a removed user resolves to null and keeps no links", async () => {
    await inTenantDo(async (s, t) => {
      const u = createUser(s, { email: ID_A.email, role: "user" });
      addIdentityLink(s, u.userId, ID_A, "admin");
      expect(linkPrincipal(s, { deployment: "gmail-test", principal: "g-1", userId: u.userId, via: "admin" })).toEqual({ ok: true });
      expect(markRemoved(s, u.userId)).toEqual({ ok: true, changed: true });
      expect(resolveIdentity(s, ISS, "sub-a")).toBeNull();
      expect(resolvePrincipal(s, "gmail-test", "g-1")).toBeNull();
      expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM identity_link").one().n).toBe(0);
      expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM principal_link").one().n).toBe(0);
      expect(getUser(s, u.userId)!.status).toBe("removed");
      // a removed user cannot be linked again
      expect(addIdentityLink(s, u.userId, ID_A, "admin")).toEqual({ ok: false, reason: "user_inactive" });
      expect(linkPrincipal(s, { deployment: "gmail-test", principal: "g-1", userId: u.userId, via: "admin" })).toEqual({ ok: false, reason: "user_inactive" });
      expect(readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows.map((r) => r.event)).toEqual(["link.created", "link.created", "user.deprovisioned"]);
      await t.settle();
    });
  });

  it("the same principal cannot be linked to two users", async () => {
    await inTenantDo(async (s, t) => {
      const a = createUser(s, { email: ID_A.email, role: "user" });
      const b = createUser(s, { email: ID_B.email, role: "user" });
      const link = { deployment: "gmail-test", principal: "g-1", via: "admin" as const };
      expect(linkPrincipal(s, { ...link, userId: a.userId })).toEqual({ ok: true });
      expect(linkPrincipal(s, { ...link, userId: b.userId })).toEqual({ ok: false, reason: "principal_taken" });
      expect(linkPrincipal(s, { ...link, userId: a.userId })).toEqual({ ok: true });
      expect(resolvePrincipal(s, "gmail-test", "g-1")!.userId).toBe(a.userId);
      expect(resolvePrincipal(s, "xero-test", "g-1")).toBeNull();
      expect(unlinkPrincipal(s, "gmail-test", "g-1")).toBe(true);
      expect(unlinkPrincipal(s, "gmail-test", "g-1")).toBe(false);
      expect(resolvePrincipal(s, "gmail-test", "g-1")).toBeNull();
      expect(linkPrincipal(s, { ...link, userId: b.userId })).toEqual({ ok: true });
      expect(readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows.map((r) => r.event)).toEqual(["link.created", "link.removed", "link.created"]);
      await t.settle();
    });
  });

  it("linkPrincipal refuses an over-long or unclean principal or deployment", async () => {
    await inTenantDo((s) => {
      const a = createUser(s, { email: ID_A.email, role: "user" });
      for (const [deployment, principal] of [
        ["gmail-test", "x".repeat(257)],
        ["gmail-test", ""],
        ["gmail-test", "a\u202eb"],
        ["", "p"],
        ["gmail-test", "a\ud800b"],
        ["gmail-\udc00", "p"],
      ] as const) {
        expect(isRefusal(refusalOf(() => linkPrincipal(s, { deployment, principal, userId: a.userId, via: "admin" })), "invalid_request")).toBe(true);
      }
    });
  });

  it("lastSeenAt is written at most hourly", async () => {
    await inTenantDo((s, t) => {
      const u = createUser(s, { email: ID_A.email, role: "user" });
      addIdentityLink(s, u.userId, ID_A, "admin");
      const t0 = s.now();
      resolveIdentity(s, ISS, "sub-a");
      expect(getUser(s, u.userId)).toMatchObject({ lastSeenAt: t0, identityLastSeen: t0 });
      t.clock.advance(HOUR - 1);
      resolveIdentity(s, ISS, "sub-a");
      expect(getUser(s, u.userId)).toMatchObject({ lastSeenAt: t0, identityLastSeen: t0 });
      t.clock.advance(1);
      resolveIdentity(s, ISS, "sub-a");
      expect(getUser(s, u.userId)).toMatchObject({ lastSeenAt: t0 + HOUR, identityLastSeen: t0 + HOUR });
    });
  });

  it("stale after staleAfterDays without a sign-in", async () => {
    await inTenantDo((s, t) => {
      const u = createUser(s, { email: ID_A.email, role: "user" });
      addIdentityLink(s, u.userId, ID_A, "admin");
      linkPrincipal(s, { deployment: "gmail-test", principal: "g-1", userId: u.userId, via: "admin" });
      expect(isStale(getUser(s, u.userId)!, DEFAULT_POLICY, s.now())).toBe(false);
      t.clock.advance(30 * DAY - 1);
      expect(resolvePrincipal(s, "gmail-test", "g-1")!.stale).toBe(false);
      t.clock.advance(1);
      expect(isStale(getUser(s, u.userId)!, DEFAULT_POLICY, s.now())).toBe(true);
      expect(resolvePrincipal(s, "gmail-test", "g-1")!.stale).toBe(true);
      // the sign-in that ends staleness reports it was stale on arrival, then clears it
      expect(resolveIdentity(s, ISS, "sub-a")!.stale).toBe(true);
      expect(resolvePrincipal(s, "gmail-test", "g-1")!.stale).toBe(false);
      expect(resolveIdentity(s, ISS, "sub-a")!.stale).toBe(false);
      expect(isStale(getUser(s, u.userId)!, { ...DEFAULT_POLICY, staleAfterDays: 1 }, s.now() + DAY)).toBe(true);
    });
  });

  it("a second setPolicy is seen by the next resolvePrincipal's and resolveIdentity's stale (S4-d)", async () => {
    await inTenantDo((s, t) => {
      const u = createUser(s, { email: ID_A.email, role: "user" });
      addIdentityLink(s, u.userId, ID_A, "admin");
      linkPrincipal(s, { deployment: "gmail-test", principal: "g-1", userId: u.userId, via: "admin" });
      setPolicy(s, { ...structuredClone(DEFAULT_POLICY), staleAfterDays: 30 }, "admin-user-id", s.now());
      t.clock.advance(2 * DAY);
      expect(resolvePrincipal(s, "gmail-test", "g-1")!.stale).toBe(false);
      expect(resolvePrincipal(s, "gmail-test", "g-1")!.stale).toBe(false);
      setPolicy(s, { ...structuredClone(DEFAULT_POLICY), staleAfterDays: 1 }, "admin-user-id", s.now());
      expect(resolvePrincipal(s, "gmail-test", "g-1")!.stale).toBe(true);
      expect(resolveIdentity(s, ISS, "sub-a")!.stale).toBe(true);
      // back to 30: the next read uses the newest text, not the memo of an earlier one
      setPolicy(s, { ...structuredClone(DEFAULT_POLICY), staleAfterDays: 30 }, "admin-user-id", s.now());
      t.clock.advance(2 * DAY);
      expect(resolvePrincipal(s, "gmail-test", "g-1")!.stale).toBe(false);
    });
  });

  it("a stored policy that does not validate makes resolvePrincipal and resolveIdentity fail closed (S4-d, G2)", async () => {
    await inTenantDo((s) => {
      const u = createUser(s, { email: ID_A.email, role: "user" });
      addIdentityLink(s, u.userId, ID_A, "admin");
      linkPrincipal(s, { deployment: "gmail-test", principal: "g-1", userId: u.userId, via: "admin" });
      setPolicy(s, structuredClone(DEFAULT_POLICY), "admin-user-id", s.now());
      expect(resolvePrincipal(s, "gmail-test", "g-1")!.stale).toBe(false);
      s.storage.sql.exec("INSERT INTO policy (version, doc, author, createdAt) VALUES (?, ?, ?, ?)", 99, "{not json", "sql", s.now());
      for (let i = 0; i < 2; i++) {
        expect(() => resolvePrincipal(s, "gmail-test", "g-1")).toThrow("papers-please: unavailable");
        expect(() => resolveIdentity(s, ISS, "sub-a")).toThrow("papers-please: unavailable");
      }
    });
  });

  it("markEnrolled, setCredentialCount and listUsers", async () => {
    await inTenantDo((s) => {
      const a = createUser(s, { email: ID_A.email, role: "user" });
      const b = createUser(s, { email: ID_B.email, role: "tenant_admin" });
      expect(markEnrolled(s, a.userId)).toBe(true);
      expect(setCredentialCount(s, b.userId, 2)).toBe(true);
      expect(isRefusal(refusalOf(() => setCredentialCount(s, b.userId, -1)), "invalid_request")).toBe(true);
      expect(markEnrolled(s, "CCCCCCCCCCCCCCCCCCCCCC")).toBe(false);
      const users = listUsers(s);
      expect(users.map((u) => [u.email, u.enrolled, u.credentialCount]).sort()).toEqual([
        ["a@example.com", true, 0],
        ["b@example.com", false, 2],
      ]);
    });
  });

  it("bootstrapAdmin creates an admin with an identity link", async () => {
    await inTenantDo((s) => {
      const r = bootstrapAdmin(s, ID_A, s.now());
      expect(r).toMatchObject({ ok: true, created: true });
      if (!r.ok) throw new Error("unreachable");
      expect(getUser(s, r.userId)).toMatchObject({ email: ID_A.email, role: "tenant_admin", status: "active", enrolled: false });
      expect(resolveIdentity(s, ISS, "sub-a")!.userId).toBe(r.userId);
      // the same identity again reuses the unenrolled admin
      expect(bootstrapAdmin(s, ID_A, s.now())).toEqual({ ok: true, userId: r.userId, created: false });
      expect(listUsers(s)).toHaveLength(1);
    });
  });

  it("bootstrapAdmin is refused once any user is enrolled", async () => {
    await inTenantDo((s) => {
      const r = bootstrapAdmin(s, ID_A, s.now());
      if (!r.ok) throw new Error("unreachable");
      markEnrolled(s, r.userId);
      expect(bootstrapAdmin(s, ID_A, s.now())).toEqual({ ok: false, reason: "already_bootstrapped" });
    });
    await inTenantDo((s) => {
      const r = bootstrapAdmin(s, ID_A, s.now());
      if (!r.ok) throw new Error("unreachable");
      setCredentialCount(s, r.userId, 1);
      expect(bootstrapAdmin(s, ID_A, s.now())).toEqual({ ok: false, reason: "already_bootstrapped" });
    });
  });

  it("bootstrapAdmin by a second identity while the first is unenrolled is refused", async () => {
    await inTenantDo((s) => {
      const r = bootstrapAdmin(s, ID_A, s.now());
      expect(r.ok).toBe(true);
      expect(bootstrapAdmin(s, ID_B, s.now())).toEqual({ ok: false, reason: "already_bootstrapped" });
      // same subject at another issuer is another identity
      expect(bootstrapAdmin(s, { ...ID_A, issuer: "https://other.example" }, s.now())).toEqual({ ok: false, reason: "already_bootstrapped" });
      expect(listUsers(s)).toHaveLength(1);
    });
  });

  it("bootstrapAdmin needs an email and refuses an identity linked to a non-admin", async () => {
    await inTenantDo((s) => {
      expect(bootstrapAdmin(s, { issuer: ISS, subject: "sub-a" }, s.now())).toEqual({ ok: false, reason: "email_required" });
      const u = createUser(s, { email: ID_A.email, role: "user" });
      addIdentityLink(s, u.userId, ID_A, "admin");
      expect(bootstrapAdmin(s, ID_A, s.now())).toEqual({ ok: false, reason: "already_bootstrapped" });
    });
  });

  it("the Rpc factory delegates", async () => {
    await inTenantDo(async (s, t) => {
      const rpc = directoryRpc(s);
      const u = await rpc.createUser({ email: ID_A.email, role: "user" });
      expect(await rpc.addIdentityLink(u.userId, ID_A, "admin")).toEqual({ ok: true });
      expect((await rpc.resolveIdentity(ISS, "sub-a"))!.userId).toBe(u.userId);
      expect(await rpc.linkPrincipal({ deployment: "d", principal: "p", userId: u.userId, via: "admin" })).toEqual({ ok: true });
      expect((await rpc.resolvePrincipal("d", "p"))!.userId).toBe(u.userId);
      expect((await rpc.listUsers()).length).toBe(1);
      await t.settle();
    });
  });
});

describe("isActiveAdmin (S3-c reuse-11)", () => {
  it("is true only for an active tenant_admin", () => {
    expect(isActiveAdmin({ role: "tenant_admin", status: "active" })).toBe(true);
    expect(isActiveAdmin({ role: "tenant_admin", status: "removed" })).toBe(false);
    expect(isActiveAdmin({ role: "user", status: "active" })).toBe(false);
    expect(isActiveAdmin({ role: "user", status: "removed" })).toBe(false);
  });
});

const ACTIVE_USER: ResolvedUser = {
  userId: "AAAAAAAAAAAAAAAAAAAAAA",
  email: "a@example.com",
  role: "user",
  status: "active",
  createdAt: 1,
  lastSeenAt: null,
  identityLastSeen: null,
  enrolled: true,
  credentialCount: 1,
  stale: false,
};

// activeUser (S4-b, alt-5): the guard both RPC logic modules use on a resolved principal (G1)
describe("activeUser", () => {
  it("null and undefined give null", () => {
    expect(activeUser(null)).toBeNull();
    expect(activeUser(undefined as unknown as ResolvedUser | null)).toBeNull();
  });

  it("a removed user gives null", () => {
    expect(activeUser({ ...ACTIVE_USER, status: "removed" })).toBeNull();
  });

  it("a non-object gives null", () => {
    for (const x of ["active", 7, true]) expect(activeUser(x as unknown as ResolvedUser | null)).toBeNull();
  });

  it("an active user is returned as is", () => {
    expect(activeUser(ACTIVE_USER)).toBe(ACTIVE_USER);
  });

  it("an active user with a malformed userId is unavailable", () => {
    for (const userId of ["nope", "", "AAAAAAAAAAAAAAAAAAAAA!", 7, null]) {
      expect(() => activeUser({ ...ACTIVE_USER, userId: userId as string }), JSON.stringify(userId)).toThrow("papers-please: unavailable");
    }
  });
});
