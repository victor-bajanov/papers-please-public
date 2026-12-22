// SPDX-License-Identifier: BUSL-1.1
import { b64urlEncode, deviceIdOf } from "@papers-please/contract";
import { describe, expect, it, vi } from "vitest";
import type { DeviceTenantPort } from "../../src/user/device-service";
import { getDevice, insertDevice } from "../../src/user/devices";
import { listHistory } from "../../src/user/history";
import type { UserState } from "../../src/user/state";
import { clock, recordingPort } from "./approval-fixtures";
import { inUserDo } from "./support";
import { getForOwner } from "../../src/user/approvals";
import { count as countCredentials } from "../../src/user/credentials";
import { deprovision, deprovisionUser } from "../../src/user/deprovision-service";
import { redeem, writeGrant } from "../../src/user/grants";
import { listSubscriptions } from "../../src/user/subscriptions";
import { ADMIN_ID, ALICE, AdminWorld } from "../site/routes/admin-support";
import { APPROVER, enrolled, makeInput, newPending } from "./approval-fixtures";
import { createApproval } from "../../src/user/create-service";
import { entryLabelsOf, signKeyLabelOf, storeEntryLabels, storeSignKeyLabel } from "../../src/user/entry-labels";
import { ensureUserSchema } from "../../src/storage/migrate";
import { standingRpc } from "../../src/user/standing";
import { CEIL, configuredRaw, deviceMatcher, makeRow, providerMatcher, timedRaw } from "./standing-fixtures";
import { liveRowsInTx } from "../../src/user/standing";

const ACTOR = { issuer: ADMIN_ID.issuer, subject: ADMIN_ID.subject };

const GRANT = {
  deployment: "gmail-test",
  principal: "gmail:alice@example.com",
  sessionRef: "0123456789abcdef",
  capability: "gmail.messages.delete",
  targetKey: "a".repeat(64),
  requestDigest: "1".repeat(64),
  displayDigest: "2".repeat(64),
};

/** Alice with a credential, two subscriptions, one pending approval and two live grants. */
async function seedAlice(w: AdminWorld) {
  const userId = (await w.tenantDo.createUser({ email: ALICE.email!, role: "user" })).userId;
  await w.tenantDo.addIdentityLink(userId, { issuer: ALICE.issuer, subject: ALICE.subject, email: ALICE.email! }, "admin");
  await w.tenantDo.linkPrincipal({ deployment: "gmail-test", principal: GRANT.principal, userId, via: "admin" });
  const approver = { ...APPROVER, userId };
  const approvalId = await w.inUser(userId, async (s) => {
    await enrolled(s, 2);
    return newPending(s, { approver }, w.deps);
  });
  await w.inUser(userId, (s) => {
    writeGrant(s.storage, { ...GRANT, approvalId: "BBBBBBBBBBBBBBBBBBBBBB", grant: "once", approvedAt: w.clock.now() });
    writeGrant(s.storage, { ...GRANT, approvalId: "CCCCCCCCCCCCCCCCCCCCCC", grant: { reuseSeconds: 3600 }, approvedAt: w.clock.now() });
  });
  return { userId, approvalId };
}

function run(w: AdminWorld, userId: string) {
  return deprovisionUser({ tenantDo: w.tenantDo, user: w.user(userId), userId, actor: ACTOR, env: w.env, tenant: w.config.tenant, now: w.clock.now() });
}

describe("deprovision service (O1, §3.6)", () => {
  it("after deprovision every pending approval is failed, every grant refuses, no credential or subscription remains (O1)", async () => {
    const w = new AdminWorld();
    await w.enrol(ADMIN_ID, "tenant_admin");
    const { userId, approvalId } = await seedAlice(w);

    const r = await run(w, userId);
    expect(r).toMatchObject({ ok: true, changed: true, failed: 1, revoked: 2, credentials: 1, subscriptions: 2 });

    await w.inUser(userId, (s) => {
      expect(getForOwner(s, approvalId)?.state).toBe("failed");
      expect(redeem(s.storage, GRANT, w.clock.now())).toEqual({ ok: false });
      expect(countCredentials(s)).toBe(0);
      expect(listSubscriptions(s)).toHaveLength(0);
    });
    expect((await w.tenantDo.getUser(userId))?.credentialCount).toBe(0);
  });

  it("resolution of the user's principal and identity stops", async () => {
    const w = new AdminWorld();
    await w.enrol(ADMIN_ID, "tenant_admin");
    const { userId } = await seedAlice(w);
    expect(await w.tenantDo.resolveIdentity(ALICE.issuer, ALICE.subject)).not.toBeNull();
    expect(await w.tenantDo.resolvePrincipal("gmail-test", GRANT.principal)).not.toBeNull();

    await run(w, userId);

    expect(await w.tenantDo.resolveIdentity(ALICE.issuer, ALICE.subject)).toBeNull();
    expect(await w.tenantDo.resolvePrincipal("gmail-test", GRANT.principal)).toBeNull();
    expect((await w.tenantDo.getUser(userId))?.status).toBe("removed");
  });

  it("running twice is harmless", async () => {
    const w = new AdminWorld();
    await w.enrol(ADMIN_ID, "tenant_admin");
    const { userId } = await seedAlice(w);
    await run(w, userId);
    const again = await run(w, userId);
    expect(again).toMatchObject({ ok: true, changed: false, failed: 0, revoked: 0, credentials: 0, subscriptions: 0 });
    const events = (await w.tenantDo.readAudit({ after: 0, limit: 500, redactForAdmin: true })).rows.filter((x) => x.event === "user.deprovisioned");
    expect(events).toHaveLength(1);
  });

  it("refuses the last active tenant admin and leaves their object untouched (decision 33)", async () => {
    const w = new AdminWorld();
    const { userId } = await w.enrol(ADMIN_ID, "tenant_admin");
    const r = await run(w, userId);
    expect(r).toEqual({ ok: false, reason: "last_admin" });
    expect(await w.user(userId).countCredentials()).toBe(1);
    expect((await w.tenantDo.getUser(userId))?.status).toBe("active");
  });

  it("completes the user object's half when an earlier run stopped after the directory half", async () => {
    const w = new AdminWorld();
    await w.enrol(ADMIN_ID, "tenant_admin");
    const { userId } = await seedAlice(w);
    await w.tenantDo.markRemoved(userId, ACTOR);
    const r = await run(w, userId);
    expect(r).toMatchObject({ ok: true, changed: false, failed: 1, revoked: 2, credentials: 1, subscriptions: 2 });
  });

  it("the user object's half refuses new approvals' grants afterwards and audits each failed approval through the outbox", async () => {
    const w = new AdminWorld();
    const userId = (await w.tenantDo.createUser({ email: ALICE.email!, role: "user" })).userId;
    const approver = { ...APPROVER, userId };
    await w.inUser(userId, async (s) => {
      await enrolled(s, 1);
      await createApproval(s, await makeInput({ approver }), w.deps);
    });
    w.outbox.splice(0);
    const counts = await w.inUser(userId, (s) => deprovision(s, w.deps));
    expect(counts).toEqual({ failed: 1, revoked: 0, credentials: 1, subscriptions: 1 });
    expect(w.outbox.map((r) => r.event)).toContain("approval.failed");
  });
});

// ---------------------------------------------------------------------------
// P4B-09 (D33): deprovision revokes every pp device before the grants

describe("deprovision: pp devices (P4B-09, D33)", () => {
  async function key(): Promise<{ deviceId: string; publicKey: string }> {
    const kp = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const point = new Uint8Array((await crypto.subtle.exportKey("raw", kp.publicKey)) as ArrayBuffer);
    return { deviceId: await deviceIdOf(point), publicKey: b64urlEncode(point) };
  }

  function seed(s: UserState, k: { deviceId: string; publicKey: string }): void {
    const r = insertDevice(s, { deviceId: k.deviceId, publicKey: k.publicKey, name: "laptop", assurance: "tpm", platform: "linux", assertionRef: "Y3JlZC0x", expiryDays: null, allowedRefs: [] });
    if (!r.ok) throw new Error(r.code);
  }

  const liveGrants = (s: UserState) => s.storage.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM "grant" WHERE revokedAt IS NULL').one().n;

  it("deprovision revokes devices before grants: every row, then the tenant index, then revokeAll", async () => {
    await inUserDo(async (s) => {
      const a = await key();
      const b = await key();
      seed(s, a);
      seed(s, b);
      writeGrant(s.storage, { ...GRANT, approvalId: "BBBBBBBBBBBBBBBBBBBBBB", grant: "once", approvedAt: s.now() });
      const seen: { userId: string; rowsRevoked: boolean; liveGrants: number }[] = [];
      const port = {
        revokeUserDevices: async (userId: string) => {
          seen.push({ userId, rowsRevoked: [a, b].every((k) => getDevice(s, k.deviceId)!.revokedAt !== null), liveGrants: liveGrants(s) });
          return { revoked: 2 };
        },
      } as unknown as DeviceTenantPort;
      await deprovision(s, { auditPort: recordingPort(), deviceTenant: port });
      expect(seen).toStrictEqual([{ userId: s.who.userId, rowsRevoked: true, liveGrants: 1 }]);
      expect(liveGrants(s)).toBe(0);
      expect(listHistory(s, 50).filter((h) => h.event === "device.revoked")).toHaveLength(2);
    });
  });

  it("a throw from a row's revokeDevice stops deprovision before the tenant or the grants are touched; a clean re-run completes (fix round 1, item 3)", async () => {
    await inUserDo(async (s) => {
      const a = await key();
      seed(s, a);
      writeGrant(s.storage, { ...GRANT, approvalId: "BBBBBBBBBBBBBBBBBBBBBB", grant: "once", approvedAt: s.now() });
      const calls: string[] = [];
      const port = { revokeUserDevices: async (u: string) => (calls.push(u), { revoked: 1 }) } as unknown as DeviceTenantPort;
      const broken: UserState = { ...s, now: () => Number.NaN };
      await expect(deprovision(broken, { auditPort: recordingPort(), deviceTenant: port })).rejects.toThrow();
      expect(calls).toStrictEqual([]);
      expect(getDevice(s, a.deviceId)!.revokedAt).toBeNull();
      expect(liveGrants(s)).toBe(1);
      await deprovision(s, { auditPort: recordingPort(), deviceTenant: port });
      expect(calls).toStrictEqual([s.who.userId]);
      expect(getDevice(s, a.deviceId)!.revokedAt).not.toBeNull();
      expect(liveGrants(s)).toBe(0);
    });
  });

  it("a row created mid-deprovision is not live afterwards: one standing.revoked line for it (finding 3)", async () => {
    await inUserDo(async (s) => {
      const port = recordingPort();
      let made: string | null = null;
      const tenant = {
        revokeUserDevices: async () => {
          // a creation ceremony that commits while deprovision awaits the tenant
          made = (await makeRow(s, configuredRaw(providerMatcher()))).standingId;
          return { revoked: 0 };
        },
      } as unknown as DeviceTenantPort;
      await deprovision(s, { auditPort: port, deviceTenant: tenant });
      expect(made).not.toBeNull();
      const live = s.storage.transactionSync(() => liveRowsInTx(s.storage.sql, "provider", s.now(), CEIL));
      expect(live).toStrictEqual([]);
      const lines = listHistory(s, 500).filter((h) => h.event === "standing.revoked" && h.entry.actor?.subject === made);
      expect(lines).toHaveLength(1);
      expect(lines[0]!.entry.state).toBe("deprovisioned");
    }, { clock: clock() });
  });

  it("a failing standing step still removes devices, approvals, grants and credentials; the call rejects and a re-run finishes (finding 4)", async () => {
    await inUserDo(async (s) => {
      const a = await key();
      seed(s, a);
      await enrolled(s, 1);
      const row = await makeRow(s, configuredRaw(providerMatcher()));
      writeGrant(s.storage, { ...GRANT, approvalId: "BBBBBBBBBBBBBBBBBBBBBB", grant: "once", approvedAt: s.now() });
      const tenant = { revokeUserDevices: async () => ({ revoked: 1 }) } as unknown as DeviceTenantPort;
      // the standing store is broken (its table is gone)
      s.storage.sql.exec("ALTER TABLE standing RENAME TO standing_broken");
      await expect(deprovision(s, { auditPort: recordingPort(), deviceTenant: tenant })).rejects.toThrow();
      expect(getDevice(s, a.deviceId)!.revokedAt).not.toBeNull();
      expect(countCredentials(s)).toBe(0);
      expect(s.storage.sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM "grant" WHERE revokedAt IS NULL').one().n).toBe(0);
      // the store comes back: a re-run converges
      s.storage.sql.exec("ALTER TABLE standing_broken RENAME TO standing");
      await deprovision(s, { auditPort: recordingPort(), deviceTenant: tenant });
      const r = s.storage.sql.exec<{ revokedBy: string | null }>("SELECT revokedBy FROM standing WHERE standingId = ?", row.standingId).one();
      expect(r.revokedBy).toBe("deprovisioned");
    }, { clock: clock() });
  });

  it("deprovision revokes every row with one line each", async () => {
    await inUserDo(async (s) => {
      const a = await key();
      seed(s, a);
      const port = recordingPort();
      const dev = await makeRow(s, configuredRaw(deviceMatcher(a.deviceId)));
      const timed = await makeRow(s, timedRaw({}, 60, a.deviceId));
      const prov = await makeRow(s, configuredRaw(providerMatcher()));
      const gone = await makeRow(s, configuredRaw(providerMatcher({ principal: "other" })));
      await standingRpc(s, { auditPort: port }).revokeStanding(gone.standingId);
      s.storage.sql.exec("INSERT INTO standing_begin (nonce, approvalId, spec, specDigest, expiresAt) VALUES ('n1', NULL, '{}', ?, ?)", "0".repeat(64), s.now() + 60_000);
      const tenant = { revokeUserDevices: async () => ({ revoked: 1 }) } as unknown as DeviceTenantPort;
      await deprovision(s, { auditPort: port, deviceTenant: tenant });
      const rows = s.storage.sql.exec<{ standingId: string; revokedBy: string | null }>("SELECT standingId, revokedBy FROM standing").toArray();
      const by = (id: string) => rows.find((r) => r.standingId === id)!.revokedBy;
      for (const r of [dev, timed, prov]) expect(by(r.standingId)).toBe("deprovisioned");
      expect(by(gone.standingId)).toBe("user");
      const lines = listHistory(s, 500).filter((h) => h.event === "standing.revoked");
      expect(lines.filter((h) => h.entry.state === "deprovisioned").map((h) => h.entry.actor?.subject).sort()).toStrictEqual([dev, timed, prov].map((r) => r.standingId).sort());
      expect(lines).toHaveLength(4);
      // no staged spec survives the user
      expect(s.storage.sql.exec("SELECT * FROM standing_begin").toArray()).toHaveLength(0);
      // re-running is harmless: no second line
      await deprovision(s, { auditPort: port, deviceTenant: tenant });
      expect(listHistory(s, 500).filter((h) => h.event === "standing.revoked")).toHaveLength(4);
    }, { clock: clock() });
  });

  it("deprovision leaves no entry label (approval redesign card C); re-running is harmless", async () => {
    await inUserDo(async (s) => {
      ensureUserSchema(s.storage.sql);
      storeEntryLabels(s.storage.sql, [{ ref: "cf-acct", label: "Account" }, { ref: "cf-prod", label: "Prod token" }], s.now());
      const port = { revokeUserDevices: async () => ({ revoked: 0 }) } as unknown as DeviceTenantPort;
      await deprovision(s, { auditPort: recordingPort(), deviceTenant: port });
      expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM entry_label").one().n).toBe(0);
      expect(entryLabelsOf(s.storage.sql, ["cf-acct", "cf-prod"])).toStrictEqual(new Map());
      await deprovision(s, { auditPort: recordingPort(), deviceTenant: port });
      expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM entry_label").one().n).toBe(0);
    });
  });

  it("deprovision deletes sign_key_label rows", async () => {
    await inUserDo(async (s) => {
      const fp = "SHA256:3Vc8aF0pQm1nZ2r9xYkLw7uT5sE4dC6bA0hJ8gN2vMo";
      ensureUserSchema(s.storage.sql);
      storeSignKeyLabel(s.storage.sql, "ssh-root", fp, "SSH root key", s.now(), s.now());
      storeSignKeyLabel(s.storage.sql, "ssh-work", fp, "Work key", s.now(), s.now());
      const port = { revokeUserDevices: async () => ({ revoked: 0 }) } as unknown as DeviceTenantPort;
      await deprovision(s, { auditPort: recordingPort(), deviceTenant: port });
      expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM sign_key_label").one().n).toBe(0);
      expect(signKeyLabelOf(s.storage.sql, "ssh-root", fp)).toBeNull();
      await deprovision(s, { auditPort: recordingPort(), deviceTenant: port });
      expect(s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM sign_key_label").one().n).toBe(0);
    });
  });

  it("asks the tenant even when the user holds no device (it also drops claimed enrolments)", async () => {
    await inUserDo(async (s) => {
      const calls: string[] = [];
      const port = { revokeUserDevices: async (u: string) => (calls.push(u), { revoked: 0 }) } as unknown as DeviceTenantPort;
      await deprovision(s, { auditPort: recordingPort(), deviceTenant: port });
      expect(calls).toStrictEqual([s.who.userId]);
    });
  });

  it("a tenant failure still revokes every row and grant here and writes one fixed rpc.refused line", async () => {
    await inUserDo(async (s, t) => {
      const a = await key();
      seed(s, a);
      writeGrant(s.storage, { ...GRANT, approvalId: "BBBBBBBBBBBBBBBBBBBBBB", grant: "once", approvedAt: s.now() });
      const lines: string[] = [];
      vi.spyOn(console, "log").mockImplementation((...x: unknown[]) => void lines.push(x.map(String).join(" ")));
      const port = { revokeUserDevices: async () => Promise.reject(new Error("tenant down")) } as unknown as DeviceTenantPort;
      const counts = await deprovision(s, { auditPort: recordingPort(), deviceTenant: port });
      await t.settle();
      vi.restoreAllMocks();
      expect(counts.revoked).toBe(1);
      expect(getDevice(s, a.deviceId)!.revokedAt).not.toBeNull();
      expect(liveGrants(s)).toBe(0);
      const refused = lines.filter((l) => l.includes('"event":"rpc.refused"'));
      expect(refused).toHaveLength(1);
      expect(refused[0]).toContain('"route":"revokeUserDevices"');
      expect(refused[0]).not.toContain(a.deviceId);
    });
  });
});
