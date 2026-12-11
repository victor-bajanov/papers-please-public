// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { LIMITS } from "@papers-please/contract";
import { createUser, markRemoved, resolvePrincipal } from "../../src/tenant/directory";
import {
  LINK_CODE_MAX_LOOKUPS,
  LINK_MISSES_PER_TENANT,
  LINK_MISSES_PER_USER,
  LINK_MISS_WINDOW_MS,
  LINK_CODES_PER_DEPLOYMENT,
  type LinkCodeRequest,
  LINK_CODE_TTL_MS,
  createLinkCode,
  linkCodesRpc,
  lookupLinkCode,
  nextLinkCodeDeadline,
  redeemLinkCode,
  tidyLinkCodes,
} from "../../src/tenant/link-codes";
import { readAudit } from "../../src/tenant/audit-chain";
import { sha256Hex } from "../../src/util/lp";
import { utf8 } from "../../src/util/bytes";
import type { TenantState } from "../../src/tenant/state";
import { inTenantDo, newHarnessStub, testEnv } from "./support";

const LOOKER = "LOOKERLOOKERLOOKERLOOK";

/** createLinkCode that must succeed. */
async function mint(s: TenantState, req: LinkCodeRequest): Promise<{ code: string; expiresAt: number }> {
  const r = await createLinkCode(s, req);
  if (!r.ok) throw new Error(`unexpected ${JSON.stringify(r)}`);
  return { code: r.code, expiresAt: r.expiresAt };
}
const P = { deployment: "gmail-test", principal: "google-sub-1", sessionRef: "0123456789abcdef" };

describe("link codes", () => {
  it("a code is an 8-character user code stored only as its hash", async () => {
    await inTenantDo(async (s) => {
      const { code, expiresAt } = await mint(s, P);
      expect(code).toMatch(/^[ABCDEFGHJKMNPQRSTVWXYZ23456789]{8}$/);
      expect(expiresAt).toBe(s.now() + LINK_CODE_TTL_MS);
      const rows = s.storage.sql.exec<{ codeHash: string }>("SELECT * FROM link_code").toArray();
      expect(rows).toHaveLength(1);
      expect(rows[0]!.codeHash).toBe(await sha256Hex(utf8(code)));
      expect(JSON.stringify(rows)).not.toContain(code);
    });
  });

  it("a code expires after 10 minutes", async () => {
    await inTenantDo(async (s, t) => {
      expect(LINK_CODE_TTL_MS).toBe(600_000);
      const { code } = await mint(s, P);
      t.clock.advance(LINK_CODE_TTL_MS - 1);
      expect(await lookupLinkCode(s, code, LOOKER)).toEqual({ ...P, expiresAt: s.now() + 1 });
      t.clock.advance(1);
      expect(await lookupLinkCode(s, code, LOOKER)).toBeNull();
      const u = createUser(s, { email: "a@example.com", role: "user" });
      expect(await redeemLinkCode(s, code, u.userId)).toEqual({ ok: false, reason: "invalid_code" });
    });
  });

  it("the sixth lookup of a code is refused even with the right code", async () => {
    await inTenantDo(async (s) => {
      expect(LINK_CODE_MAX_LOOKUPS).toBe(5);
      const { code } = await mint(s, P);
      for (let i = 0; i < 5; i++) expect(await lookupLinkCode(s, code, LOOKER), `lookup ${i + 1}`).not.toBeNull();
      expect(await lookupLinkCode(s, code, LOOKER)).toBeNull();
      const u = createUser(s, { email: "a@example.com", role: "user" });
      expect(await redeemLinkCode(s, code, u.userId)).toEqual({ ok: false, reason: "invalid_code" });
    });
  });

  it("lowercase, malformed or unknown codes look up as null", async () => {
    await inTenantDo(async (s) => {
      const { code } = await mint(s, P);
      expect(await lookupLinkCode(s, code.toLowerCase(), LOOKER)).toBeNull();
      expect(await lookupLinkCode(s, "AAAAAAAA" === code ? "BBBBBBBB" : "AAAAAAAA", LOOKER)).toBeNull();
      expect(await lookupLinkCode(s, "x", LOOKER)).toBeNull();
      expect(await lookupLinkCode(s, 7 as unknown as string, LOOKER)).toBeNull();
    });
  });

  it("redeem links and deletes the code", async () => {
    await inTenantDo(async (s, t) => {
      const u = createUser(s, { email: "a@example.com", role: "user" });
      const { code } = await mint(s, P);
      expect(await redeemLinkCode(s, code, u.userId)).toEqual({ ok: true, deployment: P.deployment, principal: P.principal, sessionRef: P.sessionRef });
      expect(resolvePrincipal(s, P.deployment, P.principal)!.userId).toBe(u.userId);
      expect(await lookupLinkCode(s, code, LOOKER)).toBeNull();
      expect(await redeemLinkCode(s, code, u.userId)).toEqual({ ok: false, reason: "invalid_code" });
      const rows = readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows;
      expect(rows.map((r) => [r.event, r.userId, r.deployment, r.sessionRef])).toEqual([["link.created", u.userId, P.deployment, P.sessionRef]]);
      await t.settle();
    });
  });

  it("a new code for the same principal from another session invalidates the old one", async () => {
    await inTenantDo(async (s) => {
      const a = await mint(s, P);
      const other = await mint(s, { ...P, principal: "google-sub-2" });
      const b = await mint(s, { ...P, sessionRef: "fedcba9876543210" });
      expect(await lookupLinkCode(s, a.code, LOOKER)).toBeNull();
      expect(await lookupLinkCode(s, b.code, LOOKER)).not.toBeNull();
      expect(await lookupLinkCode(s, other.code, LOOKER)).not.toBeNull();
    });
  });

  it("redeem refuses a principal linked to someone else", async () => {
    await inTenantDo(async (s, t) => {
      const a = createUser(s, { email: "a@example.com", role: "user" });
      const b = createUser(s, { email: "b@example.com", role: "user" });
      const first = await mint(s, P);
      expect((await redeemLinkCode(s, first.code, a.userId)).ok).toBe(true);
      const second = await mint(s, P);
      expect(await redeemLinkCode(s, second.code, b.userId)).toEqual({ ok: false, reason: "principal_taken" });
      expect(resolvePrincipal(s, P.deployment, P.principal)!.userId).toBe(a.userId);
      await t.settle();
    });
  });

  it("redeem by a removed or unknown user is refused and links nothing", async () => {
    await inTenantDo(async (s, t) => {
      const a = createUser(s, { email: "a@example.com", role: "user" });
      markRemoved(s, a.userId);
      const { code } = await mint(s, P);
      expect(await redeemLinkCode(s, code, a.userId)).toEqual({ ok: false, reason: "user_inactive" });
      expect(await redeemLinkCode(s, code, "ZZZZZZZZZZZZZZZZZZZZZZ")).toEqual({ ok: false, reason: "user_inactive" });
      expect(resolvePrincipal(s, P.deployment, P.principal)).toBeNull();
      await t.settle();
    });
  });

  it("two concurrent redeems of one code for different users link exactly one", async () => {
    await inTenantDo(async (s, t) => {
      const a = createUser(s, { email: "a@example.com", role: "user" });
      const b = createUser(s, { email: "b@example.com", role: "user" });
      const { code } = await mint(s, P);
      const results = await Promise.all([redeemLinkCode(s, code, a.userId), redeemLinkCode(s, code, b.userId)]);
      expect(results.filter((r) => r.ok)).toHaveLength(1);
      expect(results.find((r) => !r.ok)).toEqual({ ok: false, reason: "invalid_code" });
      await t.settle();
    });
  });

  it("wrong guesses beyond N are refused even with the right code", async () => {
    expect([LINK_MISSES_PER_USER, LINK_MISSES_PER_TENANT, LINK_MISS_WINDOW_MS]).toEqual([10, 100, 600_000]);
    await inTenantDo(async (s, t) => {
      const a = createUser(s, { email: "a@example.com", role: "user" });
      const b = createUser(s, { email: "b@example.com", role: "user" });
      const { code } = await mint(s, P);
      const wrong = code === "AAAAAAAA" ? "BBBBBBBB" : "AAAAAAAA";
      for (let i = 0; i < 5; i++) expect(await lookupLinkCode(s, wrong, a.userId)).toBeNull();
      for (let i = 0; i < 4; i++) expect(await redeemLinkCode(s, wrong, a.userId)).toEqual({ ok: false, reason: "invalid_code" });
      expect(await lookupLinkCode(s, "nonsense", a.userId)).toBeNull(); // malformed counts too: 10 misses
      expect(await lookupLinkCode(s, code, a.userId)).toBeNull();
      expect(await redeemLinkCode(s, code, a.userId)).toEqual({ ok: false, reason: "too_many_attempts" });
      expect(resolvePrincipal(s, P.deployment, P.principal)).toBeNull();
      // the refused attempts did not burn the code; another user is not blocked
      expect(await lookupLinkCode(s, code, b.userId)).not.toBeNull();
      // the window passes
      t.clock.advance(LINK_MISS_WINDOW_MS);
      const fresh = await mint(s, P);
      expect((await redeemLinkCode(s, fresh.code, a.userId)).ok).toBe(true);
      await t.settle();
    });
  });

  it("tenant-wide wrong guesses beyond N refuse every user", async () => {
    await inTenantDo(async (s, t) => {
      const users = Array.from({ length: 11 }, (_, i) => createUser(s, { email: `u${i}@example.com`, role: "user" }).userId);
      const { code } = await mint(s, P);
      const wrong = code === "AAAAAAAA" ? "BBBBBBBB" : "AAAAAAAA";
      for (const u of users.slice(0, 10)) for (let i = 0; i < 10; i++) await lookupLinkCode(s, wrong, u);
      expect(await lookupLinkCode(s, code, users[10]!)).toBeNull();
      expect(await redeemLinkCode(s, code, users[10]!)).toEqual({ ok: false, reason: "too_many_attempts" });
      await t.settle();
    });
  });

  it("lookup and redeem need a well-formed userId", async () => {
    await inTenantDo(async (s) => {
      const { code } = await mint(s, P);
      await expect(lookupLinkCode(s, code, "nope")).rejects.toThrow("papers-please: invalid_request");
      await expect(redeemLinkCode(s, code, "nope")).rejects.toThrow("papers-please: invalid_request");
    });
  });

  it("an optional clientLabel is stored and returned by lookup; absent stays absent", async () => {
    await inTenantDo(async (s) => {
      const labelled = await mint(s, { ...P, clientLabel: "Claude Desktop" });
      expect(await lookupLinkCode(s, labelled.code, LOOKER)).toEqual({ ...P, clientLabel: "Claude Desktop", expiresAt: labelled.expiresAt });
      const plain = await mint(s, { ...P, principal: "p2" });
      const info = await lookupLinkCode(s, plain.code, LOOKER);
      expect(info).toEqual({ ...P, principal: "p2", expiresAt: plain.expiresAt });
      expect(info).not.toHaveProperty("clientLabel");
      expect((await createLinkCode(s, { ...P, principal: "p3", clientLabel: "x".repeat(64) })).ok).toBe(true);
    });
  });

  it("a deployment that is empty, over 64, unclean, has whitespace or a lone surrogate is invalid_request", async () => {
    await inTenantDo(async (s) => {
      for (const deployment of ["", "d".repeat(65), "gmail test", "gmail\ttest", " gmail", "gmail x", "a\ud800b", "a‮b", 7, null]) {
        await expect(createLinkCode(s, { ...P, deployment: deployment as string }), JSON.stringify(deployment)).rejects.toThrow("papers-please: invalid_request");
      }
      expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM link_code").one().n).toBe(0);
      expect((await createLinkCode(s, { ...P, deployment: "d".repeat(64) })).ok).toBe(true);
    });
  });

  it("a principal that is empty, over the limit, unclean or has a lone surrogate is invalid_request; a space is allowed", async () => {
    await inTenantDo(async (s) => {
      for (const principal of ["", "p".repeat(LIMITS.principal + 1), "a\ud800b", "a\udc00", "a‮b", "a\u0007b", 7, null]) {
        await expect(createLinkCode(s, { ...P, principal: principal as string }), JSON.stringify(principal)).rejects.toThrow("papers-please: invalid_request");
      }
      expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM link_code").one().n).toBe(0);
      expect((await createLinkCode(s, { ...P, principal: "with space" })).ok).toBe(true);
      expect((await createLinkCode(s, { ...P, principal: "p".repeat(LIMITS.principal) })).ok).toBe(true);
    });
  });

  it("a clientLabel that is unclean, over 64, empty or not a string is invalid_request", async () => {
    await inTenantDo(async (s) => {
      for (const clientLabel of ["x".repeat(65), "", "a\u202eb", "a\u2066b", "a\u0007b", "a\u200bb", "a\ud800b", "line\nbreak", 7, null]) {
        await expect(createLinkCode(s, { ...P, clientLabel: clientLabel as string }), JSON.stringify(clientLabel)).rejects.toThrow("papers-please: invalid_request");
      }
      expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM link_code").one().n).toBe(0);
    });
  });

  it("a repeated request for the same deployment, principal and session returns the live code", async () => {
    await inTenantDo(async (s, t) => {
      const first = await createLinkCode(s, P);
      t.clock.advance(60_000);
      const again = await createLinkCode(s, P);
      expect(again).toEqual(first);
      expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM link_code").one().n).toBe(1);
      if (!first.ok) throw new Error("unreachable");
      // a lookup in between keeps its count; the code still redeems
      expect(await lookupLinkCode(s, first.code, LOOKER)).not.toBeNull();
      expect(await createLinkCode(s, P)).toEqual(first);
      expect(s.storage.sql.exec<{ attempts: number }>("SELECT attempts FROM link_code").one().attempts).toBe(1);
      const u = createUser(s, { email: "a@example.com", role: "user" });
      expect((await redeemLinkCode(s, first.code, u.userId)).ok).toBe(true);
      // once redeemed (or expired) a new code is minted
      const after = await createLinkCode(s, P);
      expect(after.ok && after.code !== first.code).toBe(true);
      await t.settle();
    });
  });

  it("an expired code for the same session is replaced, not returned", async () => {
    await inTenantDo(async (s, t) => {
      const first = await mint(s, P);
      t.clock.advance(LINK_CODE_TTL_MS);
      const next = await mint(s, P);
      expect(next.code).not.toBe(first.code);
      expect(next.expiresAt).toBe(s.now() + LINK_CODE_TTL_MS);
      expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM link_code").one().n).toBe(1);
    });
  });

  it("the stored row holds only the code's hash and a salt; the code is rederived with the state key", async () => {
    const stub = newHarnessStub();
    let code = "";
    await inTenantDo(
      async (s) => {
        code = (await mint(s, P)).code;
        const row = s.storage.sql.exec("SELECT * FROM link_code").one();
        expect(JSON.stringify(row)).not.toContain(code);
        expect(Object.keys(row).sort()).toEqual(["attempts", "clientLabel", "codeHash", "createdAt", "deployment", "expiresAt", "principal", "salt", "sessionRef"]);
      },
      { stub },
    );
    // a different state key cannot rederive it: the stale row is replaced by a fresh code
    const other = testEnv({ APPROVAL_STATE_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(7))) });
    await inTenantDo(
      async (s) => {
        const r = await mint(s, P);
        expect(r.code).not.toBe(code);
        expect(await lookupLinkCode(s, code, LOOKER)).toBeNull();
        expect(await lookupLinkCode(s, r.code, LOOKER)).not.toBeNull();
      },
      { stub, env: other },
    );
  });

  it("a missing or malformed state key is unavailable", async () => {
    for (const key of ["", "not base64!", btoa("short")]) {
      await inTenantDo(
        async (s) => {
          await expect(createLinkCode(s, P)).rejects.toThrow("papers-please: unavailable");
        },
        { env: testEnv({ APPROVAL_STATE_KEY: key }) },
      );
    }
  });

  it("a deployment holds at most 50 live codes; beyond that rate_limited until the oldest expires", async () => {
    expect(LINK_CODES_PER_DEPLOYMENT).toBe(50);
    await inTenantDo(async (s, t) => {
      const firstExpiry = (await mint(s, { ...P, principal: "p-0" })).expiresAt;
      t.clock.advance(1000);
      for (let i = 1; i < 50; i++) await mint(s, { ...P, principal: `p-${i}` });
      t.clock.advance(1500);
      const refused = await createLinkCode(s, { ...P, principal: "p-new" });
      expect(refused).toEqual({ ok: false, reason: "rate_limited", retryAfterSeconds: Math.ceil((firstExpiry - s.now()) / 1000) });
      expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM link_code").one().n).toBe(50);
      // the same session's live code is still returned at the cap
      expect((await createLinkCode(s, { ...P, principal: "p-7" })).ok).toBe(true);
      // a principal replacing its own code from another session does not count against itself
      expect((await createLinkCode(s, { ...P, principal: "p-8", sessionRef: "fedcba9876543210" })).ok).toBe(true);
      // another deployment is not affected
      expect((await createLinkCode(s, { ...P, deployment: "xero-test", principal: "p-new" })).ok).toBe(true);
      // once the oldest expires there is room again
      t.clock.set(firstExpiry);
      expect((await createLinkCode(s, { ...P, principal: "p-new" })).ok).toBe(true);
      await t.settle();
    });
  });

  it("retryAfterSeconds is at least 1", async () => {
    await inTenantDo(async (s, t) => {
      const first = await mint(s, { ...P, principal: "p-0" });
      for (let i = 1; i < 50; i++) await mint(s, { ...P, principal: `p-${i}` });
      t.clock.set(first.expiresAt - 1);
      expect(await createLinkCode(s, { ...P, principal: "p-new" })).toEqual({ ok: false, reason: "rate_limited", retryAfterSeconds: 1 });
    });
  });

  it("createLinkCode refuses malformed input", async () => {
    await inTenantDo(async (s) => {
      for (const bad of [
        { ...P, principal: "" },
        { ...P, principal: "x".repeat(257) },
        { ...P, sessionRef: "nothex" },
        { ...P, deployment: "a\u0000b" },
        { ...P, principal: "a\ud800b" },
        { ...P, deployment: "d\udc00" },
      ]) {
        await expect(createLinkCode(s, bad)).rejects.toThrow("papers-please: invalid_request");
      }
    });
  });

  it("tidy deletes expired codes and nextDeadline names the earliest expiry", async () => {
    await inTenantDo(async (s, t) => {
      expect(nextLinkCodeDeadline(s)).toBeNull();
      const a = await mint(s, P);
      t.clock.advance(1000);
      await mint(s, { ...P, principal: "p2" });
      expect(nextLinkCodeDeadline(s)).toBe(a.expiresAt);
      t.clock.advance(LINK_CODE_TTL_MS - 1000);
      expect(tidyLinkCodes(s)).toBe(1);
      expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM link_code").one().n).toBe(1);
    });
  });

  it("the Rpc factory delegates", async () => {
    await inTenantDo(async (s, t) => {
      const rpc = linkCodesRpc(s);
      const u = createUser(s, { email: "a@example.com", role: "user" });
      const made = await rpc.createLinkCode(P);
      if (!made.ok) throw new Error("unreachable");
      const { code } = made;
      expect(await rpc.lookupLinkCode(code, u.userId)).not.toBeNull();
      expect((await rpc.redeemLinkCode(code, u.userId)).ok).toBe(true);
      await t.settle();
    });
  });
});
