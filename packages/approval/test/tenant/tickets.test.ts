// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { addIdentityLink, createUser, getUser, markEnrolled, markRemoved, resolveIdentity } from "../../src/tenant/directory";
import {
  ENROL_TICKET_TTL_MS,
  RECOVER_NOT_BEFORE_MS,
  RECOVER_EXPIRES_MS,
  consumeTicket,
  issueTicket,
  lookupTicket,
  nextTicketDeadline,
  ticketsRpc,
  tidyTickets,
} from "../../src/tenant/tickets";
import { readAudit } from "../../src/tenant/audit-chain";
import { sha256Hex } from "../../src/util/lp";
import { utf8 } from "../../src/util/bytes";
import type { TenantState } from "../../src/tenant/state";
import { inTenantDo } from "./support";

const ISS = "https://team.example";
const MIN = 60_000;
const HOUR = 60 * MIN;
const ADMIN = "ADMINADMINADMINADMINAA";

function newUser(s: TenantState, email = "alice@example.com") {
  return createUser(s, { email, role: "user" }).userId;
}

const alice = { issuer: ISS, subject: "sub-alice", email: "alice@example.com" };
const mallory = { issuer: ISS, subject: "sub-mallory", email: "mallory@example.com" };

describe("tickets", () => {
  it("a ticket is 32 random bytes stored only as its hash", async () => {
    await inTenantDo(async (s) => {
      const userId = newUser(s);
      const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
      const rows = s.storage.sql.exec<{ ticketHash: string }>("SELECT * FROM ticket").toArray();
      expect(rows[0]!.ticketHash).toBe(await sha256Hex(utf8(secret)));
      expect(JSON.stringify(rows)).not.toContain(secret);
    });
  });

  it("enrol ticket valid for 15 minutes, single use", async () => {
    expect(ENROL_TICKET_TTL_MS).toBe(15 * MIN);
    await inTenantDo(async (s, t) => {
      const userId = newUser(s);
      addIdentityLink(s, userId, alice, "admin");
      const { secret, notBefore, expiresAt } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      expect([notBefore, expiresAt]).toEqual([s.now(), s.now() + 15 * MIN]);
      t.clock.advance(15 * MIN - 1);
      expect(await consumeTicket(s, secret, alice)).toEqual({ ok: true, userId, kind: "enrol", linked: false });
      expect(await consumeTicket(s, secret, alice)).toEqual({ ok: false, reason: "used" });
      await t.settle();
    });
    await inTenantDo(async (s, t) => {
      const userId = newUser(s);
      addIdentityLink(s, userId, alice, "admin");
      const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      t.clock.advance(15 * MIN);
      expect(await consumeTicket(s, secret, alice)).toEqual({ ok: false, reason: "expired" });
      await t.settle();
    });
  });

  it("recover ticket refused before +1 h and after +25 h", async () => {
    expect([RECOVER_NOT_BEFORE_MS, RECOVER_EXPIRES_MS]).toEqual([HOUR, 25 * HOUR]);
    await inTenantDo(async (s, t) => {
      const userId = newUser(s);
      addIdentityLink(s, userId, alice, "admin");
      markEnrolled(s, userId);
      const a = await issueTicket(s, { userId, kind: "recover", issuedBy: ADMIN });
      expect([a.notBefore, a.expiresAt]).toEqual([s.now() + HOUR, s.now() + 25 * HOUR]);
      t.clock.advance(HOUR - 1);
      expect(await consumeTicket(s, a.secret, alice)).toEqual({ ok: false, reason: "not_yet_valid" });
      t.clock.advance(1);
      expect(await consumeTicket(s, a.secret, alice)).toEqual({ ok: true, userId, kind: "recover", linked: false });
      const b = await issueTicket(s, { userId, kind: "recover", issuedBy: ADMIN });
      t.clock.advance(25 * HOUR);
      expect(await consumeTicket(s, b.secret, alice)).toEqual({ ok: false, reason: "expired" });
      await t.settle();
    });
  });

  it("consume by an identity linked to another user is refused", async () => {
    await inTenantDo(async (s, t) => {
      const a = newUser(s);
      const m = newUser(s, mallory.email);
      addIdentityLink(s, m, mallory, "admin");
      const { secret } = await issueTicket(s, { userId: a, kind: "enrol", issuedBy: ADMIN });
      expect(await consumeTicket(s, secret, mallory)).toEqual({ ok: false, reason: "identity_mismatch" });
      // even with Alice's email on Mallory's linked identity
      expect(await consumeTicket(s, secret, { ...mallory, email: alice.email })).toEqual({ ok: false, reason: "identity_mismatch" });
      // the refusal does not use the ticket up
      expect((await consumeTicket(s, secret, alice)).ok).toBe(true);
      await t.settle();
    });
  });

  it("first enrol for an unlinked user links when email matches (case-insensitive) and refuses when it does not", async () => {
    await inTenantDo(async (s, t) => {
      const userId = newUser(s, "Alice@Example.com");
      const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      expect(await consumeTicket(s, secret, { ...alice, email: "bob@example.com" })).toEqual({ ok: false, reason: "identity_mismatch" });
      expect(await consumeTicket(s, secret, { issuer: ISS, subject: "sub-alice" })).toEqual({ ok: false, reason: "identity_mismatch" });
      expect(await consumeTicket(s, secret, { ...alice, email: "alice@example.com " })).toEqual({ ok: false, reason: "identity_mismatch" });
      expect(resolveIdentity(s, ISS, "sub-alice")).toBeNull();
      expect(await consumeTicket(s, secret, { ...alice, email: "ALICE@example.COM" })).toEqual({ ok: true, userId, kind: "enrol", linked: true });
      expect(resolveIdentity(s, ISS, "sub-alice")!.userId).toBe(userId);
      const link = s.storage.sql.exec<{ linkedVia: string }>("SELECT linkedVia FROM identity_link").one();
      expect(link.linkedVia).toBe("enrol_ticket");
      expect(readAudit(s, { after: 0, limit: 10, redactForAdmin: false }).rows.map((r) => r.event)).toEqual(["ticket.issued", "link.created", "ticket.redeemed"]);
      await t.settle();
    });
  });

  it("the first-link email match refuses anything NFC would change, and compatibility forms", async () => {
    await inTenantDo(async (s, t) => {
      const userId = newUser(s, "jos\u00e9@example.com");
      const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      expect(await consumeTicket(s, secret, { ...alice, email: "\uff4aos\u00e9@example.com" })).toEqual({ ok: false, reason: "identity_mismatch" });
      expect(await consumeTicket(s, secret, { ...alice, email: "JOSE\u0301@example.com" })).toEqual({ ok: false, reason: "identity_mismatch" });
      expect((await consumeTicket(s, secret, { ...alice, email: "JOS\u00c9@example.com" })).ok).toBe(true);
      await t.settle();
    });
  });

  it("a KELVIN SIGN email does not take the first link of a user whose email has a K", async () => {
    await inTenantDo(async (s, t) => {
      const userId = newUser(s, "kate@example.com");
      const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      expect(await consumeTicket(s, secret, { ...alice, email: "\u212Aate@example.com" })).toEqual({ ok: false, reason: "identity_mismatch" });
      expect(resolveIdentity(s, ISS, alice.subject)).toBeNull();
      await t.settle();
    });
  });

  it("the first-link email match refuses control and bidi characters in the identity's email", async () => {
    await inTenantDo(async (s, t) => {
      const userId = newUser(s, "alice@example.com");
      const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      for (const c of ["\u202e", "\u2066", "\u2069", "\u200b", "\u0000", "\u0007", "\u0085"]) {
        expect(await consumeTicket(s, secret, { ...alice, email: `alice${c}@example.com` }), JSON.stringify(c)).toEqual({ ok: false, reason: "identity_mismatch" });
        expect(await consumeTicket(s, secret, { ...alice, email: `${c}alice@example.com` }), JSON.stringify(c)).toEqual({ ok: false, reason: "identity_mismatch" });
      }
      expect(resolveIdentity(s, ISS, alice.subject)).toBeNull();
      expect((await consumeTicket(s, secret, alice)).ok).toBe(true);
      await t.settle();
    });
  });

  it("a user already linked at the issuer must be resolved through that link; email is not consulted", async () => {
    await inTenantDo(async (s, t) => {
      const userId = newUser(s);
      addIdentityLink(s, userId, alice, "admin");
      const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      // a fresh identity at the same issuer carrying the right email does not get a second link
      expect(await consumeTicket(s, secret, { ...alice, subject: "sub-new" })).toEqual({ ok: false, reason: "identity_mismatch" });
      expect(resolveIdentity(s, ISS, "sub-new")).toBeNull();
      // the linked identity succeeds even with a different email claim
      expect(await consumeTicket(s, secret, { ...alice, email: "changed@example.com" })).toEqual({ ok: true, userId, kind: "enrol", linked: false });
      await t.settle();
    });
  });

  it("an unlinked user's first link may come from a new issuer while a link at another issuer exists", async () => {
    await inTenantDo(async (s, t) => {
      const userId = newUser(s);
      addIdentityLink(s, userId, { ...alice, issuer: "https://old.example" }, "admin");
      const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      expect(await consumeTicket(s, secret, alice)).toEqual({ ok: true, userId, kind: "enrol", linked: true });
      await t.settle();
    });
  });

  it("recover ticket never creates a link", async () => {
    await inTenantDo(async (s, t) => {
      const userId = newUser(s);
      markEnrolled(s, userId);
      const { secret } = await issueTicket(s, { userId, kind: "recover", issuedBy: ADMIN });
      t.clock.advance(HOUR);
      expect(await consumeTicket(s, secret, alice)).toEqual({ ok: false, reason: "identity_mismatch" });
      expect(resolveIdentity(s, ISS, "sub-alice")).toBeNull();
      await t.settle();
    });
  });

  it("consume sets enrolled", async () => {
    await inTenantDo(async (s, t) => {
      const userId = newUser(s);
      const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      expect(getUser(s, userId)!.enrolled).toBe(false);
      expect((await consumeTicket(s, secret, alice)).ok).toBe(true);
      expect(getUser(s, userId)!.enrolled).toBe(true);
      await t.settle();
    });
  });

  it("an enrol ticket cannot be issued or redeemed for an enrolled user (recovery has the delay)", async () => {
    await inTenantDo(async (s, t) => {
      const userId = newUser(s);
      addIdentityLink(s, userId, alice, "admin");
      const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      markEnrolled(s, userId);
      expect(await consumeTicket(s, secret, alice)).toEqual({ ok: false, reason: "already_enrolled" });
      await expect(issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN })).rejects.toThrow("papers-please: invalid_request");
      await t.settle();
    });
  });

  it("tickets for a removed or unknown user are refused", async () => {
    await inTenantDo(async (s, t) => {
      const userId = newUser(s);
      const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      const other = newUser(s, "other@example.com");
      const kept = await issueTicket(s, { userId: other, kind: "enrol", issuedBy: ADMIN });
      expect(markRemoved(s, userId)).toEqual({ ok: true, changed: true });
      // removal deletes the user's unused tickets and no one else's
      expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM ticket WHERE userId = ?", userId).one().n).toBe(0);
      expect(await consumeTicket(s, secret, alice)).toEqual({ ok: false, reason: "not_found" });
      expect((await consumeTicket(s, kept.secret, { ...alice, subject: "sub-other", email: "other@example.com" })).ok).toBe(true);
      await expect(issueTicket(s, { userId, kind: "recover", issuedBy: ADMIN })).rejects.toThrow("papers-please: invalid_request");
      await expect(issueTicket(s, { userId: "ZZZZZZZZZZZZZZZZZZZZZZ", kind: "enrol", issuedBy: ADMIN })).rejects.toThrow("papers-please: invalid_request");
      await t.settle();
    });
  });

  it("an identity already linked elsewhere cannot gain a link by email", async () => {
    await inTenantDo(async (s, t) => {
      const a = newUser(s);
      const m = newUser(s, mallory.email);
      addIdentityLink(s, m, { ...mallory, subject: "sub-shared" }, "admin");
      const { secret } = await issueTicket(s, { userId: a, kind: "enrol", issuedBy: ADMIN });
      expect(await consumeTicket(s, secret, { issuer: ISS, subject: "sub-shared", email: alice.email })).toEqual({ ok: false, reason: "identity_mismatch" });
      await t.settle();
    });
  });

  it("a new ticket of the same kind replaces the user's earlier one", async () => {
    await inTenantDo(async (s, t) => {
      const userId = newUser(s);
      const a = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      const b = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
      expect(await consumeTicket(s, a.secret, alice)).toEqual({ ok: false, reason: "not_found" });
      expect((await consumeTicket(s, b.secret, alice)).ok).toBe(true);
      await t.settle();
    });
  });

  it("two concurrent redemptions of one ticket succeed exactly once", async () => {
    await inTenantDo(async (s, t) => {
      const userId = newUser(s);
      const rpc = ticketsRpc(s);
      const { secret } = await rpc.issueTicket({ userId, kind: "enrol", issuedBy: ADMIN });
      const results = await Promise.all([rpc.consumeTicket(secret, alice), rpc.consumeTicket(secret, alice)]);
      expect(results.filter((r) => r.ok)).toHaveLength(1);
      expect(results.find((r) => !r.ok)).toEqual({ ok: false, reason: "used" });
      await t.settle();
    });
  });

  it("malformed secrets are not_found", async () => {
    await inTenantDo(async (s) => {
      expect(await consumeTicket(s, "short", alice)).toEqual({ ok: false, reason: "not_found" });
      expect(await consumeTicket(s, null as unknown as string, alice)).toEqual({ ok: false, reason: "not_found" });
    });
  });

  it("tidy deletes expired tickets and nextDeadline names the earliest expiry", async () => {
    await inTenantDo(async (s, t) => {
      expect(nextTicketDeadline(s)).toBeNull();
      const u1 = newUser(s);
      const u2 = newUser(s, "b@example.com");
      const a = await issueTicket(s, { userId: u1, kind: "enrol", issuedBy: ADMIN });
      markEnrolled(s, u2);
      await issueTicket(s, { userId: u2, kind: "recover", issuedBy: ADMIN });
      expect(nextTicketDeadline(s)).toBe(a.expiresAt);
      t.clock.advance(ENROL_TICKET_TTL_MS);
      expect(tidyTickets(s)).toBe(1);
      expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM ticket").one().n).toBe(1);
      await t.settle();
    });
  });

  describe("lookupTicket", () => {
    /** Every row of every table lookup could touch. */
    function dump(s: TenantState): string {
      const out: Record<string, unknown[]> = {};
      for (const t of ["ticket", "identity_link", "user", "audit"]) {
        try {
          out[t] = s.storage.sql.exec(`SELECT * FROM ${t}`).toArray();
        } catch {
          out[t] = [];
        }
      }
      return JSON.stringify(out);
    }

    type Case = { name: string; setup: (s: TenantState, clock: { advance(ms: number): void }) => Promise<{ secret: string; identity: typeof alice }> };
    const cases: Case[] = [
      { name: "not_found", setup: async () => ({ secret: "A".repeat(43), identity: alice }) },
      { name: "malformed", setup: async () => ({ secret: "short", identity: alice }) },
      {
        name: "used",
        setup: async (s) => {
          const userId = newUser(s);
          const { secret } = await issueTicket(s, { userId, kind: "recover", issuedBy: ADMIN });
          s.storage.sql.exec("UPDATE ticket SET usedAt = 1, notBefore = 0");
          return { secret, identity: alice };
        },
      },
      {
        name: "not_yet_valid",
        setup: async (s) => {
          const userId = newUser(s);
          markEnrolled(s, userId);
          addIdentityLink(s, userId, alice, "admin");
          return { secret: (await issueTicket(s, { userId, kind: "recover", issuedBy: ADMIN })).secret, identity: alice };
        },
      },
      {
        name: "expired",
        setup: async (s, c) => {
          const userId = newUser(s);
          const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
          c.advance(ENROL_TICKET_TTL_MS);
          return { secret, identity: alice };
        },
      },
      {
        name: "user_inactive",
        setup: async (s) => {
          const userId = newUser(s);
          const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
          s.storage.sql.exec("UPDATE user SET status = 'removed' WHERE userId = ?", userId);
          return { secret, identity: alice };
        },
      },
      {
        name: "already_enrolled",
        setup: async (s) => {
          const userId = newUser(s);
          const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
          markEnrolled(s, userId);
          return { secret, identity: alice };
        },
      },
      {
        name: "identity linked to another user",
        setup: async (s) => {
          const a = newUser(s);
          const m = newUser(s, mallory.email);
          addIdentityLink(s, m, mallory, "admin");
          return { secret: (await issueTicket(s, { userId: a, kind: "enrol", issuedBy: ADMIN })).secret, identity: { ...mallory, email: alice.email } };
        },
      },
      {
        name: "user linked at the issuer under another subject",
        setup: async (s) => {
          const userId = newUser(s);
          addIdentityLink(s, userId, { ...alice, subject: "sub-old" }, "admin");
          return { secret: (await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN })).secret, identity: alice };
        },
      },
      {
        name: "recover ticket for an unlinked identity",
        setup: async (s, c) => {
          const userId = newUser(s);
          markEnrolled(s, userId);
          const { secret } = await issueTicket(s, { userId, kind: "recover", issuedBy: ADMIN });
          c.advance(HOUR);
          return { secret, identity: alice };
        },
      },
      {
        name: "email mismatch",
        setup: async (s) => {
          const userId = newUser(s);
          return { secret: (await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN })).secret, identity: { ...alice, email: "bob@example.com" } };
        },
      },
      {
        name: "KELVIN SIGN email",
        setup: async (s) => {
          const userId = newUser(s, "kate@example.com");
          return { secret: (await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN })).secret, identity: { ...alice, email: "\u212Aate@example.com" } };
        },
      },
      {
        name: "bidi in the identity email",
        setup: async (s) => {
          const userId = newUser(s);
          return { secret: (await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN })).secret, identity: { ...alice, email: "alice\u202e@example.com" } };
        },
      },
      {
        name: "first link by matching email",
        setup: async (s) => {
          const userId = newUser(s, "Alice@Example.com");
          return { secret: (await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN })).secret, identity: { ...alice, email: "ALICE@example.com" } };
        },
      },
      {
        name: "already linked identity, recover in window",
        setup: async (s, c) => {
          const userId = newUser(s);
          addIdentityLink(s, userId, alice, "admin");
          markEnrolled(s, userId);
          const { secret } = await issueTicket(s, { userId, kind: "recover", issuedBy: ADMIN });
          c.advance(HOUR);
          return { secret, identity: alice };
        },
      },
    ];

    for (const c of cases) {
      it(`lookup then consume agree and lookup writes nothing: ${c.name}`, async () => {
        await inTenantDo(async (s, t) => {
          const { secret, identity } = await c.setup(s, t.clock);
          await t.settle();
          const before = dump(s);
          const looked = await lookupTicket(s, secret, identity);
          const again = await lookupTicket(s, secret, identity);
          expect(dump(s)).toBe(before);
          expect(again).toEqual(looked);
          const consumed = await consumeTicket(s, secret, identity);
          if (consumed.ok) {
            expect(looked).toEqual({ ok: true, userId: consumed.userId, kind: consumed.kind });
          } else {
            expect(looked).toEqual(consumed);
          }
          await t.settle();
        });
      });
    }

    it("covers every refusal reason", () => {
      // the cases above reach each reason at least once (checked by name here so a new reason needs a case)
      expect(cases.map((c) => c.name)).toEqual(expect.arrayContaining(["not_found", "used", "not_yet_valid", "expired", "user_inactive", "already_enrolled"]));
    });

    it("a malformed identity is invalid_request for both, before anything is read", async () => {
      await inTenantDo(async (s, t) => {
        const userId = newUser(s);
        const { secret } = await issueTicket(s, { userId, kind: "enrol", issuedBy: ADMIN });
        for (const identity of [{ ...alice, subject: "has space" }, { ...alice, issuer: "" }, { ...alice, subject: "a\ud800" }, null]) {
          await expect(lookupTicket(s, secret, identity as typeof alice)).rejects.toThrow("papers-please: invalid_request");
          await expect(consumeTicket(s, secret, identity as typeof alice)).rejects.toThrow("papers-please: invalid_request");
        }
        expect((await consumeTicket(s, secret, alice)).ok).toBe(true);
        await t.settle();
      });
    });

    it("the Rpc factory exposes lookupTicket", async () => {
      await inTenantDo(async (s, t) => {
        const rpc = ticketsRpc(s);
        const userId = newUser(s);
        const { secret } = await rpc.issueTicket({ userId, kind: "enrol", issuedBy: ADMIN });
        expect(await rpc.lookupTicket(secret, alice)).toEqual({ ok: true, userId, kind: "enrol" });
        expect((await rpc.consumeTicket(secret, alice)).ok).toBe(true);
        expect(await rpc.lookupTicket(secret, alice)).toEqual({ ok: false, reason: "used" });
        await t.settle();
      });
    });
  });

  it("the Rpc factory delegates", async () => {
    await inTenantDo(async (s, t) => {
      const rpc = ticketsRpc(s);
      const userId = newUser(s);
      const { secret } = await rpc.issueTicket({ userId, kind: "enrol", issuedBy: ADMIN });
      expect((await rpc.consumeTicket(secret, alice)).ok).toBe(true);
      await t.settle();
    });
  });
});
