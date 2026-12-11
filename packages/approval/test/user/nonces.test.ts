// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import {
  NONCE_TTL_MS,
  challengeFor,
  checkUnused,
  consumeInTx,
  endPasskeyCeremonyInTx,
  isCurrentPasskeyCeremony,
  mint,
  nextDeadline,
  noncesRpc,
  tidy,
  type NonceBinding,
} from "../../src/user/nonces";
import { isToken, newApprovalId } from "../../src/util/ids";
import { purposeChallenge, standingChallenge } from "../../src/passkeys/challenge";
import { inUserDo } from "./support";

const S1 = "1".repeat(64);
const S2 = "2".repeat(64);
const BIND = "b".repeat(64);
const X = newApprovalId();
const Y = newApprovalId();

function forApproval(approvalId: string, identityRef = S1, bindingDigest = BIND): NonceBinding {
  return { approvalId, identityRef, bindingDigest };
}

function consumes(sql: SqlStorage, nonce: string, expect: NonceBinding, now: number): string {
  try {
    consumeInTx(sql, nonce, expect, now);
    return "ok";
  } catch (e) {
    return (e as Error).message;
  }
}

describe("nonces (s5.1 nonce, s5.4)", () => {
  it("mints a 32-byte nonce that checks unused and consumes once", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const n = mint(sql, forApproval(X), s.now());
      expect(isToken(n)).toBe(true);
      expect(checkUnused(sql, n, forApproval(X), s.now())).toBe(true);
      expect(consumes(sql, n, forApproval(X), s.now())).toBe("ok");
    });
  });

  it("nonce is single use (Y1)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const n = mint(sql, forApproval(X), s.now());
      s.storage.transactionSync(() => consumeInTx(sql, n, forApproval(X), s.now()));
      expect(checkUnused(sql, n, forApproval(X), s.now())).toBe(false);
      expect(consumes(sql, n, forApproval(X), s.now())).toBe("papers-please: invalid_request");
      // still refused after tidy removed the used row
      tidy(sql, s.now());
      expect(consumes(sql, n, forApproval(X), s.now())).toBe("papers-please: invalid_request");
    });
  });

  it("a consumption inside a transaction that aborts leaves the nonce unused", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const n = mint(sql, forApproval(X), s.now());
      expect(() =>
        s.storage.transactionSync(() => {
          consumeInTx(sql, n, forApproval(X), s.now());
          throw new Error("later step failed");
        }),
      ).toThrow("later step failed");
      expect(checkUnused(sql, n, forApproval(X), s.now())).toBe(true);
    });
  });

  it("expires after 60 s", async () => {
    await inUserDo((s, { clock }) => {
      const sql = s.storage.sql;
      expect(NONCE_TTL_MS).toBe(60_000);
      const a = mint(sql, forApproval(X), s.now());
      const b = mint(sql, forApproval(Y), s.now());
      clock.advance(59_999);
      expect(checkUnused(sql, a, forApproval(X), s.now())).toBe(true);
      expect(consumes(sql, a, forApproval(X), s.now())).toBe("ok");
      clock.advance(1);
      expect(checkUnused(sql, b, forApproval(Y), s.now())).toBe(false);
      expect(consumes(sql, b, forApproval(Y), s.now())).toBe("papers-please: invalid_request");
    });
  });

  it("nonce for approval X refused for Y (Y2)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const n = mint(sql, forApproval(X), s.now());
      expect(checkUnused(sql, n, forApproval(Y), s.now())).toBe(false);
      expect(consumes(sql, n, forApproval(Y), s.now())).toBe("papers-please: invalid_request");
      // the refusal did not spend it
      expect(consumes(sql, n, forApproval(X), s.now())).toBe("ok");
    });
  });

  it("nonce for identityRef S1 refused with S2 (Y3)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const n = mint(sql, forApproval(X, S1), s.now());
      expect(checkUnused(sql, n, forApproval(X, S2), s.now())).toBe(false);
      expect(consumes(sql, n, forApproval(X, S2), s.now())).toBe("papers-please: invalid_request");
      expect(consumes(sql, n, forApproval(X, S1), s.now())).toBe("ok");
    });
  });

  it("a nonce is refused under another binding digest, another purpose, or across approval and purpose", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const now = s.now();
      const n = mint(sql, forApproval(X), now);
      expect(consumes(sql, n, forApproval(X, S1, "c".repeat(64)), now)).toBe("papers-please: invalid_request");
      expect(consumes(sql, n, { purpose: "enrol", identityRef: S1, bindingDigest: BIND }, now)).toBe("papers-please: invalid_request");
      const p = mint(sql, { purpose: "add-passkey", identityRef: S1, bindingDigest: BIND }, now);
      expect(consumes(sql, p, { purpose: "enrol", identityRef: S1, bindingDigest: BIND }, now)).toBe("papers-please: invalid_request");
      expect(consumes(sql, p, forApproval(X), now)).toBe("papers-please: invalid_request");
      expect(consumes(sql, p, { purpose: "add-passkey", identityRef: S1, bindingDigest: BIND }, now)).toBe("ok");
    });
  });

  it("an unknown or malformed nonce is refused and never throws anything but a refusal", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      for (const n of ["A".repeat(43), "", "short", 5 as unknown as string, null as unknown as string]) {
        expect(checkUnused(sql, n, forApproval(X), s.now())).toBe(false);
        expect(consumes(sql, n, forApproval(X), s.now())).toBe("papers-please: invalid_request");
      }
    });
  });

  it("mint refuses a malformed binding", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const bad: unknown[] = [
        { approvalId: "x", identityRef: S1, bindingDigest: BIND },
        { approvalId: X, identityRef: "S1", bindingDigest: BIND },
        { approvalId: X, identityRef: S1, bindingDigest: "nope" },
        { purpose: "approve", identityRef: S1, bindingDigest: BIND },
        { approvalId: X, purpose: "enrol", identityRef: S1, bindingDigest: BIND },
        { identityRef: S1, bindingDigest: BIND },
      ];
      for (const b of bad) expect(() => mint(sql, b as NonceBinding, s.now())).toThrow("papers-please: invalid_request");
    });
  });

  it("consuming deletes the nonce, tidy deletes expired ones, and nextDeadline reports the earliest expiry", async () => {
    await inUserDo((s, { clock }) => {
      const sql = s.storage.sql;
      expect(nextDeadline(sql)).toBeNull();
      const t0 = s.now();
      const used = mint(sql, forApproval(X), t0);
      consumeInTx(sql, used, forApproval(X), t0);
      clock.advance(10_000);
      const live = mint(sql, forApproval(X), s.now());
      expect(nextDeadline(sql)).toBe(t0 + 10_000 + NONCE_TTL_MS);
      expect(tidy(sql, s.now())).toBe(0); // the used one was deleted when consumed (§5.1)
      clock.advance(NONCE_TTL_MS);
      expect(tidy(sql, s.now())).toBe(1);
      expect(nextDeadline(sql)).toBeNull();
      expect(checkUnused(sql, live, forApproval(X), s.now())).toBe(false);
    });
  });

  it("a transaction that rolls back after the first store call leaves the store usable", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      expect(() =>
        s.storage.transactionSync(() => {
          mint(sql, forApproval(X), s.now());
          throw new Error("abort");
        }),
      ).toThrow("abort");
      const n = mint(sql, forApproval(X), s.now());
      expect(checkUnused(sql, n, forApproval(X), s.now())).toBe(true);
    });
  });

  it("at most one live nonce per approval or purpose and identity: a new mint replaces the old (N3)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const now = s.now();
      const first = mint(sql, forApproval(X), now);
      const otherIdentity = mint(sql, forApproval(X, S2), now);
      const otherApproval = mint(sql, forApproval(Y), now);
      const purpose = mint(sql, { purpose: "link", identityRef: S1, bindingDigest: BIND }, now);
      const second = mint(sql, forApproval(X, S1, "c".repeat(64)), now);
      expect(checkUnused(sql, first, forApproval(X), now)).toBe(false);
      expect(checkUnused(sql, second, forApproval(X, S1, "c".repeat(64)), now)).toBe(true);
      expect(checkUnused(sql, otherIdentity, forApproval(X, S2), now)).toBe(true);
      expect(checkUnused(sql, otherApproval, forApproval(Y), now)).toBe(true);
      expect(checkUnused(sql, purpose, { purpose: "link", identityRef: S1, bindingDigest: BIND }, now)).toBe(true);
      for (let i = 0; i < 50; i++) mint(sql, forApproval(X), now);
      expect(sql.exec("SELECT COUNT(*) AS n FROM nonce").one().n).toBe(4);
    });
  });

  it("minting an assertion nonce claims the per-user ceremony slot; an enrol (registration) nonce does not", async () => {
    await inUserDo((s, { clock }) => {
      const sql = s.storage.sql;
      const a = mint(sql, forApproval(X), s.now());
      expect(isCurrentPasskeyCeremony(sql, a, s.now())).toBe(true);
      const reg = mint(sql, { purpose: "enrol", identityRef: S1, bindingDigest: BIND }, s.now());
      expect(isCurrentPasskeyCeremony(sql, reg, s.now())).toBe(false);
      expect(isCurrentPasskeyCeremony(sql, a, s.now())).toBe(true);
      for (const purpose of ["add-passkey", "remove-passkey", "link", "admin"] as const) {
        const p = mint(sql, { purpose, identityRef: S2, bindingDigest: BIND }, s.now());
        expect(isCurrentPasskeyCeremony(sql, p, s.now())).toBe(true);
        expect(isCurrentPasskeyCeremony(sql, a, s.now())).toBe(false);
      }
      const b = mint(sql, forApproval(Y), s.now());
      clock.advance(NONCE_TTL_MS);
      expect(isCurrentPasskeyCeremony(sql, b, s.now())).toBe(false); // a stale claim expires with its nonce
    });
  });

  it("endPasskeyCeremonyInTx ends only the current ceremony; a rollback keeps it current", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const a = mint(sql, forApproval(X), s.now());
      const b = mint(sql, forApproval(Y), s.now());
      expect(() => s.storage.transactionSync(() => endPasskeyCeremonyInTx(sql, a, s.now()))).toThrow("papers-please: invalid_request");
      expect(() =>
        s.storage.transactionSync(() => {
          endPasskeyCeremonyInTx(sql, b, s.now());
          throw new Error("abort");
        }),
      ).toThrow("abort");
      expect(isCurrentPasskeyCeremony(sql, b, s.now())).toBe(true);
      s.storage.transactionSync(() => endPasskeyCeremonyInTx(sql, b, s.now()));
      expect(isCurrentPasskeyCeremony(sql, b, s.now())).toBe(false);
      expect(isCurrentPasskeyCeremony(sql, "short", s.now())).toBe(false);
    });
  });

  it("noncesRpc.mintNonce mints with the state clock", async () => {
    await inUserDo(async (s) => {
      const n = await noncesRpc(s).mintNonce(forApproval(X));
      expect(checkUnused(s.storage.sql, n, forApproval(X), s.now())).toBe(true);
    });
  });
});

describe("challengeFor (S2-b)", () => {
  it("is purposeChallenge over the binding's purpose and digest, this object's tenant and user, and the nonce", async () => {
    await inUserDo(async (s) => {
      for (const purpose of ["admin", "enrol-device", "device-allow", "link"] as const) {
        const b: NonceBinding = { purpose, identityRef: S1, bindingDigest: BIND };
        const nonce = mint(s.storage.sql, b, s.now());
        const c = await challengeFor(s, b, nonce);
        const want = await purposeChallenge(b.purpose!, nonce, s.who.tenant, s.who.userId, b.bindingDigest);
        expect(c.b64url).toBe(want.b64url);
        expect([...c.bytes]).toStrictEqual([...want.bytes]);
      }
    });
  });
});

// ---------------------------------------------------------------------------
// Card D2: the purpose `standing-create` (configured creation on /grants, s4.3)

describe("standing-create nonces (Card D2)", () => {
  const SPEC = "5".repeat(64);
  const forStanding = (identityRef = S1, bindingDigest = SPEC): NonceBinding => ({ purpose: "standing-create", identityRef, bindingDigest });

  it("a standing-create nonce yields the standing challenge over its binding digest", async () => {
    await inUserDo(async (s) => {
      const b = forStanding();
      const nonce = mint(s.storage.sql, b, s.now());
      const c = await challengeFor(s, b, nonce);
      const want = await standingChallenge(nonce, s.who.tenant, s.who.userId, SPEC);
      expect(c.b64url).toBe(want.b64url);
      expect([...c.bytes]).toStrictEqual([...want.bytes]);
      // not the purpose formula, and another digest is another challenge
      expect((await challengeFor(s, forStanding(S1, "6".repeat(64)), nonce)).b64url).not.toBe(c.b64url);
      // every other purpose still answers the purpose challenge
      const a: NonceBinding = { purpose: "admin", identityRef: S1, bindingDigest: SPEC };
      expect((await challengeFor(s, a, nonce)).b64url).toBe((await purposeChallenge("admin", nonce, s.who.tenant, s.who.userId, SPEC)).b64url);
      // an approval binding has no purpose challenge
      await expect(challengeFor(s, forApproval(X), nonce)).rejects.toThrow("papers-please: invalid_request");
    });
  });

  it("a standing-create nonce is consumed only as standing-create, for its identity and digest, once, within 60 s", async () => {
    await inUserDo((s, { clock }) => {
      const sql = s.storage.sql;
      const now = s.now();
      const n = mint(sql, forStanding(), now);
      // it is an assertion ceremony: it claims the user's one current ceremony
      expect(isCurrentPasskeyCeremony(sql, n, now)).toBe(true);
      // never for another purpose, for an approval, another identity or another digest
      for (const purpose of ["enrol", "add-passkey", "remove-passkey", "link", "admin", "enrol-device", "device-allow"] as const) {
        expect(consumes(sql, n, { purpose, identityRef: S1, bindingDigest: SPEC }, now), purpose).toBe("papers-please: invalid_request");
      }
      expect(consumes(sql, n, forApproval(X, S1, SPEC), now)).toBe("papers-please: invalid_request");
      expect(consumes(sql, n, forStanding(S2), now)).toBe("papers-please: invalid_request");
      expect(consumes(sql, n, forStanding(S1, "6".repeat(64)), now)).toBe("papers-please: invalid_request");
      // the refusals did not spend it; it is single use
      expect(consumes(sql, n, forStanding(), now)).toBe("ok");
      expect(consumes(sql, n, forStanding(), now)).toBe("papers-please: invalid_request");
      // the lifetime is unchanged: 60 s
      const late = mint(sql, forStanding(), s.now());
      clock.advance(NONCE_TTL_MS);
      expect(checkUnused(sql, late, forStanding(), s.now())).toBe(false);
    });
  });

  it("no other nonce is consumed as standing-create", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const now = s.now();
      const a = mint(sql, forApproval(X, S1, SPEC), now);
      expect(consumes(sql, a, forStanding(), now)).toBe("papers-please: invalid_request");
      for (const purpose of ["enrol", "add-passkey", "remove-passkey", "link", "admin", "enrol-device", "device-allow"] as const) {
        const p = mint(sql, { purpose, identityRef: S1, bindingDigest: SPEC }, now);
        expect(consumes(sql, p, forStanding(), now), purpose).toBe("papers-please: invalid_request");
        expect(consumes(sql, p, { purpose, identityRef: S1, bindingDigest: SPEC }, now), purpose).toBe("ok");
      }
      expect(consumes(sql, a, forApproval(X, S1, SPEC), now)).toBe("ok");
    });
  });

  it("a second standing-create mint for the same identity replaces the first (one live configured ceremony per identity)", async () => {
    await inUserDo((s) => {
      const sql = s.storage.sql;
      const now = s.now();
      const first = mint(sql, forStanding(), now);
      const second = mint(sql, forStanding(S1, "6".repeat(64)), now);
      expect(checkUnused(sql, first, forStanding(), now)).toBe(false);
      expect(consumes(sql, first, forStanding(), now)).toBe("papers-please: invalid_request");
      expect(isCurrentPasskeyCeremony(sql, second, now)).toBe(true);
      // another identity's ceremony is its own
      const other = mint(sql, forStanding(S2), now);
      expect(checkUnused(sql, second, forStanding(S1, "6".repeat(64)), now)).toBe(true);
      expect(checkUnused(sql, other, forStanding(S2), now)).toBe(true);
    });
  });
});
