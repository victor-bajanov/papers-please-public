// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { authenticationOptions, registrationOptions, userHandleBytes, verifyRegistration } from "../../src/passkeys/webauthn";
import {
  add,
  count,
  credentialsRpc,
  deleteAll,
  get,
  hasDeviceBound,
  list,
  newCredentialFrom,
  remove,
  commitAssertionInTx,
  countUsable,
  usableCredentialIds,
  verifyUserAssertion,
} from "../../src/user/credentials";
import type { UserState } from "../../src/user/state";
import { mint, checkUnused, isCurrentPasskeyCeremony, type NonceBinding } from "../../src/user/nonces";
import { newApprovalId, newNonce, newUserId } from "../../src/util/ids";
import { SoftAuthenticator } from "../support/softauth";
import { inUserDo, newHarnessStub, TEST_WHO } from "./support";

const ACME = "approve-acme.example.test";
const BETA = "approve-beta.example.test";
const origin = (host: string) => `https://${host}`;

const EXPECT: NonceBinding = { approvalId: newApprovalId(), identityRef: "1".repeat(64), bindingDigest: "b".repeat(64) };

/** A live ceremony: a nonce minted for EXPECT and an (opaque) challenge. */
async function ceremony(s: UserState, expect: NonceBinding = EXPECT) {
  return { nonce: mint(s.storage.sql, expect, s.now()), expect, challenge: await challenge() };
}

type Ceremony = Awaited<ReturnType<typeof ceremony>>;

function verify(s: UserState, response: unknown, c: Ceremony, host = ACME) {
  return verifyUserAssertion(s, { response: response as never, challenge: c.challenge, origin: origin(host), rpID: host, nonce: c.nonce, expect: c.expect });
}

function commit(s: UserState, c: Ceremony, credentialId: string, newCounter: number): void {
  s.storage.transactionSync(() => commitAssertionInTx(s.storage.sql, { nonce: c.nonce, expect: c.expect, credentialId, newCounter, now: s.now() }));
}

/** Test-only: sets the stored counter directly. */
function setCounter(s: UserState, id: string, n: number): void {
  s.storage.sql.exec("UPDATE credential SET signCount = ? WHERE credentialId = ?", n, id);
}

async function challenge(): Promise<string> {
  const o = await authenticationOptions({ rpID: ACME, challenge: crypto.getRandomValues(new Uint8Array(32)), allowCredentialIds: [] });
  return o.challenge;
}

/** Registers a soft authenticator on `rpID` for `state.who.userId` and stores the credential in `state`. */
async function enrol(
  state: UserState,
  opts: { rpID?: string; backupEligible?: boolean; backupState?: boolean } = {},
): Promise<SoftAuthenticator> {
  const rpID = opts.rpID ?? ACME;
  const auth = await SoftAuthenticator.create(rpID);
  const ro = await registrationOptions({
    rpID,
    rpName: "Papers Please",
    userId: state.who.userId,
    userName: "u",
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    excludeCredentialIds: [],
  });
  const reg = await verifyRegistration({
    response: await auth.register({
      challenge: ro.challenge,
      origin: origin(rpID),
      userId: userHandleBytes(state.who.userId),
      uv: true,
      fmt: "none",
      ...(opts.backupEligible === undefined ? {} : { backupEligible: opts.backupEligible }),
      ...(opts.backupState === undefined ? {} : { backupState: opts.backupState }),
    }),
    expectedChallenge: ro.challenge,
    origin: origin(rpID),
    rpID,
  });
  if (!reg.ok) throw new Error(reg.reason);
  add(state, newCredentialFrom(reg.credential, { label: "Soft key", enrolledVia: "enrol" }));
  return auth;
}

describe("credential store (s5.1 credential)", () => {
  it("add, get, list, count, remove and deleteAll", async () => {
    await inUserDo(async (s) => {
      expect(count(s)).toBe(0);
      const a = await enrol(s);
      const b = await enrol(s, { backupEligible: true, backupState: true });
      expect(count(s)).toBe(2);
      const row = get(s, a.id);
      expect(row).toMatchObject({
        credentialId: a.id,
        signCount: 0,
        transports: ["internal", "hybrid"],
        aaguid: "00000000-0000-0000-0000-000000000000",
        backupEligible: false,
        backupState: false,
        label: "Soft key",
        enrolledVia: "enrol",
        createdAt: s.now(),
        lastUsedAt: null,
        suspendedAt: null,
      });
      expect(row?.publicKey).toBeInstanceOf(Uint8Array);
      expect(list(s).map((c) => c.credentialId).sort()).toEqual([a.id, b.id].sort());
      expect(get(s, "nope")).toBeNull();
      expect(remove(s, a.id)).toBe(true);
      expect(remove(s, a.id)).toBe(false);
      expect(count(s)).toBe(1);
      expect(deleteAll(s)).toBe(1);
      expect(count(s)).toBe(0);
    });
  });

  it("a transaction that rolls back after the first store call leaves the store usable", async () => {
    await inUserDo(async (s) => {
      expect(() =>
        s.storage.transactionSync(() => {
          expect(count(s)).toBe(0);
          throw new Error("abort");
        }),
      ).toThrow("abort");
      expect(() =>
        s.storage.transactionSync(() => {
          commitAssertionInTx(s.storage.sql, { nonce: newNonce(), expect: EXPECT, credentialId: "Zm9vYmFy", newCounter: 1, now: s.now() });
        }),
      ).toThrow("papers-please: invalid_request");
      await enrol(s);
      expect(count(s)).toBe(1);
    });
  });

  it("adding the same credential id twice is refused", async () => {
    await inUserDo(async (s) => {
      const a = await enrol(s);
      const row = get(s, a.id)!;
      expect(() => add(s, { ...row })).toThrow("papers-please: invalid_request");
      expect(count(s)).toBe(1);
    });
  });

  it("add refuses a malformed credential or label", async () => {
    await inUserDo(async (s) => {
      const a = await enrol(s);
      const row = get(s, a.id)!;
      for (const bad of [
        { ...row, credentialId: "" },
        { ...row, credentialId: "not base64url!" },
        { ...row, signCount: -1 },
        { ...row, label: "" },
        { ...row, label: "x".repeat(65) },
        { ...row, label: "bidi‮evil" },
        { ...row, enrolledVia: "provider" },
        { ...row, publicKey: "abc" },
      ]) {
        expect(() => add(s, { ...bad, credentialId: bad.credentialId === row.credentialId ? "Zm9vYmFy" : bad.credentialId } as never)).toThrow(
          "papers-please: invalid_request",
        );
      }
    });
  });

  it("hasDeviceBound reflects BE", async () => {
    await inUserDo(async (s) => {
      expect(hasDeviceBound(s)).toBe(false);
      await enrol(s, { backupEligible: true, backupState: true });
      expect(hasDeviceBound(s)).toBe(false);
      const bound = await enrol(s, { backupEligible: false });
      expect(hasDeviceBound(s)).toBe(true);
      remove(s, bound.id);
      expect(hasDeviceBound(s)).toBe(false);
    });
  });

  it("credentialsRpc lists a view without key material", async () => {
    await inUserDo(async (s) => {
      const a = await enrol(s);
      const rpc = credentialsRpc(s);
      const views = await rpc.listCredentials();
      expect(views).toHaveLength(1);
      expect(views[0]).not.toHaveProperty("publicKey");
      expect(views[0]?.credentialId).toBe(a.id);
      expect(await rpc.countCredentials()).toBe(1);
      expect(countUsable(s)).toBe(1);
      expect(await rpc.hasDeviceBoundCredential()).toBe(true);
    });
  });
});

describe("usableCredentialIds (S2-b)", () => {
  it("leaves out a suspended credential and keeps the createdAt, credentialId order", async () => {
    await inUserDo(async (s) => {
      expect(usableCredentialIds(s)).toStrictEqual([]);
      const a = await enrol(s);
      const b = await enrol(s);
      const c = await enrol(s);
      const all = list(s).map((x) => x.credentialId);
      expect(all).toStrictEqual([a.id, b.id, c.id].sort());
      expect(usableCredentialIds(s)).toStrictEqual(all);
      s.storage.sql.exec("UPDATE credential SET suspendedAt = 1 WHERE credentialId = ?", b.id);
      expect(usableCredentialIds(s)).toStrictEqual(all.filter((id) => id !== b.id));
    });
  });
});

describe("counter rule and suspension (s5.8)", () => {
  it("counter both zero accepts", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c = await ceremony(s);
      const r = await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: true, counterStep: 0 });
      expect(await verify(s, r, c)).toEqual({ ok: true, credentialId: auth.id, newCounter: 0, userVerified: true });
      commit(s, c, auth.id, 0);
      expect(get(s, auth.id)).toMatchObject({ signCount: 0, lastUsedAt: s.now(), suspendedAt: null });
    });
  });

  it("commit consumes the nonce and stores an increasing counter with lastUsedAt", async () => {
    await inUserDo(async (s, { clock }) => {
      const auth = await enrol(s);
      clock.advance(5000);
      const c = await ceremony(s);
      const res = await verify(s, await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: true }), c);
      if (!res.ok) throw new Error(res.reason);
      commit(s, c, res.credentialId, res.newCounter);
      expect(get(s, auth.id)).toMatchObject({ signCount: 1, lastUsedAt: s.now() });
      expect(checkUnused(s.storage.sql, c.nonce, c.expect, s.now())).toBe(false);
    });
  });

  it("non-increasing non-zero counter refuses and suspends (E6)", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      setCounter(s, auth.id, 7);
      const c = await ceremony(s);
      const r = await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: true }); // counter 1
      expect(await verify(s, r, c)).toEqual({ ok: false, reason: "counter" });
      expect(get(s, auth.id)?.suspendedAt).toBe(s.now());
      expect(get(s, auth.id)?.signCount).toBe(7);
    });
  });

  it("a counter failure at commit is refused, rolls back the caller's work, keeps the nonce and never suspends", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      setCounter(s, auth.id, 4);
      const c = await ceremony(s);
      s.storage.sql.exec("CREATE TABLE IF NOT EXISTS probe (x INTEGER)");
      expect(() =>
        s.storage.transactionSync(() => {
          s.storage.sql.exec("INSERT INTO probe (x) VALUES (1)");
          commitAssertionInTx(s.storage.sql, { nonce: c.nonce, expect: c.expect, credentialId: auth.id, newCounter: 4, now: s.now() });
        }),
      ).toThrow("papers-please: invalid_request");
      await Promise.resolve();
      await Promise.resolve();
      expect(s.storage.sql.exec("SELECT COUNT(*) AS n FROM probe").one().n).toBe(0);
      expect(get(s, auth.id)).toMatchObject({ signCount: 4, suspendedAt: null });
      expect(checkUnused(s.storage.sql, c.nonce, c.expect, s.now())).toBe(true);
    });
  });

  it("a counter going to zero from non-zero refuses at commit", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      setCounter(s, auth.id, 3);
      const c = await ceremony(s);
      expect(() => commit(s, c, auth.id, 0)).toThrow("papers-please: invalid_request");
    });
  });

  it("commit refuses an unknown or suspended credential, and a used or wrong nonce", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c0 = await ceremony(s);
      expect(() => commit(s, c0, "Zm9vYmFy", 1)).toThrow("papers-please: invalid_request");
      const c1 = await ceremony(s);
      expect(() => commit(s, { ...c1, nonce: newNonce() }, auth.id, 1)).toThrow("papers-please: invalid_request");
      expect(() => commit(s, { ...c1, expect: { ...c1.expect, identityRef: "2".repeat(64) } }, auth.id, 1)).toThrow("papers-please: invalid_request");
      commit(s, c1, auth.id, 1);
      expect(() => commit(s, c1, auth.id, 2)).toThrow("papers-please: invalid_request");
      s.storage.sql.exec("UPDATE credential SET suspendedAt = 1 WHERE credentialId = ?", auth.id);
      const c2 = await ceremony(s);
      expect(() => commit(s, c2, auth.id, 9)).toThrow("papers-please: invalid_request");
      expect(get(s, auth.id)?.signCount).toBe(1);
    });
  });

  it("a used nonce is refused at commit even with an acceptable counter", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c = await ceremony(s);
      commit(s, c, auth.id, 1);
      expect(() => commit(s, c, auth.id, 50)).toThrow("papers-please: invalid_request");
      expect(get(s, auth.id)?.signCount).toBe(1);
    });
  });

  it("commitAssertionInTx is synchronous and queues nothing, so an async transaction behaves the same (N1)", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c = await ceremony(s);
      await expect(
        s.storage.transaction(async () => {
          commitAssertionInTx(s.storage.sql, { nonce: c.nonce, expect: c.expect, credentialId: auth.id, newCounter: 1, now: s.now() });
        }),
      ).resolves.toBeUndefined();
      // (async transactions work too: the function is synchronous and suspends nothing)
      expect(get(s, auth.id)).toMatchObject({ signCount: 1, suspendedAt: null });
    });
  });

  it("a suspended credential cannot verify", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      setCounter(s, auth.id, 7);
      const c1 = await ceremony(s);
      await verify(s, await auth.assert({ challenge: c1.challenge, origin: origin(ACME), uv: true }), c1);
      expect(get(s, auth.id)?.suspendedAt).not.toBeNull();
      const c2 = await ceremony(s);
      const r = await auth.assert({ challenge: c2.challenge, origin: origin(ACME), uv: true, counterStep: 100 });
      expect(await verify(s, r, c2)).toEqual({ ok: false, reason: "suspended" });
      expect(hasDeviceBound(s)).toBe(false);
      expect(countUsable(s)).toBe(0);
      expect(count(s)).toBe(1);
    });
  });

  it("an assertion with a bad signature never suspends", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      setCounter(s, auth.id, 7);
      const c = await ceremony(s);
      const r = await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: true });
      const forged = { ...r, response: { ...r.response, signature: (await auth.assert({ challenge: c.challenge, origin: origin(BETA), uv: true })).response.signature } };
      expect((await verify(s, forged, c)).ok).toBe(false);
      expect((await verify(s, r, { ...c, challenge: await challenge() })).ok).toBe(false);
      expect(get(s, auth.id)?.suspendedAt).toBeNull();
    });
  });
});

describe("replay and concurrency (S1)", () => {
  it("replaying an accepted assertion is refused and does not suspend", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c = await ceremony(s);
      const r = await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: true });
      const first = await verify(s, r, c);
      if (!first.ok) throw new Error(first.reason);
      commit(s, c, first.credentialId, first.newCounter);
      expect(await verify(s, r, c)).toEqual({ ok: false, reason: "replay" });
      expect(get(s, auth.id)).toMatchObject({ signCount: 1, suspendedAt: null });
    });
  });

  it("a stale-counter assertion whose nonce is already used is a replay, not a clone", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c = await ceremony(s);
      const r = await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: true });
      commit(s, c, auth.id, 5); // the nonce is spent and the stored counter is ahead
      expect(await verify(s, r, c)).toEqual({ ok: false, reason: "replay" });
      expect(get(s, auth.id)?.suspendedAt).toBeNull();
    });
  });

  it("two concurrent verifies of one assertion: one approves, none suspends", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c = await ceremony(s);
      const r = await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: true });
      const attempt = async () => {
        const v = await verify(s, r, c);
        if (!v.ok) return v.reason;
        try {
          commit(s, c, v.credentialId, v.newCounter);
          return "approved";
        } catch {
          return "refused";
        }
      };
      const outcomes = await Promise.all([attempt(), attempt(), attempt()]);
      expect(outcomes.filter((o) => o === "approved")).toHaveLength(1);
      await Promise.resolve();
      expect(get(s, auth.id)).toMatchObject({ signCount: 1, suspendedAt: null });
    });
  });

  it("two legitimate ceremonies committed in reverse order: the late one is refused, none suspends", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      // two approvals: the first verified before the second began, then the second commits first
      const c1 = await ceremony(s, { ...EXPECT, approvalId: newApprovalId() });
      const r1 = await auth.assert({ challenge: c1.challenge, origin: origin(ACME), uv: true }); // 1
      const v1 = await verify(s, r1, c1);
      const c2 = await ceremony(s);
      const r2 = await auth.assert({ challenge: c2.challenge, origin: origin(ACME), uv: true }); // 2
      const v2 = await verify(s, r2, c2);
      if (!v1.ok || !v2.ok) throw new Error("verify");
      commit(s, c2, auth.id, v2.newCounter);
      expect(() => commit(s, c1, auth.id, v1.newCounter)).toThrow("papers-please: invalid_request");
      expect(get(s, auth.id)).toMatchObject({ signCount: 2, suspendedAt: null });
    });
  });

  it("verify refuses an unknown, expired or mismatched nonce without suspending", async () => {
    await inUserDo(async (s, { clock }) => {
      const auth = await enrol(s);
      setCounter(s, auth.id, 7);
      const c = await ceremony(s);
      const r = await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: true });
      expect(await verify(s, r, { ...c, nonce: newNonce() })).toEqual({ ok: false, reason: "replay" });
      expect(await verify(s, r, { ...c, expect: { ...c.expect, identityRef: "2".repeat(64) } })).toEqual({ ok: false, reason: "replay" });
      clock.advance(60_000);
      expect(await verify(s, r, c)).toEqual({ ok: false, reason: "replay" });
      expect(get(s, auth.id)?.suspendedAt).toBeNull();
    });
  });
});

describe("one passkey ceremony at a time per user (P1-10 review S1)", () => {
  const OTHER: NonceBinding[] = [
    { purpose: "admin", identityRef: "1".repeat(64), bindingDigest: "a".repeat(64) },
    { purpose: "add-passkey", identityRef: "1".repeat(64), bindingDigest: "a".repeat(64) },
    { purpose: "remove-passkey", identityRef: "1".repeat(64), bindingDigest: "a".repeat(64) },
    { purpose: "link", identityRef: "1".repeat(64), bindingDigest: "a".repeat(64) },
  ];

  for (const other of OTHER) {
    it(`an approval ceremony interleaved with a ${other.purpose} ceremony never suspends (probe P-B)`, async () => {
      await inUserDo(async (s) => {
        const auth = await enrol(s);
        const approval = await ceremony(s);
        const second = await ceremony(s, other);
        const rA = await auth.assert({ challenge: approval.challenge, origin: origin(ACME), uv: true }); // 1
        const rB = await auth.assert({ challenge: second.challenge, origin: origin(ACME), uv: true }); // 2
        const vB = await verify(s, rB, second);
        if (!vB.ok) throw new Error(vB.reason);
        commit(s, second, vB.credentialId, vB.newCounter);
        expect(await verify(s, rA, approval)).toEqual({ ok: false, reason: "replay" });
        expect(get(s, auth.id)).toMatchObject({ signCount: 2, suspendedAt: null });
      });
    });

    it(`a ${other.purpose} ceremony superseded by an approval ceremony never suspends`, async () => {
      await inUserDo(async (s) => {
        const auth = await enrol(s);
        const first = await ceremony(s, other);
        const approval = await ceremony(s);
        const rFirst = await auth.assert({ challenge: first.challenge, origin: origin(ACME), uv: true }); // 1
        const rA = await auth.assert({ challenge: approval.challenge, origin: origin(ACME), uv: true }); // 2
        const vA = await verify(s, rA, approval);
        if (!vA.ok) throw new Error(vA.reason);
        commit(s, approval, vA.credentialId, vA.newCounter);
        expect(await verify(s, rFirst, first)).toEqual({ ok: false, reason: "replay" });
        expect(get(s, auth.id)).toMatchObject({ signCount: 2, suspendedAt: null });
      });
    });
  }

  it("a stale-counter assertion of a superseded ceremony is a replay, not a suspension", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      setCounter(s, auth.id, 7);
      const c1 = await ceremony(s);
      await ceremony(s, OTHER[0]!); // supersedes c1
      const r = await auth.assert({ challenge: c1.challenge, origin: origin(ACME), uv: true }); // 1 < 7
      expect(await verify(s, r, c1)).toEqual({ ok: false, reason: "replay" });
      expect(get(s, auth.id)?.suspendedAt).toBeNull();
    });
  });

  it("a ceremony verified before being superseded cannot commit", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c1 = await ceremony(s);
      const v1 = await verify(s, await auth.assert({ challenge: c1.challenge, origin: origin(ACME), uv: true }), c1);
      if (!v1.ok) throw new Error(v1.reason);
      await ceremony(s, OTHER[1]!);
      expect(() => commit(s, c1, auth.id, v1.newCounter)).toThrow("papers-please: invalid_request");
      expect(checkUnused(s.storage.sql, c1.nonce, c1.expect, s.now())).toBe(true); // rolled back, nothing consumed
      expect(get(s, auth.id)).toMatchObject({ signCount: 0, suspendedAt: null });
    });
  });

  it("a registration (enrol-purpose) nonce does not supersede the current assertion ceremony", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c = await ceremony(s);
      mint(s.storage.sql, { purpose: "enrol", identityRef: "1".repeat(64), bindingDigest: "e".repeat(64) }, s.now());
      const v = await verify(s, await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: true }), c);
      if (!v.ok) throw new Error(v.reason);
      commit(s, c, v.credentialId, v.newCounter);
      expect(get(s, auth.id)?.signCount).toBe(1);
    });
  });

  it("a committed ceremony ends the slot", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c = await ceremony(s);
      commit(s, c, auth.id, 1);
      expect(isCurrentPasskeyCeremony(s.storage.sql, c.nonce, s.now())).toBe(false);
    });
  });
});

describe("verifyUserAssertion (s3.2 step 3, s5.4 step 3)", () => {
  it("credential of another object is unknown (I2)", async () => {
    const userB = { tenant: TEST_WHO.tenant, userId: newUserId() };
    const stubA = newHarnessStub();
    await inUserDo(async (s) => void (await enrol(s)), { stub: stubA });
    const authB = await inUserDo((s) => enrol(s), { who: userB });
    await inUserDo(
      async (s) => {
        const c = await ceremony(s);
        const r = await authB.assert({ challenge: c.challenge, origin: origin(ACME), uv: true });
        expect(await verify(s, r, c)).toEqual({ ok: false, reason: "unknown_credential" });
      },
      { stub: stubA },
    );
  });

  it("userHandle must equal this object's userId", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c = await ceremony(s);
      const r = await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: true, userHandle: userHandleBytes(newUserId()) });
      expect(await verify(s, r, c)).toEqual({ ok: false, reason: "user_handle" });
    });
  });

  it("UV and UP are required", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c = await ceremony(s);
      expect(await verify(s, await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: false }), c)).toEqual({ ok: false, reason: "not_verified" });
      expect(await verify(s, await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: true, up: false }), c)).toEqual({ ok: false, reason: "not_verified" });
    });
  });

  it("assertion made for rpID approve-acme is refused on approve-beta (I4)", async () => {
    const authAcme = await inUserDo((s) => enrol(s, { rpID: ACME }), { who: { tenant: "acme", userId: TEST_WHO.userId } });
    await inUserDo(
      async (s) => {
        await enrol(s, { rpID: BETA });
        const c = await ceremony(s);
        const forAcme = await authAcme.assert({ challenge: c.challenge, origin: origin(ACME), uv: true });
        expect((await verify(s, forAcme, c, BETA)).ok).toBe(false);
        const acmeRpOnBetaOrigin = await authAcme.assert({ challenge: c.challenge, origin: origin(BETA), uv: true });
        expect((await verify(s, acmeRpOnBetaOrigin, c, BETA)).ok).toBe(false);
      },
      { who: { tenant: "beta", userId: TEST_WHO.userId } },
    );
  });

  it("an assertion whose authenticator data names another RP ID is refused even for a stored credential (I4)", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s, { rpID: ACME });
      const c = await ceremony(s);
      const r = await auth.assert({ challenge: c.challenge, origin: origin(BETA), uv: true, rpID: ACME });
      expect(await verify(s, r, c, BETA)).toEqual({ ok: false, reason: "not_verified" });
      expect(get(s, auth.id)?.suspendedAt).toBeNull();
    });
  });

  it("assertion with origin https://approve-acme.example.test.evil.test is refused (P7)", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c = await ceremony(s);
      for (const o of ["https://approve-acme.example.test.evil.test", "http://approve-acme.example.test", "https://approve-acme.example.test:8443", "https://APPROVE-ACME.example.test", "https://approve-acme.example.test/"]) {
        const r = await auth.assert({ challenge: c.challenge, origin: o, uv: true });
        expect(await verify(s, r, c)).toEqual({ ok: false, reason: "not_verified" });
      }
    });
  });

  it("refuses to run with an origin that is not exactly https://<rpID>", async () => {
    await inUserDo(async (s) => {
      const auth = await enrol(s);
      const c = await ceremony(s);
      const r = await auth.assert({ challenge: c.challenge, origin: origin(ACME), uv: true });
      const base = { response: r, challenge: c.challenge, nonce: c.nonce, expect: c.expect };
      await expect(verifyUserAssertion(s, { ...base, origin: "https://approve-acme.example.test.evil.test", rpID: ACME })).rejects.toThrow("papers-please: invalid_request");
      await expect(verifyUserAssertion(s, { ...base, origin: origin(BETA), rpID: ACME })).rejects.toThrow("papers-please: invalid_request");
    });
  });

  it("a malformed response is a fixed refusal", async () => {
    await inUserDo(async (s) => {
      await enrol(s);
      const c = await ceremony(s);
      for (const response of [null, 5, {}, { id: 7 }, { id: "x".repeat(2000), rawId: "x".repeat(2000) }]) {
        expect(await verify(s, response, c)).toEqual({ ok: false, reason: "malformed" });
      }
    });
  });
});
