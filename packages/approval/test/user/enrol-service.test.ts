// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { b64urlDecode } from "../../src/util/bytes";
import {
  enrolServiceRpc,
  ENROL_RP_NAME,
  type EnrolServiceRpc,
} from "../../src/user/enrol-service";
import { list } from "../../src/user/credentials";
import { listOwn, writeGrant } from "../../src/user/grants";
import { newApprovalId, newId } from "../../src/util/ids";
import { SoftAuthenticator } from "../support/softauth";
import { recordingPort } from "./approval-fixtures";
import { inUserDo, newHarnessStub, testClock, TEST_WHO, type TestClock } from "./support";

const HOST = "approve-acme.example.test";
const ORIGIN = `https://${HOST}`;
const IDREF = "1".repeat(64);
const TICKET_HASH = "a".repeat(64);

/** The service over one harness object, one RPC call per `runInDurableObject`, like a stub. */
function service(stub = newHarnessStub(), clock: TestClock = testClock(), who: { tenant: string; userId: string } = TEST_WHO): EnrolServiceRpc {
  return new Proxy({} as EnrolServiceRpc, {
    get: (_t, name: string) =>
      (...args: unknown[]) =>
        inUserDo((s) => (enrolServiceRpc(s, { auditPort: recordingPort() }) as unknown as Record<string, (...a: unknown[]) => unknown>)[name]!(...args), { stub, clock, who }),
  });
}

/** The success arm of a begin result (fails the test otherwise). */
function must<T extends { ok: boolean }>(r: T): Extract<T, { ok: true }> {
  if (!r.ok) throw new Error(`begin refused: ${JSON.stringify(r)}`);
  return r as Extract<T, { ok: true }>;
}

/** Test-only: sets a stored sign counter directly (models a cloned authenticator lagging behind). */
async function setCounter(stub: DurableObjectStub, id: string, n: number, who = TEST_WHO): Promise<void> {
  await inUserDo((s) => void s.storage.sql.exec("UPDATE credential SET signCount = ? WHERE credentialId = ?", n, id), { stub, who });
}

async function registerWith(auth: SoftAuthenticator, options: { challenge: string; user: { id: string } }) {
  return auth.register({ challenge: options.challenge, origin: ORIGIN, userId: b64urlDecode(options.user.id), uv: true, fmt: "none" });
}

/** Enrols a first passkey through the ticket path; returns the authenticator. */
async function enrolFirst(svc: EnrolServiceRpc, kind: "enrol" | "recover" = "enrol", ticketHash = TICKET_HASH): Promise<SoftAuthenticator> {
  const auth = await SoftAuthenticator.create(HOST);
  const begun = must(await svc.beginRegistration({ identityRef: IDREF, ticketHash, rpID: HOST, userName: "alice@example.test" }));
  const response = await registerWith(auth, begun.options);
  const r = await svc.commitRegistration({ identityRef: IDREF, ticketHash, kind, nonce: begun.nonce, response, rpID: HOST, origin: ORIGIN, label: "Phone" });
  expect(r).toMatchObject({ ok: true, usable: 1 });
  return auth;
}

describe("ticket registration (enrol and recover)", () => {
  it("options follow section 5.8: resident key, UV required, attestation none, user.id = userId, excludeCredentials = existing ids", async () => {
    const svc = service();
    const first = await enrolFirst(svc);
    const begun = must(await svc.beginRegistration({ identityRef: IDREF, ticketHash: "b".repeat(64), rpID: HOST, userName: "alice@example.test" }));
    const o = begun.options;
    expect(o.rp).toEqual({ id: HOST, name: ENROL_RP_NAME });
    expect(o.user.id).toBe(TEST_WHO.userId);
    expect(o.authenticatorSelection).toMatchObject({ residentKey: "required", userVerification: "required" });
    expect(o.attestation).toBe("none");
    expect(o.excludeCredentials?.map((c) => c.id)).toEqual([first.id]);
  });

  it("checkRegistration verifies without writing; commit stores the credential and spends the nonce", async () => {
    const svc = service();
    const auth = await SoftAuthenticator.create(HOST);
    const begun = must(await svc.beginRegistration({ identityRef: IDREF, ticketHash: TICKET_HASH, rpID: HOST, userName: "a" }));
    const response = await registerWith(auth, begun.options);
    const input = { identityRef: IDREF, ticketHash: TICKET_HASH, kind: "enrol" as const, nonce: begun.nonce, response, rpID: HOST, origin: ORIGIN, label: "Phone" };
    expect(await svc.checkRegistration(input)).toEqual({ ok: true });
    expect(await svc.checkRegistration(input)).toEqual({ ok: true });
    expect(await svc.commitRegistration(input)).toMatchObject({ ok: true, usable: 1, credentialId: auth.id });
    expect(await svc.commitRegistration(input)).toEqual({ ok: false, reason: "replay" });
    expect(await svc.checkRegistration(input)).toEqual({ ok: false, reason: "replay" });
  });

  it("a registration bound to another ticket or identity is refused", async () => {
    const svc = service();
    const auth = await SoftAuthenticator.create(HOST);
    const begun = must(await svc.beginRegistration({ identityRef: IDREF, ticketHash: TICKET_HASH, rpID: HOST, userName: "a" }));
    const response = await registerWith(auth, begun.options);
    const base = { identityRef: IDREF, ticketHash: TICKET_HASH, kind: "enrol" as const, nonce: begun.nonce, response, rpID: HOST, origin: ORIGIN, label: "Phone" };
    expect(await svc.commitRegistration({ ...base, ticketHash: "c".repeat(64) })).toEqual({ ok: false, reason: "replay" });
    expect(await svc.commitRegistration({ ...base, identityRef: "2".repeat(64) })).toEqual({ ok: false, reason: "replay" });
    expect(await svc.commitRegistration(base)).toMatchObject({ ok: true });
  });

  it("a registration without user verification is refused and stores nothing", async () => {
    const stub = newHarnessStub();
    const svc = service(stub);
    const auth = await SoftAuthenticator.create(HOST);
    const begun = must(await svc.beginRegistration({ identityRef: IDREF, ticketHash: TICKET_HASH, rpID: HOST, userName: "a" }));
    const response = await auth.register({ challenge: begun.options.challenge, origin: ORIGIN, userId: b64urlDecode(begun.options.user.id), uv: false, fmt: "none" });
    const r = await svc.commitRegistration({ identityRef: IDREF, ticketHash: TICKET_HASH, kind: "enrol", nonce: begun.nonce, response, rpID: HOST, origin: ORIGIN, label: "x" });
    expect(r).toEqual({ ok: false, reason: "not_verified" });
    expect(await inUserDo((s) => list(s).length, { stub })).toBe(0);
  });

  it("recovery deletes every old credential and revokes every grant in the same transaction as the add", async () => {
    const stub = newHarnessStub();
    const clock = testClock();
    const svc = service(stub, clock);
    await enrolFirst(svc);
    await inUserDo(
      (s) => {
        writeGrant(s.storage, {
          approvalId: newApprovalId(),
          deployment: "gmail-test",
          principal: "p",
          capability: "gmail:send",
          targetKey: "t".repeat(64),
          sessionRef: "s",
          requestDigest: "r".repeat(64),
          displayDigest: "d".repeat(64),
          grant: "once",
          approvedAt: s.now(),
        });
      },
      { stub, clock },
    );
    const fresh = await enrolFirst(svc, "recover", "d".repeat(64));
    const after = await inUserDo(
      (s) => ({
        creds: list(s).map((c) => [c.credentialId, c.enrolledVia]),
        live: listOwn(s.storage, s.now()),
        revokedBy: s.storage.sql.exec<{ revokedBy: string | null }>('SELECT revokedBy FROM "grant"').toArray().map((r) => r.revokedBy),
      }),
      { stub, clock },
    );
    expect(after.creds).toEqual([[fresh.id, "recover"]]);
    expect(after.live).toEqual([]);
    expect(after.revokedBy).toEqual(["recovery"]);
  });

  it("a refused add (duplicate credential id) rolls back and spends nothing", async () => {
    const stub = newHarnessStub();
    const svc = service(stub);
    const old = await enrolFirst(svc);
    // re-registering the same authenticator collides with its own id: the add throws inside the transaction
    const begun = must(await svc.beginRegistration({ identityRef: IDREF, ticketHash: "e".repeat(64), rpID: HOST, userName: "a" }));
    const response = await registerWith(old, begun.options);
    const r = await svc.commitRegistration({ identityRef: IDREF, ticketHash: "e".repeat(64), kind: "enrol", nonce: begun.nonce, response, rpID: HOST, origin: ORIGIN, label: "x" });
    expect(r).toEqual({ ok: false, reason: "rejected" });
    expect(await inUserDo((s) => list(s).map((c) => c.credentialId), { stub })).toEqual([old.id]);
  });
});

describe("add a passkey (E1)", () => {
  it("is refused when the user has no usable passkey", async () => {
    const svc = service();
    expect(await svc.beginAddPasskey({ identityRef: IDREF, rpID: HOST, userName: "a" })).toEqual({ ok: false, reason: "no_passkey" });
  });

  it("needs an assertion from this user's own passkey, then registers; both nonces are spent together", async () => {
    const svc = service();
    const existing = await enrolFirst(svc);
    const begun = must(await svc.beginAddPasskey({ identityRef: IDREF, rpID: HOST, userName: "a" }));
    expect(begun.assertion.allowCredentials?.map((c) => c.id)).toEqual([existing.id]);
    const assertion = await existing.assert({ challenge: begun.assertion.challenge, origin: ORIGIN, uv: true });
    const next = await SoftAuthenticator.create(HOST);
    const registration = await registerWith(next, begun.registration);
    const input = { identityRef: IDREF, rpID: HOST, origin: ORIGIN, assertNonce: begun.assertNonce, assertion, registerNonce: begun.registerNonce, registration, label: "Laptop" };
    expect(await svc.finishAddPasskey(input)).toMatchObject({ ok: true, usable: 2, credentialId: next.id });
    expect(await svc.finishAddPasskey(input)).toEqual({ ok: false, reason: "replay" });
  });

  it("an assertion by another user's credential cannot add a passkey", async () => {
    const mallory = { tenant: "acme", userId: newId() };
    const victim = service();
    await enrolFirst(victim);
    const attacker = service(newHarnessStub(), testClock(), mallory);
    const malloryAuth = await enrolFirst(attacker);
    const begun = must(await victim.beginAddPasskey({ identityRef: IDREF, rpID: HOST, userName: "a" }));
    const assertion = await malloryAuth.assert({ challenge: begun.assertion.challenge, origin: ORIGIN, uv: true });
    const registration = await registerWith(await SoftAuthenticator.create(HOST), begun.registration);
    const r = await victim.finishAddPasskey({ identityRef: IDREF, rpID: HOST, origin: ORIGIN, assertNonce: begun.assertNonce, assertion, registerNonce: begun.registerNonce, registration, label: "x" });
    expect(r).toEqual({ ok: false, reason: "unknown_credential" });
  });

  it("a bad registration spends neither nonce, so the assertion cannot be reused for another key later", async () => {
    const stub = newHarnessStub();
    const svc = service(stub);
    const existing = await enrolFirst(svc);
    const begun = must(await svc.beginAddPasskey({ identityRef: IDREF, rpID: HOST, userName: "a" }));
    const assertion = await existing.assert({ challenge: begun.assertion.challenge, origin: ORIGIN, uv: true });
    const next = await SoftAuthenticator.create(HOST);
    const bad = await next.register({ challenge: begun.registration.challenge, origin: ORIGIN, userId: b64urlDecode(begun.registration.user.id), uv: false, fmt: "none" });
    const base = { identityRef: IDREF, rpID: HOST, origin: ORIGIN, assertNonce: begun.assertNonce, assertion, registerNonce: begun.registerNonce, label: "x" };
    expect(await svc.finishAddPasskey({ ...base, registration: bad })).toEqual({ ok: false, reason: "not_verified" });
    expect(await inUserDo((s) => list(s).length, { stub })).toBe(1);
  });

  it("an assertion made over the registration challenge is refused (the two challenges differ)", async () => {
    const svc = service();
    const existing = await enrolFirst(svc);
    const begun = must(await svc.beginAddPasskey({ identityRef: IDREF, rpID: HOST, userName: "a" }));
    expect(begun.registration.challenge).not.toBe(begun.assertion.challenge);
    const assertion = await existing.assert({ challenge: begun.registration.challenge, origin: ORIGIN, uv: true });
    const registration = await registerWith(await SoftAuthenticator.create(HOST), begun.registration);
    const r = await svc.finishAddPasskey({ identityRef: IDREF, rpID: HOST, origin: ORIGIN, assertNonce: begun.assertNonce, assertion, registerNonce: begun.registerNonce, registration, label: "x" });
    expect(r).toEqual({ ok: false, reason: "not_verified" });
  });
});

describe("remove a passkey", () => {
  async function twoKeys(stub = newHarnessStub()) {
    const svc = service(stub);
    const a = await enrolFirst(svc);
    const begun = must(await svc.beginAddPasskey({ identityRef: IDREF, rpID: HOST, userName: "a" }));
    const b = await SoftAuthenticator.create(HOST);
    await svc.finishAddPasskey({
      identityRef: IDREF,
      rpID: HOST,
      origin: ORIGIN,
      assertNonce: begun.assertNonce,
      assertion: await a.assert({ challenge: begun.assertion.challenge, origin: ORIGIN, uv: true }),
      registerNonce: begun.registerNonce,
      registration: await registerWith(b, begun.registration),
      label: "Second",
    });
    return { svc, a, b, stub };
  }

  it("needs an assertion bound to the credential being removed", async () => {
    const { svc, a, b, stub } = await twoKeys();
    const begun = (await svc.beginRemovePasskey({ identityRef: IDREF, rpID: HOST, credentialId: b.id }))!;
    const assertion = await a.assert({ challenge: begun.options.challenge, origin: ORIGIN, uv: true });
    // the same assertion presented to remove another credential does not verify
    expect(await svc.finishRemovePasskey({ identityRef: IDREF, rpID: HOST, origin: ORIGIN, credentialId: a.id, nonce: begun.nonce, assertion })).toEqual({ ok: false, reason: "replay" });
    expect(await svc.finishRemovePasskey({ identityRef: IDREF, rpID: HOST, origin: ORIGIN, credentialId: b.id, nonce: begun.nonce, assertion })).toEqual({ ok: true, usable: 1 });
    expect(await inUserDo((s) => list(s).map((c) => c.credentialId), { stub })).toEqual([a.id]);
  });

  it("refuses to remove the last usable passkey", async () => {
    const svc = service();
    const a = await enrolFirst(svc);
    expect(await svc.beginRemovePasskey({ identityRef: IDREF, rpID: HOST, credentialId: a.id })).toBeNull();
  });

  it("an unknown credential id cannot be targeted", async () => {
    const { svc } = await twoKeys();
    expect(await svc.beginRemovePasskey({ identityRef: IDREF, rpID: HOST, credentialId: "nope" })).toBeNull();
  });
});

describe("link assertion", () => {
  it("verifies an assertion over the link binding and spends the nonce", async () => {
    const svc = service();
    const a = await enrolFirst(svc);
    const binding = { codeHash: "c".repeat(64), deployment: "gmail-test", principal: "p-1" };
    const begun = (await svc.beginLinkAssertion({ identityRef: IDREF, rpID: HOST, ...binding }))!;
    const assertion = await a.assert({ challenge: begun.options.challenge, origin: ORIGIN, uv: true });
    const base = { identityRef: IDREF, rpID: HOST, origin: ORIGIN, nonce: begun.nonce, assertion };
    expect(await svc.finishLinkAssertion({ ...base, ...binding, principal: "p-2" })).toEqual({ ok: false, reason: "replay" });
    expect(await svc.finishLinkAssertion({ ...base, ...binding })).toEqual({ ok: true });
    expect(await svc.finishLinkAssertion({ ...base, ...binding })).toEqual({ ok: false, reason: "replay" });
  });

  it("is refused without any usable passkey", async () => {
    const svc = service();
    expect(await svc.beginLinkAssertion({ identityRef: IDREF, rpID: HOST, codeHash: "c".repeat(64), deployment: "d", principal: "p" })).toBeNull();
  });
});

describe("object binding", () => {
  it("every method checks the object's owner (Q18)", async () => {
    const stub = newHarnessStub();
    await service(stub).beginAddPasskey({ identityRef: IDREF, rpID: HOST, userName: "a" });
    await expect(service(stub, testClock(), { tenant: "acme", userId: newId() }).beginAddPasskey({ identityRef: IDREF, rpID: HOST, userName: "a" })).rejects.toThrow(
      "papers-please: wrong_object",
    );
  });
});

describe("counter faults (S1)", () => {
  it("add, remove and link report the suspended credential and the usable count left", async () => {
    const stub = newHarnessStub();
    const svc = service(stub);
    const a = await enrolFirst(svc);
    // a second key so a remove ceremony can start
    const add = must(await svc.beginAddPasskey({ identityRef: IDREF, rpID: HOST, userName: "a" }));
    const b = await SoftAuthenticator.create(HOST);
    await svc.finishAddPasskey({
      identityRef: IDREF, rpID: HOST, origin: ORIGIN,
      assertNonce: add.assertNonce, assertion: await a.assert({ challenge: add.assertion.challenge, origin: ORIGIN, uv: true }),
      registerNonce: add.registerNonce, registration: await registerWith(b, add.registration), label: "b",
    });
    // a lags behind its stored counter: its next assertion is a clone signal
    await setCounter(stub, a.id, 1000);
    const rm = (await svc.beginRemovePasskey({ identityRef: IDREF, rpID: HOST, credentialId: b.id }))!;
    const assertion = await a.assert({ challenge: rm.options.challenge, origin: ORIGIN, uv: true });
    expect(await svc.finishRemovePasskey({ identityRef: IDREF, rpID: HOST, origin: ORIGIN, credentialId: b.id, nonce: rm.nonce, assertion })).toEqual({
      ok: false,
      reason: "counter",
      usable: 1,
      credentialId: a.id,
    });
    // b (still usable) lags too: link and add report the same shape
    await setCounter(stub, b.id, 1000);
    const binding = { codeHash: "c".repeat(64), deployment: "gmail-test", principal: "p" };
    const ln = (await svc.beginLinkAssertion({ identityRef: IDREF, rpID: HOST, ...binding }))!;
    const la = await b.assert({ challenge: ln.options.challenge, origin: ORIGIN, uv: true });
    expect(await svc.finishLinkAssertion({ identityRef: IDREF, rpID: HOST, origin: ORIGIN, nonce: ln.nonce, assertion: la, ...binding })).toEqual({
      ok: false,
      reason: "counter",
      usable: 0,
      credentialId: b.id,
    });
  });

  it("add-passkey reports a counter fault the same way", async () => {
    const stub = newHarnessStub();
    const svc = service(stub);
    const a = await enrolFirst(svc);
    await setCounter(stub, a.id, 1000);
    const add = must(await svc.beginAddPasskey({ identityRef: IDREF, rpID: HOST, userName: "a" }));
    const r = await svc.finishAddPasskey({
      identityRef: IDREF, rpID: HOST, origin: ORIGIN,
      assertNonce: add.assertNonce, assertion: await a.assert({ challenge: add.assertion.challenge, origin: ORIGIN, uv: true }),
      registerNonce: add.registerNonce, registration: await registerWith(await SoftAuthenticator.create(HOST), add.registration), label: "x",
    });
    expect(r).toEqual({ ok: false, reason: "counter", usable: 0, credentialId: a.id });
  });
});

describe("a checked ticket registration cannot be displaced (S2)", () => {
  it("after checkRegistration, a new enrol or add-passkey begin is refused until the nonce lifetime has passed", async () => {
    const clock = testClock();
    const stub = newHarnessStub();
    const svc = service(stub, clock);
    await enrolFirst(svc);
    const auth = await SoftAuthenticator.create(HOST);
    const begun = must(await svc.beginRegistration({ identityRef: IDREF, ticketHash: "f".repeat(64), rpID: HOST, userName: "a" }));
    const response = await registerWith(auth, begun.options);
    const input = { identityRef: IDREF, ticketHash: "f".repeat(64), kind: "recover" as const, nonce: begun.nonce, response, rpID: HOST, origin: ORIGIN, label: "x" };
    expect(await svc.checkRegistration(input)).toEqual({ ok: true });
    expect(await svc.beginRegistration({ identityRef: IDREF, ticketHash: "f".repeat(64), rpID: HOST, userName: "a" })).toEqual({ ok: false, reason: "in_progress" });
    expect(await svc.beginAddPasskey({ identityRef: IDREF, rpID: HOST, userName: "a" })).toEqual({ ok: false, reason: "in_progress" });
    // the commit still finds its nonce
    expect(await svc.commitRegistration(input)).toMatchObject({ ok: true });
    // and once committed, ceremonies can start again at once
    expect(await svc.beginAddPasskey({ identityRef: IDREF, rpID: HOST, userName: "a" })).toMatchObject({ ok: true });
  });

  it("an abandoned check stops blocking once the nonce lifetime has passed", async () => {
    const clock = testClock();
    const svc = service(newHarnessStub(), clock);
    const auth = await SoftAuthenticator.create(HOST);
    const begun = must(await svc.beginRegistration({ identityRef: IDREF, ticketHash: TICKET_HASH, rpID: HOST, userName: "a" }));
    const response = await registerWith(auth, begun.options);
    await svc.checkRegistration({ identityRef: IDREF, ticketHash: TICKET_HASH, kind: "enrol", nonce: begun.nonce, response, rpID: HOST, origin: ORIGIN, label: "x" });
    clock.advance(60_000);
    expect(await svc.beginRegistration({ identityRef: IDREF, ticketHash: TICKET_HASH, rpID: HOST, userName: "a" })).toMatchObject({ ok: true });
  });

  it("another identity is not blocked", async () => {
    const svc = service();
    const auth = await SoftAuthenticator.create(HOST);
    const begun = must(await svc.beginRegistration({ identityRef: IDREF, ticketHash: TICKET_HASH, rpID: HOST, userName: "a" }));
    const response = await registerWith(auth, begun.options);
    await svc.checkRegistration({ identityRef: IDREF, ticketHash: TICKET_HASH, kind: "enrol", nonce: begun.nonce, response, rpID: HOST, origin: ORIGIN, label: "x" });
    expect(await svc.beginRegistration({ identityRef: "2".repeat(64), ticketHash: TICKET_HASH, rpID: HOST, userName: "a" })).toMatchObject({ ok: true });
  });
});

// Standing approvals Card E fix round 1 (SA-R29b, spec §5.7 threat 8): recovery ends every standing approval too.
describe("recovery ends standing approvals (SA-R29)", () => {
  it("recovery revokes every live standing row (recovered, one line each) and every staged creation in the same transaction", async () => {
    const { configuredRaw, makeRow, providerMatcher } = await import("./standing-fixtures");
    const { listHistory } = await import("../../src/user/history");
    const stub = newHarnessStub();
    const clock = testClock();
    const svc = service(stub, clock);
    await enrolFirst(svc);
    const ids = await inUserDo(
      async (s) => {
        const a = await makeRow(s, configuredRaw(providerMatcher()));
        const b = await makeRow(s, configuredRaw(providerMatcher({ principal: "other" })));
        s.storage.sql.exec("INSERT INTO standing_begin (nonce, approvalId, spec, specDigest, expiresAt) VALUES ('n1', NULL, '{}', ?, ?)", "0".repeat(64), s.now() + 60_000);
        return [a.standingId, b.standingId];
      },
      { stub, clock },
    );
    await enrolFirst(svc, "recover", "d".repeat(64));
    const after = await inUserDo(
      (s) => ({
        rows: s.storage.sql.exec<{ standingId: string; revokedBy: string | null }>("SELECT standingId, revokedBy FROM standing ORDER BY createdAt, standingId").toArray(),
        begun: s.storage.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM standing_begin").one().n,
        revokedLines: listHistory(s, 100).filter((h) => h.event === "standing.revoked").map((h) => [h.entry.actor?.subject, h.entry.state]),
        alarm: s.storage.getAlarm(),
      }),
      { stub, clock },
    );
    expect(after.rows.map((r) => r.revokedBy)).toEqual(["recovered", "recovered"]);
    expect(after.begun).toBe(0);
    expect(after.revokedLines.sort()).toEqual(ids.map((id) => [id, "recovered"]).sort());
    expect(await after.alarm).not.toBeNull();
  });
});
