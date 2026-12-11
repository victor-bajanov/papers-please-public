// SPDX-License-Identifier: BUSL-1.1
import { afterEach, describe, expect, it, vi } from "vitest";
import { DEVICES_JS } from "../../../src/site/assets/devices-js";
import { ENROL_ROUTES, enrolBegin, enrolFinish, enrolPage } from "../../../src/site/routes/enrol";
import { list } from "../../../src/user/credentials";
import { listOwn, writeGrant } from "../../../src/user/grants";
import { newApprovalId, newTicket } from "../../../src/util/ids";
import { inUserDo } from "../../user/support";
import { createWith, authenticator, identity, readJson, World } from "./support";

const ALICE = identity("sub-alice", "alice@example.test");
const BOB = identity("sub-bob", "bob@example.test");

async function newUser(w: World, email: string): Promise<string> {
  return (await w.tenantDo.createUser({ email, role: "user" })).userId;
}

async function ticketFor(w: World, userId: string, kind: "enrol" | "recover" = "enrol"): Promise<string> {
  return (await w.tenantDo.issueTicket({ userId, kind, issuedBy: "admin" })).secret;
}

/** Runs begin and finish for `id` with `ticket`; returns the finish response and the authenticator. */
async function enrol(w: World, id: typeof ALICE, ticket: string, opts: { label?: string } = {}) {
  const begin = await enrolBegin(await w.post(id, "/enrol/begin", "enrol", { ticket }), await w.ctx(id));
  if (begin.status !== 200) return { begin, finish: null, auth: null };
  const b = await readJson(begin);
  const auth = await authenticator(w);
  const response = await createWith(auth, w, b.options as never);
  const finish = await enrolFinish(
    await w.post(id, "/enrol/finish", "enrol", { ticket, nonce: b.nonce, response, ...(opts.label ? { label: opts.label } : {}) }),
    await w.ctx(id),
  );
  return { begin, finish, auth };
}

describe("/enrol", () => {
  it("routes: GET page and two POSTs, reachable by an unlinked identity", () => {
    expect(ENROL_ROUTES.map((r) => [r.method, r.path, r.access, "allowUnlinked" in r && r.allowUnlinked])).toEqual([
      ["GET", "/enrol", "authenticated", true],
      ["POST", "/enrol/begin", "authenticated", true],
      ["POST", "/enrol/finish", "authenticated", true],
    ]);
  });

  it("registration with an Access session and no ticket or assertion is refused (E1)", async () => {
    const w = new World();
    await newUser(w, "alice@example.test");
    const ctx = await w.ctx(ALICE);
    for (const body of [{}, { ticket: "" }, { ticket: newTicket() }, { ticket: 42 }]) {
      const r = await enrolBegin(await w.post(ALICE, "/enrol/begin", "enrol", body), ctx);
      expect(r.status).toBe(404);
    }
    const f = await enrolFinish(await w.post(ALICE, "/enrol/finish", "enrol", { nonce: newTicket(), response: {} }), ctx);
    expect(f.status).toBe(404);
    expect((await w.tenantDo.listUsers())[0]!.enrolled).toBe(false);
  });

  it("every POST needs the CSRF token, the tenant origin and Sec-Fetch-Site", async () => {
    const w = new World();
    const userId = await newUser(w, "alice@example.test");
    const ticket = await ticketFor(w, userId);
    const ctx = await w.ctx(ALICE);
    expect((await enrolBegin(await w.post(ALICE, "/enrol/begin", "enrol", { ticket }, { csrf: null }), ctx)).status).toBe(403);
    expect((await enrolBegin(await w.post(ALICE, "/enrol/begin", "devices", { ticket }), ctx)).status).toBe(403);
    const cross = await w.post(ALICE, "/enrol/begin", "enrol", { ticket });
    const req = new Request(cross, { headers: { ...Object.fromEntries(cross.headers), "Sec-Fetch-Site": "cross-site" } });
    expect((await enrolBegin(req, ctx)).status).toBe(403);
    expect((await enrolBegin(w.get("/enrol/begin"), ctx)).status).toBe(405);
  });

  it("first enrol links the identity when email matches", async () => {
    const w = new World();
    const userId = await newUser(w, "alice@example.test");
    const ticket = await ticketFor(w, userId);
    const { finish, auth } = await enrol(w, ALICE, ticket, { label: "My phone" });
    expect(finish!.status).toBe(200);
    expect(await readJson(finish!)).toEqual({ ok: true, next: "/devices" });
    expect((await w.tenantDo.resolveIdentity(ALICE.issuer, ALICE.subject))?.userId).toBe(userId);
    const u = (await w.tenantDo.getUser(userId))!;
    expect(u.enrolled).toBe(true);
    expect(u.credentialCount).toBe(1);
    const creds = await inUserDo((s) => list(s), { stub: w.userStub(userId), who: { tenant: "acme", userId } });
    expect(creds.map((c) => [c.credentialId, c.label, c.enrolledVia])).toEqual([[auth!.id, "My phone", "enrol"]]);
  });

  it("first enrol refuses when the email does not match, and the ticket stays usable", async () => {
    const w = new World();
    const userId = await newUser(w, "alice@example.test");
    const ticket = await ticketFor(w, userId);
    const r = await enrol(w, identity("sub-x", "mallory@example.test"), ticket);
    expect(r.begin.status).toBe(404);
    expect(await readJson(r.begin)).toEqual({ error: "not_found" });
    // an identity without email, or with a look-alike email, is refused too
    expect((await enrol(w, identity("sub-y"), ticket)).begin.status).toBe(404);
    expect((await enrol(w, identity("sub-z", "alice@example.test​"), ticket)).begin.status).toBe(404);
    expect((await enrol(w, ALICE, ticket)).finish!.status).toBe(200);
  });

  it("a first-link email must already be NFC and free of control or bidi characters (decision 35)", async () => {
    const w = new World();
    const userId = await newUser(w, "jos\u00e9@example.test");
    const ticket = await ticketFor(w, userId);
    for (const email of ["jose\u0301@example.test", "\u202ejos\u00e9@example.test", "jos\u00e9@example.test\u0000"]) {
      expect((await enrol(w, identity(`sub-${email.length}`, email), ticket)).begin.status).toBe(404);
    }
    expect((await enrol(w, identity("sub-jose", "JOS\u00c9@example.test"), ticket)).finish!.status).toBe(200);
  });

  it("a ticket for user A under user B's identity is refused (E2)", async () => {
    const w = new World();
    const alice = await newUser(w, "alice@example.test");
    const bob = await newUser(w, "bob@example.test");
    const bobTicket = await ticketFor(w, bob);
    expect((await enrol(w, BOB, bobTicket)).finish!.status).toBe(200);
    const aliceTicket = await ticketFor(w, alice);
    // Bob is now linked: his identity resolves to Bob, so Alice's ticket is refused at begin…
    const r = await enrol(w, BOB, aliceTicket);
    expect(r.begin.status).toBe(404);
    // …and at finish, even with a nonce obtained by Alice's own begin
    const begin = await readJson(await enrolBegin(await w.post(ALICE, "/enrol/begin", "enrol", { ticket: aliceTicket }), await w.ctx(ALICE)));
    const response = await createWith(await authenticator(w), w, begin.options as never);
    const f = await enrolFinish(await w.post(BOB, "/enrol/finish", "enrol", { ticket: aliceTicket, nonce: begin.nonce, response }), await w.ctx(BOB));
    expect(f.status).toBe(404);
    expect((await w.tenantDo.getUser(alice))!.enrolled).toBe(false);
  });

  it("a ticket cannot be redeemed twice, after expiry, or (recovery) before +1 h (E3)", async () => {
    const w = new World();
    const alice = await newUser(w, "alice@example.test");
    const t1 = await ticketFor(w, alice);
    expect((await enrol(w, ALICE, t1)).finish!.status).toBe(200);
    const again = await enrol(w, ALICE, t1);
    expect(again.begin.status).toBe(410);
    expect(await readJson(again.begin)).toEqual({ error: "used" });

    const bob = await newUser(w, "bob@example.test");
    const t2 = await ticketFor(w, bob);
    w.clock.advance(15 * 60_000);
    const late = await enrol(w, BOB, t2);
    expect(late.begin.status).toBe(410);
    expect(await readJson(late.begin)).toEqual({ error: "expired" });

    const rec = await ticketFor(w, alice, "recover");
    const early = await enrol(w, ALICE, rec);
    expect(early.begin.status).toBe(409);
    expect(await readJson(early.begin)).toEqual({ error: "not_yet_valid" });
    w.clock.advance(60 * 60_000);
    expect((await enrol(w, ALICE, rec)).finish!.status).toBe(200);
  });

  it("two finishes racing on one ticket: only one registers", async () => {
    const w = new World();
    const alice = await newUser(w, "alice@example.test");
    const ticket = await ticketFor(w, alice);
    const b = await readJson(await enrolBegin(await w.post(ALICE, "/enrol/begin", "enrol", { ticket }), await w.ctx(ALICE)));
    const response = await createWith(await authenticator(w), w, b.options as never);
    const body = { ticket, nonce: b.nonce, response };
    const [x, y] = await Promise.all([
      enrolFinish(await w.post(ALICE, "/enrol/finish", "enrol", body), await w.ctx(ALICE)),
      enrolFinish(await w.post(ALICE, "/enrol/finish", "enrol", body), await w.ctx(ALICE)),
    ]);
    expect([x.status, y.status].sort()).toEqual([200, 410]);
    expect((await w.tenantDo.getUser(alice))!.credentialCount).toBe(1);
  });

  it("the ticket is consumed only after the registration verifies (decision 26)", async () => {
    const w = new World();
    const alice = await newUser(w, "alice@example.test");
    const ticket = await ticketFor(w, alice);
    const b = await readJson(await enrolBegin(await w.post(ALICE, "/enrol/begin", "enrol", { ticket }), await w.ctx(ALICE)));
    const bad = await createWith(await authenticator(w), w, b.options as never, false);
    const f = await enrolFinish(await w.post(ALICE, "/enrol/finish", "enrol", { ticket, nonce: b.nonce, response: bad }), await w.ctx(ALICE));
    expect(f.status).toBe(400);
    expect(await readJson(f)).toEqual({ error: "passkey_refused", reason: "not_verified" });
    expect((await w.tenantDo.getUser(alice))!.enrolled).toBe(false);
    expect((await enrol(w, ALICE, ticket)).finish!.status).toBe(200);
  });

  it("a failure after consumption leaves the ticket spent (fail closed)", async () => {
    const w = new World();
    const alice = await newUser(w, "alice@example.test");
    const ticket = await ticketFor(w, alice);
    const b = await readJson(await enrolBegin(await w.post(ALICE, "/enrol/begin", "enrol", { ticket }), await w.ctx(ALICE)));
    const response = await createWith(await authenticator(w), w, b.options as never);
    const ctx = await w.ctx(ALICE);
    const real = ctx.user.forUser;
    ctx.user = {
      ...ctx.user,
      forUser: (u: string) => ({ ...bindUser(real(u)), commitRegistration: async () => Promise.reject(new Error("boom")) }),
    } as never;
    const f = await enrolFinish(await w.post(ALICE, "/enrol/finish", "enrol", { ticket, nonce: b.nonce, response }), ctx);
    expect(f.status).toBe(500);
    expect(await readJson(f)).toEqual({ error: "ticket_spent" });
    expect((await enrol(w, ALICE, ticket)).begin.status).toBe(410);
  });

  it("recovery deletes old credentials and revokes grants", async () => {
    const w = new World();
    const alice = await newUser(w, "alice@example.test");
    const first = await enrol(w, ALICE, await ticketFor(w, alice));
    await inUserDo(
      (s) =>
        writeGrant(s.storage, {
          approvalId: newApprovalId(),
          deployment: "gmail-test",
          principal: "p",
          capability: "gmail:send",
          targetKey: "t".repeat(64),
          sessionRef: "s",
          requestDigest: "r".repeat(64),
          displayDigest: "d".repeat(64),
          grant: { reuseSeconds: 600 },
          approvedAt: s.now(),
        }),
      { stub: w.userStub(alice), clock: w.clock, who: { tenant: "acme", userId: alice } },
    );
    const rec = await ticketFor(w, alice, "recover");
    w.clock.advance(60 * 60_000);
    const r = await enrol(w, ALICE, rec);
    expect(r.finish!.status).toBe(200);
    const after = await inUserDo((s) => ({ creds: list(s), live: listOwn(s.storage, s.now()), revokedBy: revokedBy(s.storage) }), {
      stub: w.userStub(alice),
      clock: w.clock,
      who: { tenant: "acme", userId: alice },
    });
    expect(after.creds.map((c) => [c.credentialId, c.enrolledVia])).toEqual([[r.auth!.id, "recover"]]);
    expect(after.creds.some((c) => c.credentialId === first.auth!.id)).toBe(false);
    expect(after.live).toEqual([]);
    expect(after.revokedBy).toEqual(["recovery"]);
    expect((await w.tenantDo.getUser(alice))!.credentialCount).toBe(1);
  });

  it("a recovery ticket never creates an identity link", async () => {
    const w = new World();
    const alice = await newUser(w, "alice@example.test");
    await enrol(w, ALICE, await ticketFor(w, alice));
    const rec = await ticketFor(w, alice, "recover");
    w.clock.advance(60 * 60_000);
    // the same email under a different subject is not linked by a recovery ticket
    expect((await enrol(w, identity("sub-alice-2", "alice@example.test"), rec)).begin.status).toBe(404);
  });

  it("the ticket never appears in a URL the server sees", async () => {
    const w = new World();
    const alice = await newUser(w, "alice@example.test");
    const ticket = await ticketFor(w, alice);
    const page = await enrolPage(w.get(`/enrol?ticket=${ticket}`), await w.ctx(ALICE, `/enrol?ticket=${ticket}`));
    expect(page.status).toBe(200);
    expect(await page.text()).not.toContain(ticket);
    // a ticket in the query string of a POST is never read
    const req = await w.post(ALICE, `/enrol/begin?ticket=${ticket}`, "enrol", {});
    expect((await enrolBegin(req, await w.ctx(ALICE))).status).toBe(404);
    // the page script takes it from the fragment, clears the fragment and POSTs it in a JSON body
    expect(DEVICES_JS).toContain("location.hash");
    expect(DEVICES_JS).toContain("history.replaceState");
    expect(DEVICES_JS).not.toMatch(/[?&]ticket=/);
  });

  it("the page explains NotAllowedError as a passkey that may already exist (phase 0 note)", async () => {
    const w = new World();
    const html = await (await enrolPage(w.get("/enrol"), await w.ctx(ALICE))).text();
    expect(html).toContain("may already have a passkey for this site");
    expect(DEVICES_JS).toContain("NotAllowedError");
  });

  it("refusals carry no ticket, userId or identity detail", async () => {
    const w = new World();
    const alice = await newUser(w, "alice@example.test");
    const ticket = await ticketFor(w, alice);
    const r = await enrolBegin(await w.post(BOB, "/enrol/begin", "enrol", { ticket }), await w.ctx(BOB));
    const text = await r.text();
    expect(text).not.toContain(ticket);
    expect(text).not.toContain(alice);
    expect(text).not.toContain("alice@");
  });
});

describe("/enrol fix round 1", () => {
  afterEach(() => vi.restoreAllMocks());

  it("a ticket for someone else, or for an inactive user, looks exactly like an unknown ticket (G6, N1)", async () => {
    const w = new World();
    const alice = await newUser(w, "alice@example.test");
    const ticket = await ticketFor(w, alice);
    const unknown = await enrolBegin(await w.post(BOB, "/enrol/begin", "enrol", { ticket: newTicket() }), await w.ctx(BOB));
    const foreign = await enrolBegin(await w.post(BOB, "/enrol/begin", "enrol", { ticket }), await w.ctx(BOB));
    // an admin is needed so the only other user can be removed
    await w.tenantDo.createUser({ email: "admin@example.test", role: "tenant_admin" });
    await w.tenantDo.markRemoved(alice);
    const inactive = await enrolBegin(await w.post(ALICE, "/enrol/begin", "enrol", { ticket }), await w.ctx(ALICE));
    const bodies = await Promise.all([unknown, foreign, inactive].map(async (r) => [r.status, await r.text()]));
    expect(bodies[1]).toEqual(bodies[0]);
    expect(bodies[2]).toEqual(bodies[0]);
  });

  it("a second begin during the finish cannot strand the ticket (S2, probe B)", async () => {
    const w = new World();
    const alice = await newUser(w, "alice@example.test");
    const ticket = await ticketFor(w, alice);
    const b = await readJson(await enrolBegin(await w.post(ALICE, "/enrol/begin", "enrol", { ticket }), await w.ctx(ALICE)));
    const response = await createWith(await authenticator(w), w, b.options as never);
    const ctx = await w.ctx(ALICE);
    let second: Response | null = null;
    const consume = ctx.tenantDo.consumeTicket;
    ctx.tenantDo = {
      ...pick(ctx.tenantDo, ["lookupTicket", "setCredentialCount", "appendAudit"]),
      consumeTicket: async (...args: Parameters<typeof consume>) => {
        // another tab begins again after the registration has verified
        second = await enrolBegin(await w.post(ALICE, "/enrol/begin", "enrol", { ticket }), await w.ctx(ALICE));
        return consume(...args);
      },
    } as never;
    const f = await enrolFinish(await w.post(ALICE, "/enrol/finish", "enrol", { ticket, nonce: b.nonce, response }), ctx);
    expect(f.status).toBe(200);
    expect(second!.status).toBe(409);
    expect(await readJson(second!)).toEqual({ error: "in_progress" });
    expect((await w.tenantDo.getUser(alice))!.credentialCount).toBe(1);
  });

  it("a tenant failure after the credential is stored still answers success and logs the gap (N3)", async () => {
    const w = new World();
    const alice = await newUser(w, "alice@example.test");
    const ticket = await ticketFor(w, alice);
    const b = await readJson(await enrolBegin(await w.post(ALICE, "/enrol/begin", "enrol", { ticket }), await w.ctx(ALICE)));
    const response = await createWith(await authenticator(w), w, b.options as never);
    const ctx = await w.ctx(ALICE);
    ctx.tenantDo = {
      ...pick(ctx.tenantDo, ["lookupTicket", "consumeTicket", "appendAudit"]),
      setCredentialCount: async () => Promise.reject(new Error("tenant down")),
    } as never;
    const lines: string[] = [];
    vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    const f = await enrolFinish(await w.post(ALICE, "/enrol/finish", "enrol", { ticket, nonce: b.nonce, response }), ctx);
    expect(f.status).toBe(200);
    const audit = lines.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
    expect(audit.some((e) => e.event === "credential.added" && e.code === "unavailable")).toBe(true);
    expect(audit.some((e) => e.event === "credential.added" && e.code === undefined)).toBe(true);
  });
});

function pick<T extends object>(o: T, names: string[]): Partial<T> {
  return Object.fromEntries(names.map((n) => [n, (o as Record<string, unknown>)[n]])) as Partial<T>;
}

function bindUser<T extends object>(p: T): T {
  const names = ["beginRegistration", "checkRegistration", "commitRegistration"];
  return Object.fromEntries(names.map((n) => [n, (p as Record<string, unknown>)[n]])) as T;
}

function revokedBy(storage: DurableObjectStorage): (string | null)[] {
  return storage.sql.exec<{ revokedBy: string | null }>('SELECT revokedBy FROM "grant"').toArray().map((r) => r.revokedBy);
}
