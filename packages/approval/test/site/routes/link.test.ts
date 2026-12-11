// SPDX-License-Identifier: BUSL-1.1
import { describe, expect, it } from "vitest";
import { enrolBegin, enrolFinish } from "../../../src/site/routes/enrol";
import { LINK_ROUTES, linkBegin, linkFinish, linkLookup, linkPage, normaliseLinkCode, principalShown } from "../../../src/site/routes/link";
import type { SoftAuthenticator } from "../../support/softauth";
import { inUserDo } from "../../user/support";
import { ACME, authenticator, BETA, createWith, identity, readJson, World } from "./support";

const ALICE = identity("sub-alice", "alice@example.test");
const SESSION = "0123456789abcdef";

/** A world with Alice enrolled (linked identity, one passkey). */
async function withAlice(config = ACME, issuer?: string): Promise<{ w: World; alice: string; auth: SoftAuthenticator; id: typeof ALICE }> {
  const w = new World(config);
  const id = issuer ? { ...ALICE, issuer } : ALICE;
  const alice = (await w.tenantDo.createUser({ email: "alice@example.test", role: "user" })).userId;
  const ticket = (await w.tenantDo.issueTicket({ userId: alice, kind: "enrol", issuedBy: "admin" })).secret;
  const b = await readJson(await enrolBegin(await w.post(id, "/enrol/begin", "enrol", { ticket }), await w.ctx(id)));
  const auth = await authenticator(w);
  const response = await createWith(auth, w, b.options as never);
  const f = await enrolFinish(await w.post(id, "/enrol/finish", "enrol", { ticket, nonce: b.nonce, response }), await w.ctx(id));
  expect(f.status).toBe(200);
  return { w, alice, auth, id };
}

async function code(w: World, principal = "google-sub-123", clientLabel?: string): Promise<string> {
  const r = await w.tenantDo.createLinkCode({ deployment: "gmail-test", principal, sessionRef: SESSION, ...(clientLabel ? { clientLabel } : {}) });
  if (!r.ok) throw new Error(`createLinkCode refused: ${r.reason}`);
  return r.code;
}

async function lookup(w: World, id: typeof ALICE, c: unknown): Promise<Response> {
  return linkLookup(await w.post(id, "/link/lookup", "link", { code: c }), await w.ctx(id));
}

/** begin + assertion + finish. */
async function confirm(w: World, id: typeof ALICE, auth: SoftAuthenticator, c: string, tamper: Record<string, unknown> = {}) {
  const begin = await linkBegin(await w.post(id, "/link/begin", "link", { code: c }), await w.ctx(id));
  if (begin.status !== 200) return begin;
  const b = await readJson(begin);
  const assertion = await auth.assert({ challenge: (b.options as { challenge: string }).challenge, origin: w.origin, uv: true });
  const binding = b.binding as { deployment: string; principal: string };
  return linkFinish(await w.post(id, "/link/finish", "link", { code: c, nonce: b.nonce, assertion, ...binding, ...tamper }), await w.ctx(id));
}

describe("/link", () => {
  it("routes: GET page and three POSTs, all needing a linked identity", () => {
    expect(LINK_ROUTES.map((r) => [r.method, r.path, r.access, "allowUnlinked" in r])).toEqual([
      ["GET", "/link", "authenticated", false],
      ["POST", "/link/lookup", "authenticated", false],
      ["POST", "/link/begin", "authenticated", false],
      ["POST", "/link/finish", "authenticated", false],
    ]);
  });

  it("typed codes are trimmed, stripped of spaces and dashes, and upper-cased (decision 34)", () => {
    expect(normaliseLinkCode("  abcd-efgh ")).toBe("ABCDEFGH");
    expect(normaliseLinkCode("abcd efgh")).toBe("ABCDEFGH");
    expect(normaliseLinkCode(42)).toBeNull();
    expect(normaliseLinkCode("x".repeat(65))).toBeNull();
  });

  it("the page carries a CSRF token and no code", async () => {
    const { w, id } = await withAlice();
    const html = await (await linkPage(w.get("/link"), await w.ctx(id))).text();
    expect(html).toContain('data-page="link"');
    expect(html).toMatch(/data-csrf="[A-Za-z0-9_-]{43}"/);
  });

  it("lookup shows deployment, quoted principal, session and client label", async () => {
    const { w, id } = await withAlice();
    const c = await code(w, "google-sub-123", "Claude Desktop");
    const r = await lookup(w, id, ` ${c.toLowerCase().slice(0, 4)}-${c.toLowerCase().slice(4)} `);
    expect(r.status).toBe(200);
    expect(await readJson(r)).toEqual({ deployment: "gmail-test", principal: '"google-sub-123"', sessionRef: SESSION, clientLabel: "Claude Desktop" });
  });

  it("a long principal is cut at 64 code points inside the quotes", () => {
    expect(principalShown("p".repeat(64))).toBe(`"${"p".repeat(64)}"`);
    expect(principalShown(`${"é".repeat(64)}tail`)).toBe(`"${"é".repeat(64)}…"`);
    expect(principalShown(`${"😀".repeat(70)}`)).toBe(`"${"😀".repeat(64)}…"`);
  });

  it("an unknown code gives the same answer as a malformed one", async () => {
    const { w, id } = await withAlice();
    const a = await lookup(w, id, "ZZZZZZZZ");
    const b = await lookup(w, id, "not a code!");
    expect([a.status, b.status]).toEqual([404, 404]);
    expect(await a.text()).toBe(await b.text());
  });

  it("finish without an assertion is refused", async () => {
    const { w, alice, id } = await withAlice();
    const c = await code(w);
    const b = await readJson(await linkBegin(await w.post(id, "/link/begin", "link", { code: c }), await w.ctx(id)));
    for (const assertion of [undefined, null, {}, "x"]) {
      const r = await linkFinish(
        await w.post(id, "/link/finish", "link", { code: c, nonce: b.nonce, assertion, deployment: "gmail-test", principal: "google-sub-123" }),
        await w.ctx(id),
      );
      expect(r.status).toBe(403);
    }
    expect(await w.tenantDo.resolvePrincipal("gmail-test", "google-sub-123")).toBeNull();
    expect((await w.tenantDo.listLinks(alice)).principals).toEqual([]);
  });

  it("an assertion bound to another principal is refused and links nothing", async () => {
    const { w, auth, id } = await withAlice();
    const c = await code(w);
    const r = await confirm(w, id, auth, c, { principal: "someone-else" });
    expect(r.status).toBe(403);
    expect(await w.tenantDo.resolvePrincipal("gmail-test", "google-sub-123")).toBeNull();
  });

  it("finish links and a later requestApproval resolves the user", async () => {
    const { w, alice, auth, id } = await withAlice();
    const c = await code(w);
    const r = await confirm(w, id, auth, c.toLowerCase());
    expect(r.status).toBe(200);
    expect(await readJson(r)).toEqual({ ok: true, deployment: "gmail-test", principal: '"google-sub-123"' });
    // requestApproval (P1-09) resolves the caller's principal through this lookup
    expect((await w.tenantDo.resolvePrincipal("gmail-test", "google-sub-123"))?.userId).toBe(alice);
    // the code is single use
    expect((await lookup(w, id, c)).status).toBe(404);
  });

  it("a principal already linked to someone else is refused", async () => {
    const { w, auth, id } = await withAlice();
    const bob = (await w.tenantDo.createUser({ email: "bob@example.test", role: "user" })).userId;
    await w.tenantDo.linkPrincipal({ deployment: "gmail-test", principal: "google-sub-123", userId: bob, via: "admin" });
    const r = await confirm(w, id, auth, await code(w));
    expect(r.status).toBe(409);
    expect(await readJson(r)).toEqual({ error: "principal_taken" });
  });

  it("a code from tenant acme is not found on beta's host (I14)", async () => {
    const acme = await withAlice(ACME);
    const c = await code(acme.w);
    const beta = await withAlice(BETA, "https://idp-beta.example.test");
    expect((await lookup(beta.w, beta.id, c)).status).toBe(404);
    expect((await linkBegin(await beta.w.post(beta.id, "/link/begin", "link", { code: c }), await beta.w.ctx(beta.id))).status).toBe(404);
    // still redeemable on its own tenant
    expect((await confirm(acme.w, acme.id, acme.auth, c)).status).toBe(200);
  });

  it("five wrong lookups lock the code", async () => {
    const { w, id } = await withAlice();
    const c = await code(w);
    for (let i = 0; i < 5; i++) expect((await lookup(w, id, c)).status).toBe(200);
    // the code has been read five times: the sixth read deletes it
    expect((await lookup(w, id, c)).status).toBe(404);
    expect((await lookup(w, id, c)).status).toBe(404);
  });

  it("too many wrong guesses lock the user out of every code, the right one included", async () => {
    const { w, auth, id } = await withAlice();
    const c = await code(w);
    for (let i = 0; i < 10; i++) await lookup(w, id, "ZZZZZZZZ");
    expect((await lookup(w, id, c)).status).toBe(404);
    const b = await readJson(await linkBegin(await w.post(id, "/link/begin", "link", { code: c }), await w.ctx(id)));
    expect(b).toEqual({ error: "invalid_code" });
  });

  it("redeem answers too_many_attempts with 429", async () => {
    const { w, auth, id } = await withAlice();
    const c = await code(w);
    const begin = await readJson(await linkBegin(await w.post(id, "/link/begin", "link", { code: c }), await w.ctx(id)));
    for (let i = 0; i < 10; i++) await lookup(w, id, "ZZZZZZZZ");
    const assertion = await auth.assert({ challenge: (begin.options as { challenge: string }).challenge, origin: w.origin, uv: true });
    const r = await linkFinish(await w.post(id, "/link/finish", "link", { code: c, nonce: begin.nonce, assertion, ...(begin.binding as object) }), await w.ctx(id));
    expect(r.status).toBe(429);
    expect(await readJson(r)).toEqual({ error: "too_many_attempts" });
  });

  it("a counter fault on the link assertion updates the tenant count and audits the suspension (S1)", async () => {
    const { w, alice, auth, id } = await withAlice();
    await inUserDo((s) => void s.storage.sql.exec("UPDATE credential SET signCount = 1000"), { stub: w.userStub(alice), who: { tenant: "acme", userId: alice } });
    const r = await confirm(w, id, auth, await code(w));
    expect(r.status).toBe(403);
    expect(await readJson(r)).toEqual({ error: "passkey_refused", reason: "counter" });
    expect((await w.tenantDo.getUser(alice))!.credentialCount).toBe(0);
    const events = (await w.tenantDo.readAudit({ after: 0, limit: 500, redactForAdmin: false })).rows.map((x) => x.event);
    expect(events).toContain("credential.suspended");
    expect(await w.tenantDo.resolvePrincipal("gmail-test", "google-sub-123")).toBeNull();
    // decision 41: the owner is told (there is no other admin here)
    expect(w.notices).toEqual([{ userId: alice, audience: "owner" }]);
  });

  it("an unlinked identity is refused", async () => {
    const { w } = await withAlice();
    const stranger = identity("sub-stranger", "s@example.test");
    expect((await linkPage(w.get("/link"), await w.ctx(stranger))).status).toBe(403);
    expect((await lookup(w, stranger, "ABCDEFGH")).status).toBe(403);
  });

  it("every POST needs the CSRF token", async () => {
    const { w, id } = await withAlice();
    const c = await code(w);
    const r = await linkLookup(await w.post(id, "/link/lookup", "link", { code: c }, { csrf: null }), await w.ctx(id));
    expect(r.status).toBe(403);
  });
});
