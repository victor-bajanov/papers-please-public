// SPDX-License-Identifier: BUSL-1.1
import { afterEach, describe, expect, it, vi } from "vitest";
import { BOOTSTRAP_ROUTES, bootstrapPage, bootstrapPost, bootstrapKeyMatches } from "../../../src/site/routes/bootstrap";
import { enrolBegin, enrolFinish } from "../../../src/site/routes/enrol";
import { authenticator, createWith, identity, readJson, World } from "./support";

const KEY = "k3y-0f-the-b00tstrap-AAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OPERATOR = identity("sub-op", "op@example.test");

function world(key: string | undefined = KEY): World {
  return new World(undefined, { env: key === undefined ? {} : { APPROVALS_BOOTSTRAP_KEY: key } });
}

async function bootstrap(w: World, id = OPERATOR, key = KEY): Promise<Response> {
  return bootstrapPost(await w.post(id, "/admin/bootstrap", "bootstrap", { key }), await w.ctx(id, "/admin/bootstrap"));
}

describe("/admin/bootstrap (Q15)", () => {
  afterEach(() => vi.restoreAllMocks());

  it("routes: authenticated, reachable without an identity link or admin role", () => {
    expect(BOOTSTRAP_ROUTES.map((r) => [r.method, r.path, r.access, "allowUnlinked" in r && r.allowUnlinked])).toEqual([
      ["GET", "/admin/bootstrap", "authenticated", true],
      ["POST", "/admin/bootstrap", "authenticated", true],
    ]);
  });

  it("no bootstrap secret gives 404", async () => {
    for (const key of [undefined, ""]) {
      const w = new World(undefined, { env: { APPROVALS_BOOTSTRAP_KEY: key } as never });
      expect((await bootstrapPage(w.get("/admin/bootstrap"), await w.ctx(OPERATOR))).status).toBe(404);
      const r = await bootstrapPost(await w.post(OPERATOR, "/admin/bootstrap", "bootstrap", { key: "" }), await w.ctx(OPERATOR));
      expect(r.status).toBe(404);
      expect(await w.tenantDo.listUsers()).toEqual([]);
    }
  });

  it("the page is served while the secret is set, with a CSRF token", async () => {
    const w = world();
    const r = await bootstrapPage(w.get("/admin/bootstrap"), await w.ctx(OPERATOR));
    expect(r.status).toBe(200);
    const html = await r.text();
    expect(html).toContain('data-page="bootstrap"');
    expect(html).toMatch(/data-csrf="[A-Za-z0-9_-]{43}"/);
    expect(html).not.toContain(KEY);
  });

  it("wrong key gives refused, constant-time compare", async () => {
    const w = world();
    for (const key of ["", "nope", KEY.slice(0, -1), `${KEY}x`, KEY.toUpperCase(), 42]) {
      const r = await bootstrapPost(await w.post(OPERATOR, "/admin/bootstrap", "bootstrap", { key }), await w.ctx(OPERATOR));
      expect(r.status).toBe(403);
      expect(await readJson(r)).toEqual({ error: "wrong_key" });
    }
    expect(await w.tenantDo.listUsers()).toEqual([]);
    // the comparison digests both sides first, so its time does not depend on where they differ or on length
    expect(await bootstrapKeyMatches(KEY, KEY)).toBe(true);
    expect(await bootstrapKeyMatches(KEY, `${KEY}x`)).toBe(false);
    expect(await bootstrapKeyMatches(KEY, undefined)).toBe(false);
  });

  it("CSRF, origin and method are enforced before the key is read", async () => {
    const w = world();
    const noCsrf = await bootstrapPost(await w.post(OPERATOR, "/admin/bootstrap", "bootstrap", { key: KEY }, { csrf: null }), await w.ctx(OPERATOR));
    expect(noCsrf.status).toBe(403);
    expect((await bootstrapPost(w.get("/admin/bootstrap"), await w.ctx(OPERATOR))).status).toBe(405);
    expect(await w.tenantDo.listUsers()).toEqual([]);
  });

  it("first bootstrap creates an admin bound to the identity and returns an enrol ticket URL", async () => {
    const w = world();
    const r = await bootstrap(w);
    expect(r.status).toBe(200);
    const body = await readJson(r);
    expect(body.enrolUrl).toMatch(/^https:\/\/approve-acme\.example\.test\/enrol#[A-Za-z0-9_-]{43}$/);
    const users = await w.tenantDo.listUsers();
    expect(users.map((u) => [u.email, u.role, u.enrolled])).toEqual([["op@example.test", "tenant_admin", false]]);
    expect((await w.tenantDo.resolveIdentity(OPERATOR.issuer, OPERATOR.subject))?.userId).toBe(users[0]!.userId);

    // the operator then enrols with that ticket
    const ticket = String(body.enrolUrl).split("#")[1]!;
    const begin = await readJson(await enrolBegin(await w.post(OPERATOR, "/enrol/begin", "enrol", { ticket }), await w.ctx(OPERATOR)));
    const response = await createWith(await authenticator(w), w, begin.options as never);
    const fin = await enrolFinish(await w.post(OPERATOR, "/enrol/finish", "enrol", { ticket, nonce: begin.nonce, response }), await w.ctx(OPERATOR));
    expect(fin.status).toBe(200);
  });

  it("a second presentation by the same identity before enrolment reuses the admin with a fresh ticket", async () => {
    const w = world();
    const a = await readJson(await bootstrap(w));
    const b = await readJson(await bootstrap(w));
    expect(a.enrolUrl).not.toBe(b.enrolUrl);
    expect((await w.tenantDo.listUsers()).length).toBe(1);
  });

  it("another identity is refused while the first admin is unenrolled", async () => {
    const w = world();
    await bootstrap(w);
    const r = await bootstrap(w, identity("sub-other", "other@example.test"));
    expect(r.status).toBe(409);
    expect(await readJson(r)).toEqual({ error: "already_bootstrapped" });
  });

  it("refused once any user is enrolled (E4)", async () => {
    const w = world();
    const ticket = String((await readJson(await bootstrap(w))).enrolUrl).split("#")[1]!;
    const begin = await readJson(await enrolBegin(await w.post(OPERATOR, "/enrol/begin", "enrol", { ticket }), await w.ctx(OPERATOR)));
    const response = await createWith(await authenticator(w), w, begin.options as never);
    await enrolFinish(await w.post(OPERATOR, "/enrol/finish", "enrol", { ticket, nonce: begin.nonce, response }), await w.ctx(OPERATOR));
    for (const id of [OPERATOR, identity("sub-new", "new@example.test")]) {
      const r = await bootstrap(w, id);
      expect(r.status).toBe(409);
      expect(await readJson(r)).toEqual({ error: "already_bootstrapped" });
    }
  });

  it("a wrong key writes a bootstrap.refused AUDIT line with no key material (N2)", async () => {
    const w = world();
    const lines: string[] = [];
    vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    const guess = "guess-AAAAAAAAAAAAAAAAAAAAAAAA";
    await bootstrapPost(await w.post(OPERATOR, "/admin/bootstrap", "bootstrap", { key: guess }), await w.ctx(OPERATOR));
    const audit = lines.filter((l) => l.startsWith("AUDIT "));
    expect(audit.map((l) => (JSON.parse(l.slice(6)) as { event: string }).event)).toEqual(["bootstrap.refused"]);
    expect(audit.join("")).not.toContain(guess);
    expect(audit.join("")).not.toContain(KEY);
    vi.restoreAllMocks();
  });

  it("an identity without an email is refused", async () => {
    const w = world();
    const r = await bootstrap(w, identity("sub-noemail"));
    expect(r.status).toBe(403);
    expect(await readJson(r)).toEqual({ error: "email_required" });
  });
});
