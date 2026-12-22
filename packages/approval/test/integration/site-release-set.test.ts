// SPDX-License-Identifier: BUSL-1.1
/**
 * A site release set end to end over real service bindings (#70; plan
 * 2026-12-13-provider-release-set RS-12): a release-capable consumer asks
 * for the sign-ins of several hosts of one site through `ProviderApi`, a
 * person approves the set on the site, the consumer redeems the grant, and
 * the vault's `verifySiteRelease` through `GrantVerifierApi` releases every
 * host at once, exactly once. Also the live-hosts cap as the vault sees it,
 * and the entrypoint's props gate for the new method.
 */
import { env, runInDurableObject } from "cloudflare:test";
import { RELEASE_FEATURE, RELEASE_SET_FEATURE, siteReleaseSetRefOf, type SiteReleaseEntry } from "@papers-please/contract";
import { describe, expect, it, vi } from "vitest";
import { userStub } from "../../src/naming";
import { approverRefOf } from "../../src/user/approver-ref";
import { request } from "../rpc/support";
import { ACME_ORIGIN, attr, enrolThroughSite, linkThroughSite, site, subscribeThroughSite, useFakeNet, type Enrolled } from "./support";

type Envelope = { ok: true; value: any } | { ok: false; error: string };
type Vault = "STUB_VAULT" | "STUB_VAULT_BETA" | "STUB_VAULT_GHOST" | "STUB_VAULT_OLD";

const PRINCIPAL = "site-set-user@example.com";
const SESSION = "0123456789abcdef";
const CAPABILITY = "stub-consumer:release";
const SITE = "example.com";
const ENTRIES: SiteReleaseEntry[] = [
  { host: "accounts.example.com", ref: "ppdevitem00000000000000001", version: "v1" },
  { host: "example.com", ref: "ppdevitem00000000000000002" },
  { host: "login.example.com", ref: "ppdevitem00000000000000003" },
];
const HOSTS = ENTRIES.map((e) => e.host);
const UNKNOWN_GRANT = "ZZZZZZZZZZZZZZZZZZZZZZ";
const REFUSED = { ok: true, value: { ok: false } };
const VERIFIED = { ok: true, value: { ok: true, leaseSeconds: 15, expiresAt: expect.any(String) } };

async function post(binding: string, body: unknown): Promise<Envelope> {
  const res = await (env as unknown as Record<string, Fetcher>)[binding]!.fetch("https://stub/call", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return (await res.json()) as Envelope;
}

/** A ProviderApi call through the release-capable stub caller. */
async function browser(method: string, args?: unknown): Promise<any> {
  const r = await post("STUB_BROWSER", { method, args });
  if (!r.ok) throw new Error(`STUB_BROWSER ${method}: ${r.error}`);
  return r.value;
}

/** `verifySiteRelease` through a stub vault's real binding (the stub forwards any method by name). */
const verifySet = (vault: Vault, args: unknown): Promise<Envelope> => post(vault, { method: "verifySiteRelease", args });
const verifySingle = (vault: Vault, args: unknown): Promise<Envelope> => post(vault, { method: "verifyForRelease", args });

/** The linked user's approverRef, as the vault's scope entry pins it (P3-14); set by `linkedUser`. */
let pin = "";

let digestSeq = 0;
const nextDigest = (): string => (++digestSeq).toString(16).padStart(4, "0").repeat(16);

/** A set request for `entries` on `siteName`, one Display item per host with a note after it. */
async function setRequest(entries: SiteReleaseEntry[] = ENTRIES, siteName = SITE) {
  const base = await request({
    principal: PRINCIPAL,
    capability: CAPABILITY,
    target: { kind: "site", value: siteName },
    display: { headline: `Sign in on ${siteName}`, facts: {}, items: entries.map((e) => `${e.host} (saved sign-in)`) },
    requestDigest: nextDigest(),
  });
  return { ...base, releases: entries };
}

const singleRequest = (host: string, ref: string) => request({ principal: PRINCIPAL, capability: CAPABILITY, target: { kind: "host", value: host }, requestDigest: nextDigest(), release: { ref } });

function setArgs(grantId: string, o: Record<string, unknown> = {}) {
  return {
    tenant: "acme",
    deployment: "browser-test",
    principal: PRINCIPAL,
    sessionRef: SESSION,
    grantId,
    capability: CAPABILITY,
    target: { kind: "site", value: SITE },
    entries: ENTRIES,
    approverRef: pin,
    ...o,
  };
}

const singleArgs = (grantId: string, host: string, ref: string) => {
  const { entries: _entries, ...rest } = setArgs(grantId, { target: { kind: "host", value: host } });
  return { ...rest, ref };
};

/** Enrols a user, subscribes it to push and links PRINCIPAL for browser-test through /link. */
async function linkedUser(): Promise<Enrolled> {
  const u = await enrolThroughSite({ subject: "sub-site-set-user", email: "site-set-user@example.test" });
  await subscribeThroughSite(u.tok);
  const first = await browser("requestApproval", await setRequest());
  expect(first.status).toBe("link_required");
  expect((await linkThroughSite(u, first.userCode)).status).toBe(200);
  pin = await approverRefOf("acme", u.userId);
  return u;
}

/** Opens /r/<id>, runs begin, signs, and posts approve; the page's HTML and the approve response. */
async function approveOnSite(u: Enrolled, approvalId: string): Promise<{ html: string; res: Response }> {
  const html = await (await site(`/r/${approvalId}`, { token: u.tok })).text();
  const begin = await site(`/r/${approvalId}/begin`, { method: "POST", token: u.tok, json: { csrf: attr(html, "csrf-begin") } });
  expect(begin.status).toBe(200);
  const b = (await begin.json()) as { nonce: string; options: { challenge: string } };
  const response = await u.auth.assert({ challenge: b.options.challenge, origin: ACME_ORIGIN, uv: true });
  const res = await site(`/r/${approvalId}/approve`, { method: "POST", token: u.tok, json: { csrf: attr(html, "csrf-approve"), nonce: b.nonce, response } });
  return { html, res };
}

const redeemOf = (req: { requestDigest: string; displayDigest: string; target: unknown }) => ({
  caller: { principal: PRINCIPAL, sessionRef: SESSION },
  capability: CAPABILITY,
  target: req.target,
  requestDigest: req.requestDigest,
  displayDigest: req.displayDigest,
});

type Row = Record<string, SqlStorageValue>;
const rowsOf = (u: Enrolled, sql: string, ...bindings: SqlStorageValue[]): Promise<Row[]> =>
  runInDurableObject(userStub(env as never, "acme", u.userId), async (_o, ctx) => ctx.storage.sql.exec<Row>(sql, ...bindings).toArray());

/** Requests, approves and redeems a single-host release; the grant id. */
async function singleGrant(u: Enrolled, host: string, ref: string): Promise<string> {
  const req = await singleRequest(host, ref);
  const pending = await browser("requestApproval", req);
  expect(pending).toMatchObject({ status: "pending" });
  expect((await approveOnSite(u, pending.approvalId)).res.status).toBe(200);
  return (await browser("redeemGrant", redeemOf(req))).grantId as string;
}

describe("a site release set over real service bindings", () => {
  const net = useFakeNet();

  it("requestApproval with a set, decide, redeem, verifySiteRelease: one release with all hosts, then a reuse refused", async () => {
    expect((await browser("hello")).features).toEqual([RELEASE_FEATURE, RELEASE_SET_FEATURE]);
    const u = await linkedUser();
    net.pushes.length = 0;
    const req = await setRequest();
    const pending = await browser("requestApproval", req);
    expect(pending).toMatchObject({ status: "pending", tier: 2 });
    // one approval for the whole set, one push, whatever the number of hosts
    expect(net.pushes).toHaveLength(1);
    const set = await siteReleaseSetRefOf(SITE, ENTRIES);
    const approvals = await rowsOf(u, `SELECT approvalId, state, targetKind, targetValue, releaseRef, siteEntries FROM approval WHERE approvalId = ?`, pending.approvalId);
    expect(approvals).toEqual([{ approvalId: pending.approvalId, state: "pending", targetKind: "site", targetValue: SITE, releaseRef: set, siteEntries: JSON.stringify(ENTRIES) }]);
    expect(await browser("getApproval", { caller: { principal: PRINCIPAL, sessionRef: SESSION }, approvalId: pending.approvalId })).toMatchObject({ status: "pending" });

    // the page names the site and every host before the person approves
    const { html, res } = await approveOnSite(u, pending.approvalId);
    expect(html).toContain("Release sign-in for 3 hosts on");
    for (const h of HOSTS) expect(html, h).toContain(`>${h}<`);
    expect(res.status).toBe(200);
    expect(await browser("getApproval", { caller: { principal: PRINCIPAL, sessionRef: SESSION }, approvalId: pending.approvalId })).toMatchObject({ status: "approved" });

    // one once grant for the set: bound to the set ref, naming every host, not yet released
    const grants = await rowsOf(u, `SELECT grantId, mode, releaseRef, releaseHosts, consumedAt, releasedAt, releaseNotAfter - createdAt AS window FROM "grant"`);
    expect(grants).toEqual([{ grantId: expect.any(String), mode: "once", releaseRef: set, releaseHosts: JSON.stringify(HOSTS), consumedAt: null, releasedAt: null, window: 600_000 }]);
    const grantId = grants[0]!.grantId as string;
    // approved but not redeemed, it does not release (as a single release grant)
    expect(await verifySet("STUB_VAULT", setArgs(grantId))).toEqual(REFUSED);
    expect(await browser("redeemGrant", redeemOf(req))).toMatchObject({ ok: true, mode: "once", grantId });

    // another vault, another set, another pin, or the single-host verify: nothing released, nothing burned
    expect(await verifySet("STUB_VAULT_BETA", setArgs(grantId))).toEqual(REFUSED);
    expect(await verifySet("STUB_VAULT", setArgs(grantId, { entries: ENTRIES.slice(0, 2) }))).toEqual(REFUSED);
    expect(await verifySet("STUB_VAULT", setArgs(grantId, { approverRef: await approverRefOf("acme", "ZZZZZZZZZZZZZZZZZZZZZZ") }))).toEqual(REFUSED);
    expect(await verifySingle("STUB_VAULT", singleArgs(grantId, ENTRIES[1]!.host, ENTRIES[1]!.ref))).toEqual(REFUSED);
    expect(await rowsOf(u, `SELECT grantId FROM "grant" WHERE releasedAt IS NOT NULL`)).toEqual([]);

    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    let first: Envelope;
    let second: Envelope;
    try {
      // members a vault might add to pick another verifier, user or cap are not read
      first = await verifySet("STUB_VAULT", setArgs(grantId, { verifier: "vault-beta", userId: u.userId, liveHostsCap: 100 }));
      second = await verifySet("STUB_VAULT", setArgs(grantId));
    } finally {
      spy.mockRestore();
    }
    // one release for all hosts: the lease, and the window end the vault may hold the values until
    expect(first).toEqual(VERIFIED);
    const released = await rowsOf(u, `SELECT releasedAt, releaseNotAfter, releaseHosts FROM "grant" WHERE grantId = ?`, grantId);
    expect(released).toEqual([{ releasedAt: expect.any(Number), releaseNotAfter: Date.parse((first as { value: { expiresAt: string } }).value.expiresAt), releaseHosts: JSON.stringify(HOSTS) }]);
    // then a reuse refused
    expect(second).toEqual(REFUSED);
    // exactly one line per verify, with refs only: no principal, host, site or vault entry in clear
    const audit = lines.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
    expect(audit.map((l) => [l.event, l.code])).toEqual([
      ["grant.verified-for-release", undefined],
      ["verifier.refused", "grant"],
    ]);
    expect(audit[0]).toMatchObject({ verifier: "vault-test", caller: "browser-test", tenant: "acme" });
    const text = lines.join("\n");
    for (const secret of [PRINCIPAL, SITE, ...ENTRIES.map((e) => e.ref)]) expect(text).not.toContain(secret);
    expect(await rowsOf(u, `SELECT event FROM history WHERE event = 'grant.verified-for-release'`)).toHaveLength(1);
  });

  it("the live-hosts cap as the vault sees it: a set over the cap is refused with a retry-after, a host already live takes no second slot", async () => {
    const u = await linkedUser();
    // the set (three hosts) and two more hosts are live: the default cap of five is full
    const setReq = await setRequest();
    const pending = await browser("requestApproval", setReq);
    expect((await approveOnSite(u, pending.approvalId)).res.status).toBe(200);
    const setGrant = (await browser("redeemGrant", redeemOf(setReq))).grantId as string;
    expect(await verifySet("STUB_VAULT", setArgs(setGrant))).toEqual(VERIFIED);
    const other = await singleGrant(u, "www.example.org", "ppdevitem00000000000000004");
    expect(await verifySingle("STUB_VAULT", singleArgs(other, "www.example.org", "ppdevitem00000000000000004"))).toEqual(VERIFIED);
    const fifth = await singleGrant(u, "www.example.edu", "ppdevitem00000000000000008");
    expect(await verifySingle("STUB_VAULT", singleArgs(fifth, "www.example.edu", "ppdevitem00000000000000008"))).toEqual(VERIFIED);

    // a host of the live set, released again on its own with another entry: no second slot, so it fits at a full cap
    const again = await singleGrant(u, "login.example.com", "ppdevitem00000000000000005");
    expect(await verifySingle("STUB_VAULT", singleArgs(again, "login.example.com", "ppdevitem00000000000000005"))).toEqual(VERIFIED);
    const liveHosts = (await rowsOf(u, `SELECT releaseHosts FROM "grant" WHERE releasedAt IS NOT NULL`)).flatMap((r) => JSON.parse(r.releaseHosts as string) as string[]);
    expect(liveHosts).toHaveLength(6);
    expect(new Set(liveHosts).size).toBe(5);

    // a second set of two new hosts would make seven: refused with the cap code and a retry-after, and one line
    const more: SiteReleaseEntry[] = [
      { host: "example.net", ref: "ppdevitem00000000000000006" },
      { host: "login.example.net", ref: "ppdevitem00000000000000007" },
    ];
    const moreReq = await setRequest(more, "example.net");
    const morePending = await browser("requestApproval", moreReq);
    expect((await approveOnSite(u, morePending.approvalId)).res.status).toBe(200);
    const moreGrant = (await browser("redeemGrant", redeemOf(moreReq))).grantId as string;
    const moreArgs = setArgs(moreGrant, { target: { kind: "site", value: "example.net" }, entries: more });
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((l: unknown) => void lines.push(String(l)));
    let over: Envelope;
    try {
      over = await verifySet("STUB_VAULT", moreArgs);
    } finally {
      spy.mockRestore();
    }
    expect(over).toEqual({ ok: true, value: { ok: false, code: "too_many_live_hosts", retryAfterSeconds: expect.any(Number) } });
    const retry = (over as { value: { retryAfterSeconds: number } }).value.retryAfterSeconds;
    expect(retry).toBeGreaterThanOrEqual(1);
    expect(retry).toBeLessThanOrEqual(600);
    const audit = lines.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
    expect(audit.map((l) => [l.event, l.code])).toEqual([["verifier.refused", "live_hosts"]]);
    expect(await rowsOf(u, `SELECT grantId FROM "grant" WHERE grantId = ? AND releasedAt IS NOT NULL`, moreGrant)).toEqual([]);

    // the consumer drops one host and says so: one slot is not room for two hosts, and the set is not released in part
    await browser("releaseGrants", { caller: { principal: PRINCIPAL, sessionRef: SESSION }, grantIds: [other] });
    expect(await verifySet("STUB_VAULT", moreArgs)).toMatchObject({ ok: true, value: { ok: false, code: "too_many_live_hosts" } });
    // a second host dropped: the same grant now releases its whole set
    await browser("releaseGrants", { caller: { principal: PRINCIPAL, sessionRef: SESSION }, grantIds: [fifth] });
    expect(await verifySet("STUB_VAULT", moreArgs)).toEqual(VERIFIED);
  });

  it("verifySiteRelease is gated by the binding's props like every verifier method", async () => {
    // vault-test serves acme: an unknown grant is the plain refusal, not a registry error
    expect(await verifySet("STUB_VAULT", setArgs(UNKNOWN_GRANT, { approverRef: "0".repeat(32) }))).toEqual(REFUSED);
    // vault-beta does not serve acme: refused at the tenant step, without throwing
    expect(await verifySet("STUB_VAULT_BETA", setArgs(UNKNOWN_GRANT, { approverRef: "0".repeat(32) }))).toEqual(REFUSED);
    // an unregistered vault and an old contract throw on every call, whatever the arguments
    for (const args of [setArgs(UNKNOWN_GRANT), null, {}]) {
      expect(await verifySet("STUB_VAULT_GHOST", args)).toEqual({ ok: false, error: "papers-please: registry_mismatch" });
      expect(await verifySet("STUB_VAULT_OLD", args)).toEqual({ ok: false, error: "papers-please: contract_mismatch" });
    }
    // malformed arguments from a registered vault are the plain refusal, never a throw
    for (const args of [null, {}, setArgs(UNKNOWN_GRANT, { entries: "example.com" }), setArgs(UNKNOWN_GRANT, { target: { kind: "host", value: SITE } })]) {
      expect(await verifySet("STUB_VAULT", args)).toEqual(REFUSED);
    }
    // a consumer's binding has no such method: ProviderApi does not expose the verifier
    const viaProvider = await post("STUB_BROWSER", { method: "verifySiteRelease", args: setArgs(UNKNOWN_GRANT) });
    expect(viaProvider.ok).toBe(false);
  });
});
