// SPDX-License-Identifier: BUSL-1.1
/**
 * The phase-4b chain (plan P4B-15, §1 exit, D36; B1-B3, B7): a `pp` device
 * through both real Workers.
 *
 * The device is the TypeScript test client of `support/device-client.ts`,
 * built from the contract's own encoders and signing with the vectors'
 * `TEST KEY — never enrol` keys. It talks to the approvals Worker (this
 * runner's real entry module, `SELF`) for the six DeviceApi targets, and to
 * the vault Worker bundled from apps/vault (`CHAIN_VAULT`, as the edge's
 * one-path route sends `release` there, D2) for `release`. The vault Worker
 * verifies nothing itself: it hands the raw request to the approvals
 * Worker's `GrantVerifierApi.verifyDeviceRelease` over the real `VERIFIER`
 * binding (D3), fetches from the dev fake Connect through the recording
 * tap, seals to the device's recipient key and signs with the test release
 * key. The owner confirms the enrolment on the real /devices page (the six
 * `/devices/pp/*` routes through the real router, real UserDO and TenantDO)
 * and approves on the real approval page with a soft passkey.
 *
 * As in chain.spec.ts, every console line and exception of every Worker is
 * captured (the tails for the aux Workers, the runner's console for the
 * approvals Worker) and scanned after every test (B7).
 */
import { b64urlDecode, b64urlEncode, fingerprintOf, verifyDeviceRequest, type Binding } from "@papers-please/contract";
import { env } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { adminAction } from "../support/pefo-support";
import { approveOnSite, declineOnSite, enrol, HOSTS, originOf, raw, site, subscribe, tenantRows, useFakeNet, userRows, attr, type User } from "../support/world";
import {
  allTailLines,
  auditFrom,
  itemFetches,
  recordRunnerConsole,
  settledTails,
  tailLines,
  tailReset,
  tapLog,
  tapReset,
  valueForms,
  waitForTails,
  type RunnerConsole,
} from "./support";
import {
  APPROVALS_SIGN_VECTOR,
  APPROVALS_VECTOR,
  APPROVALS_V3_VECTOR,
  CANCEL_VECTOR,
  chainDevice,
  ENROL_STATUS_VECTOR,
  ENROL_VECTOR,
  GET_VECTOR,
  HELLO_VECTOR,
  MAIN_SCENARIO,
  RELEASE_VECTOR,
  SIGN_VECTOR,
  SIGNATURE_VECTORS,
  TEST_RECIPIENT,
  TEST_SERVER_KEY,
  vectorDevice,
  type DeviceClient,
  type MappingEntry,
  type SentRequest,
} from "./support/device-client";
import { ACME_DEVICE_HOST, PP_RELEASE_KEY, SEED, USER_IDS, VAULT_DEVICE_VARS } from "./topology";

const ACME = HOSTS.acme;
/** A device name no other line of the suite carries, so the log scan can look for it (B7). */
const DEVICE_NAME = "pp-chain-box-7f3a";
/** The released mapping: both of the main scenario's names, each on the seeded entry's one concealed field. */
const MAPPING: MappingEntry[] = [
  { name: "CLOUDFLARE_API_TOKEN", ref: SEED.itemId, field: SEED.fieldName },
  { name: "CLOUDFLARE_ACCOUNT_ID", ref: SEED.itemId, field: SEED.fieldName },
];
/** The vault's limit on the verifier call (packages/vault/src/device/release-route.ts `VERIFY_TIMEOUT_MS`). */
const VERIFY_BOUND_MS = 2000;

/** The /devices page's CSRF token for `u`. */
async function devicesCsrf(u: User): Promise<string> {
  const page = await site("/devices", { token: u.tok, host: ACME });
  expect(page.status).toBe(200);
  return attr(await page.text(), "csrf");
}

/** A POST to a /devices/pp route as `u` with the page's token. */
async function ppRoute(u: User, path: string, body: Record<string, unknown>): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await site(`/devices/pp/${path}`, { method: "POST", host: ACME, token: u.tok, json: { csrf: await devicesCsrf(u), ...body } });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** An acme user with a passkey and a push subscription, under the id the vault's DEVICE_SCOPES pins (alice). */
async function owner(subject: string): Promise<User> {
  const u = await enrol("acme", { subject, email: `${subject}@example.test` }, "user", undefined, USER_IDS.alice);
  await subscribe(u);
  return u;
}

/**
 * `pp enrol` as the client runs it, with the owner's /devices confirmation in
 * the middle: enrol → a few `enrol/status` polls while pending → lookup,
 * begin, finish with a passkey → `enrol/status` enrolled; the client pins
 * the server key it is answered.
 */
async function enrolDevice(u: User, dev: DeviceClient, allowList: string = SEED.itemId): Promise<void> {
  const started = await dev.enrol({ name: DEVICE_NAME, assurance: "tpm", platform: "linux" });
  expect(started).toMatchObject({ status: 200, body: { status: "pending", pollAfterSeconds: 5 } });
  const code = started.body.userCode as string;
  // P4B-06: poll a few times while pending, as a real client does, before the owner confirms
  for (let i = 0; i < 3; i++) expect(await dev.enrolStatus()).toEqual({ status: 200, body: { status: "pending" } });

  const looked = await ppRoute(u, "lookup", { code });
  expect(looked.status).toBe(200);
  expect(looked.body).toEqual({
    name: DEVICE_NAME,
    platform: "linux",
    assurance: "tpm",
    fingerprint: await fingerprintOf(b64urlDecode(dev.publicKey)!),
    serverKey: await fingerprintOf(TEST_SERVER_KEY.point),
  });
  const begun = await ppRoute(u, "begin", { code, allowList, expiry: "none" });
  expect(begun.status).toBe(200);
  const b = begun.body as { nonce: string; options: { challenge: string }; binding: Record<string, unknown> };
  const assertion = await u.auth.assert({ challenge: b.options.challenge, origin: originOf("acme"), uv: true });
  expect(await ppRoute(u, "finish", { code, nonce: b.nonce, assertion, ...b.binding })).toEqual({ status: 200, body: { ok: true } });

  const status = await dev.enrolStatus();
  expect(status).toEqual({ status: 200, body: { status: "enrolled", serverKey: b64urlEncode(TEST_SERVER_KEY.point), serverKeyId: TEST_SERVER_KEY.serverKeyId } });
  expect(dev.pinnedServerKeyId).toBe(TEST_SERVER_KEY.serverKeyId);
}

/**
 * Approval redesign (cards B, C): after a 200 release the vault reports the
 * released entry's title to `GrantVerifierApi.noteEntryLabels` in a
 * `waitUntil` it never awaits. Waits, on a bounded condition, until that
 * note has landed in the owner's object as the seeded item's title, so the
 * background write ends inside the test (the pool's isolated storage) and
 * the chain proves the label end to end. Fails when it never lands.
 */
async function labelLanded(u: User): Promise<void> {
  const want = [{ ref: SEED.itemId, label: SEED.label }];
  const deadline = Date.now() + 2 * VERIFY_BOUND_MS;
  for (;;) {
    const rows = (await userRows<{ ref: string; label: string }>(u, "entry_label")).map((r) => ({ ref: r.ref, label: r.label }));
    if (JSON.stringify(rows) === JSON.stringify(want)) return;
    if (Date.now() > deadline) {
      expect(rows, "the vault's entry label never reached the owner's object").toEqual(want);
      return;
    }
    await new Promise((r) => setTimeout(r, 10));
  }
}

interface Asked {
  approvalId: string;
  binding: Binding;
  requestDigest: string;
}

/** `approvals` for the main scenario with the chain's mapping; must come back pending. */
async function ask(dev: DeviceClient): Promise<Asked> {
  const run = dev.mainScenario(MAPPING);
  const created = await dev.approvals(run);
  expect(created).toMatchObject({ status: 200, body: { status: "pending", tier: 2 } });
  return { approvalId: created.body.approvalId as string, binding: run.binding, requestDigest: run.requestDigest };
}

/** Owner approves on the site while the device long-polls; the poll resolves approved. */
async function approve(u: User, dev: DeviceClient, approvalId: string): Promise<void> {
  const poll = dev.get(approvalId, 20_000);
  expect((await approveOnSite(u, approvalId)).status).toBe(200);
  expect(await poll).toMatchObject({ status: 200, body: { status: "approved" } });
}

const NO_GRANT = { status: 200, body: { ok: false, code: "no_grant" } };

/** Every file of clients/pp/testdata/wire, read in place (B1, B2). */
const WIRE_FILES = import.meta.glob("../../../../clients/pp/testdata/wire/*.json", { eager: true, import: "default" });

/** The tenant's device index, `[deviceId, status]` per row. */
async function indexStatus(): Promise<Array<[string, string]>> {
  return (await tenantRows<{ deviceId: string; status: string }>("acme", "device_index")).map((r) => [r.deviceId, r.status]);
}

describe("chain: a pp device → approvals Worker and vault Worker (P4B-15)", () => {
  useFakeNet();

  let runner: RunnerConsole;
  beforeEach(async () => {
    await tapReset();
    await tailReset();
    runner = recordRunnerConsole();
  });

  // B7: every test's window is scanned: no Worker in the chain (nor the runner) logged any form of a released value.
  afterEach(async () => {
    runner.restore();
    const all = [...allTailLines(await settledTails()), ...runner.lines];
    for (const form of valueForms()) expect(all.filter((l) => l.includes(form)), `value form ${form} in a log line`).toEqual([]);
  });

  it("exit: enrol → /devices lookup and finish with a passkey → enrol/status enrolled with the server key → approvals → approve on the site → approvals/get approved → release through the vault Worker opens the seeded values and the signature verifies; a second release is no_grant", async () => {
    const alice = await owner("pp-exit-alice");
    const dev = await chainDevice();
    expect(await dev.hello()).toEqual({ status: 200, body: { contract: 3, minContract: 1, features: ["pp-v1"] } });
    await enrolDevice(alice, dev);

    const { approvalId, requestDigest } = await ask(dev);
    await approve(alice, dev, approvalId);

    await tapReset();
    const released = await dev.release(approvalId, requestDigest);
    expect(released.status).toBe(200);
    await labelLanded(alice);
    // the client's PROTOCOL §11.4 checks: name set, the pinned server key's signature, each value opened with the recipient key
    expect(await dev.openRelease(released.body, { approvalId, requestDigest, mapping: MAPPING })).toEqual({
      ok: true,
      plaintexts: { CLOUDFLARE_API_TOKEN: SEED.value, CLOUDFLARE_ACCOUNT_ID: SEED.value },
    });
    expect(released.body.leaseSeconds).toBe(0);
    // D30/D48: the answer's exact members, values in name order with a fresh ephemeral key each, and never cached
    expect(Object.keys(released.body).sort()).toEqual(["leaseSeconds", "ok", "serverSignature", "values"]);
    const values = released.body.values as Array<Record<string, string>>;
    expect(values.map((v) => Object.keys(v).sort())).toEqual([["ct", "enc", "name"], ["ct", "enc", "name"]]);
    expect(values.map((v) => v.name)).toEqual(["CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"]);
    expect(new Set(values.map((v) => v.enc)).size).toBe(2);
    expect(released.headers.get("cache-control")).toBe("no-store");
    // negative controls for the client's opener: each is refused, so the open above is a real check
    const sig = released.body.serverSignature as string;
    const flipped = `${sig.slice(0, 10)}${sig[10] === "A" ? "B" : "A"}${sig.slice(11)}`;
    expect(await dev.openRelease({ ...released.body, serverSignature: flipped }, { approvalId, requestDigest, mapping: MAPPING })).toEqual({ ok: false, code: "bad_server_signature" });
    const swapped = [
      { ...values[0]!, enc: values[1]!.enc, ct: values[1]!.ct },
      { ...values[1]!, enc: values[0]!.enc, ct: values[0]!.ct },
    ];
    expect(await dev.openRelease({ ...released.body, values: swapped }, { approvalId, requestDigest, mapping: MAPPING })).toMatchObject({ ok: false });
    expect(await dev.openRelease(released.body, { approvalId: RELEASE_VECTOR.request.body.approvalId, requestDigest, mapping: MAPPING })).toMatchObject({ ok: false });
    // one Connect read for the one item behind both names (D48), after the verify
    expect(itemFetches(await tapLog())).toEqual([{ method: "GET", path: `/v1/vaults/${SEED.vaultId}/items/${SEED.itemId}`, status: 200 }]);
    // P4B-11: the signed release over the real binding and the real DO answers stays inside the vault's verifier bound
    expect(released.ms).toBeLessThan(VERIFY_BOUND_MS);
    console.info(`pp chain: release through vault Worker → approvals Worker → fake Connect took ${released.ms} ms (verifier bound ${VERIFY_BOUND_MS} ms)`);

    // once means once: the second release is refused before any fetch
    await tapReset();
    expect(await dev.release(approvalId, requestDigest)).toMatchObject(NO_GRANT);
    expect(itemFetches(await tapLog())).toEqual([]);
  });

  it("decline: release is no_grant and Connect saw no fetch", async () => {
    const alice = await owner("pp-decline-alice");
    const dev = await chainDevice();
    await enrolDevice(alice, dev);
    const { approvalId, requestDigest } = await ask(dev);

    const poll = dev.get(approvalId, 20_000);
    expect((await declineOnSite(alice, approvalId)).status).toBe(200);
    expect(await poll).toMatchObject({ status: 200, body: { status: "denied" } });
    expect(await userRows(alice, "grant")).toEqual([]);

    await tapReset();
    expect(await dev.release(approvalId, requestDigest)).toMatchObject(NO_GRANT);
    expect(await tapLog()).toEqual([]);
    // a refused release reports no label (card B): nothing reaches the owner's object
    expect(await userRows(alice, "entry_label")).toEqual([]);
  });

  it("revoke between approve and release: 403 and nothing released", async () => {
    const alice = await owner("pp-revoke-alice");
    const dev = await chainDevice();
    await enrolDevice(alice, dev);
    const { approvalId, requestDigest } = await ask(dev);
    await approve(alice, dev, approvalId);

    // the owner revokes on /devices (CSRF only): the real UserDO → TenantDO cascade (D33)
    expect(await ppRoute(alice, "revoke", { deviceId: dev.deviceId })).toEqual({ status: 200, body: { ok: true, changed: true } });
    expect(await indexStatus()).toEqual([[dev.deviceId, "revoked"]]);

    await tapReset();
    expect(await dev.release(approvalId, requestDigest)).toMatchObject({ status: 403, body: { error: "revoked" } });
    expect(await tapLog()).toEqual([]);
    const grants = await userRows<{ releasedAt: number | null; revokedAt: number | null }>(alice, "grant", "approvalId = ?", approvalId);
    expect(grants).toHaveLength(1);
    expect(grants[0]!.releasedAt).toBeNull();
    expect(grants[0]!.revokedAt).not.toBeNull();
    // and every other device call is 403 too
    expect(await dev.get(approvalId, 0)).toEqual({ status: 403, body: { error: "revoked" } });
  });

  it("two concurrent releases: exactly one set of values", async () => {
    const alice = await owner("pp-race-alice");
    const dev = await chainDevice();
    await enrolDevice(alice, dev);
    const { approvalId, requestDigest } = await ask(dev);
    await approve(alice, dev, approvalId);

    await tapReset();
    const both = await Promise.all([dev.release(approvalId, requestDigest), dev.release(approvalId, requestDigest)]);
    const ok = both.filter((r) => r.status === 200 && r.body.ok === true);
    expect(ok).toHaveLength(1);
    await labelLanded(alice);
    expect(both.filter((r) => JSON.stringify({ status: r.status, body: r.body }) === JSON.stringify(NO_GRANT))).toHaveLength(1);
    expect(await dev.openRelease(ok[0]!.body, { approvalId, requestDigest, mapping: MAPPING })).toEqual({
      ok: true,
      plaintexts: { CLOUDFLARE_API_TOKEN: SEED.value, CLOUDFLARE_ACCOUNT_ID: SEED.value },
    });
    expect(itemFetches(await tapLog())).toHaveLength(1);
  });

  it("nothing from a value appears in any captured console line of any Worker", async () => {
    const alice = await owner("pp-log-alice");
    const dev = await chainDevice();
    await enrolDevice(alice, dev);
    const { approvalId, requestDigest } = await ask(dev);
    await approve(alice, dev, approvalId);
    const released = await dev.release(approvalId, requestDigest);
    await labelLanded(alice);
    // the value is in the sealed answer, and only there …
    expect(await dev.openRelease(released.body, { approvalId, requestDigest, mapping: MAPPING })).toMatchObject({ ok: true });
    expect(await dev.release(approvalId, requestDigest)).toMatchObject(NO_GRANT);

    // positive controls: the vault's tail and the runner's console see this flow's own lines
    const deviceRelease = (code: string) => (l: string) => l.includes('"event":"vault.device-release"') && l.includes(`"code":"${code}"`);
    const byGroup = await waitForTails((g) => tailLines(g.VAULTS).some(deviceRelease("ok")) && tailLines(g.VAULTS).some(deviceRelease("no_grant")) && g.FAKE_CONNECT.length > 0);
    expect(tailLines(byGroup.FAKE_CONNECT)).toEqual([]);
    const audit = auditFrom(runner.lines).map((l) => l.event);
    expect(audit).toEqual(expect.arrayContaining(["device.enrolment-started", "device.enrolled", "grant.verified-for-release"]));

    // B7: no form of the value, nor the device's name, key or secrets, the user code, argv, cwd or the release key, in any line
    const all = [...allTailLines(byGroup), ...runner.lines];
    expect(all.length).toBeGreaterThan(0);
    const forbidden = [
      ...valueForms(),
      DEVICE_NAME,
      dev.publicKey,
      dev.privateScalarB64url,
      TEST_RECIPIENT.recipientKey,
      TEST_SERVER_KEY.jwk.d,
      MAIN_SCENARIO.cwd,
      MAIN_SCENARIO.program,
      dev.lastUserCode!,
      // refs, variable names and raw ids: audit lines carry 12-hex refs only (D34)
      SEED.itemId,
      MAPPING[0]!.name,
      MAPPING[1]!.name,
      dev.deviceId!,
      approvalId,
      requestDigest,
    ];
    for (const s of forbidden) expect(all.filter((l) => l.includes(s)), s).toEqual([]);
  });

  it("the request bytes the device client sends equal the wire/*.json example bodies for the same inputs", async () => {
    // hello: unsigned
    {
      const sent: SentRequest[] = [];
      const dev = await vectorDevice(null, { record: sent, now: HELLO_VECTOR.now });
      await dev.hello();
      expect(sent.map(({ method, url, headers, bodyText }) => ({ method, url, headers, bodyText }))).toEqual([
        { method: "POST", url: HELLO_VECTOR.request.url, headers: HELLO_VECTOR.request.headers, bodyText: HELLO_VECTOR.request.bodyText },
      ]);
    }
    // B2: every request example under testdata/wire is driven here; a new one fails until it is consumed
    const files = Object.entries(WIRE_FILES).map(([path, j]) => [path.slice(path.lastIndexOf("/") + 1), j as { endpoint?: string; request?: unknown }] as const);
    expect(files.filter(([, j]) => j.request === undefined).map(([f]) => f)).toEqual(["errors.json"]);
    const examples = files.filter(([, j]) => j.request !== undefined).map(([, j]) => j.endpoint);
    // the signed targets: each built from its inputs, sent, and compared byte for byte (the signature verifies; ECDSA is randomised)
    const cases: Array<[Pick<typeof ENROL_VECTOR, "endpoint" | "signedBy" | "now"> & { request: Omit<typeof ENROL_VECTOR.request, "body"> }, (d: DeviceClient) => Promise<unknown>]> = [
      [ENROL_VECTOR, (d) => d.enrol({ name: ENROL_VECTOR.request.body.name, assurance: ENROL_VECTOR.request.body.assurance, platform: ENROL_VECTOR.request.body.platform })],
      [ENROL_STATUS_VECTOR, (d) => d.enrolStatus()],
      [APPROVALS_VECTOR, (d) => d.approvals(d.mainScenario())],
      [APPROVALS_V3_VECTOR, (d) => d.approvalsV3(structuredClone(APPROVALS_V3_VECTOR.request.body))],
      [GET_VECTOR, (d) => d.get(GET_VECTOR.request.body.approvalId, GET_VECTOR.request.body.waitMs)],
      [CANCEL_VECTOR, (d) => d.cancel(CANCEL_VECTOR.request.body.approvalId)],
      [RELEASE_VECTOR, (d) => d.release(RELEASE_VECTOR.request.body.approvalId, RELEASE_VECTOR.request.body.requestDigest)],
      // pp ssh-agent (P9): the two signing examples, built from their `sign` member; the client computes the digest itself
      // (SB10), which must be the example's. Recorded, not sent: the chain's vault cannot sign on this workerd (SB1a).
      [APPROVALS_SIGN_VECTOR, (d) => d.approvalsSign(structuredClone(APPROVALS_SIGN_VECTOR.request.body.sign))],
      [SIGN_VECTOR, async (d) => d.signRequest(SIGN_VECTOR.request.body.approvalId!, await d.signDigest(SIGN_VECTOR.request.body.sign), structuredClone(SIGN_VECTOR.request.body.sign))],
    ];
    expect([...examples].sort()).toEqual(["hello", ...cases.map(([v]) => v.endpoint)].sort());
    for (const [v, send] of cases) {
      const sent: SentRequest[] = [];
      const dev = await vectorDevice(v.signedBy, { record: sent, now: v.now, nonce: v.request.headers["signature-input"]! });
      await send(dev);
      expect(sent, v.endpoint).toHaveLength(1);
      const s = sent[0]!;
      expect([s.method, s.url, s.bodyText], v.endpoint).toEqual([v.request.method, v.request.url, v.request.bodyText]);
      const { signature, ...headers } = s.headers;
      const { signature: _vs, ...want } = v.request.headers;
      expect(headers, v.endpoint).toEqual(want);
      expect(await verifiesAs(v.signedBy, s, v.now), v.endpoint).toBe(true);
      expect(signature, v.endpoint).toMatch(/^pp=:[A-Za-z0-9+/]{86}==:$/);
    }
    // signature.json's signing cases: the same Content-Digest, Signature-Input and base; the signature verifies
    expect(SIGNATURE_VECTORS.signing.length).toBe(3);
    for (const c of SIGNATURE_VECTORS.signing) {
      const sent: SentRequest[] = [];
      const dev = await vectorDevice(c.key, { record: sent, now: c.input.created, nonce: c.input.nonce, authority: c.input.authority });
      await dev.signedRaw(c.input.path, c.input.bodyText);
      const s = sent[0]!;
      expect([s.headers["content-digest"], s.headers["signature-input"]], c.name).toEqual([c.expect.contentDigest, c.expect.signatureInput]);
      expect(await verifiesAs(c.key, s, c.input.created, c.input.authority), c.name).toBe(true);
    }
  });

  it("the six /devices/pp routes through the real router: unauthenticated is the Access refusal page, a missing CSRF token is 403, allow-list editing and deprovision reach the device", async () => {
    const routes = ["lookup", "begin", "finish", "revoke", "allow/begin", "allow/finish"];
    const sameOrigin = { "content-type": "application/json", origin: `https://${ACME}`, "sec-fetch-site": "same-origin" };
    // without an Access token every gated path gets the identity step's refusal page, these six included (as /devices itself)
    const gate = await raw("/devices", ACME, { method: "GET" });
    const gatePage = await gate.text();
    expect(gate.status).toBe(403);
    for (const r of routes) {
      const anon = await raw(`/devices/pp/${r}`, ACME, { method: "POST", body: "{}", headers: sameOrigin });
      expect([anon.status, await anon.text()], `${r} unauthenticated`).toEqual([403, gatePage]);
    }
    const alice = await owner("pp-routes-alice");
    const csrf = await devicesCsrf(alice);

    // paired control: an otherwise valid lookup (a live code, the page's real token) without the Access token is refused
    // before the route runs (no lookup counted); the same body with the token is served
    const other = await chainDevice({ keyId: "test-key-2" });
    const started = await other.enrol({ name: DEVICE_NAME, assurance: "tpm", platform: "linux" });
    expect(started.body.status).toBe("pending");
    const lookupBody = JSON.stringify({ csrf, code: started.body.userCode });
    const lookups = async () => (await tenantRows<{ deviceId: string; lookups: number }>("acme", "device_enrolment")).filter((r) => r.deviceId === other.deviceId).map((r) => r.lookups);
    expect(await lookups()).toEqual([0]);
    const anonLookup = await raw("/devices/pp/lookup", ACME, { method: "POST", body: lookupBody, headers: sameOrigin });
    expect([anonLookup.status, await anonLookup.text()]).toEqual([403, gatePage]);
    expect(await lookups()).toEqual([0]);
    const tokenLookup = await raw("/devices/pp/lookup", ACME, { method: "POST", body: lookupBody, headers: sameOrigin, token: alice.tok });
    expect(tokenLookup.status).toBe(200);
    expect(await lookups()).toEqual([1]);

    for (const r of routes) {
      const without = await site(`/devices/pp/${r}`, { method: "POST", host: ACME, token: alice.tok, json: {} });
      expect(without.status, `${r} without CSRF`).toBe(403);
      // control: the same empty body with the page's token passes the guard and is refused by the route itself, never 403
      const withToken = await site(`/devices/pp/${r}`, { method: "POST", host: ACME, token: alice.tok, json: { csrf } });
      expect(withToken.status, `${r} with CSRF`).not.toBe(403);
      expect(withToken.status, `${r} with CSRF`).toBeGreaterThanOrEqual(400);
    }

    const dev = await chainDevice();
    await enrolDevice(alice, dev, "ppdevitem00000000000000099");
    // the allow-list names another entry: the approval is refused by policy (D23)
    expect(await dev.approvals(dev.mainScenario(MAPPING))).toEqual({ status: 200, body: { status: "refused", code: "policy" } });
    // the owner edits the allow-list with a passkey: allow/begin and allow/finish
    const begun = await ppRoute(alice, "allow/begin", { deviceId: dev.deviceId, allowList: SEED.itemId });
    expect(begun.status).toBe(200);
    const b = begun.body as { nonce: string; options: { challenge: string }; binding: Record<string, unknown> };
    const assertion = await alice.auth.assert({ challenge: b.options.challenge, origin: originOf("acme"), uv: true });
    expect(await ppRoute(alice, "allow/finish", { nonce: b.nonce, assertion, ...b.binding })).toEqual({ status: 200, body: { ok: true } });
    const { approvalId } = await ask(dev);

    // deprovision through the real UserDO → TenantDO path: the device is 403 at once
    const admin = await enrol("acme", { subject: "pp-routes-admin", email: "pp-routes-admin@example.test" }, "tenant_admin");
    const run = await adminAction(admin, "deprovision", { userId: alice.userId });
    expect(run.finish?.status).toBe(200);
    expect(await dev.get(approvalId, 0)).toEqual({ status: 403, body: { error: "revoked" } });
    expect(await indexStatus()).toEqual([[dev.deviceId, "revoked"]]);
  });

  it("verifier answer lost after the burn: unavailable, then no_grant, Connect saw no fetch", async () => {
    const alice = await owner("pp-slow-alice");
    const dev = await chainDevice();
    await enrolDevice(alice, dev);
    const { approvalId, requestDigest } = await ask(dev);
    await approve(alice, dev, approvalId);

    await tapReset();
    // vault-chain-slow's verifier forwards to the real verifyDeviceRelease (which burns the grant), then answers past the vault's bound
    const lost = await dev.release(approvalId, requestDigest, { vault: "CHAIN_VAULT_SLOW" });
    expect(lost).toEqual({ status: 200, body: { ok: false, code: "unavailable", retryAfterSeconds: 30 } });
    const [grant] = await userRows<{ releasedAt: number | null; consumedAt: number | null }>(alice, "grant", "approvalId = ?", approvalId);
    expect(grant?.releasedAt).not.toBeNull();
    expect(grant?.consumedAt).not.toBeNull();
    // the client retries `unavailable` (run.rs:216-256) and meets the burned grant (D27)
    expect(await dev.release(approvalId, requestDigest)).toEqual(NO_GRANT);
    expect(await tapLog()).toEqual([]);
  });

  it("the topology's release key, its public point and the approvals Worker's DEVICE_SERVER_KEYS are release-signature.json's test server key", () => {
    expect(PP_RELEASE_KEY.jwk).toEqual(TEST_SERVER_KEY.jwk);
    expect([PP_RELEASE_KEY.serverKey, PP_RELEASE_KEY.serverKeyId]).toEqual([b64urlEncode(TEST_SERVER_KEY.point), TEST_SERVER_KEY.serverKeyId]);
    expect(JSON.parse((env as unknown as { DEVICE_SERVER_KEYS: string }).DEVICE_SERVER_KEYS)).toEqual({ acme: { serverKey: PP_RELEASE_KEY.serverKey, serverKeyId: PP_RELEASE_KEY.serverKeyId } });
    expect(JSON.parse(VAULT_DEVICE_VARS.PP_RELEASE_KEY_ACME)).toEqual(TEST_SERVER_KEY.jwk);
    // the vault's device host is the approvals Worker's configured acme host (the signature authority, D14)
    expect(ACME_DEVICE_HOST).toBe(HOSTS.acme);
    expect(JSON.parse(VAULT_DEVICE_VARS.DEVICE_RELEASE).acme.host).toBe(ACME_DEVICE_HOST);
  });

  it("a tenant that serves no pp (beta): hello lists no feature, signed targets are 404, and the vault Worker serves no release on its host", async () => {
    const dev = await chainDevice({ authority: HOSTS.beta });
    expect(await dev.hello()).toEqual({ status: 200, body: { contract: 3, minContract: 1, features: [] } });
    expect(await dev.enrol({ name: DEVICE_NAME, assurance: "tpm", platform: "linux" })).toEqual({ status: 404, body: { error: "not_found" } });
    expect(await dev.enrolStatus()).toEqual({ status: 404, body: { error: "not_found" } });
    expect(await dev.approvals(dev.mainScenario(MAPPING))).toEqual({ status: 404, body: { error: "not_found" } });
    expect(await dev.get(GET_VECTOR.request.body.approvalId, 0)).toEqual({ status: 404, body: { error: "not_found" } });
    expect(await dev.cancel(CANCEL_VECTOR.request.body.approvalId)).toEqual({ status: 404, body: { error: "not_found" } });
    // no object was touched: beta's tenant object holds no enrolment and no nonce (D53: refused before any lookup)
    expect(await tenantRows("beta", "device_enrolment")).toEqual([]);
    expect(await tenantRows("beta", "device_nonce")).toEqual([]);
    const released = await dev.release(RELEASE_VECTOR.request.body.approvalId, RELEASE_VECTOR.request.body.requestDigest);
    expect([released.status, released.text]).toEqual([404, ""]);
    expect(await tapLog()).toEqual([]);
  });
});

/** Whether `s` passes the contract verifier (PROTOCOL §9.3) as `keyId`'s request at `now`. */
async function verifiesAs(keyId: string, s: SentRequest, now: number, authority?: string): Promise<boolean> {
  const point = (await vectorDevice(keyId, { record: [] })).publicPoint;
  const url = new URL(s.url);
  const r = await verifyDeviceRequest({
    authority: authority ?? url.host,
    method: s.method,
    rawPath: url.pathname,
    query: null,
    headers: new Headers(s.headers),
    body: new TextEncoder().encode(s.bodyText),
    now,
    lookupKey: async () => point,
  });
  return r.ok;
}
