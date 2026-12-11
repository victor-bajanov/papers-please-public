// SPDX-License-Identifier: BUSL-1.1
/**
 * `POST /device/v1/release` through the real vault entry (phase 4b P4B-08):
 * SELF.fetch → the vault Worker's default `fetch` → FakeVerifier over the
 * real `VERIFIER` service binding (with props) → FakeConnect over `CONNECT`.
 * The test client (test/harness/pp-client.ts) opens what comes back with the
 * vector recipient key and checks the signature with the pinned test server
 * key, exactly as `pp` does (PROTOCOL.md §11.4).
 */
import { SELF } from "cloudflare:test";
import { b64Encode, b64urlEncode, hex, VERIFY_DEVICE_RELEASE_CODES } from "@papers-please/contract";
import { describe, expect, it, vi } from "vitest";
import { fakeConnect, fakeVerifier } from "../harness/integration-entry";
import { TEST_APPROVER_REFS, TEST_DEVICE_HOST, TEST_NAMESPACES, VERIFIER_PROPS } from "../harness/pool";
import { checkRelease, H, testServerPoint, vectorRecipient, type MappingEntry } from "../harness/pp-client";
import { ALICE_ITEM, ALICE_SHORT_ITEM, BOB_ITEM, SEEDED_VALUES } from "./seed";
import { auditLines, captureConsole } from "./support";

const URL_OK = `https://${TEST_DEVICE_HOST}/device/v1/release`;
/** A Connect item in alice's vault holding the main scenario's two values (public test data). */
const DEVICE_ITEM = { ref: "ppitemalicedevice000000001", token: H.values[0].plaintextText as string, account: H.values[1].plaintextText as string };
const MAPPING: MappingEntry[] = [
  { name: "CLOUDFLARE_API_TOKEN", ref: DEVICE_ITEM.ref, field: "credential" },
  { name: "CLOUDFLARE_ACCOUNT_ID", ref: DEVICE_ITEM.ref, field: "account id" },
];
const BODY = JSON.stringify({ approvalId: H.approvalId, requestDigest: H.requestDigest, recipientKey: H.recipient.pkRBase64url });
const HEADERS = { "content-type": "application/json", "content-digest": "sha-256=:dGVzdA==:", "signature-input": 'pp=("@method" "@authority" "@path" "content-digest");created=1;keyid="k";nonce="n";alg="ecdsa-p256-sha256"', signature: "pp=:c2ln:" };

function okAnswer(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ok: true,
    tenant: "acme",
    deviceId: H.deviceId,
    approvalId: H.approvalId,
    requestDigest: H.requestDigest,
    recipientKey: H.recipient.pkRBase64url,
    approverRef: TEST_APPROVER_REFS.alice,
    entries: MAPPING,
    ...over,
  };
}

async function seedDeviceItem(): Promise<void> {
  (await fakeConnect()).control.seed({ endpoint: "https://connect.internal", namespace: TEST_NAMESPACES.alice }, [
    {
      ref: DEVICE_ITEM.ref,
      label: "Device release item (test)",
      locators: [],
      version: "1",
      state: "active",
      fields: [
        { name: "credential", value: DEVICE_ITEM.token, kind: "text" },
        { name: "account id", value: DEVICE_ITEM.account, kind: "text" },
      ],
    },
  ]);
}

function post(body: string = BODY, url: string = URL_OK): Promise<Response> {
  return SELF.fetch(url, { method: "POST", headers: { ...HEADERS, "cf-connecting-ip": "198.51.100.23" }, body });
}

/** Every text form a value could leak in. */
function encodings(v: string): string[] {
  const bytes = new TextEncoder().encode(v);
  return [v, b64urlEncode(bytes), b64Encode(bytes), hex(bytes), JSON.stringify(v).slice(1, -1), encodeURIComponent(v)];
}

const out = captureConsole();

describe("device release through the vault Worker's fetch (P4B-08)", () => {
  it("a release through the vault Worker's fetch returns values that the test client opens and verifies", async () => {
    await seedDeviceItem();
    fakeVerifier.setDeviceAnswer({ answer: okAnswer() });
    const res = await post();
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/json");
    const body = (await res.json()) as { ok: boolean; leaseSeconds: number; values: Array<{ name: string }>; serverSignature: string };
    expect([body.ok, body.leaseSeconds]).toEqual([true, 0]);
    expect(body.values.map((v) => v.name)).toEqual(["CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"]);
    const opened = await checkRelease({
      deviceId: H.deviceId,
      approvalId: H.approvalId,
      requestDigest: H.requestDigest,
      mapping: MAPPING,
      serverPoint: testServerPoint().point,
      recipient: await vectorRecipient(),
      values: body.values,
      serverSignature: body.serverSignature,
    });
    expect(opened).toEqual({ ok: true, plaintexts: { CLOUDFLARE_API_TOKEN: DEVICE_ITEM.token, CLOUDFLARE_ACCOUNT_ID: DEVICE_ITEM.account } });

    // the verifier got the raw request over the real binding, with the vault's props
    const calls = fakeVerifier.deviceCalls();
    expect(calls).toEqual([
      {
        props: { ...VERIFIER_PROPS },
        args: {
          host: TEST_DEVICE_HOST,
          method: "POST",
          rawPath: "/device/v1/release",
          query: "",
          contentDigest: HEADERS["content-digest"],
          signatureInput: HEADERS["signature-input"],
          signature: HEADERS.signature,
          body: b64urlEncode(new TextEncoder().encode(BODY)),
          clientAddress: "198.51.100.23",
        },
      },
    ]);
    // Connect saw one read for the one item behind both entries (D48), alice's vault only, after the verify
    const reqs = (await fakeConnect()).control.requests();
    expect(reqs.map((q) => q.op)).toEqual(["read"]);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(reqs.every((q) => q.url.includes(TEST_NAMESPACES.alice) && q.url.endsWith(DEVICE_ITEM.ref))).toBe(true);
    expect(fakeVerifier.calls()).toEqual([]);

    const lines = auditLines(out.lines);
    expect(lines.map((l) => [l.event, l.tenant, l.code, l.count])).toEqual([["vault.device-release", "acme", "ok", 2]]);
    expect(lines[0]!.deviceRef).toMatch(/^[0-9a-f]{12}$/);
  });

  it("no seeded value, or its encoded forms, appears in any captured console line or any non-200 body", async () => {
    await seedDeviceItem();
    const values = [...SEEDED_VALUES, DEVICE_ITEM.token, DEVICE_ITEM.account];
    const shortMapping = [{ name: "SHORT", ref: ALICE_SHORT_ITEM.ref, field: "password" }];
    const scenarios: Array<[string, () => void, number]> = [
      ["released", () => fakeVerifier.setDeviceAnswer({ answer: okAnswer() }), 200],
      ["too short", () => fakeVerifier.setDeviceAnswer({ answer: okAnswer({ entries: shortMapping }) }), 200],
      ["second entry missing", () => fakeVerifier.setDeviceAnswer({ answer: okAnswer({ entries: [MAPPING[0], { name: "Z", ref: ALICE_ITEM.ref, field: "nope" }] }) }), 200],
      ["bob's item under alice's scope", () => fakeVerifier.setDeviceAnswer({ answer: okAnswer({ entries: [{ name: "B", ref: BOB_ITEM.ref, field: "password" }] }) }), 200],
      ["verifier throws", () => fakeVerifier.setDeviceAnswer("throw"), 200],
      ["verifier 401", () => fakeVerifier.setDeviceAnswer({ answer: { ok: false, http: 401, reason: "invalid_signature" } }), 401],
      ["verifier malformed", () => fakeVerifier.setDeviceAnswer({ answer: { ...okAnswer(), entries: [{ name: "X", ref: DEVICE_ITEM.ref, field: "credential", value: DEVICE_ITEM.token }] } }), 200],
    ];
    const bodies: string[] = [];
    for (const [name, arrange, status] of scenarios) {
      arrange();
      const res = await post();
      expect(res.status, name).toBe(status);
      const text = await res.text();
      if (name !== "released") bodies.push(text);
      else expect(text, name).not.toContain(DEVICE_ITEM.token);
    }
    // a too-short, a missing and a foreign value are refused with their codes; nothing partial
    expect(bodies.slice(0, 3).map((b) => JSON.parse(b))).toEqual([{ ok: false, code: "too_short" }, { ok: false, code: "not_found" }, { ok: false, code: "not_found" }]);
    const text = [...out.lines, ...bodies].join("\n");
    for (const v of values) for (const e of encodings(v)) expect(text, `${v} as ${e}`).not.toContain(e);
    for (const s of [H.recipient.pkRBase64url, H.deviceId, H.approvalId, H.requestDigest, HEADERS.signature, "198.51.100.23", DEVICE_ITEM.ref, "credential"]) {
      expect(out.lines.join("\n"), s).not.toContain(s);
    }
    expect(auditLines(out.lines).map((l) => l.code)).toEqual(["ok", "too_short", "not_found", "not_found", "unavailable", "unauthorized", "unavailable"]);
  });

  it("each verifier refusal code is answered as is and Connect sees no read (P3 V5)", async () => {
    for (const code of VERIFY_DEVICE_RELEASE_CODES) {
      fakeVerifier.setDeviceAnswer({ answer: { ok: false, code } });
      const res = await post();
      expect(res.status, code).toBe(200);
      const want = code === "unavailable" ? { ok: false, code, retryAfterSeconds: 30 } : { ok: false, code };
      expect(await res.json(), code).toEqual(want);
    }
    fakeVerifier.setDeviceAnswer("hang");
    // a hang is cut at 2000 ms
    const started = Date.now();
    expect(await (await post()).json()).toEqual({ ok: false, code: "unavailable", retryAfterSeconds: 30 });
    expect(Date.now() - started).toBeLessThan(5000);
    expect((await fakeConnect()).control.requests()).toEqual([]);
  });

  it("every other path, method and host stays as before: 404, 405, 400 or an empty 404, and the verifier is not called", async () => {
    const cases: Array<[string, RequestInit, number, string]> = [
      [`https://${TEST_DEVICE_HOST}/device/v1/approvals`, { method: "POST", body: BODY }, 404, '{"error":"not_found"}'],
      [`https://${TEST_DEVICE_HOST}/`, { method: "GET" }, 404, '{"error":"not_found"}'],
      [URL_OK, { method: "GET" }, 405, '{"error":"method_not_allowed"}'],
      [`${URL_OK}?a=b`, { method: "POST", body: BODY }, 400, '{"error":"invalid_request"}'],
      [URL_OK, { method: "POST", body: "x".repeat(65537) }, 413, '{"error":"too_large"}'],
      ["https://vault.example.test/device/v1/release", { method: "POST", body: BODY }, 404, ""],
      ["https://approve.beta.example/device/v1/release", { method: "POST", body: BODY }, 404, ""],
    ];
    for (const [url, init, status, text] of cases) {
      const res = await SELF.fetch(url, init);
      expect([res.status, await res.text()], `${init.method} ${url}`).toEqual([status, text]);
    }
    expect(fakeVerifier.deviceCalls()).toEqual([]);
  });
});

describe("entry labels over the real VERIFIER binding (approval redesign card B)", () => {
  /** Lets the release's `waitUntil` work run (the label call is never awaited by the answer). */
  const settle = (): Promise<void> => new Promise((r) => setTimeout(r, 100));

  it("a successful release delivers the item's cleaned label to noteEntryLabels over the binding, with the vault's props and no value", async () => {
    await seedDeviceItem();
    fakeVerifier.setDeviceAnswer({ answer: okAnswer() });
    const res = await post();
    expect(res.status).toBe(200);
    expect(((await res.json()) as { ok: boolean }).ok).toBe(true);
    await vi.waitFor(() => expect(fakeVerifier.noteCalls()).toHaveLength(1), { timeout: 2000 });
    const calls = fakeVerifier.noteCalls();
    expect(calls).toEqual([
      {
        props: { ...VERIFIER_PROPS },
        args: { tenant: "acme", deviceId: H.deviceId, approvalId: H.approvalId, labels: [{ ref: DEVICE_ITEM.ref, label: "Device release item (test)" }] },
      },
    ]);
    const text = JSON.stringify(calls);
    for (const v of [DEVICE_ITEM.token, DEVICE_ITEM.account]) for (const e of encodings(v)) expect(text).not.toContain(e);
    expect(auditLines(out.lines).map((l) => [l.event, l.code, l.count])).toEqual([["vault.device-release", "ok", 2]]);
    expect(out.lines).toHaveLength(1);
  });

  it("an approvals build without noteEntryLabels, or one that throws or hangs, leaves the 200 release and its one audit line unchanged", async () => {
    for (const mode of ["missing", "throw", "hang"] as const) {
      fakeVerifier.reset();
      out.lines.length = 0;
      await seedDeviceItem();
      fakeVerifier.setDeviceAnswer({ answer: okAnswer() });
      fakeVerifier.setNoteMode(mode);
      const started = Date.now();
      const res = await post();
      expect(Date.now() - started, mode).toBeLessThan(1500);
      expect(res.status, mode).toBe(200);
      expect([res.headers.get("content-type"), res.headers.get("cache-control")], mode).toEqual(["application/json", "no-store"]);
      const body = (await res.json()) as { ok: boolean; leaseSeconds: number; values: Array<{ name: string }>; serverSignature: string };
      expect(Object.keys(body), mode).toEqual(["ok", "leaseSeconds", "values", "serverSignature"]);
      const opened = await checkRelease({ deviceId: H.deviceId, approvalId: H.approvalId, requestDigest: H.requestDigest, mapping: MAPPING, serverPoint: testServerPoint().point, recipient: await vectorRecipient(), values: body.values, serverSignature: body.serverSignature });
      expect(opened, mode).toEqual({ ok: true, plaintexts: { CLOUDFLARE_API_TOKEN: DEVICE_ITEM.token, CLOUDFLARE_ACCOUNT_ID: DEVICE_ITEM.account } });
      await settle();
      expect(fakeVerifier.noteCalls().length, mode).toBe(mode === "missing" ? 0 : 1);
      const lines = auditLines(out.lines);
      expect(lines.map((l) => [l.event, l.code, l.count]), mode).toEqual([["vault.device-release", "ok", 2]]);
      expect(out.lines, mode).toHaveLength(1);
      expect(out.lines.join("\n"), mode).not.toContain("Device release item");
    }
  });

  it("a refused release sends no labels", async () => {
    await seedDeviceItem();
    for (const answer of [{ ok: false, code: "no_grant" }, okAnswer({ entries: [MAPPING[0], { name: "Z", ref: DEVICE_ITEM.ref, field: "nope" }] })]) {
      fakeVerifier.setDeviceAnswer({ answer });
      const res = await post();
      expect(((await res.json()) as { ok: boolean }).ok).toBe(false);
    }
    await settle();
    expect(fakeVerifier.noteCalls()).toEqual([]);
  });
});
