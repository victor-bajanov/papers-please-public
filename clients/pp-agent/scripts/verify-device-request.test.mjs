// SPDX-License-Identifier: BUSL-1.1
//
// verify-device-request.mjs (plan card I1, D28): the probe's signed request,
// checked by the server's verifyDeviceRequest from the built contract.
// Requests are built here the way pp-sign builds them (PROTOCOL.md §9.1),
// with a WebCrypto P-256 key and the signature normalised to low-S by BigInt.
//
// Run: pnpm --filter @papers-please/contract build &&
//      node --test clients/pp-agent/scripts/verify-device-request.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { verifyProbeOutput } from "./verify-device-request.mjs";

const CLI = fileURLToPath(new URL("./verify-device-request.mjs", import.meta.url));
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const NOW = 1_800_000_000;

const b64url = (b) => Buffer.from(b).toString("base64url");
const b64 = (b) => Buffer.from(b).toString("base64");
const deviceIdOf = (point) => "ppd_" + b64url(createHash("sha256").update(point).digest());
const toBig = (b) => BigInt("0x" + Buffer.from(b).toString("hex"));
const to32 = (n) => Buffer.from(n.toString(16).padStart(64, "0"), "hex");

async function newKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const point = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return { privateKey: pair.privateKey, point };
}

/** r ‖ s with s ≤ (n − 1)/2, and its high-S twin. */
async function signLowS(privateKey, message) {
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, message));
  const r = raw.subarray(0, 32);
  let s = toBig(raw.subarray(32));
  if (s > (N - 1n) / 2n) s = N - s;
  return { low: Buffer.concat([r, to32(s)]), high: Buffer.concat([r, to32(N - s)]) };
}

/** The probe's `sign` JSON line (plan D27) for one request. */
async function probeOutput({ key, created = NOW, authority = "approve-test.invalid", path = "/device/v1/approvals", body = '{"probe":"pp-agent-integration"}' } = {}) {
  key ??= await newKey();
  const bodyBytes = Buffer.from(body, "utf8");
  const contentDigest = `sha-256=:${b64(createHash("sha256").update(bodyBytes).digest())}:`;
  const keyid = deviceIdOf(key.point);
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const params = `("@method" "@authority" "@path" "content-digest");created=${created};nonce="${nonce}";keyid="${keyid}";alg="ecdsa-p256-sha256";tag="papers-please-device-v1"`;
  const base = `"@method": POST\n"@authority": ${authority}\n"@path": ${path}\n"content-digest": ${contentDigest}\n"@signature-params": ${params}`;
  const sig = await signLowS(key.privateKey, new TextEncoder().encode(base));
  const out = {
    authority,
    path,
    body: b64url(bodyBytes),
    contentDigest,
    signatureInput: `pp=${params}`,
    signature: `pp=:${b64(sig.low)}:`,
    publicKey: b64url(key.point),
    deviceId: keyid,
  };
  return { out, highS: `pp=:${b64(sig.high)}:`, key };
}

test("a request built like the probe's output verifies", async () => {
  const { out } = await probeOutput();
  const result = await verifyProbeOutput(out, NOW);
  assert.equal(result.ok, true);
  assert.equal(result.keyid, out.deviceId);
  assert.equal(result.created, NOW);
});

test("the JSON text of the probe's line verifies too", async () => {
  const { out } = await probeOutput();
  assert.equal((await verifyProbeOutput(JSON.stringify(out), NOW + 60)).ok, true);
});

test("a changed body, path or authority, a high-S twin and another key's id each fail with the verifier's error", async () => {
  const { out, highS } = await probeOutput();
  const other = await newKey();
  const cases = [
    [{ ...out, body: b64url(Buffer.from('{"probe":"changed"}')) }, "bad_content_digest", 7],
    [{ ...out, path: "/device/v1/release" }, "bad_signature", 8],
    [{ ...out, authority: "approve-other.invalid" }, "bad_signature", 8],
    [{ ...out, signature: highS }, "bad_signature", 8],
    [{ ...out, publicKey: b64url(other.point) }, "unknown_key", 6],
  ];
  for (const [json, error, step] of cases) {
    assert.deepEqual(await verifyProbeOutput(json, NOW), { ok: false, error, step });
  }
});

test("a request outside the 60 second window is stale", async () => {
  const { out } = await probeOutput();
  assert.deepEqual(await verifyProbeOutput(out, NOW + 61), { ok: false, error: "stale", step: 5 });
});

test("malformed probe output is refused, not verified", async () => {
  const { out } = await probeOutput();
  const bad = [
    "not json",
    null,
    [],
    { ...out, body: undefined },
    { ...out, publicKey: 7 },
    { ...out, publicKey: out.publicKey + "=" },
    { ...out, body: out.body + "!" },
    { ...out, extra: "x" },
  ];
  for (const json of bad) {
    await assert.rejects(verifyProbeOutput(json, NOW), /malformed probe output/);
  }
});

test("non-canonical base64url in body or publicKey is malformed probe output", async () => {
  const { out } = await probeOutput();
  // "AB": non-canonical trailing bits; "A": length 1 mod 4; "AA==": padding; "A+": outside the alphabet.
  for (const value of ["AB", "A", "AA==", "A+"]) {
    for (const member of ["body", "publicKey"]) {
      await assert.rejects(verifyProbeOutput({ ...out, [member]: value }, NOW), /malformed probe output/, `${member}=${value}`);
    }
  }
});

function cli(json, ...args) {
  const dir = mkdtempSync(join(tmpdir(), "pp-verify-"));
  const file = join(dir, "signed.json");
  writeFileSync(file, typeof json === "string" ? json : JSON.stringify(json) + "\n");
  return spawnSync(process.execPath, [CLI, file, ...args], { encoding: "utf8" });
}

test("the CLI exits 0 on a fresh request for the expected device id", async () => {
  const { out } = await probeOutput({ created: Math.floor(Date.now() / 1000) });
  const r = cli(out, out.deviceId);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.equal(r.stdout, `ok ${out.deviceId}\n`);
});

test("the CLI exits 1 and prints the error and step on a refusal", async () => {
  const { out } = await probeOutput({ created: Math.floor(Date.now() / 1000) });
  const r = cli({ ...out, path: "/device/v1/release" });
  assert.equal(r.status, 1);
  assert.equal(r.stdout, "bad_signature 8\n");
});

test("the CLI exits 1 when the request is for another device id than expected", async () => {
  const { out } = await probeOutput({ created: Math.floor(Date.now() / 1000) });
  const other = deviceIdOf((await newKey()).point);
  const r = cli(out, other);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /^device id mismatch\n$/);
  const wrongMember = cli({ ...out, deviceId: other }, out.deviceId);
  assert.equal(wrongMember.status, 1);
});

test("the CLI exits 1 on malformed output and 2 on bad usage", async () => {
  assert.equal(cli("{").status, 1);
  const usage = spawnSync(process.execPath, [CLI], { encoding: "utf8" });
  assert.equal(usage.status, 2);
});
