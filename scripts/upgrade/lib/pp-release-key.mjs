#!/usr/bin/env node
// SPDX-License-Identifier: BUSL-1.1
//
// The release-signing key of the dev phase 4b upgrade script
// (scripts/upgrade/device-dev.sh; plan D20, D37) and of
// the prod vault script's release-key step
// (scripts/upgrade/vault-prod.sh).
//
// Usage:
//   node pp-release-key.mjs generate --public-out <path>
//     Makes a new P-256 key in memory. Writes its public half to <path>
//     (which must not exist) as one line of JSON, mode 0644:
//       {"serverKey":"<base64url of the 65-byte point>","serverKeyId":"pps_<base64url(SHA-256(point))>"}
//     and prints the private key on stdout, and nothing else, as a JWK with
//     exactly the members kty, crv, x, y, d (the vault refuses alg, kid and
//     use). The caller pipes stdout straight into `wrangler secret put`; the
//     private key is never written to a file and never passed in argv.
//   node pp-release-key.mjs check <path>
//     Validates a public file (exactly those two members, canonical
//     base64url, an uncompressed point on the curve, the id is the point's
//     own) and prints `fingerprint XXXX-XXXX-XXXX-XXXX-XXXX` (PROTOCOL §5:
//     the first 10 bytes of SHA-256(point), upper-case hex), the value for
//     `pp enrol --server-key`.
//
// Exit codes: 0 done, 1 refused or failed, 2 bad usage. Messages never
// carry key material.

import { createHash, createPublicKey, generateKeyPairSync } from "node:crypto";
import { chmodSync, readFileSync, writeFileSync } from "node:fs";

function fail(code, msg) {
  process.stderr.write(`pp-release-key: ${msg}\n`);
  process.exit(code);
}

const B64URL = /^[A-Za-z0-9_-]*$/;

/** Canonical unpadded base64url to bytes, or null. */
function b64url(s) {
  if (typeof s !== "string" || !B64URL.test(s) || s.length % 4 === 1) return null;
  const b = Buffer.from(s, "base64url");
  return b.toString("base64url") === s ? b : null;
}

function serverKeyId(point) {
  return `pps_${createHash("sha256").update(point).digest("base64url")}`;
}

function fingerprint(point) {
  const h = createHash("sha256").update(point).digest("hex").slice(0, 20).toUpperCase();
  return [0, 4, 8, 12, 16].map((i) => h.slice(i, i + 4)).join("-");
}

/** The 65-byte uncompressed point of x, y if it is on P-256, else null. */
function pointOf(x, y) {
  const xb = b64url(x);
  const yb = b64url(y);
  if (xb === null || yb === null || xb.length !== 32 || yb.length !== 32) return null;
  try {
    createPublicKey({ key: { kty: "EC", crv: "P-256", x, y }, format: "jwk" });
  } catch {
    return null;
  }
  return Buffer.concat([Buffer.of(4), xb, yb]);
}

function generate(out) {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = privateKey.export({ format: "jwk" });
  const point = pointOf(jwk.x, jwk.y);
  if (point === null || b64url(jwk.d)?.length !== 32) fail(1, "key generation gave an unusable key");
  const pub = { serverKey: point.toString("base64url"), serverKeyId: serverKeyId(point) };
  try {
    // "wx": never replace a file; the caller decides what to keep.
    writeFileSync(out, `${JSON.stringify(pub)}\n`, { flag: "wx", mode: 0o644 });
    chmodSync(out, 0o644);
  } catch {
    fail(1, "cannot write the public key file (it must not exist yet)");
  }
  // Exactly these members, in this order: what the vault's loader accepts.
  process.stdout.write(JSON.stringify({ kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d }));
}

function check(path) {
  let value;
  try {
    value = JSON.parse(readFileSync(path, "utf8"));
  } catch {
    fail(1, "the public key file is missing or not JSON");
  }
  const ok =
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).sort().join(",") === "serverKey,serverKeyId" &&
    typeof value.serverKey === "string" &&
    typeof value.serverKeyId === "string";
  if (!ok) fail(1, "the public key file must hold exactly serverKey and serverKeyId");
  const raw = b64url(value.serverKey);
  if (raw === null || raw.length !== 65 || raw[0] !== 4) fail(1, "serverKey is not a canonical uncompressed P-256 point");
  const point = pointOf(raw.subarray(1, 33).toString("base64url"), raw.subarray(33).toString("base64url"));
  if (point === null) fail(1, "serverKey is not on P-256");
  if (serverKeyId(point) !== value.serverKeyId) fail(1, "serverKeyId is not the key's own");
  process.stdout.write(`fingerprint ${fingerprint(point)}\n`);
}

const [cmd, ...rest] = process.argv.slice(2);
if (cmd === "generate" && rest.length === 2 && rest[0] === "--public-out" && rest[1] !== "") {
  generate(rest[1]);
} else if (cmd === "check" && rest.length === 1 && rest[0] !== "") {
  check(rest[0]);
} else {
  fail(2, "usage: pp-release-key.mjs generate --public-out <path> | check <path>");
}
