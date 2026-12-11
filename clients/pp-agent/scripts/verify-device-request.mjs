#!/usr/bin/env node
// SPDX-License-Identifier: BUSL-1.1
//
// Integration check 8 (plan card I1, D28): the request pp-agent-probe signed
// through the agent, verified by the server's own verifier,
// `verifyDeviceRequest`, from the BUILT contract (packages/contract/dist; run
// `pnpm --filter @papers-please/contract build` first).
//
// Usage:
//   node verify-device-request.mjs <signed.json> [<expected deviceId>]
//     <signed.json> holds the probe's one `sign` line (plan D27):
//       {"authority","path","body"(base64url),"contentDigest","signatureInput",
//        "signature","publicKey"(base64url),"deviceId"}
//     The key is looked up as the request's own point, only when its device id
//     is the request's keyid. `now` is this machine's clock.
//
// Prints `ok <deviceId>` and exits 0 when the verifier accepts and the
// device id is the probe's (and the expected one, if given). Otherwise prints
// `<error> <step>` or `device id mismatch` and exits 1; malformed input exits
// 1 too, and bad usage exits 2. Nothing from the request is printed but the
// device id.

import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { b64urlDecode } from "../../../packages/contract/dist/pp/bytes.js";
import { deviceIdOf } from "../../../packages/contract/dist/pp/device-id.js";
import { verifyDeviceRequest } from "../../../packages/contract/dist/pp/signature.js";

const MEMBERS = ["authority", "path", "body", "contentDigest", "signatureInput", "signature", "publicKey", "deviceId"];

function malformed() {
  return new TypeError("malformed probe output");
}

/** Canonical unpadded base64url to bytes, or a throw. */
function b64urlBytes(s) {
  const b = b64urlDecode(s);
  if (b === null) throw malformed();
  return b;
}

/** The probe's line as an object with exactly the eight string members, or a throw. */
function parse(json) {
  let value = json;
  if (typeof json === "string") {
    try {
      value = JSON.parse(json);
    } catch {
      throw malformed();
    }
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw malformed();
  const keys = Object.keys(value).sort();
  if (keys.length !== MEMBERS.length || ![...MEMBERS].sort().every((k, i) => keys[i] === k)) throw malformed();
  for (const k of MEMBERS) if (typeof value[k] !== "string") throw malformed();
  return value;
}

/**
 * Verifies the probe's output (an object or its JSON text) at `now` (integer
 * Unix seconds) and returns `verifyDeviceRequest`'s result unchanged. Throws
 * `malformed probe output` for anything that is not the probe's shape.
 */
export async function verifyProbeOutput(json, now) {
  const out = parse(json);
  const body = b64urlBytes(out.body);
  const point = b64urlBytes(out.publicKey);
  return verifyDeviceRequest({
    authority: out.authority,
    method: "POST",
    rawPath: out.path,
    query: null,
    headers: new Headers({
      "content-digest": out.contentDigest,
      "signature-input": out.signatureInput,
      signature: out.signature,
    }),
    body,
    now,
    lookupKey: async (keyid) => {
      try {
        return (await deviceIdOf(point)) === keyid ? point : null;
      } catch {
        return null;
      }
    },
  });
}

async function main(argv) {
  if (argv.length < 1 || argv.length > 2) {
    process.stderr.write("usage: node verify-device-request.mjs <signed.json> [<expected deviceId>]\n");
    return 2;
  }
  const [file, expected] = argv;
  let text;
  let out;
  try {
    text = readFileSync(file, "utf8");
    out = parse(text);
  } catch {
    process.stderr.write("verify-device-request: malformed probe output\n");
    return 1;
  }
  let result;
  try {
    result = await verifyProbeOutput(out, Math.floor(Date.now() / 1000));
  } catch {
    process.stderr.write("verify-device-request: malformed probe output\n");
    return 1;
  }
  if (!result.ok) {
    process.stdout.write(`${result.error} ${result.step}\n`);
    return 1;
  }
  if (out.deviceId !== result.keyid || (expected !== undefined && expected !== result.keyid)) {
    process.stdout.write("device id mismatch\n");
    return 1;
  }
  process.stdout.write(`ok ${result.keyid}\n`);
  return 0;
}

/** Whether this file is the program node was asked to run (not an import). */
function isMain() {
  try {
    return process.argv[1] !== undefined && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMain()) {
  process.exitCode = await main(process.argv.slice(2));
}
