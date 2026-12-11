#!/usr/bin/env node
// SPDX-License-Identifier: BUSL-1.1
// Generate a VAPID (RFC 8292) P-256 key pair locally for the approvals Worker.
// Lifted from the phase 0 device kit (spikes/device-kit/scripts/vapid-keys.mjs);
// the private key is now the full JWK (plan Q20, design §2.2).
//
//   node scripts/vapid-keys.mjs generate --file <path>                 # writes { publicKey, privateJwk } (0600); refuses to overwrite
//   node scripts/vapid-keys.mjs get public|private-jwk --file <path>   # prints one value, no newline, for piping
//
// `generate` prints the public key (pasted into VAPID_PUBLIC_KEY in
// apps/approvals/wrangler.jsonc) and never the private key. The private JWK
// goes from the file straight into `wrangler secret put VAPID_PRIVATE_KEY`
// through a pipe (the upgrade script's secrets step), so it never reaches
// argv, a terminal or shell history.
import { closeSync, openSync, readFileSync, writeSync } from "node:fs";
import { webcrypto } from "node:crypto";
import { resolve } from "node:path";

const USAGE = "usage: vapid-keys.mjs generate --file <path> | get public|private-jwk --file <path>";

function fail(message, code) {
  process.stderr.write(`${message}\n`);
  process.exit(code);
}

const args = process.argv.slice(2);
const fileIdx = args.indexOf("--file");
if (fileIdx < 0 || !args[fileIdx + 1]) fail(USAGE, 2);
const file = resolve(args[fileIdx + 1]);
const [cmd, which, ...extra] = args.filter((_, i) => i !== fileIdx && i !== fileIdx + 1);
if (extra.length > 0) fail(USAGE, 2);

async function generate() {
  if (which !== undefined) fail(USAGE, 2);
  const kp = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const publicKey = Buffer.from(await webcrypto.subtle.exportKey("raw", kp.publicKey)).toString("base64url");
  const { kty, crv, x, y, d } = await webcrypto.subtle.exportKey("jwk", kp.privateKey);
  const body = JSON.stringify({ publicKey, privateJwk: { kty, crv, x, y, d } }, null, 2) + "\n";
  let fd;
  try {
    // "wx": create only; an existing file is never replaced (existing
    // subscriptions stop working when the key changes).
    fd = openSync(file, "wx", 0o600);
  } catch (e) {
    if (e && e.code === "EEXIST") fail(`refusing to overwrite ${file}; existing push subscriptions depend on it`, 1);
    throw e;
  }
  try {
    writeSync(fd, body);
  } finally {
    closeSync(fd);
  }
  process.stdout.write(`Wrote ${file} (mode 0600, gitignored). VAPID public key:\n  ${publicKey}\n`);
}

function get() {
  const keys = JSON.parse(readFileSync(file, "utf8"));
  if (which === "public") process.stdout.write(keys.publicKey);
  else if (which === "private-jwk") process.stdout.write(JSON.stringify(keys.privateJwk));
  else fail(USAGE, 2);
}

if (cmd === "generate") await generate();
else if (cmd === "get") get();
else fail(USAGE, 2);
