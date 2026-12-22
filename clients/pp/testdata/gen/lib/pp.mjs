// SPDX-License-Identifier: Apache-2.0
// PROVISIONAL (phase 4a): reference implementation of the pp encodings of
// clients/pp/PROTOCOL.md, used only to generate and check the vectors.

import { canonicalDisplayBytes, displayDigestHex } from "../../../../../packages/contract/src/display.ts";
import { concat, lp, opt, u32, u64, utf8, hex, sha256, b64url } from "./enc.mjs";
import { isValidPoint } from "./p256.mjs";

export const LIMITS = {
  envFileBytes: 65536,
  variables: 25,
  nameBytes: 128,
  refChars: 128,
  fieldBytes: 128,
  action: 160,
  headline: 200,
  item: 200,
  requestLine: 340,
  facts: 8,
  factLabel: 40,
  factValue: 200,
  deviceName: 64,
};

// ---------------------------------------------------------------- .pp.env (§4)

const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const REF_RE = /^[A-Za-z0-9._~-]{1,128}$/;
const FIELD_RAW_RE = /^(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})+$/;
// C0 except HTAB, DEL, C1.
const CONTROL_RE = /[\u0000-\u0008\u000a-\u001f\u007f-\u009f]/;

/**
 * Parses .pp.env bytes. Returns { ok: true, mappings: [{ line, name, ref, field }] }
 * in file order, or { ok: false, error: { code, line, name?, firstLine? } }.
 * Errors carry no text from the file, except the name for reserved_name, duplicate_name and
 * too_many_variables, which are raised only after the whole line parsed as a mapping.
 */
export function parseEnvFile(bytes) {
  const err = (code, line, extra = {}) => ({ ok: false, error: { code, line, ...extra } });
  if (bytes.length > LIMITS.envFileBytes) return err("too_large", null);
  let b = bytes;
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) b = b.subarray(3);
  const rawLines = [];
  let start = 0;
  for (let i = 0; i < b.length; i++) {
    if (b[i] === 0x0a) {
      rawLines.push(b.subarray(start, i));
      start = i + 1;
    }
  }
  if (start < b.length) rawLines.push(b.subarray(start));
  const dec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const mappings = [];
  const seen = new Map();
  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = i + 1;
    let raw = rawLines[i];
    if (raw.length > 0 && raw[raw.length - 1] === 0x0d) raw = raw.subarray(0, raw.length - 1);
    let text;
    try {
      text = dec.decode(raw);
    } catch {
      return err("invalid_utf8", lineNo);
    }
    if (CONTROL_RE.test(text)) return err("control_character", lineNo);
    const trimmed = text.replace(/^[ \t]+/, "");
    if (trimmed === "" || trimmed.startsWith("#")) continue;
    const eq = text.indexOf("=");
    if (eq < 0) return err("missing_equals", lineNo);
    const name = text.slice(0, eq);
    if (!NAME_RE.test(name)) return err("bad_name", lineNo);
    if (utf8(name).length > LIMITS.nameBytes) return err("name_too_long", lineNo);
    let value = text.slice(eq + 1);
    if (value.startsWith('"') || value.startsWith("'")) {
      const q = value[0];
      if (value.length < 2 || !value.endsWith(q) || value.slice(1, -1).includes(q)) {
        return err("bad_quotes", lineNo);
      }
      value = value.slice(1, -1);
    }
    if (!value.startsWith("vault://")) return err("not_a_vault_reference", lineNo);
    const rest = value.slice("vault://".length);
    if (rest.includes("?") || rest.includes("#")) return err("query_or_fragment", lineNo);
    const slash = rest.indexOf("/");
    if (slash < 0) return err("missing_field", lineNo);
    const ref = rest.slice(0, slash);
    if (!REF_RE.test(ref) || ref === "." || ref === "..") return err("bad_ref", lineNo);
    const fieldRaw = rest.slice(slash + 1);
    const field = decodeField(fieldRaw);
    if (field === null) return err("bad_field", lineNo);
    // C11 F1: the refused list of §14.1 and PATH cannot be mapped either.
    if (name === "PATH" || isCodeLoading(name)) return err("reserved_name", lineNo, { name });
    const first = seen.get(name);
    if (first !== undefined) return err("duplicate_name", lineNo, { name, firstLine: first });
    seen.set(name, lineNo);
    if (mappings.length === LIMITS.variables) return err("too_many_variables", lineNo, { name });
    mappings.push({ line: lineNo, name, ref, field });
  }
  if (mappings.length === 0) return err("no_variables", null);
  return { ok: true, mappings };
}

function decodeField(raw) {
  if (!FIELD_RAW_RE.test(raw)) return null;
  const bytes = [];
  for (let i = 0; i < raw.length; ) {
    if (raw[i] === "%") {
      bytes.push(parseInt(raw.slice(i + 1, i + 3), 16));
      i += 3;
    } else {
      bytes.push(raw.charCodeAt(i));
      i += 1;
    }
  }
  if (bytes.length < 1 || bytes.length > LIMITS.fieldBytes) return null;
  let s;
  try {
    s = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Uint8Array.from(bytes));
  } catch {
    return null;
  }
  if (CONTROL_RE.test(s) || s.includes("\t") || s.includes("/") || s === "." || s === "..") return null;
  return s;
}

/** The canonical URL spelling of a decoded field: unreserved bytes bare, every other byte %HH upper-case. */
export function encodeField(field) {
  let out = "";
  for (const byte of utf8(field)) {
    const c = String.fromCharCode(byte);
    out += /[A-Za-z0-9._~-]/.test(c) ? c : "%" + byte.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}

// ---------------------------------------------------------------- display quoting (§7)

const BARE_RE = /^[A-Za-z0-9_@%+=:,./-]+$/;
const PRINTABLE_RE = /^[\x20-\x7e]*$/;

export function displayQuote(s) {
  if (s === "") return "''";
  if (BARE_RE.test(s)) return s;
  if (PRINTABLE_RE.test(s) && !s.includes("  ") && !s.includes("`")) return "'" + s.replaceAll("'", "'\\''") + "'";
  let out = "$'";
  let prevSpace = false;
  for (const ch of s) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) throw new Error("lone surrogate");
    if (ch === " ") {
      out += prevSpace ? "\\u0020" : " ";
      prevSpace = true;
      continue;
    }
    prevSpace = false;
    if (ch === "\\") out += "\\\\";
    else if (ch === "'") out += "\\'";
    else if (ch === "`") out += "\\u0060";
    else if (cp >= 0x21 && cp <= 0x7e) out += ch;
    else if (cp <= 0xffff) out += "\\u" + cp.toString(16).toUpperCase().padStart(4, "0");
    else out += "\\U" + cp.toString(16).toUpperCase().padStart(8, "0");
  }
  return out + "'";
}

// ---------------------------------------------------------------- binding and requestDigest (§6)

export const REQUEST_DOMAIN = "papers-please-pp-request-v1";
const PROVIDER_NAME_RE = /^[a-z][a-z0-9-]{0,31}$/;
/** Provider names that could imitate a core fact label (§10.1). */
export const RESERVED_PROVIDER_NAMES = ["directory", "program", "device", "passed", "context"];
const DEVICE_ID_RE = /^ppd_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const VERSION_RE = /^[A-Za-z0-9._-]{1,64}$/;
export const PASS_ENV_MAX = 16;

/** Names always copied from pp's environment (§14.1); they cannot be named in passEnv. PATH is handled apart. */
export function isAllowListed(name) {
  return ["HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG", "TZ", "TMPDIR", "PATH"].includes(name) || /^LC_[A-Z]+$/.test(name);
}

/** Names that can make the child load other code (§14.1); best effort. */
export function isCodeLoading(name) {
  const exact = [
    "GCONV_PATH", "GLIBC_TUNABLES", "NODE_OPTIONS", "NODE_PATH", "RUBYOPT", "RUBYLIB", "PERL5OPT", "PERL5LIB", "PERLLIB",
    "BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "ZDOTDIR", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS", "CLASSPATH",
  ];
  const redirect = [
    "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "all_proxy", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "EDITOR", "VISUAL", "PAGER", "XDG_CONFIG_HOME", "TERMINFO",
  ];
  if (redirect.includes(name)) return true;
  const prefixes = ["LD_", "DYLD_", "MALLOC_", "NPM_CONFIG_", "npm_config_", "PYTHON", "LUA_INIT", "LUA_PATH", "LUA_CPATH", "GIT_", "PP_"];
  return exact.includes(name) || prefixes.some((p) => name.startsWith(p));
}

/** Shown text from a provider (fact labels, values, reasons): printable ASCII, single spaces, no edge spaces. */
export function isCleanAscii(s) {
  return typeof s === "string" && /^[\x21-\x7e]+(?: [\x21-\x7e]+)*$/.test(s);
}

function byteCompare(a, b) {
  const x = utf8(a);
  const y = utf8(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
}

/** The headline suffix of an unmasked request (§8.2, protocol revision 2). */
export const UNMASKED_HEADLINE_SUFFIX = ", output not masked";

/** True only for an own `masking` member equal to "off" (§6.1); absent means masked. */
export function isUnmasked(b) {
  return Object.hasOwn(b, "masking") && b.masking === "off";
}

/** Throws Error(reason) when the binding must be refused. `recipientKey` is 65 bytes. */
export function checkBinding(b) {
  const str = (s, what) => {
    if (typeof s !== "string") throw new Error(`${what}: not a string`);
    utf8(s);
    if (s.includes("\u0000")) throw new Error(`${what}: contains NUL`);
  };
  if (!DEVICE_ID_RE.test(b.deviceId)) throw new Error("deviceId: malformed");
  if (!isValidPoint(b.recipientKey)) throw new Error("recipientKey: not an uncompressed P-256 point");
  str(b.cwd, "cwd");
  if (!b.cwd.startsWith("/")) throw new Error("cwd: not absolute");
  str(b.program, "program");
  if (!b.program.startsWith("/")) throw new Error("program: not absolute");
  if (!Array.isArray(b.argv) || b.argv.length === 0) throw new Error("argv: empty");
  b.argv.forEach((a, i) => str(a, `argv[${i}]`));
  if (!Array.isArray(b.env) || b.env.length === 0 || b.env.length > LIMITS.variables) throw new Error("env: count");
  const names = new Set();
  for (const m of b.env) {
    if (!NAME_RE.test(m.name) || utf8(m.name).length > LIMITS.nameBytes) throw new Error("env: bad name");
    if (names.has(m.name)) throw new Error("env: duplicate name");
    names.add(m.name);
    if (m.name === "PATH" || isCodeLoading(m.name)) throw new Error("env: reserved name");
    if (!REF_RE.test(m.ref) || m.ref === "." || m.ref === "..") throw new Error("env: bad ref");
    if (decodeField(encodeField(m.field)) !== m.field) throw new Error("env: bad field");
    if ("version" in m && (typeof m.version !== "string" || !VERSION_RE.test(m.version))) throw new Error("env: bad version");
  }
  if (!Array.isArray(b.passEnv) || b.passEnv.length > PASS_ENV_MAX) throw new Error("passEnv: missing or over 16");
  for (let i = 0; i < b.passEnv.length; i++) {
    const n = b.passEnv[i];
    if (typeof n !== "string" || !NAME_RE.test(n) || utf8(n).length > LIMITS.nameBytes) throw new Error("passEnv: bad name");
    if (i > 0 && byteCompare(b.passEnv[i - 1], n) >= 0) throw new Error("passEnv: not sorted or duplicate");
    if (isAllowListed(n)) throw new Error("passEnv: allow-listed name");
    if (names.has(n)) throw new Error("passEnv: mapped name");
  }
  const providers = new Set();
  for (const c of b.context) {
    if (!PROVIDER_NAME_RE.test(c.name)) throw new Error("context: bad provider name");
    if (RESERVED_PROVIDER_NAMES.includes(c.name)) throw new Error("context: reserved provider name");
    if (providers.has(c.name)) throw new Error("context: duplicate provider");
    providers.add(c.name);
    if (c.status === "collected") {
      if (c.digestInput.length !== 32) throw new Error("context: digestInput is not 32 bytes");
      const labels = new Set();
      for (const [label, value] of c.facts) {
        if (!isCleanAscii(label) || !label.startsWith(c.name + " ") || label.length > LIMITS.factLabel) {
          throw new Error("context: bad fact label");
        }
        if (labels.has(label)) throw new Error("context: duplicate fact label");
        labels.add(label);
        if (!isCleanAscii(value) || value.length > LIMITS.factValue) throw new Error("context: bad fact value");
      }
    } else if (c.status === "unavailable") {
      if (!isCleanAscii(c.reason) || c.reason.length > LIMITS.factValue - "unavailable: ".length) {
        throw new Error("context: bad reason");
      }
    } else throw new Error("context: bad status");
  }
  // Revision 3: the stated intent, when present (pp run always sends it from revision 3).
  if ("intent" in b) {
    const why = intentProblem(b.intent);
    if (why !== null) throw new Error(`intent: ${why}`);
  }
  if ("masking" in b && !isUnmasked(b)) throw new Error('masking: present but not "off"');
}

export function canonicalRequestBytes(b) {
  checkBinding(b);
  const env = [...b.env].sort((x, y) => byteCompare(x.name, y.name));
  const parts = [
    lp(REQUEST_DOMAIN),
    lp(b.deviceId),
    lp(b.recipientKey),
    lp(b.cwd),
    lp(b.program),
    u32(b.argv.length),
    ...b.argv.map((a) => lp(a)),
    u32(env.length),
  ];
  for (const m of env) parts.push(lp(m.name), lp(m.ref), opt(m.version), lp(m.field));
  parts.push(u32(b.passEnv.length));
  for (const n of b.passEnv) parts.push(lp(n));
  parts.push(u32(b.context.length));
  for (const c of b.context) {
    if (c.status === "collected") {
      parts.push(lp(c.name), Uint8Array.of(1), lp(c.digestInput), u32(c.facts.length));
      for (const [label, value] of c.facts) parts.push(lp(label), lp(value));
    } else {
      parts.push(lp(c.name), Uint8Array.of(0), lp(c.reason));
    }
  }
  // Revision 3: the intent follows the providers; a binding without one keeps its bytes.
  if ("intent" in b) parts.push(lp("intent"), lp(b.intent));
  // Revision 2: an unmasked request appends one trailer; a masked request's bytes are unchanged.
  if (isUnmasked(b)) parts.push(lp("masking-off"));
  return concat(...parts);
}

export async function requestDigestHex(b) {
  return hex(await sha256(canonicalRequestBytes(b)));
}

// ---------------------------------------------------------------- Display and action (§8)

const ASSURANCE = new Set(["enclave-app-bound", "tpm", "software"]);
const ARGV1_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,14}$/;
const PART_MAX = 24;

export function isDeviceName(s) {
  return (
    typeof s === "string" &&
    s.length <= LIMITS.deviceName &&
    /^[A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+)*$/.test(s) &&
    !s.split(" ").some((w) => w.toLowerCase() === "with")
  );
}

function lastComponent(path) {
  if (path === "/") return "/";
  const parts = path.split("/");
  return parts[parts.length - 1];
}

/** UTF-16 code units, as the contract's LIMITS count. */
const units = (s) => s.length;

/**
 * Builds { action, display } from a binding and the device label, or throws
 * Error(code) with a code of PROTOCOL.md §8.4.
 */
export function buildDisplay(b, device) {
  checkBinding(b);
  if (!isDeviceName(device.name)) throw new Error("bad_device_name");
  if (!ASSURANCE.has(device.assurance)) throw new Error("bad_assurance");
  const env = [...b.env].sort((x, y) => byteCompare(x.name, y.name));
  const n = env.length;

  // Action (§8.1): never truncated; each variable part is bounded or replaced by fixed text.
  const argv0 = b.argv[0];
  let cmd0 = null;
  const q0 = displayQuote(argv0);
  if (units(q0) <= PART_MAX) cmd0 = q0;
  else if (argv0.includes("/")) {
    const base = argv0.slice(argv0.lastIndexOf("/") + 1);
    if (base !== "" && units("…/" + displayQuote(base)) <= PART_MAX) cmd0 = "…/" + displayQuote(base);
  }
  let CMD = "a command";
  if (cmd0 !== null) CMD = "`" + cmd0 + (b.argv.length > 1 && ARGV1_RE.test(b.argv[1]) ? " " + b.argv[1] : "") + "`";
  let DIR = "a directory";
  if (b.cwd === "/") DIR = "`/`";
  else {
    const qd = displayQuote(lastComponent(b.cwd));
    if (units(qd) <= PART_MAX) DIR = "`" + qd + "`";
  }
  const head = `Run ${CMD} in ${DIR} on ${device.name} with `;
  let action = head + env.map((m) => m.name).join(", ");
  if (units(action) > LIMITS.action) action = head + (n === 1 ? "1 secret" : `${n} secrets`);
  if (units(action) > LIMITS.action) throw new Error("internal: action over 160");

  const headline =
    `Run a command with ${n} vault ${n === 1 ? "secret" : "secrets"} on ${device.name}, ${device.assurance} key` +
    (isUnmasked(b) ? UNMASKED_HEADLINE_SUFFIX : "");
  if (units(headline) > LIMITS.headline) throw new Error("headline_too_long");

  const requestLine = b.argv.map(displayQuote).join(" ");
  if (units(requestLine) > LIMITS.requestLine) throw new Error("request_line_too_long");

  const items = env.map((m) => `${m.name} ← vault://${m.ref}/${encodeField(m.field)}` + ("version" in m ? ` @${m.version}` : ""));
  if (items.some((it) => units(it) > LIMITS.item)) throw new Error("item_too_long");

  const facts = [
    ["directory", displayQuote(b.cwd)],
    ["program", displayQuote(b.program)],
    ["device", `${device.name} (${device.assurance})`],
    ["passed variables", b.passEnv.length === 0 ? "(none)" : b.passEnv.join(", ")],
  ];
  if (b.context.length === 0) facts.push(["context", "No repository context"]);
  for (const c of b.context) {
    if (c.status === "collected") for (const f of c.facts) facts.push([f[0], f[1]]);
    else facts.push([c.name, `unavailable: ${c.reason}`]);
  }
  if (facts.length > LIMITS.facts) throw new Error("too_many_facts");
  if (facts.some(([, v]) => units(v) > LIMITS.factValue)) throw new Error("fact_too_long");

  const display = { headline, items, requestLine, facts: Object.fromEntries(facts) };
  // Every label is non-integer-like, so Object.entries order is insertion order.
  if (JSON.stringify(Object.entries(display.facts)) !== JSON.stringify(facts)) throw new Error("fact order");
  return { action, display, factList: facts };
}

export async function displayVector(b, device) {
  const { action, display, factList } = buildDisplay(b, device);
  return {
    action,
    display,
    factList,
    canonicalHex: hex(canonicalDisplayBytes(display, action)),
    displayDigest: await displayDigestHex(display, action),
  };
}

// ---------------------------------------------------------------- git digestInput (§10)

export const GIT_DOMAIN = "papers-please-ctx-git-v1";

function compareBytes(x, y) {
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
}

/**
 * wt(path) of §10.2: { kind: "absent" } | { kind: "file", content } | { kind: "exec", content }
 * | { kind: "symlink", target } | { kind: "other" } | { kind: "submodule", head: string }.
 * Sizes are the content length.
 */
export async function wtBytes(wt) {
  switch (wt.kind) {
    case "absent":
      return Uint8Array.of(0);
    case "file":
      return concat(Uint8Array.of(1), u64(wt.content.length), lp(await sha256(wt.content)));
    case "symlink":
      return concat(Uint8Array.of(2), lp(await sha256(wt.target)));
    case "other":
      return Uint8Array.of(3);
    case "exec":
      return concat(Uint8Array.of(4), u64(wt.content.length), lp(await sha256(wt.content)));
    case "submodule":
      return concat(Uint8Array.of(5), lp(utf8(wt.head)));
    default:
      throw new Error("bad wt kind");
  }
}

/** Untracked contents are bound when untracked regular files total at most 32 MiB (§10.2). */
export const UNTRACKED_CONTENT_LIMIT = 32n * 1024n * 1024n;

/** The untracked mode byte m of §10.2: 0x01 contents bound, 0x00 over the limit, 0x02 a special or unreadable file. */
export const MODE_BOUND = 1;
export const MODE_OVER_LIMIT = 0;
export const MODE_SPECIAL = 2;

/** The fixed suffix of the git untracked fact for each mode that does not bind contents. */
export const NOT_BOUND_SUFFIX = {
  [MODE_OVER_LIMIT]: " (contents not bound: over 32 MiB)",
  [MODE_SPECIAL]: " (contents not bound: special or unreadable file)",
};

/**
 * The untracked mode: MODE_SPECIAL when any entry is of kind "special" (a FIFO, socket or device,
 * or a file pp could not read); else MODE_OVER_LIMIT when the lstat sizes (BigInt) of the entries of
 * kind "file" or "exec" (regular files) total more than UNTRACKED_CONTENT_LIMIT; else MODE_BOUND.
 */
export function untrackedMode(untracked) {
  if (untracked.some((u) => u.kind === "special")) return MODE_SPECIAL;
  let total = 0n;
  for (const u of untracked) if (u.kind === "file" || u.kind === "exec") total += u.size;
  return total <= UNTRACKED_CONTENT_LIMIT ? MODE_BOUND : MODE_OVER_LIMIT;
}

/**
 * ut(path) of §10.2: wtBytes(u) when contents are bound (a regular file's size must then be its
 * content length), else U64(lstat size).
 */
export async function utBytes(u, mode) {
  if (mode !== MODE_BOUND) return u64(u.size);
  if ((u.kind === "file" || u.kind === "exec") && BigInt(u.content.length) !== u.size) throw new Error("size is not the content length");
  if (u.kind === "symlink" && BigInt(u.target.length) !== u.size) throw new Error("size is not the target length");
  if (!["file", "exec", "symlink", "other"].includes(u.kind)) throw new Error("bad untracked kind");
  return wtBytes(u);
}

/**
 * digestInput of §10.2. changed: [{ path, wt: Uint8Array (wtBytes) }], unique paths;
 * untracked: [{ path, ut: Uint8Array (utBytes) }], unique paths; mode: the untracked mode byte.
 * Both lists in any order; sorted here by path bytes.
 */
export async function gitDigestInput(head, changed, untracked, mode) {
  if (![MODE_BOUND, MODE_OVER_LIMIT, MODE_SPECIAL].includes(mode)) throw new Error("bad untracked mode");
  const c = [...changed].sort((a, b) => compareBytes(a.path, b.path));
  for (let i = 1; i < c.length; i++) if (compareBytes(c[i - 1].path, c[i].path) === 0) throw new Error("duplicate changed path");
  const u = [...untracked].sort((a, b) => compareBytes(a.path, b.path));
  for (let i = 1; i < u.length; i++) if (compareBytes(u[i - 1].path, u[i].path) === 0) throw new Error("duplicate untracked path");
  const parts = [lp(GIT_DOMAIN), lp(head), u32(c.length)];
  for (const x of c) parts.push(lp(x.path), x.wt);
  parts.push(Uint8Array.of(mode), u32(u.length));
  for (const x of u) parts.push(lp(x.path), x.ut);
  return sha256(concat(...parts));
}

/**
 * The untracked set of §10.2: the union of the two listings and the files walked in untracked nested
 * repositories, unique by path, minus every path of
 * HEAD's tree (tracked) and minus "<g>/" for every gitlink g of HEAD's tree; sorted by bytes.
 */
export function untrackedUnion(others, gitignores, tracked = [], gitlinks = [], walked = []) {
  const drop = new Set([...tracked.map((p) => Buffer.from(p).toString("hex")), ...gitlinks.map((g) => Buffer.from(concat(g, utf8("/"))).toString("hex"))]);
  const out = [];
  const seen = new Set();
  for (const u of [...others, ...gitignores, ...walked]) {
    const k = Buffer.from(u.path).toString("hex");
    if (seen.has(k) || drop.has(k)) continue;
    seen.add(k);
    out.push(u);
  }
  return out.sort((a, b) => compareBytes(a.path, b.path));
}

export function gitFacts(head, changedCount, untrackedCount, mode) {
  if (![MODE_BOUND, MODE_OVER_LIMIT, MODE_SPECIAL].includes(mode)) throw new Error("bad untracked mode");
  const files = untrackedCount === 1 ? "1 file" : `${untrackedCount} files`;
  return [
    ["git commit", head === "" ? "none" : head],
    ["git tree", changedCount > 0 ? "dirty" : "clean"],
    ["git untracked", mode === MODE_BOUND ? files : files + NOT_BOUND_SUFFIX[mode]],
  ];
}

// ---------------------------------------------------------------- script digestInput (§10.3)

export const SCRIPT_DOMAIN = "papers-please-ctx-script-v1";

/** A file is bound by content when its stat size is at most 256 MiB (§10.3), per file. */
export const SCRIPT_CONTENT_LIMIT = 256n * 1024n * 1024n;

/** The per-file binding tag b of §10.3. */
export const SCRIPT_CONTENT = 1;
export const SCRIPT_OVER_LIMIT = 0;
export const SCRIPT_UNREADABLE = 2;

/** The fixed refusal reasons (§10.1) when the program itself cannot be bound by content. */
export const SCRIPT_PROGRAM_REFUSAL = {
  [SCRIPT_OVER_LIMIT]: "program over 256 MiB",
  [SCRIPT_UNREADABLE]: "program cannot be read",
};

/**
 * The script file set of §10.3: the program first, then the argument files (in any order, possibly
 * repeated) unique by path bytes, without the program's path, sorted by path bytes.
 */
export function scriptSet(program, argumentFiles) {
  const seen = new Set([Buffer.from(program.path).toString("hex")]);
  const rest = [];
  for (const f of argumentFiles) {
    const k = Buffer.from(f.path).toString("hex");
    if (seen.has(k)) continue;
    seen.add(k);
    rest.push(f);
  }
  return [program, ...rest.sort((a, b) => compareBytes(a.path, b.path))];
}

/**
 * A file's binding tag: SCRIPT_UNREADABLE when its kind is "unreadable" (pp could not resolve, open
 * or read it, or it was not the regular file stat saw); else SCRIPT_OVER_LIMIT when its stat size
 * (BigInt) is over SCRIPT_CONTENT_LIMIT; else SCRIPT_CONTENT.
 */
export function scriptBinding(f) {
  if (f.kind === "unreadable") return SCRIPT_UNREADABLE;
  return f.size <= SCRIPT_CONTENT_LIMIT ? SCRIPT_CONTENT : SCRIPT_OVER_LIMIT;
}

/**
 * One file record of §10.3: LP(path) ‖ LP(real) ‖ x ‖ U64(size) ‖ b, where x is 0x04 when the
 * owner-execute bit is set (else 0x01) and b is 0x01 ‖ LP(SHA-256(bytes)), 0x00 (over 256 MiB) or
 * 0x02 (unreadable).
 */
export async function scriptFileBytes(f) {
  const b = scriptBinding(f);
  const head = concat(lp(f.path), lp(f.real), Uint8Array.of(f.executable ? 4 : 1), u64(f.size), Uint8Array.of(b));
  if (b !== SCRIPT_CONTENT) return head;
  if (f.kind !== "file" || BigInt(f.content.length) !== f.size) throw new Error("bound file needs its content");
  return concat(head, lp(await sha256(f.content)));
}

/**
 * The provider's outcome over the set (program first): { refused: reason } when the program is
 * not bound by content, else { facts, digestInput }.
 */
export async function scriptOutcome(set) {
  if (set.length < 1) throw new Error("no program");
  const pb = scriptBinding(set[0]);
  if (pb !== SCRIPT_CONTENT) return { refused: SCRIPT_PROGRAM_REFUSAL[pb] };
  const parts = [lp(SCRIPT_DOMAIN), u32(set.length)];
  for (const f of set) parts.push(await scriptFileBytes(f));
  const digestInput = await sha256(concat(...parts));
  return { facts: await scriptFacts(set), digestInput };
}

/**
 * The one script fact: "script files" = "<n> file(s), program <12 hex>", then, when some files are
 * bound by size only, " (<k> not bound: <why>)" with <why> one of "over 256 MiB", "unreadable",
 * "over 256 MiB, unreadable".
 */
export async function scriptFacts(set) {
  const files = set.length === 1 ? "1 file" : `${set.length} files`;
  let value = `${files}, program ${hex(await sha256(set[0].content)).slice(0, 12)}`;
  const tags = set.map(scriptBinding);
  const over = tags.includes(SCRIPT_OVER_LIMIT);
  const unreadable = tags.includes(SCRIPT_UNREADABLE);
  const k = tags.filter((t) => t !== SCRIPT_CONTENT).length;
  if (k > 0) value += ` (${k} not bound: ${[over ? "over 256 MiB" : null, unreadable ? "unreadable" : null].filter(Boolean).join(", ")})`;
  return [["script files", value]];
}

// ---- git objects (§10.2 "Tree integrity")

/** Object id: SHA-1 or SHA-256 of "<type> <decimal size>\0" ‖ content. */
export async function gitObjectId(algo, type, content) {
  const name = algo === "sha1" ? "SHA-1" : algo === "sha256" ? "SHA-256" : null;
  if (!name) throw new Error("bad algo");
  const data = concat(utf8(`${type} ${content.length}\0`), content);
  return new Uint8Array(await crypto.subtle.digest(name, data));
}

const TREE_MODES = new Set(["40000", "100644", "100755", "100664", "120000", "160000"]);

/** Encodes a tree object: entries [{ mode, name: Uint8Array, oid: Uint8Array }] in the given order. */
export function encodeTree(entries) {
  return concat(...entries.flatMap((e) => [utf8(`${e.mode} `), e.name, Uint8Array.of(0), e.oid]));
}

/** Parses a tree object; refuses unknown modes, bad names and duplicate names. */
export function parseTree(content, algo) {
  const n = algo === "sha1" ? 20 : 32;
  const out = [];
  const names = new Set();
  let i = 0;
  while (i < content.length) {
    const sp = content.indexOf(0x20, i);
    if (sp < 0) throw new Error("tree: no space");
    const mode = new TextDecoder().decode(content.subarray(i, sp));
    if (!TREE_MODES.has(mode)) throw new Error("tree: bad mode");
    const nul = content.indexOf(0, sp + 1);
    if (nul < 0) throw new Error("tree: no NUL");
    const name = content.subarray(sp + 1, nul);
    const text = Buffer.from(name).toString("latin1");
    if (name.length === 0 || name.includes(0x2f) || text === "." || text === ".." || text.toLowerCase() === ".git") throw new Error("tree: bad name");
    if (names.has(text)) throw new Error("tree: duplicate name");
    names.add(text);
    if (nul + 1 + n > content.length) throw new Error("tree: short oid");
    out.push({ mode, name, oid: content.subarray(nul + 1, nul + 1 + n) });
    i = nul + 1 + n;
  }
  return out;
}

/** The tree id of a commit object: its first line must be "tree <hex>". */
export function commitTree(content, algo) {
  const n = algo === "sha1" ? 40 : 64;
  const head = new TextDecoder().decode(content.subarray(0, 5 + n + 1));
  const m = /^tree ([0-9a-f]+)\n$/.exec(head);
  if (!m || m[1].length !== n) throw new Error("commit: no tree line");
  return m[1];
}

// ---------------------------------------------------------------- child environment (§14.1)

export const SYSTEM_PATH = {
  linux: ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"],
  macos: ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"],
};

/** The child's PATH: the bound program's directory (left out if it contains ":"), then the fixed system list. */
export function childPath(program, os) {
  const dir = program.slice(0, program.lastIndexOf("/")) || "/";
  const list = os === "macos" ? SYSTEM_PATH.macos : SYSTEM_PATH.linux;
  return (dir.includes(":") ? list : [dir, ...list]).join(":");
}

/** --pass-env=NAME: "ok", "usage" (exit 64) or "refused" (exit 65, before the set check). */
export function passEnvVerdict(name, mappedNames) {
  if (!NAME_RE.test(name) || utf8(name).length > LIMITS.nameBytes) return "usage";
  if (isAllowListed(name) || mappedNames.includes(name)) return "usage";
  if (isCodeLoading(name)) return "refused";
  return "ok";
}

// ---------------------------------------------------------------- device id (§5), sessionRef (§12), HPKE binding (§11)

export async function deviceId(pub) {
  if (!isValidPoint(pub)) throw new Error("not an uncompressed P-256 point");
  return "ppd_" + b64url(await sha256(pub));
}

export async function fingerprint(pub) {
  const h = hex(await sha256(pub)).slice(0, 20).toUpperCase();
  return h.match(/.{4}/g).join("-");
}

export const SESSION_DOMAIN = "papers-please-pp-session-v1";
export async function sessionRef(devId, recipientKey) {
  return hex(await sha256(concat(lp(SESSION_DOMAIN), lp(devId), lp(recipientKey)))).slice(0, 16);
}

export const RELEASE_DOMAIN = "papers-please-pp-release-v1";
export const VALUE_DOMAIN = "papers-please-pp-value-v1";
export function releaseInfo(devId, approvalId, requestDigest) {
  return concat(lp(RELEASE_DOMAIN), lp(devId), lp(approvalId), lp(requestDigest));
}
export function valueAad(m) {
  return concat(lp(VALUE_DOMAIN), lp(m.name), lp(m.ref), opt(m.version), lp(m.field));
}

// Card G1 (plan E5): the server's signature over a release response (PROTOCOL.md §11.5).
export const RELEASE_SIG_DOMAIN = "papers-please-pp-release-sig-v1";
export const SERVER_KEY_ID_PREFIX = "pps_";

/** "pps_" ‖ base64url(SHA-256(point)), as deviceId with another prefix (PROTOCOL.md §13.4). */
export async function serverKeyId(pub) {
  return SERVER_KEY_ID_PREFIX + b64url(await sha256(pub));
}

/** Names in UTF-8 byte order (PROTOCOL.md §1), as the client sorts them. */
export function byNameBytes(a, b) {
  return Buffer.compare(Buffer.from(utf8(a.name)), Buffer.from(utf8(b.name)));
}

/**
 * LP(RELEASE_SIG_DOMAIN) ‖ LP(info) ‖ U32(n) ‖ for each value in name order: LP(name) ‖ LP(enc) ‖ LP(ct),
 * with enc and ct the decoded bytes. `values` = [{ name, enc: Uint8Array, ct: Uint8Array }], any order.
 */
export function releaseSignatureMessage(info, values) {
  const sorted = [...values].sort(byNameBytes);
  return concat(lp(RELEASE_SIG_DOMAIN), lp(info), u32(sorted.length), ...sorted.flatMap((v) => [lp(v.name), lp(v.enc), lp(v.ct)]));
}


// ---------------------------------------------------------------- stated intent (§6.1, revision 3)

/** The intent's limit in UTF-16 code units (the contract's LIMITS.reason). */
export const INTENT_MAX = 500;

// The display text cleaner (cleanDialogText of packages/approval, BUSL-1.1, not imported here):
// Cc, Cf, Zl and Zp become a space, whitespace runs (with the invisible fillers) collapse to one
// space, and a run of combining marks is cut at 4.
const DIALOG_UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;
const WHITESPACE_RUN = /[\s\p{Zs}\u115f\u1160\u180e\u2800\u3164\uffa0]+/gu;
const COMBINING_OVERRUN = /(\p{M}{4})\p{M}+/gu;
const INVISIBLE = /[\p{White_Space}\p{Default_Ignorable_Code_Point}\u2800]/gu;
/** The private-use areas (Co): refused in an intent, by the server and by pp. */
const PRIVATE_USE = /[\ue000-\uf8ff\u{f0000}-\u{ffffd}\u{100000}-\u{10fffd}]/u;
/** Default-ignorable code points and the 66 noncharacters (SR-D36): refused in an intent by the server; not by pp's subset. */
const INVISIBLE_CODE_POINT = /[\p{Default_Ignorable_Code_Point}\p{Noncharacter_Code_Point}]/u;
const LONE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

function cleanDialogText(s) {
  return s.replace(DIALOG_UNSAFE, " ").replace(WHITESPACE_RUN, " ").replace(COMBINING_OVERRUN, "$1");
}

/** Why an intent is refused (a fixed reason), or null when it is valid. The server's rule. */
export function intentProblem(s) {
  if (typeof s !== "string") return "not a string";
  if (LONE.test(s)) return "not a well-formed string";
  if (s.length === 0) return "empty";
  if (s.length > INTENT_MAX) return "over 500 UTF-16 units";
  if (cleanDialogText(s) !== s) return "not clean text";
  if (PRIVATE_USE.test(s)) return "private-use character";
  if (INVISIBLE_CODE_POINT.test(s)) return "invisible character";
  if (s.startsWith(" ") || s.endsWith(" ")) return "leading or trailing space";
  if (s.replace(INVISIBLE, "") === "") return "visibly blank";
  return null;
}

export function checkIntent(s) {
  return intentProblem(s) === null;
}

// pp's local subset: what Rust can check without Unicode category tables.
const LOCAL_REFUSED = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]|  /;

/**
 * pp's local check of --intent: trims White_Space (Rust char::is_whitespace) at both ends, then refuses
 * empty, over 500 UTF-16 units, C0, DEL, C1, U+2028, U+2029, the bidi controls, private-use characters and two consecutive spaces.
 * { ok: true, sends } or { ok: false }. A string that is not well-formed cannot reach pp (Rust strings are UTF-8).
 */
export function intentLocal(s) {
  if (typeof s !== "string" || LONE.test(s)) return { ok: false };
  const t = s.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
  if (t.length === 0 || t.length > INTENT_MAX || LOCAL_REFUSED.test(t) || PRIVATE_USE.test(t)) return { ok: false };
  return { ok: true, sends: t };
}
