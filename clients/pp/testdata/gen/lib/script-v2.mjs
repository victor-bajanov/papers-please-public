// SPDX-License-Identifier: Apache-2.0
// PROVISIONAL: reference implementation of version 2 of the script provider (PROTOCOL.md §10.3,
// protocol revision 3) and of the approvals body's review member (§13.5), used only to generate
// and check the vectors.

import { b64url, concat, fromB64url, hex, lp, sha256, u32, u64, utf8 } from "./enc.mjs";
import { isCleanAscii, SCRIPT_CONTENT, SCRIPT_CONTENT_LIMIT, SCRIPT_OVER_LIMIT, SCRIPT_PROGRAM_REFUSAL, SCRIPT_UNREADABLE, scriptBinding, scriptFacts } from "./pp.mjs";

export const SCRIPT_V2_DOMAIN = "papers-please-ctx-script-v2";

/** The role byte of a file record. */
export const ROLE = { program: 0, argument: 1, import: 2 };
/** The kind byte k of a file record. */
export const KIND = { binary: 0, text: 1 };
/** Why a local import was not followed. */
export const UNRESOLVED_WHY = ["dynamic", "outside", "depth", "count", "size", "unreadable"];
/** What a line that fetches and runs remote code does (heuristic). */
export const REMOTE_KINDS = ["pipe-shell", "download-exec", "pip", "npm", "git-clone", "docker", "go-run", "eval-subst", "base64-shell"];

export const LIMITS_V2 = {
  arguments: 255,
  imports: 32,
  files: 288,
  inline: 16,
  unresolved: 64,
  remote: 64,
  pathBytes: 4096,
  target: 512,
  /** The most decoded content one review member carries. */
  contentBytes: 1048576,
};

/** The first bytes classified (§10.3: a NUL byte in the first 8 KiB makes a file binary). */
export const CLASSIFY_PREFIX = 8192;

const MAGICS = [
  [0x7f, 0x45, 0x4c, 0x46], // ELF
  [0xfe, 0xed, 0xfa, 0xce], // Mach-O 32, big-endian
  [0xfe, 0xed, 0xfa, 0xcf], // Mach-O 64, big-endian
  [0xce, 0xfa, 0xed, 0xfe], // Mach-O 32, little-endian
  [0xcf, 0xfa, 0xed, 0xfe], // Mach-O 64, little-endian
  [0xca, 0xfe, 0xba, 0xbe], // fat Mach-O
  [0xca, 0xfe, 0xba, 0xbf], // fat Mach-O 64
];

/**
 * A file's kind from its bytes: an executable magic is binary; else a "#!" start is text (a script
 * with an appended payload is still a script); else a NUL byte in the first 8192 bytes is binary;
 * else text.
 */
export function classifyContent(bytes) {
  if (MAGICS.some((m) => bytes.length >= 4 && m.every((x, i) => bytes[i] === x))) return "binary";
  if (bytes.length >= 2 && bytes[0] === 0x23 && bytes[1] === 0x21) return "text";
  return bytes.subarray(0, CLASSIFY_PREFIX).includes(0) ? "binary" : "text";
}

function compareBytes(x, y) {
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
}

const key = (p) => Buffer.from(p).toString("hex");
/** Own members only: an inherited name ("constructor", "__proto__", "toString") is never a role or a kind. */
const isRole = (r) => typeof r === "string" && Object.hasOwn(ROLE, r);
const isKind = (k) => typeof k === "string" && Object.hasOwn(KIND, k);

export function compareUnresolved(a, b) {
  return compareBytes(a.path, b.path) || compareBytes(utf8(a.why), utf8(b.why));
}

export function compareRemote(a, b) {
  return compareBytes(a.file, b.file) || a.line - b.line || compareBytes(utf8(a.kind), utf8(b.kind)) || compareBytes(utf8(a.target), utf8(b.target));
}

function uniqueSorted(list, cmp) {
  const out = [...list].sort(cmp);
  return out.filter((x, i) => i === 0 || cmp(out[i - 1], x) !== 0);
}

/**
 * The canonical v2 input from what pp found: the program (role program); the argument files unique
 * by path bytes, without the program's path, sorted (role argument); the imports unique, without any
 * earlier path, sorted (role import); the three lists sorted and unique.
 * x = { argc, program, args, imports, inline, unresolved, remote }; files carry v1's fields and ckind.
 */
export function canonicalV2(x) {
  const seen = new Set([key(x.program.path)]);
  const take = (files) => {
    const out = [];
    for (const f of files) {
      if (seen.has(key(f.path))) continue;
      out.push(f);
    }
    for (const f of out) seen.add(key(f.path));
    return uniqueSorted(out, (a, b) => compareBytes(a.path, b.path));
  };
  const args = take(x.args);
  const imports = take(x.imports);
  return {
    argc: x.argc,
    files: [{ ...x.program, role: "program" }, ...args.map((f) => ({ ...f, role: "argument" })), ...imports.map((f) => ({ ...f, role: "import" }))],
    inline: uniqueSorted(x.inline, (a, b) => a - b),
    unresolved: uniqueSorted(x.unresolved, compareUnresolved),
    remote: uniqueSorted(x.remote, compareRemote),
  };
}

const isPath = (p) => p instanceof Uint8Array && p.length >= 1 && p.length <= LIMITS_V2.pathBytes;

/** Throws Error(reason) unless c is canonical and within the bounds. */
export function checkCanonical(c) {
  if (!Number.isInteger(c.argc) || c.argc < 1) throw new Error("argc");
  const f = c.files;
  if (!Array.isArray(f) || f.length < 1 || f[0].role !== "program") throw new Error("files: the program comes first");
  const count = { program: 0, argument: 0, import: 0 };
  for (let i = 0; i < f.length; i++) {
    const r = f[i];
    if (!isRole(r.role)) throw new Error("files: bad role");
    if (i > 0 && ROLE[r.role] < ROLE[f[i - 1].role]) throw new Error("files: roles out of order");
    count[r.role]++;
    if (!isPath(r.path)) throw new Error("files: bad path");
    if (!(r.real instanceof Uint8Array) || r.real.length > LIMITS_V2.pathBytes) throw new Error("files: bad real");
    if (!isKind(r.ckind)) throw new Error("files: bad kind");
    if (typeof r.size !== "bigint" || r.size < 0n || r.size > 0xffffffffffffffffn) throw new Error("files: bad size");
    if (i > 0 && r.role !== "program" && r.role === f[i - 1].role && compareBytes(f[i - 1].path, r.path) >= 0) throw new Error("files: not sorted or duplicate");
  }
  if (count.program !== 1) throw new Error("files: one program");
  if (count.argument > LIMITS_V2.arguments) throw new Error("files: over 255 arguments");
  if (count.import > LIMITS_V2.imports) throw new Error("files: over 32 imports");
  const paths = new Set();
  for (const r of f) {
    if (paths.has(key(r.path))) throw new Error("files: a path repeats an earlier one");
    paths.add(key(r.path));
  }
  if (!Array.isArray(c.inline) || c.inline.length > LIMITS_V2.inline) throw new Error("inline: over 16");
  c.inline.forEach((n, i) => {
    if (!Number.isInteger(n) || n < 1 || n >= c.argc) throw new Error("inline: index outside 1..argc-1");
    if (i > 0 && c.inline[i - 1] >= n) throw new Error("inline: not ascending or duplicate");
  });
  if (!Array.isArray(c.unresolved) || c.unresolved.length > LIMITS_V2.unresolved) throw new Error("unresolved: over 64");
  c.unresolved.forEach((u, i) => {
    if (!isPath(u.path)) throw new Error("unresolved: bad path");
    if (!UNRESOLVED_WHY.includes(u.why)) throw new Error("unresolved: bad why");
    if (i > 0 && compareUnresolved(c.unresolved[i - 1], u) >= 0) throw new Error("unresolved: not sorted or duplicate");
  });
  if (!Array.isArray(c.remote) || c.remote.length > LIMITS_V2.remote) throw new Error("remote: over 64");
  c.remote.forEach((r, i) => {
    if (!isPath(r.file)) throw new Error("remote: bad file");
    if (!paths.has(key(r.file))) throw new Error("remote: file not in the set");
    if (!Number.isInteger(r.line) || r.line < 1 || r.line > 0xffffffff) throw new Error("remote: bad line");
    if (!REMOTE_KINDS.includes(r.kind)) throw new Error("remote: bad kind");
    if (!isCleanAscii(r.target) || r.target.length > LIMITS_V2.target) throw new Error("remote: bad target");
    if (i > 0 && compareRemote(c.remote[i - 1], r) >= 0) throw new Error("remote: not sorted or duplicate");
  });
}

/**
 * One v2 file record: LP(path) ‖ LP(real) ‖ role ‖ x ‖ U64(size) ‖ k ‖ tag [‖ LP(SHA-256)].
 * The SHA-256 comes from f.sha256 (bytes) when given (a record read from the wire), else from f.content.
 */
export async function scriptFileBytesV2(f) {
  const b = scriptBinding(f);
  const head = concat(lp(f.path), lp(f.real), Uint8Array.of(ROLE[f.role]), Uint8Array.of(f.executable ? 4 : 1), u64(f.size), Uint8Array.of(KIND[f.ckind]), Uint8Array.of(b));
  if (b !== SCRIPT_CONTENT) return head;
  if (f.sha256 instanceof Uint8Array) return concat(head, lp(f.sha256));
  if (f.kind !== "file" || !f.content || BigInt(f.content.length) !== f.size) throw new Error("bound file needs its content");
  return concat(head, lp(await sha256(f.content)));
}

/** digestInput of a canonical input (checked first; throws Error(reason) when malformed). */
export async function digestInputV2(c) {
  checkCanonical(c);
  const parts = [lp(SCRIPT_V2_DOMAIN), u32(c.files.length)];
  for (const f of c.files) parts.push(await scriptFileBytesV2(f));
  parts.push(u32(c.inline.length), ...c.inline.map((n) => u32(n)));
  parts.push(u32(c.unresolved.length));
  for (const u of c.unresolved) parts.push(lp(u.path), lp(u.why));
  parts.push(u32(c.remote.length));
  for (const r of c.remote) parts.push(lp(r.file), u32(r.line), lp(r.kind), lp(r.target));
  return sha256(concat(...parts));
}

/**
 * The provider's outcome: { refused: reason } when the program is not bound by content (as v1), else
 * { facts, digestInput } with v1's fact over the whole set.
 */
export async function scriptOutcomeV2(c) {
  const pb = scriptBinding(c.files[0]);
  if (pb !== SCRIPT_CONTENT) return { refused: SCRIPT_PROGRAM_REFUSAL[pb] };
  return { facts: await scriptFacts(c.files), digestInput: await digestInputV2(c) };
}

const BINDING_NAME = { [SCRIPT_CONTENT]: "content", [SCRIPT_OVER_LIMIT]: "over", [SCRIPT_UNREADABLE]: "unreadable" };

/**
 * The approvals body's review member for a canonical input: each record, with content for a text
 * file bound by content while the running total of decoded content stays at most 1 MiB.
 */
export async function reviewMember(c) {
  let total = 0;
  const files = [];
  for (const f of c.files) {
    const b = scriptBinding(f);
    const r = { path: b64url(f.path), real: b64url(f.real), role: f.role, size: f.size.toString(), x: f.executable, kind: f.ckind, binding: BINDING_NAME[b] };
    if (b === SCRIPT_CONTENT) {
      r.sha256 = hex(await sha256(f.content));
      if (f.ckind === "text" && total + f.content.length <= LIMITS_V2.contentBytes) {
        total += f.content.length;
        r.content = b64url(f.content);
      }
    }
    files.push(r);
  }
  return {
    files,
    inline: [...c.inline],
    unresolved: c.unresolved.map((u) => ({ path: b64url(u.path), why: u.why })),
    remote: c.remote.map((r) => ({ file: b64url(r.file), line: r.line, kind: r.kind, target: r.target })),
  };
}

/** The argument paths of a binding: each argv[1..] element as given when absolute, else cwd + "/" + element. */
export function argumentPaths(cwd, argv) {
  return argv.slice(1).map((a) => utf8(a.startsWith("/") ? a : `${cwd}/${a}`));
}

const exactKeys = (o, required, optional = []) =>
  o !== null && typeof o === "object" && !Array.isArray(o) && required.every((k) => Object.hasOwn(o, k)) && Object.keys(o).every((k) => required.includes(k) || optional.includes(k));

/**
 * What the server does with a review member alone, given the binding's cwd, program and argv: reads it
 * strictly, checks every sent content (SHA-256, size, classification, text only, 1 MiB in total), checks
 * the program record is binding.program and every argument record an argv path, and rebuilds
 * digestInput. Returns { digestInput } or throws Error(reason). The caller compares digestInput with the
 * binding's script entry.
 */
export async function readReview(review, binding) {
  if (!exactKeys(review, ["files", "inline", "unresolved", "remote"])) throw new Error("review: members");
  for (const k of ["files", "inline", "unresolved", "remote"]) if (!Array.isArray(review[k])) throw new Error(`review: ${k} is not an array`);
  // Every list count before any element is decoded.
  if (review.files.length < 1 || review.files.length > LIMITS_V2.files) throw new Error("review: file count");
  if (review.inline.length > LIMITS_V2.inline) throw new Error("inline: over 16");
  if (review.unresolved.length > LIMITS_V2.unresolved) throw new Error("unresolved: over 64");
  if (review.remote.length > LIMITS_V2.remote) throw new Error("remote: over 64");
  let total = 0;
  const files = [];
  for (const r of review.files) {
    if (!exactKeys(r, ["path", "real", "role", "size", "x", "kind", "binding"], ["sha256", "content"])) throw new Error("review: file members");
    if (typeof r.size !== "string" || !/^(0|[1-9][0-9]{0,19})$/.test(r.size) || BigInt(r.size) > 0xffffffffffffffffn) throw new Error("review: size");
    if (typeof r.x !== "boolean" || !isKind(r.kind) || !isRole(r.role) || !["content", "over", "unreadable"].includes(r.binding)) throw new Error("review: file field");
    const size = BigInt(r.size);
    const want = r.binding === "unreadable" ? "unreadable" : size <= SCRIPT_CONTENT_LIMIT ? "content" : "over";
    if (r.binding !== want) throw new Error("review: binding does not match size");
    if ((r.binding === "content") !== (r.sha256 !== undefined)) throw new Error("review: sha256 iff bound by content");
    if (r.sha256 !== undefined && (typeof r.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(r.sha256))) throw new Error("review: sha256");
    const f = { path: fromB64url(r.path), real: fromB64url(r.real), role: r.role, size, executable: r.x, ckind: r.kind, kind: r.binding === "unreadable" ? "unreadable" : "file" };
    if (r.sha256 !== undefined) f.sha256 = Uint8Array.from(Buffer.from(r.sha256, "hex"));
    if (r.content !== undefined) {
      if (r.kind !== "text" || r.binding !== "content") throw new Error("review: content only for a text file bound by content");
      // The running total is checked on the encoded length before decoding (canonical base64url: floor(len * 3 / 4) bytes).
      if (typeof r.content !== "string" || total + Math.floor((r.content.length * 3) / 4) > LIMITS_V2.contentBytes) throw new Error("review: content over 1 MiB in total");
      const c = fromB64url(r.content);
      total += c.length;
      if (BigInt(c.length) !== size) throw new Error("review: content size");
      if (hex(await sha256(c)) !== r.sha256) throw new Error("review: content does not match its sha256");
      if (classifyContent(c) !== "text") throw new Error("review: content classifies as binary");
    }
    files.push(f);
  }
  const inline = review.inline;
  const unresolved = review.unresolved.map((u) => {
    if (!exactKeys(u, ["path", "why"])) throw new Error("review: unresolved members");
    return { path: fromB64url(u.path), why: u.why };
  });
  const remote = review.remote.map((r) => {
    if (!exactKeys(r, ["file", "line", "kind", "target"])) throw new Error("review: remote members");
    return { file: fromB64url(r.file), line: r.line, kind: r.kind, target: r.target };
  });
  const c = { argc: binding.argv.length, files, inline, unresolved, remote };
  checkCanonical(c);
  if (key(files[0].path) !== key(utf8(binding.program))) throw new Error("review: the program record is not binding.program");
  const argPaths = new Set(argumentPaths(binding.cwd, binding.argv).map(key));
  if (files.some((f) => f.role === "argument" && !argPaths.has(key(f.path)))) throw new Error("review: an argument record is not an argv path");
  return { digestInput: await digestInputV2(c) };
}
