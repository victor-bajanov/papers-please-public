// SPDX-License-Identifier: Apache-2.0
/**
 * Version 2 of the script provider (clients/pp/PROTOCOL.md §10.3, protocol
 * revision 3; script-review plan SR-D6, SR-D31, SR-D32): the record set's
 * `digestInput`, the server's own classification of a file's bytes, and the
 * language rule pp uses to pick an import grammar.
 *
 *   digestInput = SHA-256(LP("papers-please-ctx-script-v2") ‖ U32(n) ‖ file…
 *                   ‖ U32(i) ‖ U32(argvIndex)… ‖ U32(u) ‖ (LP(path) ‖ LP(why))…
 *                   ‖ U32(r) ‖ (LP(file) ‖ U32(line) ‖ LP(kind) ‖ LP(target))…)
 *   file        = LP(path) ‖ LP(real) ‖ role ‖ x ‖ U64(size) ‖ k ‖ b
 *   role 0x00 program, 0x01 argument, 0x02 import; x 0x04 owner-execute, else 0x01;
 *   k 0x00 binary, 0x01 text; b 0x01 ‖ LP(SHA-256) content, 0x00 over 256 MiB, 0x02 unreadable.
 *
 * The server never canonicalises: `scriptDigestInputV2` refuses (throws
 * `papers-please: invalid_request`) any set that is not already in pp's order
 * or is out of bounds, before hashing anything.
 */
import { compareUtf8, concat, invalid, lp, sha256, u32, u64 } from "./bytes.js";

export const SCRIPT_V2_DOMAIN = "papers-please-ctx-script-v2";

/** The role of a record, in set order; the role byte is the index. */
export const SCRIPT_V2_ROLES = Object.freeze(["program", "argument", "import"] as const);
export type ScriptV2Role = (typeof SCRIPT_V2_ROLES)[number];
/** A file's kind; the kind byte k is the index. */
export const SCRIPT_V2_KINDS = Object.freeze(["binary", "text"] as const);
export type ScriptV2Kind = (typeof SCRIPT_V2_KINDS)[number];
/** How a file is bound (v1's tag b). */
export const SCRIPT_V2_BINDINGS = Object.freeze(["content", "over", "unreadable"] as const);
export type ScriptV2Binding = (typeof SCRIPT_V2_BINDINGS)[number];
/** Why a local import was not followed. */
export const SCRIPT_V2_UNRESOLVED_WHY = Object.freeze(["dynamic", "outside", "depth", "count", "size", "unreadable"] as const);
export type ScriptV2UnresolvedWhy = (typeof SCRIPT_V2_UNRESOLVED_WHY)[number];
/** What a line that fetches and runs remote code does (heuristic). */
export const SCRIPT_V2_REMOTE_KINDS = Object.freeze(["pipe-shell", "download-exec", "pip", "npm", "git-clone", "docker", "go-run", "eval-subst", "base64-shell"] as const);
export type ScriptV2RemoteKind = (typeof SCRIPT_V2_REMOTE_KINDS)[number];

/** The bounds of SR-D7. */
export const SCRIPT_V2_LIMITS = Object.freeze({
  arguments: 255,
  imports: 32,
  /** The program, 255 arguments and 32 imports. */
  files: 288,
  inline: 16,
  unresolved: 64,
  remote: 64,
  pathBytes: 4096,
  target: 512,
  /** The most decoded content one review member carries. */
  contentBytes: 1048576,
} as const);

/** v1's content limit: a file over it is bound by size only. */
const CONTENT_LIMIT = 256n * 1024n * 1024n;
const U64_MAX = 0xffffffffffffffffn;
const U32_MAX = 0xffffffff;

/** One record of the set. `sha256` (32 bytes) is present exactly when `binding` is `content`. */
export interface ScriptV2File {
  path: Uint8Array;
  real: Uint8Array;
  role: ScriptV2Role;
  executable: boolean;
  size: bigint;
  kind: ScriptV2Kind;
  binding: ScriptV2Binding;
  sha256?: Uint8Array;
}

/** A canonical v2 input: `argc` is the binding's argv length (bounds the inline indices). */
export interface ScriptV2Records {
  argc: number;
  files: ScriptV2File[];
  inline: number[];
  unresolved: Array<{ path: Uint8Array; why: ScriptV2UnresolvedWhy }>;
  remote: Array<{ file: Uint8Array; line: number; kind: ScriptV2RemoteKind; target: string }>;
}

// ---------------------------------------------------------------- classification

/** The first bytes the NUL check reads. */
export const SCRIPT_V2_CLASSIFY_PREFIX = 8192;

const MAGICS: ReadonlyArray<readonly [number, number, number, number]> = [
  [0x7f, 0x45, 0x4c, 0x46], // ELF
  [0xfe, 0xed, 0xfa, 0xce], // Mach-O 32, big-endian
  [0xfe, 0xed, 0xfa, 0xcf], // Mach-O 64, big-endian
  [0xce, 0xfa, 0xed, 0xfe], // Mach-O 32, little-endian
  [0xcf, 0xfa, 0xed, 0xfe], // Mach-O 64, little-endian
  [0xca, 0xfe, 0xba, 0xbe], // fat Mach-O
  [0xca, 0xfe, 0xba, 0xbf], // fat Mach-O 64
];

/**
 * A file's kind from its bytes (SR-D31's order): an executable header is
 * binary; else a `#!` start is text (a script with an appended payload is
 * still a script); else a NUL byte in the first 8192 bytes is binary; else text.
 */
export function classifyContent(bytes: Uint8Array): ScriptV2Kind {
  if (bytes.length >= 4 && MAGICS.some((m) => m.every((x, i) => bytes[i] === x))) return "binary";
  if (bytes.length >= 2 && bytes[0] === 0x23 && bytes[1] === 0x21) return "text";
  return bytes.subarray(0, SCRIPT_V2_CLASSIFY_PREFIX).includes(0) ? "binary" : "text";
}

// ---------------------------------------------------------------- language (pp-context lang.rs, ported)

/** What pp's import follower knows how to read; the names are the review interface's. */
export const SCRIPT_LANGUAGES = Object.freeze(["shell", "python", "javascript", "typescript", "make", "just", "taskfile", "package-json", "unknown"] as const);
export type ScriptLanguage = (typeof SCRIPT_LANGUAGES)[number];

const latin1 = (b: Uint8Array): string => {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return s;
};

/** The part after the last `/`, trailing `/` dropped (as bytes, read as Latin-1 so no byte is lost). */
function basename(path: string): string {
  let p = path;
  while (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
  const i = p.lastIndexOf("/");
  return i < 0 ? p : p.slice(i + 1);
}

const ASCII_LOWER = (s: string): string => s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));

function languageOfInterpreter(name: string): ScriptLanguage | null {
  const n = ASCII_LOWER(name);
  const stemIs = (stem: string) => n.startsWith(stem) && /^[0-9.]*$/.test(n.slice(stem.length));
  if (["sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "busybox"].includes(n) || stemIs("bash") || stemIs("zsh") || stemIs("ksh")) return "shell";
  if (stemIs("python") || stemIs("pypy") || n === "pythonw") return "python";
  if (stemIs("node") || n === "nodejs" || n === "bun") return "javascript";
  if (["deno", "ts-node", "tsx"].includes(n)) return "typescript";
  return null;
}

/** Rust's `u8::is_ascii_whitespace`: space, HT, LF, FF, CR. */
const ASCII_WS = /[ \t\n\f\r]+/;

/** The interpreter a `#!` line names: its first word's basename, or for `env`, the first word after options and `NAME=value`. */
function shebangInterpreter(head: string): string | null {
  if (!head.startsWith("#!")) return null;
  const line = head.slice(2).split("\n")[0]!;
  const words = line.split(ASCII_WS).filter((w) => w !== "");
  if (words.length === 0) return null;
  const first = basename(words[0]!);
  if (first !== "env") return first;
  const w = words.slice(1).find((x) => !x.startsWith("-") && !x.includes("="));
  return w === undefined ? null : basename(w);
}

/**
 * The language of the file at `pathBytes` whose first bytes are `head`: the
 * shebang's interpreter when known, else the file name (task runner files),
 * else the extension (case-sensitive), else `unknown`.
 */
export function languageOf(pathBytes: Uint8Array, head: Uint8Array): ScriptLanguage {
  const eol = head.indexOf(0x0a);
  const shebang = shebangInterpreter(latin1(eol < 0 ? head : head.subarray(0, eol)));
  const byInterpreter = shebang === null ? null : languageOfInterpreter(shebang);
  if (byInterpreter !== null) return byInterpreter;
  const name = basename(latin1(pathBytes));
  if (name === "Makefile" || name === "makefile" || name === "GNUmakefile") return "make";
  if (name === "justfile" || name === "Justfile" || name === ".justfile") return "just";
  if (["Taskfile.yml", "Taskfile.yaml", "taskfile.yml", "taskfile.yaml"].includes(name)) return "taskfile";
  if (name === "package.json") return "package-json";
  const i = name.lastIndexOf(".");
  if (i <= 0) return "unknown";
  switch (name.slice(i + 1)) {
    case "sh":
    case "bash":
    case "zsh":
    case "ksh":
      return "shell";
    case "py":
    case "pyw":
      return "python";
    case "js":
    case "mjs":
    case "cjs":
    case "jsx":
      return "javascript";
    case "ts":
    case "mts":
    case "cts":
    case "tsx":
      return "typescript";
    case "mk":
      return "make";
    case "just":
      return "just";
    default:
      return "unknown";
  }
}

// ---------------------------------------------------------------- the digest

function compareBytes(x: Uint8Array, y: Uint8Array): number {
  const n = Math.min(x.length, y.length);
  for (let i = 0; i < n; i++) if (x[i] !== y[i]) return x[i]! - y[i]!;
  return x.length - y.length;
}

const isBytes = (b: unknown): b is Uint8Array => b instanceof Uint8Array;
const isPath = (p: unknown): p is Uint8Array => isBytes(p) && p.length >= 1 && p.length <= SCRIPT_V2_LIMITS.pathBytes;
const indexIn = (list: readonly string[], v: unknown): number => (typeof v === "string" ? list.indexOf(v) : -1);
const CLEAN_ASCII = /^[\x21-\x7e]+(?: [\x21-\x7e]+)*$/;

/** Whether a record's fields are each in range and consistent (binding with size, sha256 with binding). */
function isRecord(f: ScriptV2File): boolean {
  if (typeof f !== "object" || f === null) return false;
  if (!isPath(f.path) || !isBytes(f.real) || f.real.length > SCRIPT_V2_LIMITS.pathBytes) return false;
  if (indexIn(SCRIPT_V2_ROLES, f.role) < 0 || indexIn(SCRIPT_V2_KINDS, f.kind) < 0 || indexIn(SCRIPT_V2_BINDINGS, f.binding) < 0) return false;
  if (typeof f.executable !== "boolean") return false;
  if (typeof f.size !== "bigint" || f.size < 0n || f.size > U64_MAX) return false;
  if (f.binding === "content" && f.size > CONTENT_LIMIT) return false;
  if (f.binding === "over" && f.size <= CONTENT_LIMIT) return false;
  // own member only: an inherited (polluted) sha256 never counts
  const hasSha = Object.hasOwn(f, "sha256") && f.sha256 !== undefined;
  if (hasSha !== (f.binding === "content")) return false;
  if (hasSha && (!isBytes(f.sha256) || f.sha256.length !== 32)) return false;
  return true;
}

/** One record's bytes. Throws `invalid_request` for a record out of range or inconsistent. */
export function scriptFileRecordV2(f: ScriptV2File): Uint8Array {
  if (!isRecord(f)) throw invalid();
  const b = f.binding === "content" ? 1 : f.binding === "over" ? 0 : 2;
  const head = concat(lp(f.path), lp(f.real), Uint8Array.of(indexIn(SCRIPT_V2_ROLES, f.role)), Uint8Array.of(f.executable ? 4 : 1), u64(f.size), Uint8Array.of(indexIn(SCRIPT_V2_KINDS, f.kind)), Uint8Array.of(b));
  return f.binding === "content" ? concat(head, lp(f.sha256!)) : head;
}

const pathKey = (p: Uint8Array): string => latin1(p);

/** Throws unless `x` is canonical and within the bounds (SR-D6, SR-D7, SR-D32). Used by the review member reader. */
export function checkScriptV2Records(x: ScriptV2Records): void {
  if (typeof x !== "object" || x === null) throw invalid();
  const { argc, files, inline, unresolved, remote } = x;
  if (!Number.isInteger(argc) || argc < 1) throw invalid();
  if (!Array.isArray(files) || files.length < 1 || files.length > SCRIPT_V2_LIMITS.files) throw invalid();
  if (!Array.isArray(inline) || inline.length > SCRIPT_V2_LIMITS.inline) throw invalid();
  if (!Array.isArray(unresolved) || unresolved.length > SCRIPT_V2_LIMITS.unresolved) throw invalid();
  if (!Array.isArray(remote) || remote.length > SCRIPT_V2_LIMITS.remote) throw invalid();
  const count = [0, 0, 0];
  const paths = new Set<string>();
  for (let i = 0; i < files.length; i++) {
    const f = files[i]!;
    if (!isRecord(f)) throw invalid();
    const role = indexIn(SCRIPT_V2_ROLES, f.role);
    if (i === 0 ? role !== 0 : role === 0) throw invalid();
    if (i > 0) {
      const prev = files[i - 1]!;
      const prevRole = indexIn(SCRIPT_V2_ROLES, prev.role);
      if (role < prevRole) throw invalid();
      if (role === prevRole && compareBytes(prev.path, f.path) >= 0) throw invalid();
    }
    count[role]!++;
    const k = pathKey(f.path);
    if (paths.has(k)) throw invalid();
    paths.add(k);
  }
  if (count[1]! > SCRIPT_V2_LIMITS.arguments || count[2]! > SCRIPT_V2_LIMITS.imports) throw invalid();
  // index loops, not forEach: a hole is read as undefined and refused
  for (let i = 0; i < inline.length; i++) {
    const n = inline[i]!;
    if (!Number.isInteger(n) || n < 1 || n >= argc) throw invalid();
    if (i > 0 && inline[i - 1]! >= n) throw invalid();
  }
  for (let i = 0; i < unresolved.length; i++) {
    const u = unresolved[i]!;
    if (typeof u !== "object" || u === null || !isPath(u.path) || indexIn(SCRIPT_V2_UNRESOLVED_WHY, u.why) < 0) throw invalid();
    if (i > 0) {
      const p = unresolved[i - 1]!;
      if ((compareBytes(p.path, u.path) || compareUtf8(p.why, u.why)) >= 0) throw invalid();
    }
  }
  for (let i = 0; i < remote.length; i++) {
    const r = remote[i]!;
    if (typeof r !== "object" || r === null || !isPath(r.file) || !paths.has(pathKey(r.file))) throw invalid();
    if (!Number.isInteger(r.line) || r.line < 1 || r.line > U32_MAX) throw invalid();
    if (indexIn(SCRIPT_V2_REMOTE_KINDS, r.kind) < 0) throw invalid();
    if (typeof r.target !== "string" || r.target.length > SCRIPT_V2_LIMITS.target || !CLEAN_ASCII.test(r.target)) throw invalid();
    if (i > 0) {
      const p = remote[i - 1]!;
      if ((compareBytes(p.file, r.file) || p.line - r.line || compareUtf8(p.kind, r.kind) || compareUtf8(p.target, r.target)) >= 0) throw invalid();
    }
  }
}

/** `digestInput` (32 bytes) of a canonical v2 input. Throws `invalid_request` for anything else. */
export async function scriptDigestInputV2(records: ScriptV2Records): Promise<Uint8Array> {
  checkScriptV2Records(records);
  const parts: Uint8Array[] = [lp(SCRIPT_V2_DOMAIN), u32(records.files.length)];
  for (const f of records.files) parts.push(scriptFileRecordV2(f));
  parts.push(u32(records.inline.length));
  for (const n of records.inline) parts.push(u32(n));
  parts.push(u32(records.unresolved.length));
  for (const u of records.unresolved) parts.push(lp(u.path), lp(u.why));
  parts.push(u32(records.remote.length));
  for (const r of records.remote) parts.push(lp(r.file), u32(r.line), lp(r.kind), lp(r.target));
  return sha256(concat(...parts));
}
