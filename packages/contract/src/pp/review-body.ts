// SPDX-License-Identifier: Apache-2.0
/**
 * The `approvals` body's `review` member (clients/pp/PROTOCOL.md §13.5,
 * protocol revision 3; script-review plan SR-D7, SR-D8, SR-D31, SR-D32):
 *
 *   review = { files: [{ path, real, role, size, x, kind, binding, sha256?, content? }],
 *              inline: [argvIndex], unresolved: [{ path, why }], remote: [{ file, line, kind, target }] }
 *
 * `path`, `real`, `file` are canonical base64url of the raw bytes; `size` a
 * decimal string; `sha256` lower-case hex, present exactly when `binding` is
 * `content`; `content` canonical base64url, only on a `text` file bound by
 * content, at most 1 MiB decoded in all.
 *
 * `validateReviewMember(raw)` is the strict, synchronous read: exact members
 * at every level (own keys; a value is compared with its list, never looked up
 * as a property name), every list count before any element is read, the
 * running content total before each content is decoded, and for every sent
 * content its size and the server's own classification (`classifyContent`
 * must say `text`). It also refuses any set that is not canonical (order,
 * roles, duplicates, per-role counts, a remote entry naming a file outside the
 * set). It returns a fresh, deeply frozen member in the wire form, or
 * `invalid_request`.
 *
 * `checkReviewAgainstBinding(member, binding)` (asynchronous: it hashes) adds
 * the rest of SR-D8: each sent content's SHA-256 equal to its record's,
 * every inline index below argc, the program record's path equal to
 * `binding.program`, every argument record's path one of argv's paths (an
 * absolute element as given, a relative one as `cwd + "/" + element`), and the
 * v2 `digestInput` rebuilt from the records equal to the binding's collected
 * `script` entry. Its refusal carries a fixed `why` (no path, no content).
 * Whether the body must carry `review` (exactly when `binding.intent` is
 * present) is the handler's rule. Neither function throws.
 */
import { isValidatedBinding, type Binding } from "./binding.js";
import { b64urlDecode, hex, invalid, sha256, utf8 } from "./bytes.js";
import {
  SCRIPT_V2_BINDINGS,
  SCRIPT_V2_KINDS,
  SCRIPT_V2_LIMITS,
  SCRIPT_V2_REMOTE_KINDS,
  SCRIPT_V2_ROLES,
  SCRIPT_V2_UNRESOLVED_WHY,
  checkScriptV2Records,
  classifyContent,
  languageOf,
  scriptDigestInputV2,
  type ScriptLanguage,
  type ScriptV2Binding,
  type ScriptV2File,
  type ScriptV2Kind,
  type ScriptV2Records,
  type ScriptV2RemoteKind,
  type ScriptV2Role,
  type ScriptV2UnresolvedWhy,
} from "./script-v2.js";

/** One file record, in the wire form. */
export interface ReviewMemberFile {
  readonly path: string;
  readonly real: string;
  readonly role: ScriptV2Role;
  readonly size: string;
  readonly x: boolean;
  readonly kind: ScriptV2Kind;
  readonly binding: ScriptV2Binding;
  readonly sha256?: string;
  readonly content?: string;
}

/** A validated review member, in the wire form, deeply frozen. */
export interface ReviewMember {
  readonly files: readonly ReviewMemberFile[];
  readonly inline: readonly number[];
  readonly unresolved: ReadonlyArray<{ readonly path: string; readonly why: ScriptV2UnresolvedWhy }>;
  readonly remote: ReadonlyArray<{ readonly file: string; readonly line: number; readonly kind: ScriptV2RemoteKind; readonly target: string }>;
}

export type ReviewMemberResult = { ok: true; member: ReviewMember } | { ok: false; code: "invalid_request" };

/** One file as the server keeps it after the checks: raw bytes, fresh copies on every call. */
export interface CheckedReviewFile {
  path: Uint8Array;
  real: Uint8Array;
  role: ScriptV2Role;
  executable: boolean;
  size: bigint;
  kind: ScriptV2Kind;
  binding: ScriptV2Binding;
  /** Lower-case hex, when bound by content. */
  sha256?: string;
  /** The decoded content, when sent. */
  content?: Uint8Array;
  /** `languageOf(path, content)`, or from the path alone when no content was sent. */
  language: ScriptLanguage;
}

/** Why `checkReviewAgainstBinding` refused: fixed words, safe for an audit line. */
export const REVIEW_MEMBER_CHECK_FAILURES = Object.freeze([
  "not-validated",
  "content-hash",
  "inline-index",
  "program-record",
  "argument-record",
  "no-script-entry",
  "digest-mismatch",
  /** An unexpected fault inside the check (never a digest difference). */
  "internal",
] as const);
export type ReviewMemberCheckFailure = (typeof REVIEW_MEMBER_CHECK_FAILURES)[number];

export type ReviewMemberCheck = { ok: true; files: CheckedReviewFile[] } | { ok: false; code: "invalid_request"; why: ReviewMemberCheckFailure };

interface Decoded {
  files: Array<ScriptV2File & { content?: Uint8Array }>;
  inline: number[];
  unresolved: ScriptV2Records["unresolved"];
  remote: ScriptV2Records["remote"];
}

const MEMBERS = new WeakMap<object, Decoded>();

const FILE_KEYS = ["path", "real", "role", "size", "x", "kind", "binding"] as const;
const FILE_OPTIONAL = ["sha256", "content"] as const;
const SIZE = /^(0|[1-9][0-9]{0,19})$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const CLEAN_ASCII = /^[\x21-\x7e]+(?: [\x21-\x7e]+)*$/;
const CONTENT_LIMIT = 256n * 1024n * 1024n;
const U64_MAX = 0xffffffffffffffffn;
/** The longest canonical base64url of `pathBytes` bytes. */
const PATH_TEXT_MAX = Math.ceil((SCRIPT_V2_LIMITS.pathBytes * 4) / 3);
/** Inline indices are checked against argc only with the binding; until then any index a U32 holds. */
const ANY_ARGC = 0x1_0000_0000;

function isPlainObject(x: unknown): x is Record<string, unknown> {
  if (typeof x !== "object" || x === null || Array.isArray(x)) return false;
  const proto: unknown = Object.getPrototypeOf(x);
  return proto === Object.prototype || proto === null;
}

function hasMembers(o: Record<string, unknown>, required: readonly string[], optional: readonly string[] = []): boolean {
  for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) return false;
  for (const k of required) if (!Object.hasOwn(o, k)) return false;
  return true;
}

/** A value of `list`, compared as a string (never a property lookup). */
function oneOf<T extends string>(list: readonly T[], v: unknown): T | null {
  return typeof v === "string" && (list as readonly string[]).includes(v) ? (v as T) : null;
}

/** An array whose length is `min` to `max` (checked before any element is read), copied; else null. */
function boundedCopy(a: unknown, min: number, max: number): unknown[] | null {
  if (!Array.isArray(a)) return null;
  const n = a.length;
  if (!Number.isInteger(n) || n < min || n > max) return null;
  const out: unknown[] = [];
  for (let i = 0; i < n; i++) out.push(a[i]);
  return out;
}

/** Canonical base64url of a path of `min` to 4096 bytes, its length checked before decoding. */
function pathOf(s: unknown, min: number): Uint8Array | null {
  if (typeof s !== "string" || s.length > PATH_TEXT_MAX) return null;
  const b = b64urlDecode(s);
  return b !== null && b.length >= min && b.length <= SCRIPT_V2_LIMITS.pathBytes ? b : null;
}

function fromHex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** The checks; throws on any fault (the caller answers `invalid_request`). Every member is read once. */
function read(raw: unknown): ReviewMember {
  if (!isPlainObject(raw) || !hasMembers(raw, ["files", "inline", "unresolved", "remote"])) throw invalid();
  const rawFiles: unknown = raw.files;
  const rawInline: unknown = raw.inline;
  const rawUnresolved: unknown = raw.unresolved;
  const rawRemote: unknown = raw.remote;
  // SR-D32: every list count before any element is read
  const files = boundedCopy(rawFiles, 1, SCRIPT_V2_LIMITS.files);
  const inline = boundedCopy(rawInline, 0, SCRIPT_V2_LIMITS.inline);
  const unresolved = boundedCopy(rawUnresolved, 0, SCRIPT_V2_LIMITS.unresolved);
  const remote = boundedCopy(rawRemote, 0, SCRIPT_V2_LIMITS.remote);
  if (files === null || inline === null || unresolved === null || remote === null) throw invalid();

  let total = 0;
  const wireFiles: ReviewMemberFile[] = [];
  const decoded: Decoded = { files: [], inline: [], unresolved: [], remote: [] };
  for (const f of files) {
    if (!isPlainObject(f) || !hasMembers(f, FILE_KEYS, FILE_OPTIONAL)) throw invalid();
    const path: unknown = f.path;
    const real: unknown = f.real;
    const size: unknown = f.size;
    const x: unknown = f.x;
    const role = oneOf(SCRIPT_V2_ROLES, f.role);
    const kind = oneOf(SCRIPT_V2_KINDS, f.kind);
    const binding = oneOf(SCRIPT_V2_BINDINGS, f.binding);
    // own members only, read once: an inherited (polluted) sha256 or content never counts
    const hasSha = Object.hasOwn(f, "sha256");
    const sha: unknown = hasSha ? f.sha256 : undefined;
    const hasContent = Object.hasOwn(f, "content");
    const content: unknown = hasContent ? f.content : undefined;
    if (role === null || kind === null || binding === null || typeof x !== "boolean") throw invalid();
    if (typeof size !== "string" || !SIZE.test(size)) throw invalid();
    const n = BigInt(size);
    if (n > U64_MAX) throw invalid();
    // v1's tag: unreadable at any size, else content up to 256 MiB, over above
    if (binding !== "unreadable" && (binding === "content") !== n <= CONTENT_LIMIT) throw invalid();
    if (hasSha !== (binding === "content")) throw invalid();
    if (hasSha && (typeof sha !== "string" || !SHA256_HEX.test(sha))) throw invalid();
    const pathBytes = pathOf(path, 1);
    const realBytes = pathOf(real, 0);
    if (pathBytes === null || realBytes === null) throw invalid();
    const rec: ScriptV2File & { content?: Uint8Array } = { path: pathBytes, real: realBytes, role, executable: x, size: n, kind, binding };
    if (hasSha) rec.sha256 = fromHex(sha as string);
    if (hasContent) {
      if (kind !== "text" || binding !== "content" || typeof content !== "string") throw invalid();
      // the running total on the encoded length before decoding (canonical base64url: floor(len * 3 / 4) bytes)
      if (total + Math.floor((content.length * 3) / 4) > SCRIPT_V2_LIMITS.contentBytes) throw invalid();
      const bytes = b64urlDecode(content);
      if (bytes === null) throw invalid();
      total += bytes.length;
      if (BigInt(bytes.length) !== n) throw invalid();
      if (classifyContent(bytes) !== "text") throw invalid();
      rec.content = bytes;
    }
    decoded.files.push(rec);
    const w: ReviewMemberFile = {
      path: path as string,
      real: real as string,
      role,
      size,
      x,
      kind,
      binding,
      ...(hasSha ? { sha256: sha as string } : {}),
      ...(hasContent ? { content: content as string } : {}),
    };
    wireFiles.push(Object.freeze(w));
  }

  for (const i of inline) {
    if (typeof i !== "number" || !Number.isInteger(i)) throw invalid();
    decoded.inline.push(i);
  }

  const wireUnresolved: Array<ReviewMember["unresolved"][number]> = [];
  for (const u of unresolved) {
    if (!isPlainObject(u) || !hasMembers(u, ["path", "why"])) throw invalid();
    const path: unknown = u.path;
    const why = oneOf(SCRIPT_V2_UNRESOLVED_WHY, u.why);
    const bytes = pathOf(path, 1);
    if (bytes === null || why === null) throw invalid();
    decoded.unresolved.push({ path: bytes, why });
    wireUnresolved.push(Object.freeze({ path: path as string, why }));
  }

  const wireRemote: Array<ReviewMember["remote"][number]> = [];
  for (const r of remote) {
    if (!isPlainObject(r) || !hasMembers(r, ["file", "line", "kind", "target"])) throw invalid();
    const file: unknown = r.file;
    const line: unknown = r.line;
    const target: unknown = r.target;
    const kind = oneOf(SCRIPT_V2_REMOTE_KINDS, r.kind);
    const bytes = pathOf(file, 1);
    if (bytes === null || kind === null) throw invalid();
    if (typeof line !== "number" || !Number.isInteger(line) || line < 1 || line > 0xffffffff) throw invalid();
    if (typeof target !== "string" || target.length > SCRIPT_V2_LIMITS.target || !CLEAN_ASCII.test(target)) throw invalid();
    decoded.remote.push({ file: bytes, line, kind, target });
    wireRemote.push(Object.freeze({ file: file as string, line, kind, target }));
  }

  // canonical order, roles, duplicates, per-role counts, remote files in the set (SR-D6, SR-D32)
  checkScriptV2Records({ argc: ANY_ARGC, ...decoded });

  const member: ReviewMember = Object.freeze({
    files: Object.freeze(wireFiles),
    inline: Object.freeze([...decoded.inline]),
    unresolved: Object.freeze(wireUnresolved),
    remote: Object.freeze(wireRemote),
  });
  MEMBERS.set(member, decoded);
  return member;
}

/**
 * Reads the `review` member of an `approvals` body (already parsed by
 * `parseStrictJson`). Never throws: any fault is `invalid_request`.
 */
export function validateReviewMember(raw: unknown): ReviewMemberResult {
  try {
    return { ok: true, member: read(raw) };
  } catch {
    return { ok: false, code: "invalid_request" };
  }
}

/** A decoded record's own content or sha256, never an inherited one. */
const ownContent = (f: { content?: Uint8Array }): Uint8Array | undefined => (Object.hasOwn(f, "content") ? f.content : undefined);
const ownSha = (f: { sha256?: Uint8Array }): Uint8Array | undefined => (Object.hasOwn(f, "sha256") ? f.sha256 : undefined);

function key(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return s;
}

const refuse = (why: ReviewMemberCheckFailure): ReviewMemberCheck => ({ ok: false, code: "invalid_request", why });

/** SR-D8 against the binding, and each content's hash. Never throws (an unexpected fault is `internal`). */
export async function checkReviewAgainstBinding(member: ReviewMember, binding: Binding): Promise<ReviewMemberCheck> {
  try {
    const d = typeof member === "object" && member !== null ? MEMBERS.get(member) : undefined;
    if (d === undefined || !isValidatedBinding(binding)) return refuse("not-validated");
    for (const f of d.files) {
      const content = ownContent(f);
      const sha = ownSha(f);
      if (content !== undefined && (sha === undefined || hex(await sha256(content)) !== hex(sha))) return refuse("content-hash");
    }
    const argc = binding.argv.length;
    if (d.inline.some((i) => i >= argc)) return refuse("inline-index");
    if (key(d.files[0]!.path) !== key(utf8(binding.program))) return refuse("program-record");
    const argPaths = new Set(binding.argv.slice(1).map((a) => key(utf8(a.startsWith("/") ? a : `${binding.cwd}/${a}`))));
    if (d.files.some((f) => f.role === "argument" && !argPaths.has(key(f.path)))) return refuse("argument-record");
    // pp drops an import equal to an argument path, so an import record at an argv path is a set pp cannot send
    if (d.files.some((f) => f.role === "import" && argPaths.has(key(f.path)))) return refuse("argument-record");
    const script = binding.context.find((c) => c.name === "script");
    if (script === undefined || script.status !== "collected") return refuse("no-script-entry");
    const bound = b64urlDecode(script.digestInput);
    const digest = await scriptDigestInputV2({ argc, files: d.files, inline: d.inline, unresolved: d.unresolved, remote: d.remote });
    if (bound === null || hex(digest) !== hex(bound)) return refuse("digest-mismatch");
    return {
      ok: true,
      files: d.files.map((f) => {
        const content = ownContent(f);
        const sha = ownSha(f);
        const out: CheckedReviewFile = {
          path: f.path.slice(),
          real: f.real.slice(),
          role: f.role,
          executable: f.executable,
          size: f.size,
          kind: f.kind,
          binding: f.binding,
          language: languageOf(f.path, content ?? new Uint8Array(0)),
        };
        if (sha !== undefined) out.sha256 = hex(sha);
        if (content !== undefined) out.content = content.slice();
        return out;
      }),
    };
  } catch {
    return refuse("internal");
  }
}
