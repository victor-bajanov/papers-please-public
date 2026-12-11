// SPDX-License-Identifier: BUSL-1.1
/**
 * Static scanners for the code the vault Worker ships (Node). Each takes a
 * repository root and the list of shipped trees to scan, so tests run it over
 * a planted fixture tree as well as over the real tree. A configured tree
 * that is missing throws: a ban never passes by scanning nothing. Results are repository-relative paths with `/` separators (plus
 * `:line` where a line is useful), sorted. The S16 and V1 scanners live in
 * their static POC files (kept with the private attack suite), the only places allowed to spell
 * the patterns they look for.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, sep } from "node:path";
import ts from "typescript";

const SKIP_DIRS = new Set(["node_modules", "dist", "dist-release", ".terraform", ".wrangler"]);
const SOURCE_EXTENSIONS = new Set([".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".jsx"]);

/** Every tree whose code the vault Worker ships (repository-relative). */
export const VAULT_SHIPPED_DIRS: readonly string[] = ["packages/vault/src", "apps/vault/src", "packages/contract/src"];

/**
 * The shipped trees that exist in this commit, scanned by the real-tree
 * tests. Neither existed at P3-04: P3-05 added "packages/vault/src" when it
 * created it, P3-08 added "apps/vault/src". "packages/contract/src" (linked
 * into the bundle by value) was added after the Mythos re-review (L1).
 * scan-roots.node.test.ts fails while a shipped tree exists but is not listed
 * here.
 */
export const VAULT_SHIPPED_DIRS_NOW: readonly string[] = ["packages/vault/src", "apps/vault/src", "packages/contract/src"];

export function rel(root: string, path: string): string {
  return relative(root, path).split(sep).join("/");
}

/** Every file under `dir` (recursively), skipping build and dependency directories. A missing `dir` throws. */
export function walkFiles(dir: string, skip: ReadonlySet<string> = SKIP_DIRS): string[] {
  let isDir = false;
  try {
    isDir = statSync(dir).isDirectory();
  } catch {
    isDir = false;
  }
  if (!isDir) throw new Error(`scan root missing: ${dir}`);
  const out: string[] = [];
  const walk = (d: string): void => {
    for (const name of readdirSync(d)) {
      const path = join(d, name);
      if (statSync(path).isDirectory()) {
        if (!skip.has(name)) walk(path);
      } else {
        out.push(path);
      }
    }
  };
  walk(dir);
  return out;
}

/** Source files (TS/JS) under the given shipped trees of `root`. Each tree must exist. */
export function vaultSourceFiles(root: string, dirs: readonly string[]): string[] {
  return dirs.flatMap((d) => walkFiles(join(root, ...d.split("/")))).filter((p) => SOURCE_EXTENSIONS.has(extname(p)));
}

export function lineOf(src: string, offset: number): number {
  let line = 1;
  for (let k = 0; k < offset; k++) if (src[k] === "\n") line++;
  return line;
}

/**
 * Two views of a JS/TS source with the same offsets and line breaks:
 * `noComments` has comments replaced by spaces; `masked` also has the
 * contents of string and template literals replaced by spaces (quotes and
 * `${ }` expressions kept as code). Regex literals are not understood: a
 * quote inside one can mis-mask the rest of the file (a stated limit).
 */
export function lex(src: string): { noComments: string; masked: string } {
  const a = src.split("");
  const b = src.split("");
  const blank = (arr: string[], i: number) => {
    if (arr[i] !== "\n") arr[i] = " ";
  };
  type Frame = { kind: "code"; depth: number } | { kind: "tpl" };
  const stack: Frame[] = [{ kind: "code", depth: 0 }];
  let i = 0;
  while (i < src.length) {
    const top = stack[stack.length - 1]!;
    const c = src[i]!;
    const n = src[i + 1];
    if (top.kind === "tpl") {
      if (c === "\\") {
        blank(b, i);
        if (i + 1 < src.length) blank(b, i + 1);
        i += 2;
      } else if (c === "`") {
        stack.pop();
        i++;
      } else if (c === "$" && n === "{") {
        stack.push({ kind: "code", depth: 0 });
        i += 2;
      } else {
        blank(b, i);
        i++;
      }
      continue;
    }
    if (c === "/" && n === "/") {
      while (i < src.length && src[i] !== "\n") {
        blank(a, i);
        blank(b, i);
        i++;
      }
      continue;
    }
    if (c === "/" && n === "*") {
      const end = src.indexOf("*/", i + 2);
      const stop = end === -1 ? src.length : end + 2;
      for (; i < stop; i++) {
        blank(a, i);
        blank(b, i);
      }
      continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < src.length && src[j] !== c && src[j] !== "\n") j += src[j] === "\\" ? 2 : 1;
      for (let k = i + 1; k < Math.min(j, src.length); k++) blank(b, k);
      i = j + 1;
      continue;
    }
    if (c === "`") {
      stack.push({ kind: "tpl" });
      i++;
      continue;
    }
    if (c === "{") top.depth++;
    if (c === "}") {
      if (top.depth === 0 && stack.length > 1) stack.pop();
      else top.depth = Math.max(0, top.depth - 1);
    }
    i++;
  }
  return { noComments: a.join(""), masked: b.join("") };
}

// ---------------------------------------------------------------------------
// V2: console discipline

const CONSOLE_ALLOWED = "packages/vault/src/audit/log-line.ts";
/**
 * The bare word, so aliasing (`const c = console`, `globalThis["console"]`) is
 * caught; comments count. `reportError` also writes the error text to Workers
 * Logs, so it is banned everywhere (log-line.ts does not use it).
 */
const CONSOLE_USE = /\bconsole\b|\breportError\b/;

/** Files in the shipped trees that name `console` or `reportError` anywhere other than packages/vault/src/audit/log-line.ts. */
export function findConsoleViolations(root: string, dirs: readonly string[]): string[] {
  const found: string[] = [];
  for (const path of vaultSourceFiles(root, dirs)) {
    const r = rel(root, path);
    if (r === CONSOLE_ALLOWED) continue;
    if (CONSOLE_USE.test(readFileSync(path, "utf8"))) found.push(r);
  }
  return found.sort();
}

const STRINGIFY = /\bJSON\s*\.\s*stringify\s*\(/g;
/** Request/Headers/Response types and the usual names of such values. */
const REQUEST_LIKE = /\b(?:req|request|res|resp|response|headers)\b/i;

/**
 * `path:line` of every JSON.stringify call in the shipped trees (log-line.ts
 * included) whose argument list names a Request, Headers or Response (the
 * type or a value named req/request/res/resp/response/headers, any case).
 */
export function findStringifiedRequestViolations(root: string, dirs: readonly string[]): string[] {
  const found = new Set<string>();
  for (const path of vaultSourceFiles(root, dirs)) {
    const r = rel(root, path);
    const src = readFileSync(path, "utf8");
    const { masked } = lex(src);
    for (const m of masked.matchAll(STRINGIFY)) {
      const open = m.index + m[0].length - 1;
      let depth = 0;
      let close = masked.length;
      for (let j = open; j < masked.length; j++) {
        if (masked[j] === "(") depth++;
        if (masked[j] === ")" && --depth === 0) {
          close = j;
          break;
        }
      }
      if (REQUEST_LIKE.test(masked.slice(open + 1, close))) found.add(`${r}:${lineOf(src, m.index)}`);
    }
  }
  return [...found].sort();
}

// ---------------------------------------------------------------------------
// V8: no storage

/** Cache API, a `.storage` property (ctx.storage, state.storage), KV, R2, D1, any DurableObject* name. Comments count. */
const STORAGE_USE = /\bcaches\b|\.\s*storage\b|\bKVNamespace\b|\bR2Bucket\b|\bD1Database\b|\bDurableObject\w*/;

/**
 * C15: the one file that may name DurableObject* (it declares the class that
 * runs the Container). Matched on the exact repository-relative path only.
 */
export const DURABLE_OBJECT_FILE = "apps/vault/src/connect-container.ts";
/** STORAGE_USE without its last (DurableObject*) alternative: what still fails in DURABLE_OBJECT_FILE. */
const STORAGE_USE_IN_DO_FILE = /\bcaches\b|\.\s*storage\b|\bKVNamespace\b|\bR2Bucket\b|\bD1Database\b/;
/** Identifier-shaped tokens (raw text: comments and strings count). */
const IDENT_TOKEN = /[A-Za-z_$][\w$]*/g;
/** The words of an identifier: split at `_`, `$`, digits and camelCase/PascalCase boundaries. */
const IDENT_WORD = /[A-Z]+(?![a-z])|[A-Z]?[a-z]+/g;
/**
 * N1 also covers this file (the host logic the class runs). It keeps the full
 * STORAGE_USE (no DurableObject* exception) and gets the N1 checks below.
 * Matched on the exact repository-relative path only.
 */
export const CONNECT_HOST_FILE = "apps/vault/src/connect-host.ts";
/** The files N1 binds: the word ban and the escape and computed-access checks apply to these exact paths. */
const N1_FILES: ReadonlySet<string> = new Set([DURABLE_OBJECT_FILE, CONNECT_HOST_FILE]);
/**
 * N1: words no identifier in an N1 file may contain (lower-cased): the
 * Durable Object's storage (also caught when reached without `.storage`,
 * e.g. destructured or as `DurableObjectStorage`), its SQL API, alarms
 * (setAlarm, getAlarm, deleteAlarm, an `alarm()` handler), snapshots and
 * facets; and the container handle's `destroy` and `monitor` (R30), which
 * neither file has any use for, so an alias of the handle is caught too.
 */
const N1_BANNED_WORDS: ReadonlySet<string> = new Set(["storage", "sql", "alarm", "alarms", "snapshot", "snapshots", "facets", "destroy", "monitor"]);
/** N1: whole identifiers banned in an N1 file (hibernatable WebSocket state). */
const N1_BANNED_IDENTIFIERS: ReadonlySet<string> = new Set(["serializeAttachment", "acceptWebSocket"]);
/**
 * N1, the access forms (R13, R30): a computed member access on a context
 * object (`ctx[`, `ctx?.[`, `this.ctx[`), on the container handle
 * (`container[`, `container?.[`, `this.#container[`) or on a parenthesised or
 * cast expression (`(ctx as any)[`, `(<any>ctx)[`, `f()[`), each also after a
 * `!`; `destroy`, `signal` or `monitor` as a member of the container handle;
 * and any call of something named `signal` (an abort signal is never called,
 * so `c.signal(15)` on an alias of the handle is caught; `request.signal` and
 * a `signal` parameter are not).
 */
const N1_ACCESS =
  /\b(?:ctx|container)\s*(?:!\s*)?(?:\?\.\s*)?\[|\)\s*(?:!\s*)?(?:\?\.\s*)?\[|\bcontainer\s*(?:!\s*)?\??\.\s*(?:destroy|signal|monitor)\b|\bsignal\s*(?:!\s*)?(?:\?\.\s*)?\(/;
/**
 * N1, checked on the raw line: a `\u` escape (an identifier or string spelled
 * so the word ban cannot read it); the N1_ACCESS forms; a `.exports` member
 * (`ctx.exports`; the `export` keyword is not matched).
 */
const N1_LINE_USE = new RegExp(String.raw`\\u|${N1_ACCESS.source}|\.\s*exports\b`);
/** N1_ACCESS over the whole file with comments blanked, so an access split over lines or by a comment is seen. */
const N1_SOURCE_USE = new RegExp(N1_ACCESS.source, "g");

function n1Violation(line: string): boolean {
  if (N1_LINE_USE.test(line)) return true;
  for (const [token] of line.matchAll(IDENT_TOKEN)) {
    if (N1_BANNED_IDENTIFIERS.has(token)) return true;
    for (const [word] of token.matchAll(IDENT_WORD)) if (N1_BANNED_WORDS.has(word.toLowerCase())) return true;
  }
  return false;
}

/** The line test for a shipped file: STORAGE_USE, with the C15 exception for DURABLE_OBJECT_FILE and the N1 checks for N1_FILES. */
function storageRuleFor(r: string): (line: string) => boolean {
  const base = r === DURABLE_OBJECT_FILE ? STORAGE_USE_IN_DO_FILE : STORAGE_USE;
  if (!N1_FILES.has(r)) return (line) => base.test(line);
  return (line) => base.test(line) || n1Violation(line);
}

/** `path:line` of every line in the shipped trees that names a store (with the C15/N1 rules for DURABLE_OBJECT_FILE and CONNECT_HOST_FILE). */
export function findStorageViolations(root: string, dirs: readonly string[]): string[] {
  const found = new Set<string>();
  for (const path of vaultSourceFiles(root, dirs)) {
    const r = rel(root, path);
    const bad = storageRuleFor(r);
    const src = readFileSync(path, "utf8");
    src.split("\n").forEach((line, k) => {
      if (bad(line)) found.add(`${r}:${k + 1}`);
    });
    if (N1_FILES.has(r)) for (const m of lex(src).noComments.matchAll(N1_SOURCE_USE)) found.add(`${r}:${lineOf(src, m.index)}`);
  }
  return [...found].sort();
}

// ---------------------------------------------------------------------------
// V9: no global fetch, no other egress (TypeScript parser)

function scriptKind(path: string): ts.ScriptKind {
  const e = extname(path);
  if (e === ".tsx") return ts.ScriptKind.TSX;
  if (e === ".jsx") return ts.ScriptKind.JSX;
  if (e === ".js" || e === ".mjs" || e === ".cjs") return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

/**
 * Parses each shipped source file and calls `visit` on every node; `report`
 * records `path:line`. A file with syntax errors is reported once as
 * `path:0 (unparseable)` and not visited (fail closed).
 */
function scanAst(root: string, dirs: readonly string[], visit: (node: ts.Node, report: (n: ts.Node) => void) => void): string[] {
  const found = new Set<string>();
  for (const path of vaultSourceFiles(root, dirs)) {
    const r = rel(root, path);
    const sf = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true, scriptKind(path));
    const diagnostics = (sf as unknown as { parseDiagnostics?: readonly unknown[] }).parseDiagnostics;
    if (!diagnostics || diagnostics.length > 0) {
      found.add(`${r}:0 (unparseable)`);
      continue;
    }
    const report = (n: ts.Node) => found.add(`${r}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`);
    const walk = (n: ts.Node): void => {
      visit(n, report);
      ts.forEachChild(n, walk);
    };
    walk(sf);
  }
  return [...found].sort();
}

/** True when `id` is only a name: a member after `.`/`?.`, or the name of a property, method or accessor being defined. */
function isNameOnly(id: ts.Identifier): boolean {
  const p = id.parent;
  if (ts.isPropertyAccessExpression(p) && p.name === id) return true;
  if (
    (ts.isMethodDeclaration(p) ||
      ts.isMethodSignature(p) ||
      ts.isPropertyDeclaration(p) ||
      ts.isPropertySignature(p) ||
      ts.isPropertyAssignment(p) ||
      ts.isGetAccessorDeclaration(p) ||
      ts.isSetAccessorDeclaration(p)) &&
    p.name === id
  ) {
    return true;
  }
  return false;
}

/** Names of the global object. Shipped vault code never needs them. */
const GLOBAL_OBJECTS = new Set(["globalThis", "self", "window", "Reflect"]);
/** Reviewed exceptions to the global-object ban, as repository-relative paths. None. */
export const GLOBAL_OBJECT_ALLOWED: ReadonlySet<string> = new Set();

function isLiteralText(n: ts.Node, text: string): boolean {
  return (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) && n.text === text;
}

/** `path:line` of every reach for the global fetch in the shipped trees (see no-global-fetch.node.test.ts). */
export function findGlobalFetchViolations(root: string, dirs: readonly string[]): string[] {
  return scanAst(root, dirs, (n, report) => {
    if (ts.isIdentifier(n)) {
      if (GLOBAL_OBJECTS.has(n.text) && !isNameOnly(n) && !GLOBAL_OBJECT_ALLOWED.has(rel(root, n.getSourceFile().fileName))) report(n);
      if (n.text === "fetch" && !isNameOnly(n)) report(n);
    }
    if (ts.isElementAccessExpression(n) && isLiteralText(n.argumentExpression, "fetch")) report(n);
  });
}

const EGRESS_IDENTIFIERS = new Set(["WebSocket", "WebSocketPair", "XMLHttpRequest", "EventSource", "navigator", "sendBeacon"]);
const EGRESS_MODULE = /^(?:cloudflare:sockets|(?:node:)?(?:net|tls|http|https|http2|dgram|child_process))(?:\/.*)?$/;

/** `path:line` of every other egress path in the shipped trees (see no-egress.node.test.ts). */
export function findEgressViolations(root: string, dirs: readonly string[]): string[] {
  return scanAst(root, dirs, (n, report) => {
    if ((ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) && EGRESS_MODULE.test(n.text)) {
      const p = n.parent;
      const isModuleRef =
        ts.isImportDeclaration(p) ||
        ts.isExportDeclaration(p) ||
        ts.isExternalModuleReference(p) ||
        (ts.isCallExpression(p) && (p.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(p.expression) && p.expression.text === "require")));
      if (isModuleRef) report(n);
    }
    if (ts.isIdentifier(n) && EGRESS_IDENTIFIERS.has(n.text) && !isNameOnly(n)) report(n);
    if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const arg = n.arguments[0];
      if (!arg || !(ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))) report(n);
    }
  });
}
