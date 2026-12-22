// SPDX-License-Identifier: BUSL-1.1
/**
 * Static scanners (Node). Each takes a repository root so tests can run it
 * over a planted fixture tree as well as over the real tree. Results are
 * repository-relative paths with `/` separators, sorted. `spikes/` is never
 * scanned (Q23). The P9 scanner lives in its POC file, the only place
 * outside the adapter allowed to spell the Access mechanism names.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, sep } from "node:path";

const SKIP_DIRS = new Set(["node_modules", "dist", "dist-release", ".terraform", ".wrangler"]);
const SOURCE_EXTENSIONS = new Set([".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".sh"]);

function rel(root: string, path: string): string {
  return relative(root, path).split(sep).join("/");
}

/** Every file under `dir` (recursively), skipping build and dependency directories. Missing `dir` → none. */
export function walkFiles(dir: string): string[] {
  const out: string[] = [];
  const walk = (d: string): void => {
    let names: string[];
    try {
      names = readdirSync(d);
    } catch {
      return;
    }
    for (const name of names) {
      const path = join(d, name);
      if (statSync(path).isDirectory()) {
        if (!SKIP_DIRS.has(name)) walk(path);
      } else {
        out.push(path);
      }
    }
  };
  walk(dir);
  return out;
}

/** Immediate subdirectories of `dir` (none when it does not exist). */
function subdirs(dir: string): string[] {
  try {
    return readdirSync(dir)
      .map((n) => join(dir, n))
      .filter((p) => statSync(p).isDirectory());
  } catch {
    return [];
  }
}

function sourceFiles(dirs: string[]): string[] {
  return dirs.flatMap(walkFiles).filter((p) => SOURCE_EXTENSIONS.has(extname(p)));
}

// ---------------------------------------------------------------------------
// G10: SPDX headers

/** Directories whose source files must carry an SPDX header. */
function spdxDirs(root: string): string[] {
  const dirs: string[] = [];
  for (const group of ["packages", "apps"]) {
    for (const pkg of subdirs(join(root, group))) {
      dirs.push(join(pkg, "src"), join(pkg, "test"));
    }
  }
  dirs.push(join(root, "scripts"));
  return dirs;
}

/**
 * The one MPL-2.0 file: public-suffix rules derived from Chromium's MPL-2.0 list (RS-02, plan
 * 2026-12-13-provider-release-set RS7). Exactly this path; no pattern.
 */
const MPL_DATA_FILE = "packages/approval/src/psl/rules.generated.ts";

/** Expected licence for a repository-relative path (§8.5). */
export function expectedLicence(relPath: string): "Apache-2.0" | "BUSL-1.1" | "MPL-2.0" {
  if (relPath === MPL_DATA_FILE) return "MPL-2.0";
  return relPath.startsWith("packages/contract/") ? "Apache-2.0" : "BUSL-1.1";
}

/**
 * Files whose first line (second when the first is a `#!` shebang) is not a
 * comment carrying `SPDX-License-Identifier: <expected licence>`.
 */
export function findSpdxViolations(root: string): string[] {
  const found: string[] = [];
  for (const path of sourceFiles(spdxDirs(root))) {
    const r = rel(root, path);
    const lines = readFileSync(path, "utf8").split("\n");
    const header = lines[0]?.startsWith("#!") ? lines[1] : lines[0];
    const want = `SPDX-License-Identifier: ${expectedLicence(r)}`;
    const ok = header !== undefined && /^\s*(\/\/|#|\/\*|\*)/.test(header) && header.trimEnd().endsWith(want);
    if (!ok) found.push(r);
  }
  return found.sort();
}

// ---------------------------------------------------------------------------
// G9: console discipline

const CONSOLE_ALLOWED = "packages/approval/src/audit/log-line.ts";
/**
 * The bare word, so aliasing (`const c = console`, `const { log } = console`,
 * `globalThis["console"]`) is caught. Limit: a grep scanner; a computed name
 * (`globalThis["con" + "sole"]`) is not seen and is left to review.
 */
const CONSOLE_USE = /\bconsole\b/;

/**
 * Files under packages/approval/src or apps/approvals/src that name `console`
 * anywhere (code, strings or comments) other than src/audit/log-line.ts.
 */
export function findConsoleViolations(root: string): string[] {
  const found: string[] = [];
  for (const path of sourceFiles([join(root, "packages", "approval", "src"), join(root, "apps", "approvals", "src")])) {
    const r = rel(root, path);
    if (r === CONSOLE_ALLOWED) continue;
    if (CONSOLE_USE.test(readFileSync(path, "utf8"))) found.push(r);
  }
  return found.sort();
}

// ---------------------------------------------------------------------------
// I10 / G1: Durable Object naming

const NAMING_MODULE = "packages/approval/src/naming.ts";
const NAMING_FUNCTIONS = new Set(["userStub", "tenantStub"]);

/**
 * Top-level declarations of a module with their extent. Recognised at brace
 * depth 0: `function NAME`, `class NAME`, `export default` and
 * `const|let|var NAME =`. A `function`, `class` or `export default` extent
 * ends where the depth returns to 0 after its first `{` at depth 0 (the
 * body), or at a depth-0 `;` met before any such `{` (a bodiless overload
 * signature covers only itself); a `const|let|var` extent ends at its first
 * `;`, `,` or newline at depth 0 (so a second declarator is outside it).
 * Anything between extents (an expression statement, a `module.exports`
 * assignment) belongs to no declaration. Strings, template literals and
 * comments are skipped when tracking depth, so braces inside them do not
 * count. Regex literals are not understood: when the source does not end
 * balanced (depth 0, no open string or comment), `parseable` is false and the
 * caller must not trust any extent.
 */
function topLevelDeclarations(src: string): {
  parseable: boolean;
  decls: Array<{ name: string; kind: string; start: number; end: number }>;
} {
  const depthAt = new Int32Array(src.length + 1);
  let depth = 0;
  let unterminated = false;
  let i = 0;
  while (i < src.length) {
    const c = src[i]!;
    const n = src[i + 1];
    depthAt[i] = depth;
    if (c === "/" && n === "/") {
      const e = src.indexOf("\n", i);
      const stop = e === -1 ? src.length : e;
      for (; i < stop; i++) depthAt[i] = depth;
      continue;
    }
    if (c === "/" && n === "*") {
      const e = src.indexOf("*/", i + 2);
      if (e === -1) unterminated = true;
      const stop = e === -1 ? src.length : e + 2;
      for (; i < stop; i++) depthAt[i] = depth;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") {
      i++;
      while (i < src.length && src[i] !== c) {
        depthAt[i] = depth;
        if (src[i] === "\\") {
          depthAt[i + 1] = depth;
          i++;
        }
        i++;
      }
      if (i >= src.length) unterminated = true;
      depthAt[i] = depth;
      i++;
      continue;
    }
    if (c === "{" || c === "(" || c === "[") depth++;
    if (c === "}" || c === ")" || c === "]") depth = Math.max(0, depth - 1);
    i++;
  }
  depthAt[src.length] = depth;

  const decls: Array<{ name: string; kind: string; start: number; end: number }> = [];
  const re =
    /(?:^|\n)[ \t]*(?:export\s+)?(?:(default)\b\s*)?(?:async\s+)?(?:(function|class)\s*\*?\s*([A-Za-z_$][\w$]*)?|(const|let|var)\s+([A-Za-z_$][\w$]*)\s*[=:])?/g;
  for (let m = re.exec(src); m; m = re.exec(src)) {
    if (m[0].length === 0 || m[0].trim() === "") {
      re.lastIndex = m.index + 1;
      continue;
    }
    const start = m.index + (m[0].startsWith("\n") ? 1 : 0);
    const named = m[2] !== undefined || m[4] !== undefined;
    if (!named && m[1] === undefined) continue;
    if (depthAt[start] !== 0) continue;
    const kind = m[4] ?? m[2] ?? "default";
    const name = m[5] ?? m[3] ?? "default";
    const after = m.index + m[0].length;
    let end = src.length;
    if (kind === "const" || kind === "let" || kind === "var") {
      for (let j = after; j < src.length; j++) {
        if (depthAt[j] === 0 && (src[j] === ";" || src[j] === "," || src[j] === "\n")) {
          end = j + 1;
          break;
        }
      }
    } else {
      let open = -1;
      for (let j = after; j < src.length; j++) {
        if (depthAt[j] !== 0) continue;
        if (src[j] === ";") {
          end = j + 1;
          break;
        }
        if (src[j] === "{") {
          open = j;
          break;
        }
      }
      if (open !== -1) {
        for (let j = open + 1; j <= src.length; j++) {
          if (depthAt[j] === 0) {
            end = j;
            break;
          }
        }
      }
    }
    decls.push({ name, kind, start, end });
    re.lastIndex = Math.max(re.lastIndex, after);
  }
  return { parseable: !unterminated && depthAt[src.length] === 0, decls };
}

function lineOf(src: string, offset: number): number {
  let line = 1;
  for (let k = 0; k < offset; k++) if (src[k] === "\n") line++;
  return line;
}

/** Calls that turn a name or id string into a Durable Object id or stub (G1). */
const DO_ADDRESSING = /\b(idFromName|idFromString|getByName)\b/g;
/**
 * The one file outside naming.ts that may address a Durable Object (vault-backend C2, P3 Q27):
 * the vault's Connect port, by its fixed instance name only.
 */
const CONNECT_PORT_MODULE = "packages/vault/src/consumer/connect-port.ts";
/**
 * The only declaration of the instance name it may use: one complete top-level statement on its own line,
 * `export const CONNECT_INSTANCE = "<plain literal>";`, with the `;` on that line and nothing after it but
 * an optional line comment (so the literal cannot be continued or computed).
 */
const CONNECT_INSTANCE_DECL = /^export const (CONNECT_INSTANCE) = (?:"[^"\\\r\n]*"|'[^'\\\r\n]*');[ \t]*(?:\/\/[^\r\n]*)?$/gm;
const CONNECT_INSTANCE_NAME = /\bCONNECT_INSTANCE\b/g;

/**
 * The CONNECT_INSTANCE problems of the Connect port's source: `(CONNECT_INSTANCE declaration)` unless the
 * name is declared exactly once by `CONNECT_INSTANCE_DECL`, and `:line (CONNECT_INSTANCE)` for every other
 * occurrence that is not the whole argument of a member call `.getByName(CONNECT_INSTANCE)`. So a
 * parameter, a destructured, `catch` or inner binding, an assignment, a re-export, a comment and a string
 * are all reported, and the name cannot be shadowed by a request-derived value.
 */
function connectInstanceProblems(r: string, src: string): string[] {
  const out: string[] = [];
  const decls = [...src.matchAll(CONNECT_INSTANCE_DECL)].map((m) => m.index + m[0].indexOf("CONNECT_INSTANCE"));
  if (decls.length !== 1) out.push(`${r} (CONNECT_INSTANCE declaration)`);
  for (const m of src.matchAll(CONNECT_INSTANCE_NAME)) {
    const at = m.index;
    if (decls.includes(at)) continue;
    const wholeArgument = /\.\s*getByName\s*\(\s*$/.test(src.slice(Math.max(0, at - 64), at)) && /^CONNECT_INSTANCE\s*\)/.test(src.slice(at));
    if (wholeArgument) continue;
    out.push(`${r}:${lineOf(src, at)} (CONNECT_INSTANCE)`);
  }
  return out;
}

/**
 * Whether the `getByName` at `at` in the Connect port is one of its allowed forms: the call
 * `.getByName(CONNECT_INSTANCE)`, the member's type signature `getByName(name: string):`, or the
 * operand of the shape test `typeof x.getByName === "function"` (R11, R30: positive, so a call
 * after the lookup, `!`, `?.`, a type argument, a template or a comment, is reported).
 */
function allowedConnectPortLookup(src: string, at: number): boolean {
  const before = src.slice(Math.max(0, at - 128), at);
  const after = src.slice(at);
  if (/\.\s*$/.test(before) && /^getByName\s*\(\s*CONNECT_INSTANCE\s*\)/.test(after)) return true;
  if (/^getByName\s*\(\s*[A-Za-z_$][\w$]*\s*:\s*string\s*\)\s*:/.test(after)) return true;
  return /\btypeof\s+[A-Za-z_$][\w$]*\s*\.\s*$/.test(before) && /^getByName[ \t]*===[ \t]*"function"/.test(after);
}

/** Declaration kinds that may be `userStub`/`tenantStub` (a class or object of that name may not). */
const ALLOWED_KINDS = new Set(["function", "const", "let", "var"]);

/**
 * Every `idFromName`, `idFromString` or `getByName` occurrence in
 * packages/{name}/src and apps/{name}/src that is not inside the `userStub`
 * or `tenantStub` function in packages/approval/src/naming.ts, as `path:line`
 * (plus `(in NAME)` for naming.ts when it falls inside another declaration,
 * or `(unparseable)` for every naming.ts occurrence when its braces, strings
 * or comments do not balance, e.g. a regex literal containing a quote).
 *
 * One narrow exception: in exactly `CONNECT_PORT_MODULE`, a `getByName` in
 * one of its allowed forms (`allowedConnectPortLookup`) is not reported while
 * that file's `CONNECT_INSTANCE` is sound (`connectInstanceProblems` finds
 * nothing; whatever it finds is reported). `idFromName` and `idFromString`
 * are reported there as anywhere else.
 *
 * Limit: a grep scanner. A computed member name (`ns["idFrom" + "Name"]`)
 * is not seen; naming.ts and every handler are also reviewed by hand.
 */
export function findIdFromNameViolations(root: string): string[] {
  const found: string[] = [];
  const dirs = ["packages", "apps"].flatMap((g) => subdirs(join(root, g)).map((p) => join(p, "src")));
  for (const path of sourceFiles(dirs)) {
    const r = rel(root, path);
    const src = readFileSync(path, "utf8");
    const parsed = r === NAMING_MODULE ? topLevelDeclarations(src) : { parseable: true, decls: [] };
    const portProblems = r === CONNECT_PORT_MODULE ? connectInstanceProblems(r, src) : [];
    found.push(...portProblems);
    const portSound = r === CONNECT_PORT_MODULE && portProblems.length === 0;
    for (const m of src.matchAll(DO_ADDRESSING)) {
      const at = m.index;
      if (portSound && m[0] === "getByName" && allowedConnectPortLookup(src, at)) continue;
      if (r !== NAMING_MODULE) {
        found.push(`${r}:${lineOf(src, at)}`);
        continue;
      }
      if (!parsed.parseable) {
        found.push(`${r}:${lineOf(src, at)} (unparseable)`);
        continue;
      }
      // The innermost (last-starting) extent containing the occurrence.
      let inside: (typeof parsed.decls)[number] | undefined;
      for (const d of parsed.decls) if (at >= d.start && at < d.end && (!inside || d.start >= inside.start)) inside = d;
      if (inside && NAMING_FUNCTIONS.has(inside.name) && ALLOWED_KINDS.has(inside.kind)) continue;
      found.push(`${r}:${lineOf(src, at)}${inside ? ` (in ${inside.name})` : ""}`);
    }
  }
  return found.sort();
}
