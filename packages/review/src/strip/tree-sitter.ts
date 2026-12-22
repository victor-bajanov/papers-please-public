// SPDX-License-Identifier: BUSL-1.1
/**
 * The tree-sitter comment stripper (spec §5.5, plan SR-D17 as narrowed by
 * SR-D40 and SR-D43: stripping never removes executed code).
 *
 * A comment is removed only where removal provably cannot change execution;
 * otherwise the whole file is returned unchanged with `stripped: false`.
 * Shell files are never stripped (SR-D43): bash's lexer (open `${…}`,
 * subscripts, aliases) cannot be matched safely by the grammar.
 *
 * For each Python, JavaScript or TypeScript file:
 * 1. refusals before parsing: size, NUL, a file that names its own source
 *    (`__file__`, `__filename`, `import.meta`, `argv[0]`… — it could run its
 *    own comments), and for Python an encoding declaration other than
 *    UTF-8/ASCII;
 * 2. parse with the language's grammar; refuse on any error or missing node,
 *    or on anything but blanks before the first node;
 * 3. check each `comment` node: the language's marker; no line break the
 *    language ends a comment at (a CR only as part of CRLF). The `#!` line and
 *    a Python encoding declaration on lines 1–2 stay in the text and are
 *    returned in `kept`, so the scan covers them (SR-D43);
 * 4. replace each comment by its own line breaks (or one space where it sat
 *    between two tokens), so no two tokens join and every line keeps its
 *    number;
 * 5. parse the result again and require the same tree with the comments left
 *    out (node types, depths and leaf text).
 * Any failure at any step gives the original text with `stripped: false`.
 *
 * Bounds (SR-D40): only files up to 128 KiB are attempted; one work budget per
 * file covers both parses (progress callbacks) and the tree comparison (nodes
 * visited), since the clock does not advance during a Worker's synchronous
 * execution; a wall-clock budget on `now()` applies as well where the clock
 * moves. Walks are iterative.
 *
 * Create one stripper per isolate, before request handling starts: the first
 * create runs web-tree-sitter's init (see `withoutNodeGlue`), and parsers hold
 * wasm memory until `dispose()`.
 */
import { Language, Parser, type Tree } from "web-tree-sitter";
import type { CommentStripper, StripResult } from "./index";

/** The languages the stripper handles (the contract's `ReviewLanguage` names). */
export const STRIP_LANGUAGES = Object.freeze(["python", "javascript", "typescript"] as const);
export type StripLanguage = (typeof STRIP_LANGUAGES)[number];

/** The grammar modules a caller may supply. `bash` is accepted and ignored (SR-D43: shell is never stripped). */
export type GrammarName = "bash" | "python" | "javascript" | "typescript" | "tsx";
type UsedGrammar = Exclude<GrammarName, "bash">;

export interface TreeSitterModules {
  /** `web-tree-sitter/web-tree-sitter.wasm`, compiled. */
  readonly runtime: WebAssembly.Module;
  /** Each grammar's `.wasm`, compiled; a missing one leaves its language unstripped. */
  readonly grammars: Readonly<Partial<Record<GrammarName, WebAssembly.Module>>>;
}

export interface StripOptions {
  /** Files longer than this (UTF-16 units) are not parsed. */
  readonly maxChars?: number;
  /** Work budget per file: progress callbacks of both parses plus nodes visited / 64. */
  readonly maxWork?: number;
  /** Wall-clock budget per file, on `now()`. */
  readonly budgetMs?: number;
  readonly now?: () => number;
}

export const STRIP_LIMITS = Object.freeze({
  /** SR-D40: stripping is attempted for files up to 128 KiB (wasm memory stays within an isolate). */
  maxChars: 131_072,
  /**
   * Work per file. tree-sitter calls back about every 100 parse operations;
   * the shipped grammars measured at most 0.06 callbacks per character, so a
   * dense 128 KiB file needs about 8 000 per parse; the comparison walk adds
   * one unit per 64 nodes. 30 000 is about 1 s of parsing in Node.
   */
  maxWork: 30_000,
  budgetMs: 1_000,
});

/** Nodes visited in the comparison walk per unit of work. */
const NODES_PER_WORK = 64;

/** Grammars tried in order for each language; the first clean, checked strip wins. */
const GRAMMARS_FOR: ReadonlyMap<string, readonly UsedGrammar[]> = new Map<string, readonly UsedGrammar[]>([
  ["python", ["python"]],
  ["javascript", ["javascript"]],
  ["typescript", ["typescript", "tsx"]],
]);

type Family = "hash-python" | "c-style";
const FAMILY: Readonly<Record<UsedGrammar, Family>> = {
  python: "hash-python",
  javascript: "c-style",
  typescript: "c-style",
  tsx: "c-style",
};

const COMMENT = "comment";
const LINE_BREAKS = /[\n\r\u2028\u2029]/gu;

/** PEP 263: the encoding declaration CPython reads from line 1 or 2. */
const PEP263 = /^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)/u;
const PYTHON_ACCEPTED_CODECS: ReadonlySet<string> = new Set(["utf-8", "utf8", "ascii", "us-ascii"]);

/**
 * A file that names its own source can read and run its own comments
 * (`exec(open(__file__)…)`, `readFileSync(__filename)`), so it is not
 * stripped (RW2 review rounds 2 and 3). Any `argv` use other than
 * `argv[1:]` / `argv.slice(2)` counts, as do `inspect`, frames
 * (`_getframe`, `co_filename`), `globals(` and `.stack`. Not caught (stated
 * limits): a read by a literal path or a computed module or attribute name
 * built without `globals(` (`getattr(sys.modules[...], ...)`, `vars()`),
 * and a file read by a helper in another file.
 */
const SELF_READ =
  /__file__|__filename|__dirname|__loader__|__spec__|import\.meta|require\.main|module\.filename|currentScript|getsource|linecache|co_filename|_getframe|\binspect\b|\bglobals\s*\(|\.stack\b|argv(?!\s*\[\s*1\s*:\s*\]|\s*\.slice\(\s*2\s*\))/u;

/** `text` as given: not stripped, no comments removed or kept. */
export function unstripped(text: string): StripResult {
  return { text, stripped: false, comments: [], kept: [] };
}

class Failed extends Error {}

/** One file's work and time budget. */
class Budget {
  private left: number;
  private readonly deadline: number;
  constructor(
    work: number,
    budgetMs: number,
    private readonly now: () => number,
  ) {
    this.left = work;
    this.deadline = now() + budgetMs;
  }
  /** Spend `units`; false once the budget or the deadline is past. */
  spend(units: number): boolean {
    this.left -= units;
    return this.left >= 0 && this.now() <= this.deadline;
  }
}

let runtimeReady: Promise<boolean> | null = null;

/**
 * Run web-tree-sitter's init with its Node branch off. The emscripten glue
 * decides "Node" from `typeof process == "object" && process.versions.node
 * && process.type != "renderer"`, and then calls
 * `createRequire(import.meta.url)`, which throws in workerd (its `process`
 * global reports a Node version, and a bundled module has no
 * `import.meta.url`). With the wasm supplied through `instantiateWasm` the
 * glue needs nothing from Node, so for the duration of the init `process.type`
 * reads "renderer" (Electron's marker, which nothing else here reads), on Node
 * as on workerd, so both run the same path. The property is restored after.
 */
async function withoutNodeGlue<T>(run: () => Promise<T>): Promise<T> {
  const proc = (globalThis as { process?: unknown }).process;
  if (typeof proc !== "object" || proc === null) return run();
  const p = proc as Record<string, unknown>;
  const had = Object.hasOwn(p, "type");
  const before = p["type"];
  try {
    p["type"] = "renderer";
  } catch {
    return run();
  }
  try {
    return await run();
  } finally {
    try {
      if (had) p["type"] = before;
      else delete p["type"];
    } catch {
      // Nothing to restore.
    }
  }
}

/**
 * web-tree-sitter's runtime is one instance per JS realm: the first
 * successful init wins and later calls reuse it. A failed init is retried by
 * the next stripper.
 */
function initRuntime(runtime: WebAssembly.Module): Promise<boolean> {
  if (runtimeReady) return runtimeReady;
  const attempt = withoutNodeGlue(() => Parser.init({
    instantiateWasm(imports: WebAssembly.Imports, receive: (instance: WebAssembly.Instance, module: WebAssembly.Module) => void) {
      // A compiled module is instantiated, never compiled: workerd allows this.
      receive(new WebAssembly.Instance(runtime, imports), runtime);
      return {};
    },
  } as Parameters<typeof Parser.init>[0])).then(
    () => true,
    () => false,
  );
  runtimeReady = attempt.then((ok) => {
    if (!ok) runtimeReady = null;
    return ok;
  });
  return runtimeReady;
}

/** One loaded grammar with its own parser. */
interface Loaded {
  readonly name: UsedGrammar;
  readonly parser: Parser;
}

/** Create a stripper; never rejects. Languages whose grammar fails to load are left unstripped. */
export async function createTreeSitterStripper(modules: TreeSitterModules, options: StripOptions = {}): Promise<CommentStripper> {
  const maxChars = options.maxChars ?? STRIP_LIMITS.maxChars;
  const maxWork = options.maxWork ?? STRIP_LIMITS.maxWork;
  const budgetMs = options.budgetMs ?? STRIP_LIMITS.budgetMs;
  const now = options.now ?? Date.now;

  const loaded = new Map<UsedGrammar, Loaded>();
  let ready = false;
  const runtime: unknown = modules?.runtime;
  const grammars: unknown = modules?.grammars;
  try {
    ready = runtime instanceof WebAssembly.Module && typeof grammars === "object" && grammars !== null && (await initRuntime(runtime));
  } catch {
    ready = false;
  }
  if (ready) {
    const supplied = grammars as Readonly<Partial<Record<GrammarName, unknown>>>;
    for (const name of ["python", "javascript", "typescript", "tsx"] as const) {
      const mod = Object.hasOwn(supplied, name) ? supplied[name] : undefined;
      if (!(mod instanceof WebAssembly.Module)) continue;
      try {
        const parser = new Parser();
        parser.setLanguage(Language.loadSync(mod));
        loaded.set(name, { name, parser });
      } catch {
        // This grammar stays unavailable: its language is sent unstripped.
      }
    }
  }

  function parse(g: Loaded, text: string, budget: Budget): Tree {
    g.parser.reset();
    const tree = g.parser.parse(text, null, {
      // Returning true cancels the parse (web-tree-sitter's typing says void).
      progressCallback: (() => !budget.spend(1)) as () => void,
    });
    if (tree === null) {
      g.parser.reset();
      throw new Failed();
    }
    return tree;
  }

  function stripWith(g: Loaded, text: string, budget: Budget): StripResult {
    const family = FAMILY[g.name];
    if (SELF_READ.test(text)) throw new Failed();
    if (family === "hash-python" && !pythonEncodingAccepted(text)) throw new Failed();
    const line2End = family === "hash-python" ? endOfLine2(text) : 0;
    const kept: string[] = [];

    let original: Tree | null = null;
    let again: Tree | null = null;
    try {
      original = parse(g, text, budget);
      const root = original.rootNode;
      if (root.hasError || !/^[ \t\r\n]*$/u.test(text.slice(0, root.startIndex))) throw new Failed();
      if (family === "c-style") {
        // `<!--` / `-->` comments are left in the text and would go unscanned: refuse the file (R3-M1).
        if (root.descendantsOfType("html_comment").length > 0) throw new Failed();
        // The grammar's hash_bang_line (to the first LF) is not a comment node, but the model sees it.
        if (text.startsWith("#!")) {
          const bang = root.descendantsOfType("hash_bang_line")[0];
          if (bang === undefined || bang === null || bang.startIndex !== 0) throw new Failed();
          kept.push(bang.text);
        }
      }

      const removed: Array<{ start: number; end: number; text: string }> = [];
      for (const node of root.descendantsOfType(COMMENT)) {
        if (node === null) throw new Failed();
        const start = node.startIndex;
        let end = node.endIndex;
        if (node.text !== text.slice(start, end)) throw new Failed();
        // A CRLF file: the CR stays in the text as part of the line end.
        if (text[end - 1] === "\r" && text[end] === "\n") end--;
        const body = text.slice(start, end);
        if (body.length === 0) throw new Failed();
        if (family === "hash-python" && ((start === 0 && body.startsWith("#!")) || (start < line2End && PEP263.test(body)))) {
          kept.push(body); // the #! line and an encoding declaration stay in the text (SR-D43: listed, scanned)
          continue;
        }
        if (!commentLooksRight(family, text, start, end, body)) throw new Failed();
        if (removed.length > 0 && start < removed[removed.length - 1]!.end) throw new Failed();
        removed.push({ start, end, text: body });
      }
      if (removed.length === 0) return { text, stripped: true, comments: [], kept };

      let out = "";
      let at = 0;
      for (const r of removed) {
        out += text.slice(at, r.start);
        let replacement = r.text.match(LINE_BREAKS)?.join("") ?? "";
        if (replacement === "") {
          const before = text[r.start - 1];
          const after = text[r.end];
          if (before !== undefined && after !== undefined && !/\s/u.test(before) && !/\s/u.test(after)) replacement = " ";
        }
        out += replacement;
        at = r.end;
      }
      out += text.slice(at);

      again = parse(g, out, budget);
      if (again.rootNode.hasError || !sameTreeWithoutComments(original, again, budget)) throw new Failed();
      return { text: out, stripped: true, comments: removed.map((r) => r.text), kept };
    } finally {
      original?.delete();
      again?.delete();
    }
  }

  let disposed = false;
  return {
    get languages(): readonly StripLanguage[] {
      if (disposed) return [];
      return STRIP_LANGUAGES.filter((l) => (GRAMMARS_FOR.get(l) ?? []).some((n) => loaded.has(n)));
    },
    strip(language: string, text: string): StripResult {
      try {
        if (disposed || typeof language !== "string" || typeof text !== "string") return unstripped(text);
        const names = GRAMMARS_FOR.get(language);
        if (names === undefined || text.length > maxChars || text.includes("\u0000")) return unstripped(text);
        const budget = new Budget(maxWork, budgetMs, now);
        for (const name of names) {
          const g = loaded.get(name);
          if (g === undefined) continue;
          try {
            return stripWith(g, text, budget);
          } catch {
            // Try the next grammar for this language, if any (same budget).
          }
        }
        return unstripped(text);
      } catch {
        return unstripped(text);
      }
    },
    dispose(): void {
      if (disposed) return;
      disposed = true;
      for (const g of loaded.values()) {
        try {
          g.parser.delete();
        } catch {
          // Already freed.
        }
      }
      loaded.clear();
    },
  };
}

/** True when Python will decode the file as UTF-8 (no PEP 263 cookie, or one naming UTF-8/ASCII). */
function pythonEncodingAccepted(text: string): boolean {
  const lines = text.split(/\r\n|\r|\n/u, 2);
  for (const line of lines) {
    const m = PEP263.exec(line);
    if (m !== null) return PYTHON_ACCEPTED_CODECS.has(m[1]!.toLowerCase().replaceAll("_", "-"));
  }
  return true;
}

/** The index just past line 2's line break (or the end of the text). */
function endOfLine2(text: string): number {
  const re = /\r\n|\r|\n/gu;
  let m: RegExpExecArray | null = null;
  for (let i = 0; i < 2; i++) {
    m = re.exec(text);
    if (m === null) return text.length;
  }
  return m!.index + m![0].length;
}

/** A comment's own line ends correctly: no line break inside, a CR only as the CR of a CRLF. */
function lineCommentEnds(text: string, end: number, body: string, breaks: RegExp): boolean {
  const cr = body.indexOf("\r");
  if (cr !== -1 && !(cr === body.length - 1 && text[end] === "\n")) return false;
  return !breaks.test(body.replace(/\r$/u, ""));
}

/** The lexical check a removed comment must pass (fail closed: keep the file unstripped). */
function commentLooksRight(family: Family, text: string, _start: number, end: number, body: string): boolean {
  switch (family) {
    case "hash-python":
      // Python ends a comment at \n or \r.
      return body.startsWith("#") && lineCommentEnds(text, end, body, /[\n\r]/u);
    case "c-style":
      if (body.startsWith("//")) return !/[\n\r\u2028\u2029]/u.test(body);
      return body.length >= 4 && body.startsWith("/*") && body.endsWith("*/") && !body.slice(2, -2).includes("*/");
  }
}

/** Pre-order (depth, node type, leaf text) of every node outside comments; spends one unit per 64 nodes. */
function* outline(tree: Tree, budget: Budget): Generator<string, void, undefined> {
  const c = tree.walk();
  try {
    let depth = 0;
    let visited = 0;
    for (;;) {
      if (++visited % NODES_PER_WORK === 0 && !budget.spend(1)) throw new Failed();
      if (c.nodeType !== COMMENT) {
        const id = c.nodeTypeId;
        if (c.gotoFirstChild()) {
          yield `${depth} ${id}`;
          depth++;
          continue;
        }
        // The root is compared by type only: a file of comments alone has a
        // root with comment children before, and none after.
        yield depth === 0 ? `${depth} ${id}` : `${depth} ${id} ${c.nodeText}`;
      }
      for (;;) {
        if (c.gotoNextSibling()) break;
        if (!c.gotoParent()) return;
        depth--;
      }
    }
  } finally {
    c.delete();
  }
}

/** Removing the comments changed nothing else the grammar sees. */
function sameTreeWithoutComments(a: Tree, b: Tree, budget: Budget): boolean {
  const ia = outline(a, budget);
  const ib = outline(b, budget);
  try {
    for (;;) {
      const x = ia.next();
      const y = ib.next();
      if (x.done || y.done) return x.done === true && y.done === true;
      if (x.value !== y.value) return false;
    }
  } finally {
    ia.return(undefined);
    ib.return(undefined);
  }
}

/** Internals exposed for unit tests only (not part of the package API). */
export const __testing = Object.freeze({ commentLooksRight, sameTreeWithoutComments, pythonEncodingAccepted, Budget });
