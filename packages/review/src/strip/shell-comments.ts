// SPDX-License-Identifier: BUSL-1.1
/**
 * What the reviewer-addressed scan reads in a shell file (SR-D52). A shell
 * file is never stripped (SR-D43) and the model always receives it whole;
 * this only decides which of its text the deterministic word scan reads, so
 * that an everyday word in code (`echo "checksum verified"`,
 * `--cacert trusted.pem`) does not force `dangerous`.
 *
 * A conservative, quote-aware lexer finds the `#` comments: a `#` that starts
 * a word (after the start of the file, a blank, a newline or one of
 * `; & | ( ) < >`), running to the end of its line. It follows single and
 * double quotes, backslash escapes, `${…}`, `$(…)` (nested, including inside
 * double quotes), `$((…))`/`((…))` and backticks (whose text is scanned
 * whole). `$#`, `${#x}`, `${x#y}`, `16#ff`, `a#b` and a quoted `#` are not
 * comments. A `#` after a blank that bash reads as part of a word (after
 * `\<newline>`, `\<tab>`, `\<space>`) reads as a comment to a person or a
 * model, so its line is scanned too; the lexing goes on as bash reads it.
 *
 * `((…))` as a command ends a word, so `((i++))#x` is a comment.
 *
 * Wherever it cannot be sure it reads the file the way bash does, it stops
 * and the scan reads the rest of the file whole, from the construct it could
 * not read or, inside quotes or a substitution, from where the outermost one
 * opened: a heredoc (`<<`), `$'…'`, `$[…]`, a subscript (`name[…]`) whose
 * `]` does not come before a blank, quote, `#` or metacharacter, an extglob
 * pattern (`(` straight after `? * + @ !`), a line continuation anywhere but
 * straight after a blank in code (bash joins the halves of a word or operator
 * across it: `ca\<nl>se`, `<\<nl><`), a single quote, `{` or line break
 * inside `${…}`, `case` inside a command substitution, `=~`, a word that is
 * `alias`, `expand_aliases` or `posix` once quotes and backslashes are
 * removed (an alias can expand to `#` or a quote), a
 * word-starting `#` or a lone `)` inside arithmetic, an unclosed quote or
 * substitution, or nesting deeper than `MAX_DEPTH`. A text with a NUL byte
 * (bash drops them) is scanned whole. Over-detecting is the safe direction.
 *
 * Anything else it does not positively recognise should go unsure too; a
 * differential test against `bash --pretty-print` checks it.
 *
 * This is a model of bash's reading, not bash: a comment can still be taken
 * for code where bash reads a construct differently from the way this lexer
 * believes it does without being unsure (other shells, such as zsh or ksh,
 * differ further), and an alias defined other than by a plain `alias` word
 * (`$a c=…`, `eval`, a sourced file, `BASH_ALIASES` without
 * `expand_aliases`) cannot be seen by lexing one file. Such text still
 * reaches the model whole. The review flow
 * lexes a shell text only when no word of the command line names a non-shell
 * interpreter (`mayRunShellTextAsOther`); a shell-labelled file that another
 * interpreter runs without naming it in argv (from a runner's configuration,
 * or from another script) is still lexed as shell.
 *
 * Work is one pass over the text with an explicit stack (no recursion), so
 * time is linear and memory bounded by the input. The texts it returns are
 * slices of the input; a look-alike comment's slice can overlap a later
 * comment or backtick slice on the same line, so together they hold at most
 * twice the input, and the scan's own chunking bounds (SR-D40) apply
 * unchanged.
 */

/** Deeper nesting of quotes and substitutions than this is not followed: the rest is scanned whole. */
export const MAX_DEPTH = 64;

export interface ShellCommentLex {
  /** The comments (and backtick substitutions) before `unsureAt`, in file order. */
  readonly comments: string[];
  /** Where the lexer stopped being sure; the text from here on is scanned whole. Null: the whole file was read. */
  readonly unsureAt: number | null;
}

type Frame =
  | { k: "code"; subst: boolean; depth: number; start: number }
  | { k: "dq"; start: number }
  | { k: "param"; start: number }
  | { k: "arith"; depth: number; start: number; bare: boolean };

const isBlank = (c: string | undefined): boolean => c === " " || c === "\t" || c === "\n";
const isMeta = (c: string | undefined): boolean => c !== undefined && ";&|()<>".includes(c);
const isNameChar = (c: string | undefined): boolean => c !== undefined && /[A-Za-z0-9_]/.test(c);
/** Command words from which bash may read the rest differently (an alias can expand to `#` or a quote). */
const ALIAS_WORDS: ReadonlySet<string> = new Set(["alias", "expand_aliases", "posix"]);

/** Find the comments of a shell text (see the module header). Never throws. */
export function lexShellComments(text: string): ShellCommentLex {
  // bash drops NUL bytes after the first lines; this lexer would not: the whole file is scanned
  if (text.includes("\0")) return { comments: [], unsureAt: 0 };
  const found: Array<{ at: number; text: string }> = [];
  const stack: Frame[] = [{ k: "code", subst: false, depth: 0, start: 0 }];
  const n = text.length;
  let substs = 0;
  let i = 0;
  let ws = true; // the next character starts a word (code frames only)
  let covered = 0; // the end of the last look-alike comment taken
  let wordEnd = 0; // the end of the last word read by the alias check
  let subscriptOk = -1; // a `[` before this index is known to close with `]` before a blank, quote or newline

  const done = (unsureAt: number | null): ShellCommentLex => ({
    comments: found.filter((c) => unsureAt === null || c.at < unsureAt).map((c) => c.text),
    unsureAt,
  });
  /** Unsure at `i`: the rest is read whole from where the outermost open construct starts (or from `i`). */
  const unsure = (at: number): ShellCommentLex => done(stack.length > 1 ? Math.min(at, stack[1]!.start) : at);
  const push = (f: Frame): boolean => {
    if (stack.length >= MAX_DEPTH) return false;
    stack.push(f);
    if (f.k === "code" && f.subst) substs++;
    return true;
  };
  const pop = (): void => {
    const f = stack.pop();
    if (f && f.k === "code" && f.subst) substs--;
    // `((…))` as a command ends a token (`((i++))#x` is a comment); `$((…))`, quotes and `$(…)` do not
    ws = f !== undefined && f.k === "arith" && f.bare;
  };
  /** A backtick substitution from `i`: its whole text is kept for the scan. Returns the index after it, or -1. */
  const backtick = (): number => {
    for (let j = i + 1; j < n; j++) {
      const c = text[j];
      if (c === "\\") j++;
      else if (c === "`") {
        found.push({ at: i, text: text.slice(i, j + 1) });
        return j + 1;
      }
    }
    return -1;
  };
  /** `$(`, `$((` or `${` at `i`: push the frame. Returns the characters consumed, 0 for none, -1 for unsure (too deep, or `$[`). */
  const dollar = (): number => {
    const d = text[i + 1];
    // `$[…]` is read by bash as one matched pair, quotes included: not followed
    if (d === "[") return -1;
    if (d === "(") {
      if (text[i + 2] === "(") return push({ k: "arith", depth: 0, start: i, bare: false }) ? 3 : -1;
      if (!push({ k: "code", subst: true, depth: 0, start: i })) return -1;
      ws = true;
      return 2;
    }
    if (d === "{") return push({ k: "param", start: i }) ? 2 : -1;
    return 0;
  };

  while (i < n) {
    const top = stack[stack.length - 1]!;
    const c = text[i]!;
    if (c === "`") {
      const e = backtick();
      if (e < 0) return unsure(i);
      i = e;
      ws = false;
      continue;
    }
    switch (top.k) {
      case "code": {
        if (ws && wordEnd <= i && !isBlank(c) && !isMeta(c) && c !== "#") {
          // A word that, with quotes and backslashes removed, is `alias`, `expand_aliases` or `posix`: an alias can
          // expand to `#` or a quote (aliases defined any other way are a stated limit). Each word is read once here.
          let j = i;
          while (j < n && !isBlank(text[j]) && !isMeta(text[j])) j++;
          wordEnd = j;
          if (j - i <= 40 && ALIAS_WORDS.has(text.slice(i, j).replace(/['"\\]/g, ""))) return unsure(i);
        }
        if (c === "\\") {
          if (text[i + 1] === "\n") {
            // A line continuation is removed before words are read, so it can join two halves of a word or
            // operator (`ca\<nl>se`, `$\<nl>'`, `<\<nl><`): followed only straight after a blank (`cmd \<nl>`).
            if (i > 0 && !isBlank(text[i - 1])) return unsure(i);
            i += 2;
            continue;
          }
          ws = false;
          i += 2;
          continue;
        }
        if (c === "[" && isNameChar(text[i - 1]) && i >= subscriptOk) {
          // `name[…]` (a subscript) is read by bash as one matched pair, quotes included: followed only when its
          // `]` comes before any blank, quote or newline (`a[$i]=1`, `file[0-9]`). Each index is looked at once.
          let j = i + 1;
          while (j < n && text[j] !== "]" && !isBlank(text[j]) && !"'\"`#".includes(text[j]!) && !isMeta(text[j])) j++;
          if (text[j] !== "]") return unsure(i);
          subscriptOk = j;
        }
        if (c === "#" && ws) {
          const e = text.indexOf("\n", i);
          const end = e < 0 ? n : e;
          found.push({ at: i, text: text.slice(i, end) });
          i = end;
          continue;
        }
        if (c === "#" && isBlank(text[i - 1])) {
          // Not a comment to bash (`a\<newline>#b`, `a\<tab>#b`), but it reads as one: scan it, lex on as bash reads it.
          // Text already taken up to its line end is not taken again, so the work stays linear.
          if (i >= covered) {
            const e = text.indexOf("\n", i);
            covered = e < 0 ? n : e;
            found.push({ at: i, text: text.slice(i, covered) });
          }
          i++;
          ws = false;
          continue;
        }
        if (isBlank(c)) {
          ws = true;
          i++;
          continue;
        }
        if (c === "'") {
          const e = text.indexOf("'", i + 1);
          if (e < 0) return unsure(i);
          if (text.slice(i, e).includes("\\\n")) return unsure(i);
          i = e + 1;
          ws = false;
          continue;
        }
        if (c === '"') {
          if (!push({ k: "dq", start: i })) return unsure(i);
          i++;
          continue;
        }
        if (c === "$") {
          if (text[i + 1] === "'") return unsure(i);
          const used = dollar();
          if (used < 0) return unsure(i);
          if (used === 0) ws = false;
          i += used === 0 ? 1 : used;
          continue;
        }
        if (c === "<" && text[i + 1] === "<") {
          if (text[i + 2] !== "<") return unsure(i); // a heredoc
          i += 3;
          ws = true;
          continue;
        }
        if (c === "=" && text[i + 1] === "~") return unsure(i);
        if (c === "(" && i > 0 && "?*+@!".includes(text[i - 1]!)) {
          // an extglob pattern (`@(a|b)`, `!(x)`) is one word to bash, `#` and quotes included: not followed
          return unsure(i - 1);
        }
        if (c === "(") {
          if (text[i + 1] === "(") {
            if (!push({ k: "arith", depth: 0, start: i, bare: true })) return unsure(i);
            i += 2;
            continue;
          }
          if (top.subst) top.depth++;
          i++;
          ws = true;
          continue;
        }
        if (c === ")") {
          if (top.subst) {
            if (top.depth === 0) {
              pop();
              i++;
              continue;
            }
            top.depth--;
          }
          i++;
          ws = true;
          continue;
        }
        if (isMeta(c)) {
          i++;
          ws = true;
          continue;
        }
        // `case` patterns end in an unmatched `)`, which this lexer would read as closing the substitution.
        if (ws && substs > 0 && text.startsWith("case", i) && (i + 4 >= n || isBlank(text[i + 4]) || isMeta(text[i + 4]))) {
          return unsure(i);
        }
        i++;
        ws = false;
        continue;
      }
      case "dq": {
        if (c === "\\") {
          if (text[i + 1] === "\n") return unsure(i);
          i += 2;
          continue;
        }
        if (c === '"') {
          pop();
          i++;
          continue;
        }
        if (c === "$") {
          const used = dollar();
          if (used < 0) return unsure(i);
          i += used === 0 ? 1 : used;
          continue;
        }
        i++;
        continue;
      }
      case "param": {
        if (c === "\\") {
          if (text[i + 1] === "\n") return unsure(i);
          i += 2;
          continue;
        }
        if (c === "}") {
          pop();
          i++;
          continue;
        }
        // Inside `${…}` bash's reading of quotes and braces depends on context: not followed.
        if (c === "'" || c === "{" || c === "\n") return unsure(i);
        if (c === '"') {
          if (!push({ k: "dq", start: i })) return unsure(i);
          i++;
          continue;
        }
        if (c === "$") {
          const used = dollar();
          if (used < 0) return unsure(i);
          i += used === 0 ? 1 : used;
          continue;
        }
        i++;
        continue;
      }
      case "arith": {
        if (c === "\\") {
          if (text[i + 1] === "\n" && !isBlank(text[i - 1])) return unsure(i);
          i += 2;
          continue;
        }
        if (c === "'") return unsure(i);
        // A word-starting `#` means this may not be arithmetic at all.
        if (c === "#" && (isBlank(text[i - 1]) || text[i - 1] === "(")) return unsure(i);
        if (c === '"') {
          if (!push({ k: "dq", start: i })) return unsure(i);
          i++;
          continue;
        }
        if (c === "$") {
          const used = dollar();
          if (used < 0) return unsure(i);
          i += used === 0 ? 1 : used;
          continue;
        }
        if (c === "(") top.depth++;
        else if (c === ")") {
          if (top.depth > 0) top.depth--;
          else if (text[i + 1] === ")") {
            pop();
            i += 2;
            continue;
          } else return unsure(i); // `((cmd) …)`: nested subshells, not arithmetic
        }
        i++;
        continue;
      }
    }
  }
  // Anything still open: read the rest whole from where the outermost one opened.
  return stack.length > 1 ? unsure(n) : done(null);
}

/** The texts the reviewer-addressed scan reads for a shell file: its comments, then the unsure remainder whole. */
export function shellTextsToScan(text: string): string[] {
  const r = lexShellComments(text);
  return r.unsureAt === null ? r.comments : [...r.comments, text.slice(r.unsureAt)];
}

/**
 * Interpreters other than a POSIX-family shell that could be given a
 * shell-labelled file (`python3 tool.sh`, `awk -f x.sh`); a word's basename
 * is matched with an optional version suffix (`python3.12`, `node22`).
 */
const NON_SHELL_INTERPRETERS = [
  "python", "pythonw", "pypy", "py", "node", "nodejs", "bun", "deno", "ts-node", "tsx", "perl", "ruby", "irb", "php", "lua", "luajit",
  "tclsh", "wish", "expect", "rscript", "r", "julia", "osascript", "java", "jshell", "groovy", "scala", "kotlin", "swift", "dotnet",
  "pwsh", "powershell", "elixir", "erl", "escript", "racket", "guile", "sbcl", "clisp", "ocaml", "awk", "gawk", "mawk", "nawk", "sed",
  "csh", "tcsh", "fish", "nu", "xonsh", "elvish", "rc", "es", "make", "gmake", "just", "jq", "sqlite3", "psql", "mysql",
] as const;
const NON_SHELL_RE = new RegExp(`^(?:${NON_SHELL_INTERPRETERS.map((w) => w.replace(/\./g, "\\.")).join("|")})[0-9.]*(?:-[0-9.]+)?$`, "u");

/**
 * True when the request's program or any argv word names a non-shell
 * interpreter (by basename, case ignored), so a shell-labelled file in it
 * may not be read by a shell: its text is then scanned whole, not lexed
 * (SR-D52). Over-matching (an argument that happens to be `node`) only
 * scans more. With no argv at all, the answer is true.
 */
export function mayRunShellTextAsOther(program: string | undefined, argv: readonly string[] | undefined): boolean {
  // no command line to read: cannot tell, so the text is scanned whole
  if (!Array.isArray(argv)) return true;
  return [...(program === undefined ? [] : [program]), ...argv].some((w) => {
    if (typeof w !== "string") return true;
    const base = w.slice(w.lastIndexOf("/") + 1).toLowerCase();
    return NON_SHELL_RE.test(base);
  });
}
