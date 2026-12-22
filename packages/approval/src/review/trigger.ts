// SPDX-License-Identifier: BUSL-1.1
/**
 * The device review trigger (script-review plan SR-D10, with SR-D9,
 * SR-D29 and SR-D33; spec §4.1, §4.3). Pure: it reads the binding's
 * `program`, `argv` and `cwd`, the device's assurance and, for a revision 3
 * body, the checked file records and inline indices; it never throws.
 *
 * A review runs when any of these holds:
 *
 * 1. a `text` file is in the set, or an **unverified** file is (below);
 * 2. the program record is `text`;
 * 3. `inlineInterpreter(program, argv)` refuses, or `review.inline` is non-empty;
 * 4. the basename of `program` or `argv[0]` (the `interpreters.ts` rule:
 *    trailing `/` dropped, the part after the last `/`, lower case; argv[0]
 *    also loses one leading `-`) is a runner (`RUNNER_WORDS`), or a wrapper
 *    (`WRAPPER_WORDS`; `find` only with `-exec`, `-execdir`, `-ok` or
 *    `-okdir` in argv) one of whose later argv words is an interpreter, a
 *    runner, a wrapper, or names a `text` file of the set (as an argv path:
 *    absolute as given, else `cwd + "/" + word`).
 *
 * A file is unverified when (SR-D9) the device's assurance is not
 * `enclave-app-bound` and the file is `binary` or a `text` file sent without
 * content; or, at every assurance (SR-D29), it is a `binary` argument while
 * an interpreter runs (the program, argv[0] or any later argv word is an
 * interpreter word); or (SR-D33) it is a `binary` import. An unverified file
 * makes the review result `not-reviewed` / `unverified`.
 *
 * SR-D54: below `enclave-app-bound` the program record alone is not counted
 * under SR-D9 when it is a system interpreter running a script the reviewer
 * sees (`systemInterpreter`): an honest `bash x.sh` is reviewable like
 * `./x.sh`. Every other record is judged as before. SR-D55 keeps it to that
 * one shape: a closed interpreter list, no option but `-e`/`-u`/`-x` for a
 * shell, and a real path in a system directory too.
 *
 * SR-D57: at every assurance, a listed interpreter family (`scriptFamily`: sh, bash, dash, zsh, ksh, python,
 * node, perl, ruby under any spelling `interpreters.ts` knows), named by the program, argv[0] or the program's real
 * path, or by a later argv word when a wrapper is named, that runs with an option word before its script other than
 * its family's inert options (`optionsInert`), or an argv[0] login mark (`-bash`), or a `NODE_OPTIONS=` word with a
 * non-inert node option, or (SR-D58) an assignment of one of PROTOCOL §14.1's code-loading variables, under a
 * wrapper, makes the request unverified (`interpreter-option`, no file index): such an
 * option loads code that neither pp binds nor the reviewer reads (`bash -l`, `node -r`, `perl -M`, `ruby -I`).
 *
 * SR-D59 tightens it: node's `-p`/`--print`/`-e` take the next word as code only when it does not start with `-`;
 * under a wrapper, a runner or a dispatcher (`busybox`, `toybox`, `su`, `runuser`) the later-word scan runs, and any
 * assignment (SR-D60: empty value included) is a hit unless its name is an identifier on a short inert list (`loadingAssignment`); a
 * wrapper that runs its command from one word (`env -S`, `script -c`, `flock -c`, `su`, `sudo -s`/`-i`, `watch`
 * without `-x`; `commandString`) and (SR-D62) any listed interpreter with no script and no code are hits; argv[0] drops every
 * leading `-`.
 *
 * SR-D45: SR-D29 also applies when rule (4) hits (a runner, or a wrapper
 * over code), so a wrapper or runner over a text file cannot take a binary
 * argument out of review at `enclave-app-bound`.
 *
 * SR-D44: a non-empty `unresolved` list also triggers; SR-D29 also applies
 * when the program record is `text` (a script sourcing or running its
 * argument); and an argument or import bound `unreadable` or `over` is
 * unverified at every assurance.
 *
 * A revision 1/2 body (no records) triggers when it carries a collected
 * `script` entry (any file count), at any assurance other than
 * `enclave-app-bound`, or when (3) or (4) holds (4's text-file clause has no
 * set) (SR-D42: an old body never earns a better verdict than revision 3).
 * An input with neither body form, or both, is a fault.
 *
 * The program record's `real` path is named too (in (4) and for SR-D29), so
 * a shell, runner or wrapper renamed or linked under another name still
 * counts; a copy under another name, and interpreters `interpreters.ts` does
 * not list, are a known limit. The runner and wrapper lists extend SR-D10's
 * with `go`, `uv`, `corepack` and the other D25 wrappers of `interpreters.ts`
 * (sudo, time, stdbuf, …) so a runner behind them is re-evaluated.
 *
 * "An interpreter word" is a word that `inlineInterpreter` refuses on its
 * own (`inlineInterpreter(w, [w])`): every interpreter family of
 * `interpreters.ts` does (no script operand), and so do the wrappers and
 * dispatchers that run a shell themselves. That is the module's own family
 * table, used as an oracle, and it errs towards reviewing.
 */
import { utf8 } from "@papers-please/contract";
import { baseName, inlineInterpreter, isStdinOperand, scriptFamily, type ScriptFamily } from "../device/interpreters";
import { TRIGGER_REASONS, type TriggerReason, type TriggerVerdict } from "./types";

/** SR-D10's task runners. */
export const RUNNER_WORDS = Object.freeze(["npm", "pnpm", "yarn", "make", "gmake", "just", "task", "cargo", "npx", "bunx", "bun", "deno", "uvx", "go", "uv", "corepack"] as const);
/** SR-D10's wrappers (`find` only with an exec option), then the other D25 wrappers of `interpreters.ts` that run a later command. */
export const WRAPPER_WORDS = Object.freeze([
  "xargs", "env", "genv", "timeout", "nohup", "watch", "nice", "find",
  "sudo", "doas", "time", "stdbuf", "ionice", "caffeinate", "script", "arch", "chrt", "taskset", "setsid", "unbuffer", "flock",
  "gtimeout", "gnice", "gnohup", "gstdbuf",
] as const);

const FIND_EXEC: ReadonlySet<string> = new Set(["-exec", "-execdir", "-ok", "-okdir"]);
const RUNNERS: ReadonlySet<string> = new Set(RUNNER_WORDS);
const WRAPPERS: ReadonlySet<string> = new Set(WRAPPER_WORDS);

/** One checked record as the trigger reads it. */
export interface TriggerFile {
  role: "program" | "argument" | "import";
  kind: "text" | "binary";
  /** Whether the body carried the file's content (checked by SR-D8). */
  hasContent: boolean;
  /** The raw path bytes. */
  path: Uint8Array;
  /** The raw `realpath` bytes; the program's names the binary actually run (a renamed or linked shell). */
  real?: Uint8Array;
  /** How the file is bound (SR-D6): an `unreadable` or `over` argument or import is unverified at every level (SR-D44). */
  binding: "content" | "over" | "unreadable";
}

export interface DeviceTriggerInput {
  program: string;
  argv: readonly string[];
  cwd: string;
  /** The device row's assurance (this object's own row, never the client's word). */
  assurance: string;
  /**
   * A revision 3 body: its checked records, inline indices and the length of its `unresolved` list
   * (non-empty triggers, SR-D44). Exactly one of this and `legacyFileCount`.
   */
  revision3?: { files: readonly TriggerFile[]; inline: readonly number[]; unresolved: number };
  /** A revision 1/2 body: the `script` fact's file count (1 or more), or null without a collected `script` entry. */
  legacyFileCount?: number | null;
}

/** Whether `w` alone is refused by the inline-interpreter rule (an interpreter, or a wrapper that runs a shell). */
function isInterpreterWord(w: string): boolean {
  if (baseName(w).replace(/^-/, "") === "") return false;
  const r = inlineInterpreter(w, [w]);
  return r !== null && r.interpreter !== "unclassified";
}

const lossy = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });

function key(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return s;
}

/** The `key` of an argv word as a path: absolute as given, else `cwd + "/" + word`. */
function argvPathKey(w: string, cwd: string): string {
  return key(utf8(w.startsWith("/") ? w : `${cwd}/${w}`));
}

/** The system binary directories an interpreter program may come from (SR-D54). */
const SYSTEM_BIN_DIRS: ReadonlySet<string> = new Set(["/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/usr/sbin", "/sbin"]);

const strict = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function decodeStrict(b: Uint8Array): string | null {
  try {
    return strict.decode(b);
  } catch {
    return null;
  }
}

/** An absolute path with no empty, `.` or `..` segment (so its text is where it lies). */
function plainAbsolute(p: string): boolean {
  return p.startsWith("/") && p.slice(1).split("/").every((s) => s !== "" && s !== "." && s !== "..");
}

/**
 * Whether `p` (plain absolute) lies under `cwd`, ignoring case (a case-insensitive file system); a `cwd` with a
 * `.` or `..` segment contains everything (fail closed).
 */
function underCwd(p: string, cwd: string): boolean {
  const segs = cwd.toLowerCase().split("/").filter((s) => s !== "");
  if (!cwd.startsWith("/") || segs.some((s) => s === "." || s === "..")) return true;
  const c = `/${segs.join("/")}`;
  const q = p.toLowerCase();
  return c === "/" || q === c || q.startsWith(`${c}/`);
}

/** SR-D55: the interpreters pp walks and follows, by basename; nothing else (no subcommand interpreter, no runner). */
const SYSTEM_SHELL = /^(?:sh|bash|dash|zsh|ksh)$/;
const SYSTEM_INTERPRETER = /^(?:sh|bash|dash|zsh|ksh|python|python3|python3\.[0-9]+|node|perl|ruby)$/;
/** SR-D55: the shell flags that load nothing, alone or combined (`-e`, `-eu`, `-eux`). */
const SHELL_FLAGS = /^-[eux]+$/;

/** A path the agent did not place: plain absolute, directly in a system binary directory, a closed-list interpreter, not under `cwd`. */
function systemInterpreterPath(p: string | null, cwd: string): boolean {
  return p !== null && plainAbsolute(p) && SYSTEM_BIN_DIRS.has(p.slice(0, p.lastIndexOf("/"))) && SYSTEM_INTERPRETER.test(baseName(p)) && !underCwd(p, cwd);
}

/**
 * SR-D54, narrowed by SR-D55: the index of a binary program record that SR-D9 does not count, or -1. All must
 * hold: the program record is `binary` and at the binding's `program`; its path, and its real path when one is
 * sent, is plain absolute, directly in a system binary directory, a closed-list interpreter and not under `cwd`;
 * argv[0] is the path or its last segment (SR-D56); no inline code; the script operand is argv[1], or follows
 * only `-e`/`-u`/`-x` flag clusters when path and real path are both shells, does not start with `-` or `+`, is
 * not node's `inspect`, and has an argument record; and every other record is `text`, sent with content
 * and bound.
 */
function systemInterpreter(files: readonly TriggerFile[], program: string, argv: readonly string[], cwd: string, inline: readonly number[]): number {
  const i = files.findIndex((f) => f.role === "program");
  const p = files[i];
  if (p === undefined || p.kind !== "binary") return -1;
  const path = decodeStrict(p.path);
  if (path !== program || !systemInterpreterPath(path, cwd)) return -1;
  if (Object.hasOwn(p, "real") && p.real!.length > 0 && !systemInterpreterPath(decodeStrict(p.real!), cwd)) return -1;
  // SR-D56: argv[0] is the program as named (its path or last segment), never a login mark or another name
  if ((argv[0] !== path && argv[0] !== path.slice(path.lastIndexOf("/") + 1)) || inline.length > 0 || inlineInterpreter(program, argv) !== null) return -1;
  // SR-D56: the flag allowance needs a shell by path and by real path
  const real = Object.hasOwn(p, "real") && p.real!.length > 0 ? decodeStrict(p.real!) : path;
  const shell = SYSTEM_SHELL.test(baseName(path)) && real !== null && SYSTEM_SHELL.test(baseName(real));
  let j = 1;
  while (shell && j < argv.length && SHELL_FLAGS.test(argv[j]!)) j++;
  const op = argv[j];
  // an option (`-…`, a shell's `+…`), or node's `inspect` subcommand, is never the script
  if (op === undefined || op.startsWith("-") || op.startsWith("+") || (baseName(path) === "node" && op === "inspect")) return -1;
  const opKey = argvPathKey(op, cwd);
  if (!files.some((f) => f.role === "argument" && key(f.path) === opKey)) return -1;
  return files.every((f, k) => k === i || (f.kind === "text" && f.hasContent && f.binding === "content")) ? i : -1;
}

/**
 * SR-D57: node options that load no code, take no operand and leave what runs alone. Kept small; anything not here
 * (`--require`, `--import`, `--loader`, `--env-file`, `--title`, `--conditions`, `--inspect`, an `_` spelling, `--`)
 * makes the request unverified.
 * - `--enable-source-maps`: maps stack traces through source map files, which node parses as JSON, never runs;
 * - `--no-warnings`, `--trace-warnings`, `--trace-deprecation`, `--trace-uncaught`: change what is printed only.
 */
const NODE_INERT: ReadonlySet<string> = new Set(["--enable-source-maps", "--no-warnings", "--trace-warnings", "--trace-deprecation", "--trace-uncaught"]);
/** `--max-old-space-size=<MiB>`: the V8 heap limit, a number only (common in build scripts). */
const NODE_HEAP = /^--max-old-space-size=[0-9]+$/;

/** Whether `w` is one of node's inert options (`NODE_INERT`, `NODE_HEAP`). */
function nodeInert(w: string): boolean {
  return NODE_INERT.has(w) || NODE_HEAP.test(w);
}

/**
 * SR-D57: whether the option words of a `family` interpreter before its script (`words` is argv after the
 * interpreter's own word) are all inert. Scanning stops at the first word that starts with neither `-` nor `+`
 * (the script, or a shell's command string); every word before it must be on the family's list, so a script word
 * starting with `-` or `+` is an option, and so is `--`, `-` (stdin) or any word the list leaves out. Inline code
 * (`-c`, `-e`, `--eval`) is not an option that loads: its code is in argv, which the reviewer reads (rule (3)); the
 * options around it are still read. Running out of words with no script and no code is not inert (SR-D62: the
 * interpreter reads its program from stdin, which nobody reviews).
 *
 * The inert lists (each loads no code, takes no operand naming code, and leaves what runs alone):
 * - shell (`sh`, `bash`, `dash`, `zsh`, `ksh`): clusters of `e` (exit on error), `u` (unset variables are errors)
 *   and `x` (trace), as below `enclave-app-bound` (SR-D55), plus `c` (the command string is the next operand);
 *   not `-l`/`--login`, `-i`, `--rcfile`, `--init-file` (startup files), `-o`/`+O` (named options, some of which
 *   load), `-s` (stdin) or any `+` form;
 * - python: clusters of `u` (unbuffered), `B` (no `.pyc` written), `E` (`PYTHON*` ignored), `s` (no user site
 *   directory) and `I` (isolated: `-E -s -P`), the last three only narrowing what is loaded; a cluster ending in
 *   `c` ends the options (the code follows). Not `-W` (a warning category is imported by name), `-X` (open-ended,
 *   `pycache_prefix=` reads cached code from a path), `-m`, `-i`, `-O`/`-OO` (skip asserts and `__debug__` code
 *   the reviewer reads as running);
 * - node: `NODE_INERT`, `NODE_HEAP`; `-e`/`-p`/`-pe`/`--eval`/`--print` take the next word as code (or `=code`);
 * - perl: clusters of `w`, `W`, `X` (warnings) and `T`, `t` (taint checks, which only stop code); a cluster ending
 *   in `e`/`E` takes the rest of the word, or the next word, as code. Not `-M`/`-m`/`-I`/`-S`/`-d`/`-x`, nor
 *   `-n`/`-p`/`-a`/`-l`/`-i`/`-F`/`-s` (they wrap or rewrite the program, and `-F` is pasted into it);
 * - ruby: `-w`, `-W`, `-W0`, `-W1`, `-W2` (warning level); `-e` takes the rest of the word, or the next word, as
 *   code. Not `-r`/`-I`/`-S`/`-x`/`-n`/`-p`/`-d` or any cluster.
 */
type OptionScan = "operand" | "end" | "fail";

/** SR-D62: whether the words before the script are inert and a script or inline code follows them. */
function optionsInert(family: ScriptFamily, words: readonly string[]): boolean {
  return optionScan(family, words) === "operand";
}

/**
 * `optionsInert`'s scan: `operand` at the first non-option word, or when the words run out after inline code whose
 * code word was itself in argv (SR-D63); `end`
 * when they run out with no script and no code (SR-D62: the interpreter reads its program from stdin); `fail` at a
 * word off the list.
 */
function optionScan(family: ScriptFamily, words: readonly string[]): OptionScan {
  let i = 0;
  // SR-D63: set only when a code word was itself consumed from argv; an inline option with no code word after it
  // reads its program from stdin (`node -p`, `bash -c` behind xargs)
  let code = false;
  /** Consumes an inline option whose code is the rest of the word or else the next word (perl, ruby). */
  const codeFromRestOrNext = (rest: string) => {
    if (rest !== "") {
      code = true;
      i += 1;
    } else if (i + 1 < words.length && words[i + 1] !== "") {
      code = true;
      i += 2;
    } else i += 1;
  };
  while (i < words.length) {
    const w = words[i]!;
    // SR-D64: an empty word is no script (`node ""` reads stdin) and no code
    if (w === "") return "end";
    // SR-D65: a script operand naming stdin (`/dev/stdin`, `/dev/fd/0`, `/proc/self/fd/0`, the inline rule's spellings)
    // is the program from stdin, as bare `bash` is
    if (!w.startsWith("-") && !w.startsWith("+")) return isStdinOperand(w) ? "end" : "operand";
    switch (family) {
      case "shell":
        // a `c` cluster only says the first operand is the command string: with none, the words run out (`end`)
        if (!/^-[euxc]+$/.test(w)) return "fail";
        i++;
        break;
      case "python": {
        if (/^-[uBEsI]+$/.test(w)) {
          i++;
          break;
        }
        const m = /^-[uBEsI]*c(.*)$/s.exec(w);
        if (m === null) return "fail";
        // the code is the rest of the word, else the next word, and the options end
        return m[1] !== "" || (i + 1 < words.length && words[i + 1] !== "") ? "operand" : "end";
      }
      case "node":
        if (w.startsWith("--eval=")) {
          if (w.length > "--eval=".length) code = true;
          i++;
        } else if (w.startsWith("--print=")) {
          // node ignores the value of `--print`: it is a flag, and the program comes from elsewhere
          i++;
        } else if (nodeInert(w)) i++;
        // SR-D59: an inline word takes the next word as code only when it does not start with `-`, as node does
        // (`-p --require=./m x.js` loads ./m); node parses options after the code word too (`-e 1 -r ./m`)
        else if (["-e", "-p", "-pe", "-ep", "--eval", "--print"].includes(w)) {
          if (i + 1 < words.length && words[i + 1] !== "" && !words[i + 1]!.startsWith("-")) {
            code = true;
            i += 2;
          } else i += 1;
        } else return "fail";
        break;
      case "perl": {
        if (/^-[wWXTt]+$/.test(w)) {
          i++;
          break;
        }
        const m = /^-[wWXTt]*[eE](.*)$/s.exec(w);
        if (m === null) return "fail";
        codeFromRestOrNext(m[1]!);
        break;
      }
      case "ruby":
        if (w === "-w" || /^-W[012]?$/.test(w)) i++;
        else if (w.startsWith("-e")) codeFromRestOrNext(w.slice(2));
        else return "fail";
        break;
    }
  }
  return code ? "operand" : "end";
}

/** SR-D57: whether a `NODE_OPTIONS=` value holds a word that is not one of node's inert options. */
function nodeOptionsLoad(value: string): boolean {
  return value
    .replace(/["\\]/g, "")
    .split(/\s+/)
    .some((w) => w !== "" && !nodeInert(w));
}

/**
 * SR-D59 (inverting SR-D58's list): variable names an assignment may set under a wrapper, runner or dispatcher without
 * a hit. Each is read by programs as a plain setting, never as a path to load, a program to run or a place to
 * connect. Kept small; anything else (`PATH`, `HOME`, `BASH_ENV`, `PYTHONPATH`, `OPENSSL_CONF`, `GEM_HOME`, `IFS`,
 * an exported function `BASH_FUNC_f%%`) is a hit.
 * - `NODE_ENV`, `CI`: a mode string programs compare; node itself ignores `NODE_ENV`;
 * - `TZ`: a zone name (a path form names zone data, never code);
 * - `LANG`, `LANGUAGE`, `LC_*`: locale names (locale data, never code; converters come from `GCONV_PATH`, a hit);
 * - `TERM`: a terminal type (terminfo data);
 * - `NO_COLOR`, `FORCE_COLOR`, `CLICOLOR`, `CLICOLOR_FORCE`, `COLUMNS`, `LINES`: output colour and width.
 * `NODE_OPTIONS` is read word by word instead (`nodeOptionsLoad`), so its inert options stay allowed.
 */
const INERT_VARIABLES: ReadonlySet<string> = new Set(["NODE_ENV", "CI", "TZ", "LANG", "LANGUAGE", "TERM", "NO_COLOR", "FORCE_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "COLUMNS", "LINES"]);

/**
 * SR-D59: whether `w` is an assignment that may change what runs: a word not starting with `-`, with `=` after a name
 * that has no `/` (so options such as `--mode=prod`, URLs and paths are not assignments; a function named with a `/`
 * is never called), and a name that is not a plain identifier on `INERT_VARIABLES` or `LC_*` (case as written),
 * whatever the value (SR-D60: an empty `PATH` makes `env` search the working directory, `env PATH= bash` runs
 * `./bash`). A name that is not an identifier (`BASH_FUNC_f%%`, `=x`, `1X`) is always a hit.
 */
function loadingAssignment(w: string): boolean {
  if (w.startsWith("-")) return false;
  const eq = w.indexOf("=");
  if (eq === -1) return false;
  const name = w.slice(0, eq);
  const value = w.slice(eq + 1);
  if (name.includes("/")) return false;
  if (name === "NODE_OPTIONS") return nodeOptionsLoad(value);
  return !(/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) && (INERT_VARIABLES.has(name) || name.startsWith("LC_")));
}

/** SR-D59: dispatchers whose later words the scan reads too (the inline rule's multi-call binaries and `su`, `runuser`). */
const DISPATCHERS: ReadonlySet<string> = new Set(["busybox", "toybox", "su", "runuser"]);

/**
 * SR-D61: sudo's long options (sudo 1.9 manual), `true` for those that take a value as the next word when written
 * without `=`. `--preserve-env` takes a list only with `=`.
 */
const SUDO_LONG: ReadonlyMap<string, boolean> = new Map([
  ["askpass", false], ["background", false], ["bell", false], ["preserve-env", false], ["edit", false], ["help", false],
  ["set-home", false], ["login", false], ["remove-timestamp", false], ["reset-timestamp", false], ["list", false],
  ["no-update", false], ["non-interactive", false], ["preserve-groups", false], ["stdin", false], ["shell", false],
  ["version", false], ["validate", false],
  ["auth-type", true], ["login-class", true], ["close-from", true], ["chdir", true], ["group", true], ["host", true],
  ["prompt", true], ["chroot", true], ["role", true], ["type", true], ["command-timeout", true], ["other-user", true],
  ["user", true],
]);

/** The number of operands after a wrapper's leading options, `values` naming the short options that take a value. */
function operandsAfterOptions(rest: readonly string[], values: string): number {
  let i = 0;
  while (i < rest.length) {
    const w = rest[i]!;
    if (w === "--") {
      i++;
      break;
    }
    if (!w.startsWith("-") || w === "-") break;
    let next = false;
    if (!w.startsWith("--")) {
      for (let j = 1; j < w.length; j++) {
        if (values.includes(w[j]!)) {
          next = j + 1 >= w.length;
          break;
        }
      }
    }
    i += next ? 2 : 1;
  }
  return Math.max(0, rest.length - i);
}

/** A short option cluster holding `c` (`-c`, `-qc`), or `--command…`: the wrapper runs one word as a command. */
const commandOption = (w: string) => /^-[^-]*c/.test(w) || /^--command/i.test(w) || /^--session-command/i.test(w);

/**
 * SR-D59: whether the wrapper `name`, followed by `rest`, runs its command from one word (so neither pp nor the scan
 * sees the command's own words): `env -S`/`--split-string` (any prefix GNU accepts), and (SR-D60) `env -a`/`--argv0`,
 * which sets the command's argv[0], and (SR-D61) BSD `env -P altpath`; `script -c` or (SR-D61) `script` with no
 * command after its file, `flock -c`, `su` (always a shell; `-c` a string), `runuser` with
 * `-c` or without `-u`, `sudo -s`/`-i`/`--shell`/`--login` and (SR-D60) `-R`/`--chroot` (SR-D61: read through
 * sudo's own long option table, an unknown or ambiguous long option a hit),
 * `doas -s`, and `watch` without `-x`/`--exec` (it runs `sh -c`).
 */
function commandString(name: string, rest: readonly string[]): boolean {
  switch (name) {
    case "env":
    case "genv": {
      let k = 0;
      while (k < rest.length) {
        const w = rest[k]!;
        if (w === "--" || w === "-" || !w.startsWith("-")) return false;
        if (w.startsWith("--")) {
          const opt = w.slice(2).split("=")[0]!.toLowerCase();
          if (opt !== "" && "split-string".startsWith(opt)) return true;
          // SR-D60: `--argv0` (any prefix GNU accepts) sets the command's argv[0], a login mark such as `-bash`
          if (opt !== "" && "argv0".startsWith(opt)) return true;
          k += !w.includes("=") && opt !== "" && ("unset".startsWith(opt) || "chdir".startsWith(opt)) ? 2 : 1;
          continue;
        }
        let next = false;
        for (let j = 1; j < w.length; j++) {
          const c = w[j]!;
          // SR-D61: BSD `-P altpath` looks the command up in a path the agent names
          if (c === "S" || c === "a" || c === "P") return true;
          if (c === "u" || c === "C") {
            next = j + 1 >= w.length;
            break;
          }
        }
        k += next ? 2 : 1;
      }
      return false;
    }
    case "script":
      // SR-D61: without a command after the typescript file, script runs an interactive shell
      return rest.some(commandOption) || operandsAfterOptions(rest, "FtTBIOmoE") < 2;
    case "flock":
      return rest.some(commandOption);
    case "su":
      return true;
    case "runuser":
      return rest.some(commandOption) || !rest.some((w) => /^-[^-]*u/.test(w) || /^--user/i.test(w));
    case "sudo": {
      let k = 0;
      while (k < rest.length) {
        const w = rest[k]!;
        if (w === "--" || !w.startsWith("-")) return false;
        if (w.startsWith("--")) {
          const eq = w.indexOf("=");
          const opt = (eq === -1 ? w.slice(2) : w.slice(2, eq)).toLowerCase();
          // SR-D61: sudo's own long option table, with getopt's unique prefixes; an unknown or ambiguous one is a hit
          // (sudo refuses it anyway), so no word is skipped on a guess
          const exact = SUDO_LONG.has(opt) ? opt : null;
          const found = exact ?? (() => {
            const c = [...SUDO_LONG.keys()].filter((n) => n.startsWith(opt));
            return opt !== "" && c.length === 1 ? c[0]! : null;
          })();
          if (found === null) return true;
          if (found === "shell" || found === "login" || found === "chroot") return true;
          k += eq === -1 && SUDO_LONG.get(found) === true ? 2 : 1;
          continue;
        }
        let next = false;
        for (let j = 1; j < w.length; j++) {
          const c = w[j]!;
          if (c === "s" || c === "i" || c === "R") return true;
          // `-h` takes a host glued (`-hhost`); SR-D62: a separate word after a bare `-h` is taken as a host too
          // (a remote host runs another bash), so it is a hit; `-h` alone is help
          if (c === "h") {
            if (j + 1 >= w.length && k + 1 < rest.length) return true;
            break;
          }
          if ("acCDgprtTUu".includes(c)) {
            next = j + 1 >= w.length;
            break;
          }
        }
        k += next ? 2 : 1;
      }
      return false;
    }
    case "doas":
      return rest.some((w) => /^-[^-]*s/.test(w));
    case "watch":
      return !rest.some((w) => /^-[^-]*x/.test(w) || /^--exec/i.test(w));
    default:
      return false;
  }
}

/**
 * SR-D57: whether a listed interpreter runs with an option that is not inert before its script, at any assurance.
 * Read for the program, argv[0] (whose login mark `-bash`, any number of dashes, is itself such an option; SR-D59:
 * over a family named by the program or real path too) and the program's real path, each over argv after argv[0];
 * and, when `scan` (a listed wrapper, `find` only with an exec option; SR-D59: a runner or a `DISPATCHERS` word too)
 * is named, for every later argv word: one naming a listed family, over the words after it (SR-D62: with no script
 * or code after it too, as stdin supplies them; SR-D63: any, once `xargs` is named, since xargs puts stdin words in
 * the script or code position; SR-D64: any inside a `find` exec clause, whose `{}` find fills); a
 * `loadingAssignment`; and one naming a
 * wrapper that runs its command from one word (`commandString`, also for the names themselves).
 */
function interpreterOption(names: readonly string[], programNames: readonly string[], argv: readonly string[], scan: boolean): boolean {
  const later = argv.slice(1);
  const arg0 = baseName(argv[0]!);
  if (arg0.startsWith("-") && [arg0.replace(/^-+/, ""), ...programNames].some((n) => scriptFamily(n) !== null)) return true;
  for (const n of names) {
    const fam = scriptFamily(n);
    if (fam !== null && !optionsInert(fam, later)) return true;
  }
  if (!scan) return false;
  if (names.some((n) => commandString(n, later))) return true;
  let xargs = names.includes("xargs");
  // SR-D64: inside a `find` exec clause (from `-exec`/`-execdir`/`-ok`/`-okdir` to `;`, or to `+` right after `{}`,
  // SR-D66) find supplies `{}`
  let find = names.includes("find");
  let execClause = false;
  let arch = names.includes("arch");
  for (let j = 0; j < later.length; j++) {
    const w = later[j]!;
    if (loadingAssignment(w)) return true;
    // SR-D60: macOS `arch -eNAME=value` sets a variable for the command, glued as well as split
    if (arch && w.startsWith("-e") && loadingAssignment(w.slice(2))) return true;
    const b = baseName(w);
    if (b === "arch") arch = true;
    if (commandString(b, later.slice(j + 1))) return true;
    if (b === "xargs") xargs = true;
    if (b === "find") find = true;
    if (find && FIND_EXEC.has(w)) {
      execClause = true;
      continue;
    }
    // SR-D66: the clause ends at `;`, and at `+` only right after `{}` (find's own rule); a bare `+` elsewhere is an
    // ordinary argument (`-exec env -u + bash {} ;` keeps bash in the clause)
    if (execClause && (w === ";" || (w === "+" && j > 0 && later[j - 1] === "{}"))) execClause = false;
    const fam = scriptFamily(b);
    if (fam === null) continue;
    if (execClause) return true;
    // SR-D63: behind xargs, stdin supplies words in the script or code position (`xargs bash -c`, `-I{} bash {}`)
    if (xargs) return true;
    // SR-D62: no script and no code is stdin
    if (optionScan(fam, later.slice(j + 1)) !== "operand") return true;
  }
  return false;
}

const FAULT: TriggerVerdict = { review: true, reasons: ["fault"], unverified: true, unverifiedFiles: [] };

function fault(): TriggerVerdict {
  return { ...FAULT, reasons: [...FAULT.reasons], unverifiedFiles: [] };
}

function check(input: DeviceTriggerInput): TriggerVerdict {
  const { program, argv, cwd, assurance } = input;
  if (typeof program !== "string" || typeof cwd !== "string" || typeof assurance !== "string" || !Array.isArray(argv) || argv.length === 0) return fault();
  if (!argv.every((w) => typeof w === "string")) return fault();
  // SR-D42: exactly one body form (neither or both is a fault: fail closed)
  const hasR3 = Object.hasOwn(input, "revision3");
  const hasLegacy = Object.hasOwn(input, "legacyFileCount");
  if (hasR3 === hasLegacy) return fault();
  const r3 = hasR3 ? input.revision3 : undefined;
  if (hasR3 && (r3 === null || typeof r3 !== "object" || !Array.isArray(r3.files) || !Array.isArray(r3.inline))) return fault();
  if (hasR3 && !(Object.hasOwn(r3!, "unresolved") && typeof r3!.unresolved === "number" && Number.isSafeInteger(r3!.unresolved) && r3!.unresolved >= 0)) return fault();
  const legacy = hasLegacy ? input.legacyFileCount : undefined;
  if (hasLegacy && legacy !== null && !(typeof legacy === "number" && Number.isSafeInteger(legacy) && legacy >= 1)) return fault();
  const files = r3?.files ?? [];
  for (const f of files) {
    if (f === null || typeof f !== "object" || !(f.path instanceof Uint8Array) || typeof f.hasContent !== "boolean") return fault();
    if (Object.hasOwn(f, "real") && !(f.real instanceof Uint8Array)) return fault();
    if (f.kind !== "text" && f.kind !== "binary") return fault();
    if (f.role !== "program" && f.role !== "argument" && f.role !== "import") return fault();
    if (!Object.hasOwn(f, "binding") || (f.binding !== "content" && f.binding !== "over" && f.binding !== "unreadable")) return fault();
  }

  const hit = new Set<TriggerReason>();
  const later = argv.slice(1);
  // the program record's real path (review MINOR-2): a renamed or linked interpreter, runner or wrapper is still one
  const programRecord = files.find((f) => f.role === "program");
  const realProgram = programRecord !== undefined && Object.hasOwn(programRecord, "real") && programRecord.real!.length > 0 ? lossy.decode(programRecord.real!) : null;
  const programNames = [baseName(program), ...(realProgram !== null ? [baseName(realProgram)] : [])];
  // SR-D59: every leading `-` of argv[0] is dropped (bash reads any number as a login mark)
  const names = [programNames[0]!, baseName(argv[0]!).replace(/^-+/, ""), ...programNames.slice(1)];

  // (1), (2)
  const textPaths = new Set(files.filter((f) => f.kind === "text").map((f) => key(f.path)));
  if (textPaths.size > 0) hit.add("text-file");
  if (files.some((f) => f.role === "program" && f.kind === "text")) hit.add("text-program");

  // (4)
  if (names.some((n) => RUNNERS.has(n))) hit.add("runner");
  const wrapper = names.some((n) => WRAPPERS.has(n) && (n !== "find" || later.some((w) => FIND_EXEC.has(w))));
  if (wrapper) {
    const namesCode = (w: string) => {
      const b = baseName(w);
      return isInterpreterWord(w) || RUNNERS.has(b) || WRAPPERS.has(b) || textPaths.has(argvPathKey(w, cwd));
    };
    if (later.some(namesCode)) hit.add("wrapper");
  }

  // SR-D9, SR-D29, SR-D33
  const trusted = assurance === "enclave-app-bound";
  // SR-D44: a text program (a `#!` script) runs or sources its arguments as much as a named interpreter does
  const programIsText = programRecord !== undefined && programRecord.kind === "text";
  // SR-D45: a runner, or a wrapper whose later words name code (a text file of the set, an interpreter, a runner
  // or a wrapper), runs code that can load a binary argument as much as a named interpreter does
  const interpreterRuns = programIsText || hit.has("runner") || hit.has("wrapper") || isInterpreterWord(program) || argv.some(isInterpreterWord) || (realProgram !== null && isInterpreterWord(realProgram));
  const exempt = trusted ? -1 : systemInterpreter(files, program, argv, cwd, r3?.inline ?? []);
  const unverifiedFiles: number[] = [];
  files.forEach((f, i) => {
    const below = !trusted && i !== exempt && (f.kind === "binary" || !f.hasContent);
    const interpreted = f.kind === "binary" && ((f.role === "argument" && interpreterRuns) || f.role === "import");
    // SR-D44: content the client could not bind (swapped, resized or too large) is unseen code, whatever its kind;
    // only a binary program record keeps the exemption (a text one is the script that runs, S1b review MINOR-1)
    const unbound = f.binding !== "content" && (f.role !== "program" || f.kind === "text");
    if (below || interpreted || unbound) unverifiedFiles.push(i);
  });
  if (unverifiedFiles.length > 0) hit.add("unverified-file");

  // SR-D44: anything pp could not bind or follow is listed, and a listed entry is reviewed
  if (r3 !== undefined && r3.unresolved > 0) hit.add("unresolved");

  // SR-D57: an option before a listed interpreter's script that is not inert, at every assurance
  const optionHit = interpreterOption(names, programNames, argv, wrapper || hit.has("runner") || names.some((n) => DISPATCHERS.has(n)));
  if (optionHit) hit.add("interpreter-option");

  // (3)
  if (inlineInterpreter(program, argv) !== null || (r3 !== undefined && r3.inline.length > 0)) hit.add("inline");

  // revision 1/2 (SR-D42): any collected script entry, and below enclave-app-bound anything
  if (hasLegacy) {
    if (legacy !== null) hit.add("script-files");
    if (!trusted) hit.add("legacy-assurance");
  }

  const reasons = TRIGGER_REASONS.filter((r) => hit.has(r));
  return { review: reasons.length > 0, reasons, unverified: unverifiedFiles.length > 0 || optionHit, unverifiedFiles };
}

/** The trigger's verdict (see the module comment). Never throws: any fault is reviewed and unverified. */
export function deviceTrigger(input: DeviceTriggerInput): TriggerVerdict {
  try {
    if (input === null || typeof input !== "object") return fault();
    return check(input);
  } catch {
    return fault();
  }
}
