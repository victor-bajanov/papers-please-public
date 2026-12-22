// SPDX-License-Identifier: BUSL-1.1
/**
 * The inline-interpreter rule of a `pp` request (phase 4b D25, D50; §5.13
 * "Policy defaults for this caller"); the rest of the device policy is
 * `device-policy.ts`.
 *
 * `inlineInterpreter(program, argv)` is D25's refusal rule: does this
 * command run code that is not in a file (`sh -c …`, `python3 -`, `bash`
 * reading stdin)? It is pure, never throws, and **best effort**: the argv
 * the owner reads on the approval page is the real control (R17). Within
 * that it fails closed. D50: where exact modelling of a tool's option
 * grammar and a simple conservative rule disagree, the conservative rule
 * wins; under-consuming or mis-consuming an option must never turn a
 * refusal into an allowance.
 *
 * Two strengths of refusal are told apart internally:
 * - **explicit**: an inline option (`-c`, `-e`, `--eval`, `-Command`), an
 *   inline subcommand (`deno eval`, `bun exec`, `swift repl`, `R CMD`), a
 *   stdin operand or option value (`-`, and any spelling of `/dev/stdin`,
 *   `/dev/tty`, `/dev/fd/N`, `/proc/<self|N>/fd/N` after lexical
 *   normalisation), a shell told to read stdin (`-o stdin`, zsh `+o
 *   noshinstdin`), a `data:` URL module, a wrapper that runs a shell
 *   itself; also an option it cannot classify when an inline option of
 *   the same family still follows (`node --trace-gc -e …`);
 * - **unclear**: no script operand, or an unknown option, a missing option
 *   value, an option value that starts with `-`, a prefix-matched long
 *   option written without `=`, with no inline option after it.
 * A command that is itself an interpreter, dispatcher or listed wrapper is
 * refused for either. Any other program is refused only when a later word
 * names an interpreter or `env` and the suffix starting there is an
 * explicit inline form (`op run -- sh -c …`, `docker run img sh -c …`), or
 * any refusal right after a `--` separator (`op run -- sh`), or a later
 * word names a wrapper or shell-string program that runs a shell through
 * an option (`op run -- su -c …`, `… npx -c …`); so `brew install node`,
 * `gh run watch 123` or `npm run deploy` stay allowed.
 *
 * The rule, as built:
 *
 * - **Names.** The basename of a word: trailing `/` dropped, the part after
 *   the last `/`, compared case-insensitively (macOS, the first platform,
 *   has a case-insensitive file system). A trailing version is stripped
 *   before the family lookup (`bash-5.2`, `ksh93`, `node22`,
 *   `python3.13t`, `pythonw`; not `python3.12-config`; never down to a
 *   one-letter stem). Both `argv[0]` (what a multi-call binary dispatches
 *   on; every leading `-`, a login shell's mark, dropped) and `program` are
 *   classified, and either refusing refuses. An empty `program` basename is
 *   refused as `unclassified`.
 * - **Dispatchers.** `env` (and `genv`) skips its options and its
 *   `NAME=value` words, also after `--`, then classifies the next word;
 *   a `NODE_OPTIONS=` word whose value starts node's debugger or loads a
 *   module (`--inspect*`, `--debug-port*`, `-r`, `--require`, `--import`,
 *   `--loader`, `--experimental-loader`) is refused explicitly, whatever
 *   the command, since every node the command starts reads it;
 *   `-S`/`--split-string` is refused explicitly, `-a`/`--argv0`, an unknown
 *   option or a missing value unclearly. `busybox`/`toybox` classify their
 *   applet word.
 * - **Wrappers** (D25's `sudo doas xargs nohup nice timeout time stdbuf
 *   ionice caffeinate script watch`, plus `arch chrt taskset setsid
 *   unbuffer flock su runuser` and the `g`-prefixed coreutils): a wrapper
 *   that runs a shell itself refuses (`su`, `runuser`, `sudo -s/-i`,
 *   `doas -s`, `flock -c`, `script -c` or without a command, `watch`
 *   without `-x`); otherwise any later word naming an interpreter refuses
 *   (D25); otherwise a later dispatcher or wrapper is classified in turn.
 * - **Programs with an inline-shell option**: `npx -c`/`--call`, `npm
 *   exec|x -c`/`--call`, `pnpm exec|dlx -c`/`--shell-mode`, `nix-shell
 *   --run`/`--command`. For npx, npm and pnpm the option counts only as the
 *   launcher's own (before the command word it runs), so `npx wrangler
 *   deploy -c wrangler.toml` is allowed.
 * - **Interpreters**: one option table per family (`FAMILIES`), with the
 *   generic rules of D50 applied by `scanOptions` for every family:
 *   (a) a consumed option value that starts with `-` (for PowerShell, a
 *   word that pwsh itself would read as a switch: trimmed, led by a dash
 *   look-alike or a `/` naming a known parameter; this pwsh reading of the
 *   value applies to `powershell` too, whose own switch words are read
 *   only with a raw leading dash, D61(b)) refuses; (b) a consumed option value, or a program
 *   given through an option, that is a stdin form refuses (python `-m`
 *   excepted); (c) a long option matched only by prefix and written without
 *   `=` refuses unless the prefix is a boolean one (node `--no-*`); (d) an
 *   option that takes the rest of the word refuses when that rest contains
 *   an inline option character. Node's debugger (the `inspect`
 *   subcommand, `--inspect`, `--inspect-brk`, `--inspect-wait`,
 *   `--inspect-port`, `--debug-port`, with or without `=value`, and any
 *   other long option starting `--inspect` or `--debug-port`) counts as
 *   inline code: a debugger client can run code that is in no file.
 *   Shells apply D25 literally: an option word
 *   (`-…` or `+…`) before the operand that contains `c` or `s` anywhere
 *   refuses, and `-o`/`-O` take the next word only.
 * - Nesting deeper than `MAX_DEPTH`, or more than `MAX_CALLS`
 *   classifications for one command, refuses.
 *
 * **The rule is best effort and leaves these to the reader** (the shown
 * argv is the control, and the approval page and the runbook say so):
 * programs
 * whose program text is itself the argv the owner reads (`awk`, `gawk`,
 * `sed -e '1e …'`), `make --eval`, `git -c alias.x='!…'`, remote commands
 * whose text is not split into an interpreter word (`ssh host 'sh -c …'`),
 * a shell copied or symlinked under another name, a wrapper's positional
 * shell forms when it is not the command itself (`op run -- watch '…'`,
 * `op run -- su`), options of a family that the tables do not know and
 * that hide no later inline option, and tools that run the scripts or
 * dependencies of their directory (`make`, `npm run`). §5.13: approving a
 * command approves the code it runs. Accepted false refusals include
 * `R CMD BATCH script.R`, `grep python -c file`, `find . -name bash -exec
 * rm {} ;`, `node --experimental-foo s.js` and `zsh -o noshinstdin foo`.
 */
import { refusal } from "../util/errors";

/** What `inlineInterpreter` answers for a refused command: the lower-case basename it stopped at, or `"unclassified"`. */
export interface InlineInterpreter {
  interpreter: string;
}

/** How deep `env`, dispatchers, wrappers and the later-word scan may nest before the rule refuses. */
export const MAX_DEPTH = 8;
/** How many classifications one command may take before the rule refuses (bounds the later-word scans). */
export const MAX_CALLS = 512;

const UNCLASSIFIED = "unclassified";

/** `allow`; `unclear` (no script operand); `options` (an option it cannot classify: unknown, missing or dash-led value, prefix without `=`); `explicit` (an inline form). */
type Outcome = "allow" | "unclear" | "options" | "explicit";

// ---------------------------------------------------------------------------
// Names

/** The lower-case basename of `s`, trailing `/` dropped; `""` for `""` or separators only. */
export function baseName(s: string): string {
  let end = s.length;
  while (end > 0 && s[end - 1] === "/") end--;
  const trimmed = s.slice(0, end);
  return trimmed.slice(trimmed.lastIndexOf("/") + 1).toLowerCase();
}

/**
 * Code that is not in a file: `-`, stdin, the terminal, an inherited or
 * substituted descriptor. The path is normalised lexically first (review
 * R1): repeated `/` collapse, `.` segments drop, `..` pops a segment (extra
 * `..` at the top stay there, so a relative `../../dev/stdin` is caught at
 * any depth), a trailing `/` drops. It is refused when it then ends, at a
 * segment boundary, in `dev/stdin`, `dev/tty`, `dev/fd/<n>` or
 * `proc/<self|thread-self|n>/fd/<n>`. Compared case-insensitively.
 */
export function isStdinOperand(w: string): boolean {
  const s = w.toLowerCase();
  // "" is no script at all: node, ruby and perl read stdin for it (review B1)
  if (s === "-" || s === "") return true;
  const segs: string[] = [];
  for (const p of s.split("/")) {
    if (p === "" || p === ".") continue;
    if (p === "..") segs.pop();
    else segs.push(p);
  }
  const n = segs.length;
  const at = (k: number) => segs[n - k];
  if (n >= 2 && at(2) === "dev" && (at(1) === "stdin" || at(1) === "tty")) return true;
  if (n >= 3 && at(3) === "dev" && at(2) === "fd" && /^\d+$/.test(at(1)!)) return true;
  return n >= 4 && at(4) === "proc" && /^(?:self|thread-self|\d+)$/.test(at(3)!) && at(2) === "fd" && /^\d+$/.test(at(1)!);
}

/** `-` and PowerShell's dash look-alikes (U+2013, U+2014, U+2015). */
function isDash(c: string | undefined): boolean {
  return c === "-" || c === "–" || c === "—" || c === "―";
}

// ---------------------------------------------------------------------------
// Option tables

/** One family's options. Short option characters are case-sensitive; long names are compared lower-case. */
interface Spec {
  /** Short options that mean inline code. */
  inlineShort: string;
  /** Short options with a required value: the rest of the word, else the next word (with `clusterInline`, always the next word). */
  valueShort: string;
  /** Short options with an optional, attached-only value: the rest of the word (rule (d) applies to it). */
  restShort?: string;
  /** Short options with an attached value matching a pattern (perl `-l0`, `-0777`); parsing continues after it. */
  attached?: Readonly<Record<string, RegExp>>;
  /** Short options whose value is the program to run (python `-m mod`, php `-f file`): options end. */
  operandShort?: string;
  /** Short options that end option processing (csh `-b`); the next word is the operand. */
  endShort?: string;
  /** Known flags; `"*"` accepts any ASCII letter not listed elsewhere. */
  flagShort: string;
  /** Options may also start with `+` (POSIX shells' `+o`, `+x`). */
  plus?: boolean;
  /** D25 for shells: an option word containing an inline character anywhere refuses; value options take the next word only. */
  clusterInline?: boolean;
  inlineLong: readonly string[];
  valueLong: readonly string[];
  operandLong?: readonly string[];
  /** Exact long flags (with or without `=`). */
  flagLong: readonly string[];
  /** Prefixes of long option names (`_` read as `-`) that mean inline code, with or without `=` (node `--inspect…`). */
  inlineLongPrefixes?: readonly string[];
  /** Prefixes of boolean long options, allowed without `=` (node `--no-*`). */
  booleanPrefixes?: readonly string[];
  /** Prefixes of long options allowed only as `--name=value` (rule (c)). */
  eqOnlyPrefixes?: readonly string[];
  /** Every `--name=value` is allowed (R passes its own long options through); without `=` only `flagLong`. */
  anyLongWithEq?: boolean;
  /** Operand words that are inline subcommands (`swift repl`, `R CMD`), compared lower-case. */
  inlineSubcommands?: readonly string[];
  /** Whether an option's value is itself inline code (node `--import data:…`, perl `-M'Foo;code'`). */
  inlineValue?: (option: string, value: string) => boolean;
  /** Whether a program given through an option is inline (python `-m code`). */
  inlineProgram?: (option: string, value: string) => boolean;
  /** Program options whose value is a module name, not a path: no stdin check (python `-m`). */
  moduleOptions?: string;
}

const POSIX_FLAG_LONG = [
  "norc",
  "noprofile",
  "login",
  "posix",
  "verbose",
  "restricted",
  "noediting",
  "debugger",
  "dump-strings",
  "dump-po-strings",
  "help",
  "version",
  "pretty-print",
] as const;

/**
 * A shell option name that makes the shell read commands from stdin (`-o
 * stdin`, zsh `shinstdin`). One leading `no` is dropped too, whichever of
 * `-o`/`+o` introduced it: zsh's `+o noshinstdin` sets the option (review
 * R2); `-o noshinstdin` is then an accepted false refusal.
 */
const shellReadsStdin = (o: string, v: string) =>
  (o === "o" || o === "O") && ["stdin", "shinstdin"].includes(v.toLowerCase().replace(/[-_]/g, "").replace(/^no/, ""));

const POSIX: Spec = {
  inlineShort: "cs",
  valueShort: "oO",
  flagShort: "*",
  plus: true,
  clusterInline: true,
  inlineLong: [],
  valueLong: ["rcfile", "init-file"],
  flagLong: POSIX_FLAG_LONG,
  inlineValue: shellReadsStdin,
};
const KSH: Spec = { ...POSIX, valueShort: "oORT" };
const CSH: Spec = { inlineShort: "cst", valueShort: "", endShort: "b", flagShort: "*", clusterInline: true, inlineLong: [], valueLong: [], flagLong: ["help", "version"] };
const FISH: Spec = {
  inlineShort: "cC",
  valueShort: "dopf",
  flagShort: "*",
  clusterInline: true,
  inlineLong: ["command", "init-command"],
  valueLong: ["debug", "debug-output", "profile", "profile-startup", "features"],
  flagLong: ["interactive", "login", "no-execute", "no-config", "private", "print-rusage-self", "print-debug-categories", "help", "version"],
};
const PYTHON: Spec = {
  // -i stays interactive on stdin after the script
  inlineShort: "ci",
  valueShort: "WX",
  operandShort: "m",
  moduleOptions: "m",
  flagShort: "bBdEhIOPqsSuvVxR",
  inlineLong: [],
  valueLong: ["check-hash-based-pycs"],
  flagLong: ["help", "help-env", "help-xoptions", "help-all", "version"],
  // modules that read code from stdin or evaluate their arguments
  inlineProgram: (o, v) => o === "m" && ["code", "timeit", "pdb", "asyncio", "ipython", "bpython", "ptpython"].includes(v.toLowerCase()),
};

const isDataUrl = (v: string) => v.trim().toLowerCase().startsWith("data:");

/**
 * Node's debugger: the `inspect` subcommand and the inspector options. Each lets a debugger client run code that is
 * in no file (the inspector's `Runtime.evaluate`), so they are refused as inline code, with or without `=value`.
 */
const NODE_DEBUGGER = ["inspect", "inspect-brk", "inspect-wait", "inspect-port", "debug-port"] as const;

const NODE: Spec = {
  inlineShort: "epi",
  valueShort: "rC",
  flagShort: "chv",
  inlineLong: ["eval", "print", "interactive", ...NODE_DEBUGGER],
  valueLong: [
    "require",
    "import",
    "loader",
    "experimental-loader",
    "conditions",
    "env-file",
    "env-file-if-exists",
    "title",
    "input-type",
    "redirect-warnings",
    "watch-path",
    "test-reporter",
    "test-reporter-destination",
    "test-name-pattern",
    "test-skip-pattern",
    "icu-data-dir",
    "openssl-config",
    "diagnostic-dir",
    "report-dir",
    "report-directory",
    "report-filename",
    "heapsnapshot-signal",
    "cpu-prof-dir",
    "cpu-prof-name",
    "heap-prof-dir",
    "heap-prof-name",
    "disable-warning",
    "unhandled-rejections",
    "max-http-header-size",
    "trace-event-categories",
    "trace-event-file-pattern",
    "stack-trace-limit",
    "experimental-config-file",
  ],
  operandLong: ["run"],
  flagLong: [
    "check",
    "watch",
    "watch-preserve-output",
    "test",
    "test-only",
    "enable-source-maps",
    "expose-gc",
    "preserve-symlinks",
    "preserve-symlinks-main",
    "pending-deprecation",
    "throw-deprecation",
    "abort-on-uncaught-exception",
    "frozen-intrinsics",
    "force-fips",
    "prof",
    "cpu-prof",
    "heap-prof",
    "help",
    "version",
    "v8-options",
    "harmony",
    "experimental-strip-types",
    "experimental-transform-types",
    "experimental-vm-modules",
    "experimental-wasm-modules",
    "experimental-require-module",
    "experimental-detect-module",
    "experimental-test-coverage",
    "experimental-sqlite",
    "experimental-websocket",
    "experimental-network-inspection",
    "trace-warnings",
    "trace-deprecation",
    "trace-uncaught",
    "trace-exit",
    "trace-sigint",
    "trace-sync-io",
    "trace-tls",
  ],
  booleanPrefixes: ["no-"],
  eqOnlyPrefixes: ["experimental-", "trace-", "harmony", "max-", "stack-"],
  inlineValue: (o, v) => ["r", "require", "import", "loader", "experimental-loader"].includes(o) && isDataUrl(v),
  // `node inspect …` starts the debugger client (and a debuggee whose code the client can change)
  inlineSubcommands: ["inspect"],
  // every spelling node or a later node may grow (`--inspect-brk-node`, `--inspect-publish-uid`)
  inlineLongPrefixes: ["inspect", "debug-port"],
};

/** Long options that make node load a module before the script. */
const NODE_LOADERS = ["require", "import", "loader", "experimental-loader"] as const;

/**
 * Whether a `NODE_OPTIONS` value starts node's debugger or loads a module before the script: a long name starting
 * `inspect` or `debug-port`, one of `NODE_LOADERS` (long names compared lower-case, `_` read as `-` as node reads it), or `-r`.
 * Node splits the value on white space and honours double quotes and backslash escapes; both are deleted here, so a
 * quoted or escaped word reads as node joins it (`"--req"uire`, `--req\uire`).
 */
function nodeOptionsRefused(value: string): boolean {
  for (const w of value.replace(/["\\]/g, "").split(/\s+/)) {
    if (w.startsWith("--")) {
      const name = w.slice(2).split("=")[0]!.toLowerCase().replace(/_/g, "-");
      if (name.startsWith("inspect") || name.startsWith("debug-port") || (NODE_LOADERS as readonly string[]).includes(name)) return true;
    } else if (w.startsWith("-r")) return true;
  }
  return false;
}

const DENO_TOP: Spec = { inlineShort: "", valueShort: "L", flagShort: "qhV", inlineLong: [], valueLong: ["log-level"], flagLong: ["quiet", "help", "version"], booleanPrefixes: ["unstable"], inlineSubcommands: ["eval", "repl"] };
const DENO_RUN: Spec = {
  inlineShort: "",
  valueShort: "cL",
  flagShort: "*",
  inlineLong: [],
  valueLong: ["config", "import-map", "cert", "location", "seed", "log-level", "ext", "conditions", "preload", "require", "lock"],
  // deno's optional option values need "=" (clap require_equals), so these are flags when bare
  flagLong: [
    "reload",
    "watch",
    "check",
    "inspect",
    "inspect-brk",
    "inspect-wait",
    "cached-only",
    "frozen",
    "node-modules-dir",
    "vendor",
    "quiet",
    "v8-flags",
    "env-file",
    "unsafely-ignore-certificate-errors",
    "coverage",
    "hmr",
  ],
  booleanPrefixes: ["allow-", "deny-", "unstable", "no-"],
  inlineValue: (o, v) => ["preload", "require"].includes(o) && isDataUrl(v),
};
const BUN: Spec = {
  inlineSubcommands: ["repl", "eval", "exec"],
  inlineShort: "ep",
  valueShort: "rcdl",
  flagShort: "bhvi",
  inlineLong: ["eval", "print"],
  valueLong: [
    "preload",
    "require",
    "import",
    "cwd",
    "env-file",
    "config",
    "tsconfig-override",
    "define",
    "loader",
    "main-fields",
    "extension-order",
    "jsx-factory",
    "jsx-fragment",
    "jsx-import-source",
    "jsx-runtime",
    "port",
    "conditions",
    "fetch-preconnect",
    "max-http-header-size",
    "title",
  ],
  flagLong: [
    "watch",
    "hot",
    "smol",
    "bun",
    "silent",
    "if-present",
    "prefer-offline",
    "prefer-latest",
    "throw-deprecation",
    "expose-gc",
    "zero-fill-buffers",
    "help",
    "version",
    "revision",
    "inspect",
    "inspect-brk",
    "inspect-wait",
  ],
  booleanPrefixes: ["no-"],
  inlineValue: (o, v) => ["r", "preload", "require", "import"].includes(o) && isDataUrl(v),
};
const RUBY: Spec = {
  inlineShort: "e",
  valueShort: "ICErF",
  restShort: "0WxiKT",
  flagShort: "acdhlnpsSvwyU",
  inlineLong: [],
  valueLong: ["enable", "disable", "encoding", "external-encoding", "internal-encoding", "dump", "backtrace-limit", "crash-report", "parser"],
  flagLong: ["verbose", "version", "help", "copyright", "jit", "yjit", "rjit", "yjit-stats"],
  booleanPrefixes: ["enable-", "disable-"],
  eqOnlyPrefixes: ["yjit-", "jit-", "rjit-"],
};
/** `-MFoo`, `-M-Foo`, `-MFoo=a,b`: a module name and import list only, nothing a `use` line could run. */
const PERL_MODULE = /^-?[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z0-9_]+)*(?:=[A-Za-z0-9_:,]*)?$/;
const PERL: Spec = {
  // -d runs the debugger, which reads its commands from stdin
  inlineShort: "eEd",
  valueShort: "IMm",
  restShort: "iDFVx",
  attached: { "0": /^(?:0?[xX][0-9a-fA-F]+|[0-7]*)/, l: /^[0-7]*/, C: /^(?:\d+|[IOESiDALa]*)/ },
  flagShort: "acfhnpsStTuUvwWX",
  inlineLong: [],
  valueLong: [],
  flagLong: [],
  // a leading "-" is the "no Foo" form, not an option
  inlineValue: (o, v) => (o === "M" || o === "m") && !PERL_MODULE.test(v),
};
const PHP_CODE_DIRECTIVES = ["auto_prepend_file", "auto_append_file", "allow_url_include"];
const PHP: Spec = {
  inlineShort: "rRBEa",
  valueShort: "cdztS",
  operandShort: "fF",
  flagShort: "hilmnqsvwHe",
  inlineLong: ["run", "process-begin", "process-code", "process-end", "interactive"],
  valueLong: ["php-ini", "define", "server", "docroot", "zend-extension", "rf", "rc", "re", "ri", "rz", "rfunction", "rclass", "rextension", "rextinfo", "rzendextension"],
  operandLong: ["file", "process-file"],
  flagLong: ["no-php-ini", "no-chdir", "syntax-check", "info", "modules", "hide-args", "help", "version", "ini", "strip"],
  inlineValue: (o, v) => (o === "d" || o === "define") && PHP_CODE_DIRECTIVES.some((d) => v.trim().toLowerCase().startsWith(d)),
};
const LUA: Spec = { inlineShort: "ei", valueShort: "lj", restShort: "O", operandShort: "b", flagShort: "vEW", inlineLong: [], valueLong: [], flagLong: [] };
const OSASCRIPT: Spec = { inlineShort: "ei", valueShort: "ls", flagShort: "", inlineLong: [], valueLong: [], flagLong: [] };
const R_SPEC: Spec = {
  inlineShort: "e",
  valueShort: "gd",
  operandShort: "f",
  flagShort: "hqsv",
  // --args ends R's own options: nothing after it is a script
  inlineLong: ["args"],
  valueLong: [],
  operandLong: ["file"],
  flagLong: [
    "vanilla",
    "save",
    "no-save",
    "no-environ",
    "no-site-file",
    "no-init-file",
    "restore",
    "no-restore",
    "no-restore-data",
    "no-restore-history",
    "no-readline",
    "quiet",
    "silent",
    "slave",
    "no-echo",
    "verbose",
    "interactive",
    "version",
    "help",
  ],
  anyLongWithEq: true,
  inlineSubcommands: ["cmd"],
};
const EXPECT: Spec = { inlineShort: "ci", valueShort: "D", operandShort: "f", flagShort: "bdnNv", inlineLong: [], valueLong: [], flagLong: ["help", "version"] };
const SWIFT: Spec = { inlineShort: "e", valueShort: "", flagShort: "", inlineLong: [], valueLong: [], flagLong: ["help", "version"], inlineSubcommands: ["repl"] };

type Family =
  | { kind: "spec"; spec: Spec }
  | { kind: "deno" }
  | { kind: "bun" }
  | { kind: "tclsh" }
  | { kind: "pwsh"; positionalIsCommand: boolean };

const SPEC = (spec: Spec): Family => ({ kind: "spec", spec });

/** D25's interpreter names plus `ash`, `rbash`, `R`, `tclsh`, `expect`, `swift`, `tsx`, `ts-node`; lower-case. */
const FAMILIES: ReadonlyMap<string, Family> = new Map<string, Family>([
  ["sh", SPEC(POSIX)],
  ["bash", SPEC(POSIX)],
  ["rbash", SPEC(POSIX)],
  ["dash", SPEC(POSIX)],
  ["ash", SPEC(POSIX)],
  ["zsh", SPEC(POSIX)],
  ["ksh", SPEC(KSH)],
  ["mksh", SPEC(KSH)],
  ["fish", SPEC(FISH)],
  ["csh", SPEC(CSH)],
  ["tcsh", SPEC(CSH)],
  ["node", SPEC(NODE)],
  ["nodejs", SPEC(NODE)],
  ["tsx", SPEC(NODE)],
  ["ts-node", SPEC(NODE)],
  ["deno", { kind: "deno" }],
  ["bun", { kind: "bun" }],
  ["luajit", SPEC(LUA)],
  ["osascript", SPEC(OSASCRIPT)],
  ["pwsh", { kind: "pwsh", positionalIsCommand: false }],
  ["powershell", { kind: "pwsh", positionalIsCommand: true }],
  ["rscript", SPEC(R_SPEC)],
  ["r", SPEC(R_SPEC)],
  ["tclsh", { kind: "tclsh" }],
  ["expect", SPEC(EXPECT)],
  ["swift", SPEC(SWIFT)],
]);

const VERSIONED: ReadonlyArray<readonly [RegExp, Family]> = [
  [/^python[0-9.]*$/, SPEC(PYTHON)],
  [/^pypy[0-9.]*$/, SPEC(PYTHON)],
  [/^ruby[0-9.]*$/, SPEC(RUBY)],
  [/^perl[0-9.]*$/, SPEC(PERL)],
  [/^php[0-9.]*$/, SPEC(PHP)],
  [/^lua[0-9.]*$/, SPEC(LUA)],
  [/^luajit-[0-9a-z.-]*$/, SPEC(LUA)],
  [/^tclsh[0-9.]*$/, { kind: "tclsh" }],
];

function lookup(name: string): Family | undefined {
  const f = FAMILIES.get(name);
  if (f !== undefined) return f;
  for (const [re, fam] of VERSIONED) if (re.test(name)) return fam;
  return undefined;
}

/**
 * The family of a command name: exact, versioned (`python3.12`), or after
 * stripping a trailing version (`bash-5.2`, `ksh93`, `node22`,
 * `python3.13t`) or python's `w`/`t` build suffix (`pythonw`). A stem of
 * one letter is never looked up (`r2` is not R); `python3.12-config` keeps
 * its suffix and is not python.
 */
function familyOf(name: string): Family | undefined {
  const direct = lookup(name);
  if (direct !== undefined) return direct;
  // a build or channel suffix (`pwsh-preview`, Apple's `python3.9-intel64`, review R7)
  const build = /^(.+)-(?:preview|intel64|arm64|x86_64|universal2?)$/.exec(name);
  if (build !== null) return familyOf(build[1]!);
  const py = /^(python|pypy)[0-9.]*[wt]$/.exec(name);
  if (py !== null) return lookup(py[1]!);
  const stem = name.replace(/-?\d[\d.]*[a-z]?$/, "");
  if (stem !== name && stem.length >= 2) return lookup(stem);
  return undefined;
}

/** The script-running families whose options the review trigger reads (`review/trigger.ts`). */
export type ScriptFamily = "shell" | "python" | "node" | "perl" | "ruby";

/**
 * The script family of a command name (a `baseName`), under every spelling `familyOf` knows: the POSIX shells and
 * ksh (`sh`, `bash`, `rbash`, `dash`, `ash`, `zsh`, `ksh`, `mksh`, `bash-5.2`, `ksh93`), python and pypy (any
 * version or build suffix), node (`nodejs`, `tsx`, `ts-node`, `node22`), perl and ruby (any version); null for
 * every other name, including fish, csh, deno and bun.
 */
export function scriptFamily(name: string): ScriptFamily | null {
  if (name === "") return null;
  const f = familyOf(name);
  if (f === undefined || f.kind !== "spec") return null;
  if (f.spec === POSIX || f.spec === KSH) return "shell";
  if (f.spec === PYTHON) return "python";
  if (f.spec === NODE) return "node";
  if (f.spec === PERL) return "perl";
  if (f.spec === RUBY) return "ruby";
  return null;
}

const ENV_NAMES: ReadonlySet<string> = new Set(["env", "genv"]);
const MULTI_CALL: ReadonlySet<string> = new Set(["busybox", "toybox"]);
const WRAPPERS: ReadonlySet<string> = new Set([
  "sudo",
  "doas",
  "xargs",
  "nohup",
  "nice",
  "timeout",
  "time",
  "stdbuf",
  "ionice",
  "caffeinate",
  "script",
  "watch",
  "arch",
  "chrt",
  "taskset",
  "setsid",
  "unbuffer",
  "flock",
  "su",
  "runuser",
  "gtimeout",
  "gnice",
  "gnohup",
  "gstdbuf",
]);

// ---------------------------------------------------------------------------
// The generic option parser

/**
 * Where `spec`'s options end: `done` with an outcome (an inline form, an
 * option it cannot classify, or a program given through an option), or the
 * index of the first operand (`words.length` when there is none).
 */
type Scan = { kind: "done"; outcome: Outcome } | { kind: "operand"; at: number };

const EXPLICIT: Scan = { kind: "done", outcome: "explicit" };
const OPTIONS: Scan = { kind: "done", outcome: "options" };
const PROGRAM: Scan = { kind: "done", outcome: "allow" };

/** Rules (a) and (b), then the family's own value rule, for a consumed option value. */
function valueVerdict(spec: Spec, option: string, value: string): Scan | null {
  if (isStdinOperand(value)) return EXPLICIT; // (b)
  if (spec.inlineValue?.(option, value) === true) return EXPLICIT;
  // a value equal to an inline subcommand may not be a value at all (`bun -c exec x`, review R8)
  if (spec.inlineSubcommands?.includes(value.toLowerCase()) === true) return EXPLICIT;
  if (isDash(value[0])) return OPTIONS; // (a)
  return null;
}

/** A program given through an option (`-m mod`, `-f file`, `--file=…`). */
function programVerdict(spec: Spec, option: string, value: string | undefined): Scan {
  if (value === undefined) return OPTIONS;
  if (spec.inlineProgram?.(option, value) === true) return EXPLICIT;
  if (!spec.moduleOptions?.includes(option) && isStdinOperand(value)) return EXPLICIT; // (b)
  return PROGRAM;
}

function scanOptions(words: readonly string[], spec: Spec): Scan {
  let i = 0;
  while (i < words.length) {
    const w = words[i]!;
    if (w === "--") return { kind: "operand", at: i + 1 };
    if (w === "-") return EXPLICIT;
    if (w.startsWith("--")) {
      const eq = w.indexOf("=");
      const name = (eq === -1 ? w.slice(2) : w.slice(2, eq)).toLowerCase();
      if (spec.inlineLong.includes(name)) return EXPLICIT;
      if (spec.inlineLongPrefixes?.some((x) => name.replace(/_/g, "-").startsWith(x)) === true) return EXPLICIT;
      if (spec.operandLong?.includes(name)) return programVerdict(spec, name, eq === -1 ? words[i + 1] : w.slice(eq + 1));
      if (spec.valueLong.includes(name)) {
        let value: string;
        if (eq === -1) {
          if (i + 1 >= words.length) return OPTIONS; // a missing value
          value = words[i + 1]!;
          i += 2;
        } else {
          value = w.slice(eq + 1);
          i += 1;
        }
        const v = valueVerdict(spec, name, value);
        if (v !== null) return v;
        continue;
      }
      if (
        spec.flagLong.includes(name) ||
        spec.booleanPrefixes?.some((p) => name.startsWith(p)) === true ||
        (eq !== -1 && (spec.anyLongWithEq === true || spec.eqOnlyPrefixes?.some((p) => name.startsWith(p)) === true))
      ) {
        i++;
        continue;
      }
      return OPTIONS; // an unknown long option, or a prefix-only match without "=" (c)
    }
    if (w.length > 1 && (w[0] === "-" || (spec.plus === true && w[0] === "+"))) {
      if (spec.clusterInline === true) {
        // D25 for shells: any inline character anywhere in the word, whatever precedes it
        for (let j = 1; j < w.length; j++) if (spec.inlineShort.includes(w[j]!)) return EXPLICIT;
        let next = i + 1;
        let ended = false;
        for (let j = 1; j < w.length; j++) {
          const c = w[j]!;
          if (spec.valueShort.includes(c)) {
            if (next >= words.length) return OPTIONS; // a missing value
            const v = valueVerdict(spec, c, words[next]!);
            if (v !== null) return v;
            next++;
          } else if (spec.endShort?.includes(c)) ended = true;
          else if (!(spec.flagShort.includes(c) || (spec.flagShort === "*" && /^[A-Za-z]$/.test(c)))) return OPTIONS;
        }
        i = next;
        if (ended) return { kind: "operand", at: i };
        continue;
      }
      let width = 1;
      let ended = false;
      let j = 1;
      while (j < w.length) {
        const c = w[j]!;
        if (spec.inlineShort.includes(c)) return EXPLICIT;
        if (spec.operandShort?.includes(c)) {
          const attached = w.slice(j + 1);
          return programVerdict(spec, c, attached !== "" ? attached : words[i + 1]);
        }
        if (spec.valueShort.includes(c)) {
          let value = w.slice(j + 1);
          if (value === "") {
            if (i + 1 >= words.length) return OPTIONS; // a missing value
            value = words[i + 1]!;
            width = 2;
          }
          const v = valueVerdict(spec, c, value);
          if (v !== null) return v;
          break;
        }
        if (spec.restShort?.includes(c)) {
          // (d): the rest of the word is this option's value; an inline character in it refuses
          const rest = w.slice(j + 1);
          if ([...rest].some((x) => spec.inlineShort.includes(x))) return EXPLICIT;
          break;
        }
        const pattern = spec.attached?.[c];
        if (pattern !== undefined) {
          j += 1 + (pattern.exec(w.slice(j + 1))?.[0].length ?? 0);
          continue;
        }
        if (spec.endShort?.includes(c)) ended = true;
        else if (!(spec.flagShort.includes(c) || (spec.flagShort === "*" && /^[A-Za-z]$/.test(c)))) return OPTIONS; // an unknown short option
        j++;
      }
      i += width;
      if (ended) return { kind: "operand", at: i };
      continue;
    }
    break;
  }
  return { kind: "operand", at: i };
}

/** The script operand at `i`: missing is unclear; a stdin form or an inline subcommand is explicit. */
function operandOutcome(words: readonly string[], i: number, spec?: Spec): Outcome {
  if (i >= words.length) return "unclear";
  const w = words[i]!;
  if (isStdinOperand(w)) return "explicit";
  if (spec?.inlineSubcommands?.includes(w.toLowerCase()) === true) return "explicit";
  return "allow";
}

/** The outcome of an invocation with `words` (after the command word) under `spec`. */
function parseOutcome(words: readonly string[], spec: Spec): Outcome {
  const s = scanOptions(words, spec);
  return s.kind === "done" ? s.outcome : operandOutcome(words, s.at, spec);
}

/** deno: top-level options, then a subcommand; `eval` and `repl` are inline; `run` needs a script. */
function denoOutcome(words: readonly string[]): Outcome {
  const s = scanOptions(words, DENO_TOP);
  if (s.kind === "done") return s.outcome === "allow" ? "unclear" : s.outcome;
  if (s.at >= words.length) return "unclear";
  const sub = words[s.at]!;
  const name = sub.toLowerCase();
  if (name === "eval" || name === "repl") return "explicit";
  if (name === "run") return parseOutcome(words.slice(s.at + 1), DENO_RUN);
  return isStdinOperand(sub) ? "explicit" : "allow";
}

/** bun: like node, plus `bun run <script>`; `repl`, `eval` and `exec` (a Bun shell script) are inline. */
function bunOutcome(words: readonly string[], afterRun = false): Outcome {
  const s = scanOptions(words, BUN);
  if (s.kind === "done") return s.outcome;
  if (s.at >= words.length) return "unclear";
  const sub = words[s.at]!;
  const name = sub.toLowerCase();
  if (name === "repl" || name === "eval" || name === "exec") return "explicit";
  if (name === "run" && !afterRun) return bunOutcome(words.slice(s.at + 1), true);
  return isStdinOperand(sub) ? "explicit" : "allow";
}

/** tclsh: `[-encoding name] [fileName args]`; no file reads stdin. */
function tclshOutcome(words: readonly string[]): Outcome {
  let i = 0;
  if (words[0]?.toLowerCase() === "-encoding") {
    if (words.length < 2) return "options";
    const v = words[1]!;
    if (isStdinOperand(v)) return "explicit";
    if (isDash(v[0])) return "options";
    i = 2;
  }
  if (i >= words.length) return "unclear";
  const w = words[i]!;
  if (isStdinOperand(w)) return "explicit";
  return w.startsWith("-") ? "options" : "allow";
}

/**
 * PowerShell: parameters by unambiguous prefix, any case, introduced by `-`
 * or a dash look-alike, and for PowerShell 7 (`pwsh`) also by `/`;
 * `-Command`, `-EncodedCommand`,
 * `-CommandWithArgs` and `-NoExit` are inline.
 *
 * P4B-16d (D51(i)): the rule reads a word the way upstream's
 * `CommandLineParameterParser.GetSwitchKey` does. The word is trimmed first
 * (.NET `Trim()`: Unicode white space, U+0085 and U+00A0 included, so
 * `" -c"` and `"/c "` are switches), and `/` is a switch prefix as well as a
 * dash (on every platform). A `/` word is a parameter only when its name is
 * one this rule knows (an inline, `file`, value or flag name, alias or
 * prefix); any other `/` word is a path, as upstream falls through to the
 * file for it (`pwsh /tmp/x.ps1` is asked, not refused). The same test
 * decides whether a consumed option value is itself a switch and drives the
 * later-word scan. Accepted false refusals: `pwsh -wd /c …` (a directory
 * named `/c`), a script literally named `/e` (or any `/` word that names a
 * switch, such as `/v`, `/so`, `/sshs`). The trim is exactly .NET's
 * `Char.IsWhiteSpace` set and nothing more: trimming a character PowerShell
 * keeps (U+FEFF, U+200B) would be an allowance, not a false refusal, for
 * Windows PowerShell, which runs an unrecognised first word as the command.
 * The trimming is PowerShell's alone: `sh " -c"`, `python3 " -c"` and
 * `node " -e"` name a script there.
 *
 * Windows PowerShell (`powershell`) takes its first unrecognised word as
 * `-Command`, so any positional refuses. Its parser is closed source and its
 * parameter names and minimum prefixes are not pwsh's, so the rule reads a
 * switch there only with a raw leading dash, untrimmed (fix round 4, T1):
 * anything else (`/File`, `" -File"`, `/l`) is the command and refuses. The
 * checks of this card that only add refusals apply to it too: the
 * unmodelled names, the `:` line, the trimmed tests on consumed values and
 * stdin, and an unclassifiable option counting as explicit in `classify`.
 *
 * Fix round 1: upstream switches the rule does not model (the server modes,
 * which read a PSRP session from stdin, and the Windows-only or DEBUG
 * `-v2socketservermode`, `-token`, `-utctimestamp`,
 * `-removeworkingdirectorytrailingcharacter`, `-isswait`) are matched by
 * upstream's own minimum prefix, before the value options, and refuse as an
 * unknown option does, whether spelled with a dash or `/`. So `-s` and `-se`
 * are `-ServerMode` (refused), and `-SettingsFile` needs at least
 * `-settings`, as upstream's `MatchSwitch(…, "settingsfile", "settings")`.
 */
const prefixOf = (n: string, full: string) => n.length > 0 && full.startsWith(n);
const PWSH_INLINE = ["command", "encodedcommand", "commandwithargs", "noexit"];
const PWSH_INLINE_ALIASES = ["c", "e", "ec", "enc", "cwa", "noe"];
const PWSH_VALUES = ["executionpolicy", "configurationname", "configurationfile", "custompipename", "outputformat", "inputformat", "workingdirectory", "windowstyle", "psconsolefile", "encodedarguments"];
const PWSH_VALUE_ALIASES = ["ex", "ep", "config", "o", "of", "if", "inp", "wd", "settings", "w", "win", "ea"];
const PWSH_FLAGS = ["nologo", "noprofile", "noninteractive", "interactive", "login", "mta", "sta", "noprofileloadtime", "help", "version"];
const PWSH_FLAG_ALIASES = ["nol", "nop", "noni", "i", "l", "h", "?", "v"];
/** Upstream switches the rule does not model, with upstream's shortest accepted prefix (`MatchSwitch`'s third argument). */
const PWSH_UNMODELLED: ReadonlyArray<readonly [string, string]> = [
  ["socketservermode", "so"],
  ["servermode", "s"],
  ["namedpipeservermode", "nam"],
  ["sshservermode", "sshs"],
  ["v2socketservermode", "v2so"],
  ["token", "to"],
  ["utctimestamp", "utc"],
  ["removeworkingdirectorytrailingcharacter", "removeworkingdirectorytrailingcharacter"],
  ["isswait", "isswait"],
];

/** .NET `Char.IsWhiteSpace`, exactly: U+0009-U+000D, U+0085, and the Zs, Zl and Zp characters. */
const DOTNET_WS = "\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const DOTNET_TRIM = new RegExp(`^[${DOTNET_WS}]+|[${DOTNET_WS}]+$`, "g");
/** .NET `String.Trim()`. */
const pwshTrim = (w: string) => w.replace(DOTNET_TRIM, "");

const isPwshFileParam = (name: string) => name === "f" || prefixOf(name, "file");
const isPwshValueParam = (name: string) =>
  PWSH_VALUE_ALIASES.includes(name) || PWSH_VALUES.some((f) => prefixOf(name, f)) || (name.length >= "settings".length && prefixOf(name, "settingsfile"));
const isPwshFlagParam = (name: string) => PWSH_FLAG_ALIASES.includes(name) || PWSH_FLAGS.some((f) => prefixOf(name, f));
const isPwshUnmodelledParam = (name: string) => PWSH_UNMODELLED.some(([full, min]) => name.length >= min.length && prefixOf(name, full));

/**
 * The lower-case parameter name of a PowerShell word after trimming, or
 * null: a dash-led word (`-`, `--` or a dash look-alike) always names one
 * (an unknown name is classified by the caller), a `/` word only when the
 * name is known (else it is a path); a lone `-` is the stdin operand.
 */
function pwshParamName(word: string): string | null {
  const w = pwshTrim(word);
  if (w[0] === "/") {
    const name = w.slice(1).split(":")[0]!.toLowerCase();
    return isPwshInlineParam(name) || isPwshUnmodelledParam(name) || isPwshFileParam(name) || isPwshValueParam(name) || isPwshFlagParam(name) ? name : null;
  }
  return rawDashParamName(w);
}

/** A stdin form as written or after PowerShell's trim (`" -"`); a word that trims to nothing is a file name upstream. */
function isPwshStdin(word: string): boolean {
  if (isStdinOperand(word)) return true;
  const w = pwshTrim(word);
  return w !== "" && isStdinOperand(w);
}

/** Whether `name` is an inline PowerShell parameter (by alias or unambiguous prefix). */
function isPwshInlineParam(name: string): boolean {
  return PWSH_INLINE_ALIASES.includes(name) || PWSH_INLINE.some((f) => prefixOf(name, f));
}

/**
 * Windows PowerShell's switch reading (fix round 4, T1): a switch only with a
 * raw leading dash (or dash look-alike), untrimmed, as `847380d` read it.
 */
function rawDashParamName(w: string): string | null {
  if (!isDash(w[0]) || w === "-") return null;
  return w.slice(isDash(w[1]) ? 2 : 1).split(":")[0]!.toLowerCase();
}

function pwshOutcome(words: readonly string[], positionalIsCommand: boolean): Outcome {
  let i = 0;
  while (i < words.length) {
    const name = positionalIsCommand ? rawDashParamName(words[i]!) : pwshParamName(words[i]!);
    if (name === null) break;
    if (name === "") return "options";
    if (isPwshInlineParam(name)) return "explicit";
    // Before the flags: `-s` is -ServerMode upstream, not a prefix of -Sta.
    // It also precedes the value options, as upstream's checks do. With the
    // `settings` floor on -SettingsFile no value option starts with `s`, so
    // only the order against the flags is pinned by a row.
    if (isPwshUnmodelledParam(name)) return "options";
    // R1 (fix round 2): PowerShell does not split a switch word at ":".
    // MatchSwitch is a prefix test on the whole key, so `/f:` or `/nop:x`
    // names no switch. Windows PowerShell then runs it, and the words after
    // it, as the command. Any non-inline switch word with ":" refuses as an
    // unknown option. Inline words with ":" (`-c:x`) were refused above, and
    // for pwsh, where the word would be the file, that is a false refusal.
    if (pwshTrim(words[i]!).includes(":")) return "options";
    if (isPwshFileParam(name)) {
      if (i + 1 >= words.length) return "options";
      const v = words[i + 1]!;
      return isPwshStdin(v) ? "explicit" : pwshParamName(v) !== null ? "options" : "allow";
    }
    if (isPwshValueParam(name)) {
      if (i + 1 >= words.length) return "options";
      const v = words[i + 1]!;
      if (isPwshStdin(v)) return "explicit";
      if (pwshParamName(v) !== null) return "options"; // (a), as PowerShell reads a switch
      i += 2;
      continue;
    }
    if (isPwshFlagParam(name)) {
      i++;
      continue;
    }
    return "options";
  }
  if (i >= words.length) return "unclear";
  // Windows PowerShell's first positional is -Command; pwsh's is -File
  if (positionalIsCommand) return "explicit";
  return isPwshStdin(words[i]!) ? "explicit" : "allow";
}

// ---------------------------------------------------------------------------
// Dispatchers, wrappers and the later-word scan

interface Hit {
  interpreter: string;
  /** An explicit inline form (see the module comment); the later-word scan refuses only for these. */
  explicit: boolean;
}
type Verdict = Hit | null;
interface Ctx {
  calls: number;
}

const hit = (interpreter: string, explicit: boolean): Hit => ({ interpreter, explicit });

/** env: skip options and NAME=value words (also after `--`), then classify the command. */
function envRule(name: string, rest: readonly string[], depth: number, ctx: Ctx): Verdict {
  let i = 0;
  let optionsEnded = false;
  while (i < rest.length) {
    const w = rest[i]!;
    if (!optionsEnded) {
      if (w === "--") {
        optionsEnded = true;
        i++;
        continue;
      }
      if (w === "-") {
        i++;
        continue;
      }
      if (w.startsWith("--")) {
        const eq = w.indexOf("=");
        const opt = eq === -1 ? w.slice(2) : w.slice(2, eq);
        if (["ignore-environment", "null", "debug", "help", "version", "list-signal-handling", "block-signal", "default-signal", "ignore-signal"].includes(opt)) {
          i++;
          continue;
        }
        if (["unset", "chdir"].includes(opt)) {
          if (eq === -1 && i + 1 >= rest.length) return hit(name, false);
          i += eq === -1 ? 2 : 1;
          continue;
        }
        if (opt === "split-string") return hit(name, true);
        return hit(name, false); // --argv0, anything else
      }
      if (w.length > 1 && w[0] === "-") {
        let consumedNext = false;
        for (let j = 1; j < w.length; j++) {
          const c = w[j]!;
          if (c === "i" || c === "0" || c === "v") continue;
          if (c === "u" || c === "C" || c === "P") {
            if (j + 1 >= w.length) {
              if (i + 1 >= rest.length) return hit(name, false);
              consumedNext = true;
            }
            break;
          }
          if (c === "S") return hit(name, true); // runs a split string
          return hit(name, false); // -a, anything else
        }
        i += consumedNext ? 2 : 1;
        continue;
      }
    }
    // env treats every word with "=" before the command as an assignment, after "--" too
    if (w.includes("=")) {
      // NODE_OPTIONS reaches every node the command starts (npm, a `#!` script, node itself)
      if (w.startsWith("NODE_OPTIONS=") && nodeOptionsRefused(w.slice("NODE_OPTIONS=".length))) return hit("node", true);
      i++;
      continue;
    }
    break;
  }
  if (i >= rest.length) return null; // prints the environment
  return classify(rest.slice(i), depth + 1, ctx);
}

/** Short option characters and long names before a wrapper's first operand, with `values` consuming their value. */
function leadingOptions(rest: readonly string[], values: string): { shorts: string[]; longs: string[]; operands: number } {
  const shorts: string[] = [];
  const longs: string[] = [];
  let i = 0;
  while (i < rest.length) {
    const w = rest[i]!;
    if (w === "--") {
      i++;
      break;
    }
    if (w.startsWith("--")) {
      longs.push(w.slice(2).split("=")[0]!.toLowerCase());
      i++;
      continue;
    }
    if (w.length > 1 && w[0] === "-") {
      let next = false;
      for (let j = 1; j < w.length; j++) {
        const c = w[j]!;
        shorts.push(c);
        if (values.includes(c)) {
          next = j + 1 >= w.length;
          break;
        }
      }
      i += next ? 2 : 1;
      continue;
    }
    break;
  }
  return { shorts, longs, operands: Math.max(0, rest.length - i) };
}

/** Whether the wrapper runs a shell itself, by an option or by position (`watch <string>`, bare `su`, `script` without a command). */
function wrapperRunsShell(name: string, rest: readonly string[]): boolean {
  if (wrapperShellOption(name, rest)) return true;
  switch (name) {
    case "su":
    case "runuser":
      return true;
    case "script":
      return leadingOptions(rest, "FtTBIOmoE").operands < 2;
    case "watch": {
      const o = leadingOptions(rest, "nq");
      return !(o.shorts.includes("x") || o.longs.includes("exec"));
    }
    default:
      return false;
  }
}

/**
 * Whether the wrapper runs a shell because of an OPTION (`su -c`, `sudo -s`,
 * `doas -s`, `flock -c`, `script -c`). The later-word scan refuses on these
 * only (review R4); positional forms are left out there so `gh run watch
 * 123` and `npm run watch` stay allowed.
 */
function wrapperShellOption(name: string, rest: readonly string[]): boolean {
  switch (name) {
    case "su":
    case "runuser": {
      const o = leadingOptions(rest, "sgwuP");
      return o.shorts.includes("c") || o.longs.includes("command") || o.longs.includes("session-command");
    }
    case "sudo": {
      const o = leadingOptions(rest, "ugpCDrtUTRh");
      return o.shorts.some((c) => c === "s" || c === "i") || o.longs.some((l) => l === "shell" || l === "login");
    }
    case "doas":
      return leadingOptions(rest, "uC").shorts.includes("s");
    case "flock":
      return rest.some((w) => (w.length > 1 && w[0] === "-" && w[1] !== "-" && w.includes("c")) || w === "--command" || w.startsWith("--command="));
    case "script": {
      const o = leadingOptions(rest, "FtTBIOmoE");
      return o.shorts.includes("c") || o.longs.includes("command");
    }
    default:
      return false;
  }
}

/** Most later words a wrapper or the later-word scan classifies before refusing. */
const MAX_SCAN_HITS = 64;

function wrapperRule(name: string, rest: readonly string[], depth: number, ctx: Ctx): Verdict {
  if (wrapperRunsShell(name, rest)) return hit(name, true);
  // D25: any later word that names an interpreter refuses; an explicit inline form there is explicit here too
  let first: string | null = null;
  let hits = 0;
  for (let j = 0; j < rest.length; j++) {
    const b = baseName(rest[j]!);
    if (familyOf(b) === undefined) continue;
    first ??= b;
    if (++hits > MAX_SCAN_HITS) return hit(b, true);
    const r = classify(rest.slice(j), depth + 1, ctx);
    if (r?.explicit === true) return r;
  }
  if (first !== null) return hit(first, false);
  // a later dispatcher or wrapper (sudo env -S …, nice script …) is classified in turn
  for (let j = 0; j < rest.length; j++) {
    const b = baseName(rest[j]!);
    if (ENV_NAMES.has(b) || MULTI_CALL.has(b) || WRAPPERS.has(b)) return classify(rest.slice(j), depth + 1, ctx);
  }
  return null;
}

/**
 * Programs with an option that runs a shell string: `npx -c`, `npm exec|x
 * -c`, `pnpm exec|dlx -c`/`--shell-mode`, `nix-shell --run`. The subcommand
 * and the option are looked for anywhere (review R5: an option value in
 * front, `npm --prefix . exec -c x`, must not hide `exec`).
 */
function runsShellString(name: string, rest: readonly string[]): boolean {
  const call = (w: string) => w === "-c" || w === "--call" || w.startsWith("--call=");
  const shellMode = (w: string) => call(w) || w === "--shell-mode";
  switch (name) {
    case "npx":
      return launcherOptionsHave(rest, 0, call);
    case "npm":
      return subcommandShell(rest, ["exec", "x"], call);
    case "pnpm":
      return subcommandShell(rest, ["exec", "dlx"], shellMode);
    case "nix-shell":
      return rest.some((w) => w === "--run" || w === "--command" || w.startsWith("--run=") || w.startsWith("--command="));
    default:
      return false;
  }
}

/** Launcher options known to take no value (npx, npm, pnpm). */
const LAUNCHER_BOOLEANS: ReadonlySet<string> = new Set([
  "-y",
  "--yes",
  "-n",
  "--no",
  "-q",
  "--quiet",
  "-s",
  "--silent",
  "--no-install",
  "--ignore-existing",
  "-r",
  "--recursive",
  "--parallel",
]);

/**
 * Review S2 and C1: whether the launcher's OWN options, from `words[from]`
 * up to the first command word or `--`, include one `inline` matches. A
 * word right after an option written without `=` that is not a known
 * boolean is a possible value, and reading goes on past it (D50: where it
 * is unclear whether an option takes a value, assume it does; an unknown
 * option in front of the command word can then cost a false refusal). An
 * option of the command being run (`npx wrangler deploy -c
 * wrangler.toml`) is not the launcher's.
 */
function launcherOptionsHave(words: readonly string[], from: number, inline: (w: string) => boolean): boolean {
  let mayBeValue = false;
  for (let i = from; i < words.length; i++) {
    const w = words[i]!;
    if (w === "--") return false;
    if (!w.startsWith("-")) {
      if (!mayBeValue) return false; // the command word
      mayBeValue = false;
      continue;
    }
    if (inline(w)) return true;
    mayBeValue = !w.includes("=") && !LAUNCHER_BOOLEANS.has(w);
  }
  return false;
}

/**
 * Review R5/S2: `npm … exec|x …` and `pnpm … exec|dlx …`. The subcommand is
 * the first word that is neither an option nor the word right after an
 * option written without `=` (a possible value: `npm --prefix . exec`).
 * Refuses when an inline option stands before it or among the launcher
 * options right after it.
 */
function subcommandShell(words: readonly string[], subs: readonly string[], inline: (w: string) => boolean): boolean {
  for (let k = 0; k < words.length; k++) {
    const w = words[k]!;
    if (w === "--") return false;
    if (w.startsWith("-")) {
      if (inline(w)) return true;
      continue;
    }
    if (subs.includes(w.toLowerCase())) return launcherOptionsHave(words, k + 1, inline);
    const prev = words[k - 1];
    // a possible option value; otherwise this is another subcommand (`npm install x -c`)
    if (prev === undefined || !prev.startsWith("-") || prev.includes("=")) return false;
  }
  return false;
}

const SHELL_STRING_PROGRAMS: ReadonlySet<string> = new Set(["npx", "npm", "pnpm", "nix-shell"]);

/**
 * D50, for any program that is not an interpreter, dispatcher or wrapper.
 * At each later word:
 * - naming an interpreter or `env`: classify the suffix starting there and
 *   refuse for an explicit inline form; right after a `--` separator the
 *   word is certainly the command, so any refusal there counts (review R9:
 *   `op run -- sh`);
 * - naming a wrapper or a shell-string program: refuse when it runs a shell
 *   through an option (review R4: `op run -- su -c …`, `… npx -c …`).
 */
function laterWordScan(rest: readonly string[], depth: number, ctx: Ctx): Verdict {
  let hits = 0;
  for (let j = 0; j < rest.length; j++) {
    const b = baseName(rest[j]!);
    if (WRAPPERS.has(b) || SHELL_STRING_PROGRAMS.has(b)) {
      // counted in the same bound, so a long run of such words stays linear (review S1)
      if (++hits > MAX_SCAN_HITS) return hit(b, true);
      const after = rest.slice(j + 1);
      if (wrapperShellOption(b, after) || runsShellString(b, after)) return hit(b, true);
    }
    if (!ENV_NAMES.has(b) && familyOf(b) === undefined) continue;
    if (++hits > MAX_SCAN_HITS) return hit(b, true);
    const r = classify(rest.slice(j), depth + 1, ctx);
    if (r === null) continue;
    if (r.explicit || (j > 0 && rest[j - 1] === "--")) return hit(r.interpreter, true);
  }
  return null;
}

/**
 * Review R3: whether any word of `words` is an inline option of `family`
 * (a short cluster holding an inline character, an inline long name, a
 * PowerShell inline parameter) or a stdin form. Used when the family's
 * options could not be classified, so an unknown option cannot hide a
 * later `-e` from the later-word scan.
 */
function laterInlineWord(family: Family, words: readonly string[]): boolean {
  const spec = family.kind === "spec" ? family.spec : family.kind === "bun" ? BUN : family.kind === "deno" ? DENO_RUN : null;
  for (const w of words) {
    if (isStdinOperand(w)) return true;
    if (family.kind === "pwsh") {
      if (isPwshStdin(w)) return true;
      const name = pwshParamName(w);
      if (name !== null && isPwshInlineParam(name)) return true;
      continue;
    }
    if (spec === null) continue;
    if (w.startsWith("--")) {
      const name = w.slice(2).split("=")[0]!.toLowerCase();
      if (spec.inlineLong.includes(name)) return true;
      if (spec.inlineLongPrefixes?.some((x) => name.replace(/_/g, "-").startsWith(x)) === true) return true;
    } else if (w.length > 1 && (w[0] === "-" || (spec.plus === true && w[0] === "+"))) {
      if ([...w.slice(1)].some((c) => spec.inlineShort.includes(c))) return true;
    }
  }
  return false;
}

/** Classifies `words` (`words[0]` names the command). */
function classify(words: readonly string[], depth: number, ctx: Ctx): Verdict {
  ctx.calls++;
  const name = baseName(words[0]!);
  if (name === "") return hit(UNCLASSIFIED, true);
  if (depth > MAX_DEPTH || ctx.calls > MAX_CALLS) return hit(name, true);
  const rest = words.slice(1);
  if (ENV_NAMES.has(name)) return envRule(name, rest, depth, ctx);
  if (MULTI_CALL.has(name)) {
    if (rest.length === 0) return null;
    if (rest[0]!.startsWith("-")) return hit(name, false);
    return classify(rest, depth + 1, ctx);
  }
  if (WRAPPERS.has(name)) return wrapperRule(name, rest, depth, ctx);
  const family = familyOf(name);
  if (family !== undefined) {
    let outcome: Outcome;
    switch (family.kind) {
      case "spec":
        outcome = parseOutcome(rest, family.spec);
        break;
      case "deno":
        outcome = denoOutcome(rest);
        break;
      case "bun":
        outcome = bunOutcome(rest);
        break;
      case "tclsh":
        outcome = tclshOutcome(rest);
        break;
      case "pwsh":
        outcome = pwshOutcome(rest, family.positionalIsCommand);
        break;
    }
    if (outcome === "allow") return null;
    // options it could not classify: explicit when an inline option follows anyway (review R3).
    // P4B-16d S1: for Windows PowerShell an option it cannot classify is the start of
    // the command (its first unrecognised word is -Command), so it is explicit and the
    // later-word scan refuses it too (`op run powershell /so calc`). Cost: a command line
    // with the word `powershell` followed by an option the rule does not know is refused,
    // e.g. `brew install powershell --cask` (`brew install --cask powershell` is not).
    if (outcome === "options") return hit(name, (family.kind === "pwsh" && family.positionalIsCommand) || laterInlineWord(family, rest));
    return hit(name, outcome === "explicit");
  }
  if (runsShellString(name, rest)) return hit(name, true);
  return laterWordScan(rest, depth, ctx);
}

/**
 * D25: `null` when the command does not run inline interpreter code, else
 * `{ interpreter }` (the lower-case basename the rule stopped at, or
 * `"unclassified"` for malformed input). Pure; never throws; reads each
 * `argv` element once.
 */
export function inlineInterpreter(program: string, argv: readonly string[]): InlineInterpreter | null {
  try {
    if (typeof program !== "string" || !Array.isArray(argv)) return { interpreter: UNCLASSIFIED };
    const words: unknown[] = Array.from(argv as readonly unknown[]);
    if (words.length === 0 || !words.every((w) => typeof w === "string")) return { interpreter: UNCLASSIFIED };
    const list = words as string[];
    const rest = list.slice(1);
    // argv[0] first: a multi-call binary dispatches on it; a leading "-" marks a login shell (bash reads any number)
    const arg0 = baseName(list[0]!).replace(/^-+/, "");
    if (arg0 !== "") {
      const byArg0 = classify([arg0, ...rest], 0, { calls: 0 });
      if (byArg0 !== null) return { interpreter: byArg0.interpreter };
    }
    if (baseName(program) === "") return { interpreter: UNCLASSIFIED };
    const byProgram = classify([program, ...rest], 0, { calls: 0 });
    return byProgram === null ? null : { interpreter: byProgram.interpreter };
  } catch {
    return { interpreter: UNCLASSIFIED };
  }
}
