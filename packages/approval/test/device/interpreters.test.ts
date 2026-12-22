// SPDX-License-Identifier: BUSL-1.1
/**
 * P4B-07 (plan D25): the interpreter refusal rule (the device policy
 * check's cases are in `device-policy.test.ts`).
 *
 * `inlineInterpreter(program, argv)` is pure and table-driven here. A row is
 * `[argv, verdict]` (the program is `argv[0]` when it is absolute, else
 * `/usr/bin/<argv[0]>`) or `[program, argv, verdict]`; the verdict is `null`
 * (allowed) or the lower-case basename the rule names. The rule is best
 * effort (the shown argv is the real control, R17), but it fails closed:
 * whatever it cannot classify confidently is refused.
 */
import { describe, expect, it } from "vitest";
import { inlineInterpreter } from "../../src/device/interpreters";

type Verdict = string | null;
type Row = readonly [readonly string[], Verdict] | readonly [string, readonly string[], Verdict];

const A = null; // allowed

/** The D25 table and the refinements of the card brief. Every row is one case. */
const TABLE: readonly Row[] = [
  // -- the card's named cases
  [["sh", "-c", "echo $X"], "sh"],
  [["bash", "-lc", "deploy"], "bash"],
  [["bash"], "bash"], // no operand: reads stdin
  [["bash", "deploy.sh"], A],
  [["/usr/bin/env", "-i", "FOO=1", "python3", "-c", "print(1)"], "python3"],
  [["env", "node", "script.js"], A],
  [["python3.12", "-"], "python3.12"],
  [["node", "--eval", "1"], "node"],
  [["deno", "eval", "1"], "deno"],
  [["perl", "-E", "say 1"], "perl"],
  [["pwsh", "-EncodedCommand", "AAAA"], "pwsh"],
  [["sudo", "sh", "-c", "x"], "sh"],
  [["timeout", "5", "bash", "-c", "x"], "bash"],
  [["xargs", "sh"], "sh"],
  [["wrangler", "deploy"], A],

  // -- shells: combined short options, values before -c, --, stdin forms
  [["bash", "-xec", "x"], "bash"],
  [["bash", "-x", "deploy.sh"], A],
  [["bash", "-s"], "bash"],
  [["bash", "-s", "deploy.sh"], "bash"], // -s reads commands from stdin; operands are positional parameters
  [["bash", "-o", "pipefail", "deploy.sh"], A],
  [["bash", "-o", "pipefail"], "bash"],
  [["bash", "-O", "extglob", "-c", "x"], "bash"],
  [["bash", "+o", "history", "deploy.sh"], A],
  [["bash", "--norc", "deploy.sh"], A],
  [["bash", "--login", "deploy.sh"], A],
  [["bash", "--rcfile", "rc.sh", "deploy.sh"], A],
  [["bash", "--rcfile", "rc.sh"], "bash"],
  [["bash", "--frobnicate", "deploy.sh"], "bash"], // an unknown long option: not classified, refused
  [["bash", "--", "deploy.sh"], A],
  [["bash", "--"], "bash"],
  [["bash", "-"], "bash"],
  [["bash", "--", "-"], "bash"],
  [["bash", "/dev/stdin"], "bash"],
  [["bash", "/dev/fd/63"], "bash"], // process substitution
  [["sh", "/proc/self/fd/0"], "sh"],
  [["bash", "-x", "/DEV/STDIN"], "bash"],
  [["zsh", "-c", "x"], "zsh"],
  [["zsh", "--shinstdin"], "zsh"],
  [["dash", "-ec", "x"], "dash"],
  [["ksh", "-c", "x"], "ksh"],
  [["mksh", "build.sh"], A],
  [["ash", "-c", "x"], "ash"],
  [["fish", "-c", "x"], "fish"],
  [["fish", "-C", "x", "deploy.fish"], "fish"], // --init-command is code
  [["fish", "--command=x"], "fish"],
  [["fish", "deploy.fish"], A],
  [["csh", "-f", "script.csh"], A],
  [["tcsh", "-t"], "tcsh"], // reads one line from stdin
  [["tcsh", "-c", "x"], "tcsh"],

  // -- basenames: case, trailing slashes, an empty or separator-only program, arg0
  [["/bin/BASH", "-c", "x"], "bash"],
  [["/bin/Sh", "deploy.sh"], A],
  ["/usr/local/bin/bash/", ["bash", "-c", "x"], "bash"],
  ["/", ["/"], "unclassified"],
  ["///", ["x"], "unclassified"],
  ["/bin/sh", ["-sh"], "sh"], // a login shell's arg0
  ["/opt/tool", ["bash", "-c", "x"], "bash"], // a multi-call binary picks by arg0
  ["/bin/bash", ["deploy", "x.sh"], A],
  ["/bin/busybox", ["sh", "-c", "x"], "sh"],
  [["busybox", "sh", "-c", "x"], "sh"],
  [["busybox", "ls"], A],
  [["busybox", "--install"], "busybox"],

  // -- python, versioned names
  [["python3", "-c", "x"], "python3"],
  [["python3", "manage.py", "migrate"], A],
  [["python3"], "python3"],
  [["python", "-Ic", "x"], "python"],
  [["python", "-W", "ignore", "script.py"], A],
  [["python", "-Wignore", "script.py"], A],
  [["python", "-m", "http.server"], A],
  [["python", "-mhttp.server"], A],
  [["python3", "-i", "script.py"], "python3"], // stays interactive on stdin
  [["Python3.11", "/dev/stdin"], "python3.11"],
  [["pypy3", "-c", "x"], "pypy3"],
  [["pypy", "script.py"], A],
  [["python3", "-X", "dev", "-c", "x"], "python3"],
  [["python3", "--version"], "python3"], // no operand: refused (fail closed)

  // -- node family
  [["node", "-e", "1"], "node"],
  [["node", "-p", "1"], "node"],
  [["node", "-pe", "1"], "node"],
  [["node", "--print=1"], "node"],
  [["node", "script.js"], A],
  [["node", "--no-warnings", "script.js"], A],
  [["node", "--inspect-brk", "script.js"], "node"], // node's debugger: code from the inspector, not from a file
  [["node", "-r", "dotenv/config", "script.js"], A],
  [["node", "--import=./register.js", "script.js"], A],
  [["node", "--import", "data:text/javascript,process.exit(1)", "script.js"], "node"],
  [["node", "--experimental-loader=DATA:text/javascript,x", "script.js"], "node"],
  [["node", "--run", "build"], A],
  [["node"], "node"],
  [["node", "-"], "node"],
  [["node", "-i"], "node"],
  [["node", "--frobnicate", "script.js"], "node"],
  [["nodejs", "-e", "1"], "nodejs"],
  [["deno", "run", "main.ts"], A],
  [["deno", "run", "-A", "main.ts"], A],
  [["deno", "run", "--allow-net=example.com", "main.ts"], A],
  [["deno", "run", "-c", "deno.json", "main.ts"], A],
  [["deno", "run", "-"], "deno"],
  [["deno", "run"], "deno"],
  [["deno", "repl"], "deno"],
  [["deno"], "deno"],
  [["deno", "task", "build"], A],
  [["deno", "main.ts"], A],
  [["bun", "-e", "1"], "bun"],
  [["bun", "--print", "1"], "bun"],
  [["bun", "run", "script.ts"], A],
  [["bun", "script.ts"], A],
  [["bun", "repl"], "bun"],
  [["bun", "install"], A],

  // -- ruby, perl, php, lua, osascript, powershell, R
  [["ruby", "-e", "1"], "ruby"],
  [["ruby", "script.rb"], A],
  [["ruby", "-Ilib", "script.rb"], A],
  [["ruby", "-I", "lib", "script.rb"], A],
  [["ruby", "-ne", "print"], "ruby"],
  [["ruby"], "ruby"],
  [["ruby3.3", "-e", "1"], "ruby3.3"],
  [["perl", "-e", "1"], "perl"],
  [["perl", "-ne", "print", "file"], "perl"],
  [["perl", "-lne", "print", "file"], "perl"],
  [["perl", "-Ce", "1"], "perl"],
  [["perl", "-w", "script.pl"], A],
  [["perl", "-MJSON", "script.pl"], A],
  [["perl", "-MPOSIX;system(1)", "script.pl"], "perl"],
  [["perl", "-i.bak", "-p", "script.pl", "file"], A],
  [["perl"], "perl"],
  [["perl5.30", "-e", "1"], "perl5.30"],
  [["php", "-r", "echo 1;"], "php"],
  [["php", "artisan", "migrate"], A],
  [["php", "-f", "script.php"], A],
  [["php", "-B", "x", "-R", "y"], "php"],
  [["php", "-a"], "php"],
  [["php"], "php"],
  [["lua", "-e", "x"], "lua"],
  [["lua5.4", "script.lua"], A],
  [["lua", "-l", "socket", "script.lua"], A],
  [["luajit", "script.lua"], A],
  [["luajit", "-e", "x"], "luajit"],
  [["lua"], "lua"],
  [["osascript", "-e", "x"], "osascript"],
  [["osascript", "-l", "JavaScript", "-e", "x"], "osascript"],
  [["osascript", "script.scpt"], A],
  [["osascript"], "osascript"],
  [["pwsh", "-c", "x"], "pwsh"],
  [["pwsh", "-Command", "x"], "pwsh"],
  [["pwsh", "-command", "x"], "pwsh"],
  [["pwsh", "-COM", "x"], "pwsh"], // an unambiguous prefix
  [["pwsh", "-e", "AAAA"], "pwsh"],
  [["pwsh", "-ec", "AAAA"], "pwsh"],
  [["pwsh", "-File", "script.ps1"], A],
  [["pwsh", "-NoProfile", "-File", "script.ps1"], A],
  [["pwsh", "-NoProfile", "-ExecutionPolicy", "Bypass", "script.ps1"], A],
  [["pwsh", "script.ps1"], A],
  [["pwsh", "-File", "-"], "pwsh"],
  [["pwsh", "-NoExit", "-File", "script.ps1"], "pwsh"], // stays interactive on stdin
  [["pwsh"], "pwsh"],
  [["powershell", "script.ps1"], "powershell"], // Windows PowerShell: the first positional is -Command
  [["Rscript", "-e", "1"], "rscript"],
  [["Rscript", "analysis.R"], A],
  [["Rscript", "--vanilla", "analysis.R"], A],
  [["R", "--no-save", "-e", "1"], "r"],
  [["R"], "r"],

  // -- env: options, NAME=value, -S, --, -u, -C, nesting
  [["env"], A],
  [["env", "FOO=1"], A],
  [["env", "FOO=1", "/bin/SH", "-c", "x"], "sh"],
  [["env", "-S", "bash -c x"], "env"],
  [["env", "-vS", "bash -c x"], "env"],
  [["env", "--split-string=bash -c x"], "env"],
  [["env", "-u", "HOME", "bash", "-c", "x"], "bash"],
  [["env", "-uHOME", "bash", "deploy.sh"], A],
  [["env", "--unset=HOME", "bash", "deploy.sh"], A],
  [["env", "-C", "/tmp", "bash", "deploy.sh"], A],
  [["env", "--chdir", "/tmp", "node", "-e", "1"], "node"],
  [["env", "--", "bash", "-c", "x"], "bash"],
  [["env", "-", "bash", "-c", "x"], "bash"],
  [["env", "-i", "--", "deploy.sh"], A],
  [["env", "-a", "sh", "/bin/busybox", "-c", "x"], "env"], // argv0 cannot be classified
  [["env", "--frobnicate", "bash"], "env"],
  [["env", "env", "env", "sh", "-c", "x"], "sh"],
  [["env", "-u"], "env"], // a missing option value

  // -- wrappers
  [["sudo", "bash", "deploy.sh"], "bash"], // any later interpreter word refuses
  [["sudo", "-u", "deploy", "wrangler", "deploy"], A],
  [["sudo", "-s"], "sudo"],
  [["sudo", "-i", "make"], "sudo"],
  [["sudo", "--login"], "sudo"],
  [["sudo", "env", "-S", "x"], "env"],
  [["sudo", "/usr/local/bin/node/", "x.js"], "node"],
  [["doas", "-s"], "doas"],
  [["nohup", "node", "server.js"], "node"],
  [["nice", "-n", "10", "make"], A],
  [["xargs", "-n1", "echo"], A],
  [["time", "python3", "x.py"], "python3"],
  [["stdbuf", "-oL", "bash", "x.sh"], "bash"],
  [["ionice", "-c3", "make"], A], // -c is ionice's own option
  [["caffeinate", "-i", "make"], A],
  [["watch", "make test"], "watch"], // run through sh -c
  [["watch", "-n", "2", "make test"], "watch"],
  [["watch", "-x", "make", "test"], A],
  [["script"], "script"],
  [["script", "-c", "make", "log"], "script"],
  [["script", "-q", "/dev/null", "make"], A],
  [["su", "-c", "x"], "su"],
  [["flock", "/tmp/lock", "-c", "make"], "flock"],
  [["flock", "/tmp/lock", "make"], A],
  [["arch", "-arm64", "bash", "-c", "x"], "bash"],
  [["sudo", "nice", "env", "-S", "x"], "env"],

  // -- fix round 1 (review p4b-07-rev, ruling D50)
  // 1. shells: D25 literally, any c or s in an option word before the operand; -o/-O take the next word only
  [["bash", "-oc", "pipefail", "x"], "bash"],
  [["sh", "-oc", "pipefail", "x"], "sh"],
  [["dash", "-oc", "errexit", "x"], "dash"],
  [["bash", "-Oc", "extglob", "x"], "bash"],
  [["bash", "+oc", "pipefail", "x"], "bash"],
  [["bash", "-euoc", "pipefail", "x"], "bash"],
  [["ksh", "-oc", "x"], "ksh"],
  [["bash", "-euo", "pipefail", "deploy.sh"], A],
  [["bash", "-oo", "pipefail", "errexit", "deploy.sh"], A],
  // 2. env: NAME=value words after --
  [["env", "--", "A=1", "sh", "-c", "x"], "sh"],
  [["env", "-i", "--", "A=b", "python3", "-c", "x"], "python3"],
  ["/usr/bin/env", ["x", "--", "A=1", "sh", "-c", "x"], "sh"],
  [["env", "-i", "--", "A=1", "bash", "deploy.sh"], A],
  // 3. node/deno: value options that a prefix used to swallow; rule (c)
  [["node", "--unhandled-rejections", "strict", "-e", "x"], "node"],
  [["node", "--max-http-header-size", "9000", "-e", "x"], "node"],
  [["node", "--trace-event-categories", "v8", "-e", "x"], "node"],
  [["node", "--trace-event-file-pattern", "x", "-p", "1"], "node"],
  [["node", "--stack-trace-limit", "5", "-e", "x"], "node"],
  [["node", "--experimental-config-file", "c.json", "-e", "x"], "node"],
  [["node", "--experimental-whatever", "s.js"], "node"], // prefix only, no "=": refused (c)
  [["node", "--trace-whatever", "s.js"], "node"],
  [["node", "--experimental-strip-types", "x.ts"], A],
  [["node", "--trace-warnings", "s.js"], A],
  [["node", "--max-old-space-size=4096", "s.js"], A],
  [["node", "--env-file=.env", "x.js"], A],
  [["node", "--no-deprecation", "s.js"], A],
  [["deno", "run", "--lock", "deno.lock", "-"], "deno"],
  [["deno", "run", "--lock", "deno.lock", "main.ts"], A],
  [["ruby", "--yjit-exec-mem-size", "64", "s.rb"], "ruby"],
  // 4. perl/ruby: attached values that hid an inline option; rule (d)
  [["perl", "-0e", "x"], "perl"],
  [["perl", "-de", "x"], "perl"],
  [["perl", "-Ve", "x"], "perl"],
  [["perl", "-0777", "-p", "s.pl"], A],
  [["perl", "-0x1F", "s.pl"], A],
  [["ruby", "-0e", "x"], "ruby"],
  [["ruby", "-We", "x"], "ruby"],
  [["ruby", "-W0e", "x"], "ruby"],
  [["ruby", "-Kue", "x"], "ruby"],
  [["ruby", "-T0e", "x"], "ruby"],
  [["ruby", "-Ku", "s.rb"], A],
  [["ruby", "-W0", "s.rb"], A],
  [["ruby", "-x", "s.rb"], A],
  // 5. stdin through an option value, and the shells' stdin options; rules (a) and (b)
  [["zsh", "-o", "shinstdin", "foo"], "zsh"],
  [["zsh", "-oshinstdin", "foo"], "zsh"],
  [["dash", "-o", "stdin", "foo"], "dash"],
  [["mksh", "-o", "STD_IN", "foo"], "mksh"],
  [["zsh", "+o", "SH-IN-STDIN", "foo"], "zsh"],
  [["bash", "--rcfile", "/dev/stdin", "-i", "deploy.sh"], "bash"],
  [["bash", "--init-file=/dev/stdin", "deploy.sh"], "bash"],
  [["node", "-r", "/dev/stdin", "script.js"], "node"],
  [["node", "--import", "/dev/stdin", "script.js"], "node"],
  [["deno", "run", "--preload", "/dev/stdin", "main.ts"], "deno"],
  [["python3", "-W", "-c", "s.py"], "python3"], // a value that starts with "-": refused (a)
  [["node", "--title", "-e", "s.js"], "node"],
  // 6. program options: a stdin operand
  [["php", "-f", "-"], "php"],
  [["php", "-f", "/dev/stdin"], "php"],
  [["php", "--file=/dev/stdin"], "php"],
  [["R", "-f", "/dev/stdin"], "r"],
  [["R", "--file=-"], "r"],
  [["Rscript", "--file=/dev/stdin"], "rscript"],
  [["Rscript", "--file=analysis.R"], A],
  // 7. any other program: an interpreter or env word later in argv, in an explicit inline form
  [["command", "sh", "-c", "x"], "sh"],
  [["xcrun", "sh", "-c", "x"], "sh"],
  [["op", "run", "--", "sh", "-c", "x"], "sh"],
  [["find", ".", "-exec", "sh", "-c", "x", ";"], "sh"],
  [["gtimeout", "5", "sh", "-c", "x"], "sh"],
  [["parallel", "sh", "-c", "x"], "sh"],
  [["direnv", "exec", ".", "sh", "-c", "x"], "sh"],
  [["mise", "exec", "--", "bash", "-c", "x"], "bash"],
  [["uv", "run", "python", "-c", "x"], "python"],
  [["pnpm", "exec", "node", "-e", "x"], "node"],
  [["docker", "run", "img", "sh", "-c", "x"], "sh"],
  [["ssh", "host", "sh", "-c", "x"], "sh"],
  [["op", "run", "--", "env", "-S", "sh -c x"], "env"],
  [["op", "run", "--", "python3", "-"], "python3"],
  [["genv", "-S", "sh -c x"], "genv"],
  [["brew", "install", "node"], A],
  [["gh", "release", "create", "--notes", "use bash"], A],
  [["op", "run", "--", "wrangler", "deploy"], A],
  [["op", "run", "--", "node", "script.js"], A],
  [["terraform", "apply", "-var", "x=python"], A],
  [["npm", "run", "deploy"], A],
  [["make", "deploy"], A],
  [["docker", "run", "img", "bash", "deploy.sh"], A],
  [["docker", "run", "img", "bash"], A], // no operand is not an explicit inline form
  // 8. version-suffixed names
  [["bash-5.2", "-c", "x"], "bash-5.2"],
  [["zsh-5.9", "-c", "x"], "zsh-5.9"],
  [["ksh93", "-c", "x"], "ksh93"],
  [["node22", "-e", "x"], "node22"],
  [["python3.13t", "-c", "x"], "python3.13t"],
  [["pythonw", "-c", "x"], "pythonw"],
  [["python3.12-config", "--cflags"], A],
  [["bash5", "deploy.sh"], A],
  [["r2", "-c", "x", "bin"], A], // a one-letter stem is never stripped to
  // 9. PowerShell dash look-alikes
  [["pwsh", "–Command", "x"], "pwsh"],
  [["pwsh", "—c", "x"], "pwsh"],
  [["pwsh", "―File", "-"], "pwsh"],
  [["pwsh", "-WorkingDirectory", "–c", "s.ps1"], "pwsh"],
  // 10. bun
  [["bun", "exec", "echo hi"], "bun"],
  [["bun", "-c", "-e", "x"], "bun"],
  // 11. modules and modes that read code from stdin or the command line
  [["python3", "-m", "code"], "python3"],
  [["python3", "-m", "timeit", "x"], "python3"],
  [["python3", "-mpdb", "s.py"], "python3"],
  [["perl", "-d", "script.pl"], "perl"],
  [["R", "CMD", "sh", "-c", "x"], "r"],
  [["php", "-d", "auto_prepend_file=/tmp/x", "artisan"], "php"],
  [["php", "-dAUTO_APPEND_FILE=/tmp/x", "artisan"], "php"],
  [["php", "--define", "allow_url_include=1", "artisan"], "php"],
  [["php", "-d", "memory_limit=1G", "artisan"], A],
  // 12. more interpreters and wrapper-style inline options
  [["tclsh"], "tclsh"],
  [["tclsh", "-"], "tclsh"],
  [["tclsh8.6", "/dev/stdin"], "tclsh8.6"],
  [["tclsh", "build.tcl"], A],
  [["tclsh", "-encoding", "utf-8", "build.tcl"], A],
  [["expect", "-c", "x"], "expect"],
  [["expect", "script.exp"], A],
  [["swift", "-e", "x"], "swift"],
  [["swift", "repl"], "swift"],
  [["swift", "build"], A],
  [["swift", "script.swift"], A],
  [["tsx", "-e", "x"], "tsx"],
  [["tsx", "script.ts"], A],
  [["ts-node", "-e", "x"], "ts-node"],
  [["npx", "-c", "x"], "npx"],
  [["npx", "--call=x"], "npx"],
  [["npm", "exec", "-c", "x"], "npm"],
  [["npm", "x", "--call", "x"], "npm"],
  [["nix-shell", "--run", "x"], "nix-shell"],
  [["nix-shell", "--command", "x"], "nix-shell"],
  [["nix-shell", "shell.nix"], A],
  [["awk", 'BEGIN{system("x")}'], A], // not covered: the program text is the argv the owner reads
  [["sed", "-e", "1e x"], A],
  [["git", "-c", "alias.x=!sh", "x"], A],
  // 18. false refusals, kept as documented behaviour
  [["node", "--test"], "node"],
  [["php", "-S", "localhost:8000"], "php"],
  [["sudo", "npm", "install", "-g", "node"], "node"],
  [["bash", "-", "script"], "bash"],

  // -- fix round 2 (review re-check 1)
  // R1. every spelling of a stdin path, as operand and as option value
  [["bash", "/dev/./stdin"], "bash"],
  [["bash", "//dev/stdin"], "bash"],
  [["bash", "/dev//stdin"], "bash"],
  [["bash", "/dev/stdin/"], "bash"],
  [["bash", "../../../../../../dev/stdin"], "bash"],
  [["bash", "dev/stdin"], "bash"],
  [["python3", "/dev/fd/../stdin"], "python3"],
  [["node", "/dev//fd/0"], "node"],
  [["sh", "/proc//self/./fd/0"], "sh"],
  [["sh", "/proc/thread-self/fd/0"], "sh"],
  [["bash", "/dev/tty"], "bash"],
  [["bash", "/DEV/TTY"], "bash"],
  [["node", "-r", "/dev/./stdin", "s.js"], "node"],
  [["bash", "--rcfile", "//dev/stdin", "-i", "d.sh"], "bash"],
  [["php", "-f", "/dev/fd/./0"], "php"],
  [["op", "run", "--", "bash", "/dev/./stdin"], "bash"],
  [["bash", "/home/u/dev/stdin.sh"], A],
  [["bash", "/dev/stdinx"], A],
  [["bash", "/dev/fd/x"], A],
  // R2. zsh +o no<option> sets the option
  [["zsh", "+o", "noshinstdin", "foo"], "zsh"],
  [["zsh", "+o", "nostdin", "foo"], "zsh"],
  [["zsh", "+o", "no_shin_stdin", "foo"], "zsh"],
  [["zsh", "-o", "noshinstdin", "foo"], "zsh"], // accepted false refusal
  [["zsh", "-o", "notify", "foo"], A],
  // R3. the later-word scan past an option the table does not know
  [["op", "run", "--", "node", "--zero-fill-buffers", "-e", "x"], "node"],
  [["op", "run", "--", "node", "--trace-gc", "-e", "x"], "node"],
  [["op", "run", "--", "node", "--title=-x", "-e", "x"], "node"],
  [["op", "run", "--", "bash", "--rcfile", "-x", "-c", "x"], "bash"],
  [["op", "run", "--", "python3", "-X-a", "-c", "x"], "python3"],
  [["op", "run", "--", "perl", "-I-x", "-e", "x"], "perl"],
  [["op", "run", "--", "ruby", "-I-x", "-e", "x"], "ruby"],
  [["op", "run", "--", "fish", "-ddebug", "-c", "x"], "fish"],
  [["op", "run", "--", "sudo", "node", "--zero-fill-buffers", "-e", "x"], "node"],
  [["command", "node", "--trace-gc", "-e", "x"], "node"],
  [["xcrun", "node", "--trace-gc", "--eval", "x"], "node"],
  [["find", ".", "-exec", "node", "--trace-gc", "-e", "x", ";"], "node"],
  [["command", "python3", "-X-a", "/dev/./stdin"], "python3"],
  [["sudo", "node", "--zero-fill-buffers", "-e", "x"], "node"],
  [["brew", "install", "node", "--force"], A],
  [["apt", "install", "-y", "zsh", "--no-install-recommends"], A],
  // R4. wrappers and shell-string programs later in argv, when explicit through an option
  [["op", "run", "--", "su", "-c", "x"], "su"],
  [["op", "run", "--", "sudo", "-s"], "sudo"],
  [["op", "run", "--", "script", "-c", "x"], "script"],
  [["op", "run", "--", "flock", "l", "-c", "x"], "flock"],
  [["op", "run", "--", "npx", "-c", "x"], "npx"],
  [["op", "run", "--", "nix-shell", "--run", "x"], "nix-shell"],
  [["op", "run", "--", "doas", "-s"], "doas"],
  [["gh", "run", "watch", "123"], A],
  [["npm", "run", "watch"], A],
  [["op", "run", "--", "watch", "curl x"], A], // positional forms are left to the reader
  [["op", "run", "--", "su"], A],
  // R5. npm and pnpm shell mode wherever the words stand
  [["npm", "--prefix", ".", "exec", "-c", "x"], "npm"],
  [["pnpm", "-c", "exec", "x"], "pnpm"],
  [["pnpm", "--shell-mode", "exec", "x"], "pnpm"],
  [["pnpm", "exec", "--call=x"], "pnpm"],
  [["pnpm", "exec", "eslint", "."], A],
  // R6. python modules that read code from stdin
  [["python3", "-m", "asyncio"], "python3"],
  [["python3", "-m", "IPython", "-c", "x"], "python3"],
  [["python3", "-m", "bpython"], "python3"],
  [["python3", "-m", "ptpython"], "python3"],
  [["python3", "-m", "pytest"], A],
  // R7. more interpreter names
  [["pwsh-preview", "-c", "x"], "pwsh-preview"],
  [["python3-intel64", "-c", "x"], "python3-intel64"],
  [["python3.9-intel64", "-c", "x"], "python3.9-intel64"],
  [["python3-intel64", "s.py"], A],
  // R8. a consumed value equal to an inline subcommand
  [["bun", "-c", "exec", "x"], "bun"],
  // R9. an interpreter word right after a -- separator is the command, so no operand refuses
  [["op", "run", "--", "sh"], "sh"],
  [["op", "run", "--", "python3"], "python3"],
  [["op", "run", "--", "bash", "deploy.sh"], A],
  // R10. false refusals, kept as accepted behaviour
  [["R", "CMD", "BATCH", "script.R"], "r"],
  [["grep", "python", "-c", "file"], "python"],
  [["find", ".", "-name", "bash", "-exec", "rm", "{}", ";"], "bash"],

  // -- fix round 3 (review re-check 2)
  // B1. an empty operand, program or option value reads stdin
  [["node", ""], "node"],
  [["ruby", ""], "ruby"],
  [["perl", ""], "perl"],
  [["bash", ""], "bash"],
  [["python3", ""], "python3"],
  [["node", "--", ""], "node"],
  [["node", "--no-warnings", ""], "node"],
  [["node", "", "x.js"], "node"],
  [["env", "node", ""], "node"],
  [["op", "run", "--", "node", ""], "node"],
  [["node", "-r", "", "s.js"], "node"],
  [["php", "-f", ""], "php"],
  [["R", "--file="], "r"],
  // S2. -c/--call/--shell-mode count only as the launcher's own option
  [["npx", "wrangler", "deploy", "-c", "wrangler.toml"], A],
  [["npx", "vitest", "-c", "vitest.config.ts"], A],
  [["npx", "-p", "pkg", "tool", "-c", "x"], A],
  [["npm", "exec", "vitest", "-c", "x"], A],
  [["npm", "exec", "--", "eslint", "-c", ".eslintrc", "."], A],
  [["pnpm", "exec", "vitest", "-c", "vitest.config.ts"], A],
  [["pnpm", "dlx", "wrangler", "deploy"], A],
  [["npm", "install", "x", "-c"], A],
  [["npx", "-y", "-c", "x"], "npx"],
  [["npx", "-p", "pkg", "-c", "x"], "npx"],
  [["npm", "exec", "-c", "x"], "npm"],
  [["npm", "x", "-y", "--call=x"], "npm"],

  // -- fix round 4 (review re-check 3, C1): a value-taking launcher option must not hide -c
  [["npx", "--loglevel", "silent", "-c", "x"], "npx"],
  [["npm", "exec", "--loglevel", "silent", "-c", "x"], "npm"],
  [["npm", "exec", "--prefix", ".", "-c", "x"], "npm"],
  [["pnpm", "exec", "--filter", "a", "-c", "x"], "pnpm"],
  [["pnpm", "--filter", "x", "exec", "-c", "y"], "pnpm"],
  [["npx", "--package", "pkg", "--call", "x"], "npx"],
  [["npx", "-y", "vitest", "-c", "x"], A],
  [["npx", "--yes", "wrangler", "deploy", "-c", "wrangler.toml"], A],
  [["npm", "exec", "--prefix", ".", "vitest", "-c", "x"], A],
  [["npx", "--loglevel", "silent", "wrangler", "deploy", "-c", "wrangler.toml"], A],
  [["pnpm", "-r", "exec", "vitest", "-c", "x"], A],
  [["npx", "--frob", "wrangler", "-c", "x"], "npx"], // an unknown launcher option may take a value: refused (D50)

  // -- P4B-16d (attack-suite review P1, D51(i)): PowerShell trims each word (.NET Trim()) and takes "/" as a switch prefix
  // the finding's table
  [["pwsh", " -Command", "id"], "pwsh"],
  [["pwsh", "\t-c", "id"], "pwsh"],
  [["pwsh", " -c", "id"], "pwsh"],
  [["pwsh", "/c", "id"], "pwsh"],
  [["pwsh", "/Command", "id"], "pwsh"],
  [["pwsh", "/e", "aWQ="], "pwsh"],
  [["pwsh", "/ec", "aWQ="], "pwsh"],
  [["pwsh", "/EncodedCommand", "aWQ="], "pwsh"],
  [["pwsh", "/cwa", "id"], "pwsh"],
  [["pwsh", "/noexit"], "pwsh"],
  [["pwsh", "/nop", "-c", "id"], "pwsh"], // a "/" flag must not hide a dash -c behind it
  [["pwsh", "/File", "-"], "pwsh"],
  [["env", "pwsh", "/c", "id"], "pwsh"],
  [["env", "pwsh", " -c", "id"], "pwsh"],
  [["op", "run", "--", "pwsh", "/c", "id"], "pwsh"],
  // the finding's function-level list
  [["pwsh", "\u0085-c", "id"], "pwsh"], // NEL: .NET trims it, JS trim() does not
  [["pwsh", "-i", "/c", "id"], "pwsh"],
  [["pwsh", "-wd", "/tmp", "/c", "id"], "pwsh"],
  [["pwsh-preview", "/c", "id"], "pwsh-preview"],
  [["pwsh", "/f", "/dev/stdin"], "pwsh"],
  [["op", "run", "pwsh", "-c ", "id"], "pwsh"],
  // more spellings of the same class
  [["pwsh", " -Command", "id"], "pwsh"],
  [["pwsh", "/C:", "id"], "pwsh"],
  [["pwsh", "/c ", "id"], "pwsh"],
  [["pwsh", " /c", "id"], "pwsh"],
  [["pwsh", "/NoProfile", "/c", "id"], "pwsh"],
  [["pwsh", "/ExecutionPolicy", "Bypass", "/e", "aWQ="], "pwsh"],
  [["pwsh", "-wd", " -c", "s.ps1"], "pwsh"], // a consumed value that trims to a switch
  [["pwsh", "-frob", "/c", "id"], "pwsh"], // an unknown option does not hide a later /c
  [["pwsh", " -"], "pwsh"], // trims to the stdin operand
  [["pwsh", "-File", " -"], "pwsh"],
  [["pwsh", "/File", "/dev/fd/0"], "pwsh"],
  [["op", "run", "pwsh", "-frob", " -"], "pwsh"], // the later-word scan reads the trimmed stdin operand too
  [["op", "run", "pwsh", "-frob", "/c", "id"], "pwsh"],
  [["powershell", "/c", "id"], "powershell"], // Windows PowerShell already held
  [["powershell", "/tmp/x.ps1"], "powershell"],
  // accepted false refusals
  [["pwsh", "-wd", "/c", "s.ps1"], "pwsh"],
  [["pwsh", "/e"], "pwsh"], // a script literally named /e
  [["pwsh", "-File", "/e"], "pwsh"],
  // controls that do not change
  [["pwsh", "-File", "deploy.ps1"], A],
  [["pwsh", "/tmp/x.ps1"], A], // a "/" word naming no switch is a path
  [["pwsh", "/c/deploy.ps1"], A],
  [["pwsh", "-NoProfile", "/home/me/deploy.ps1"], A],
  [["pwsh", "-wd", "/tmp", "s.ps1"], A],
  [["pwsh", "/NoProfile", "/File", "deploy.ps1"], A],
  [["pwsh", " ", "-c", "id"], A], // upstream takes " " as the file
  [["sh", " -c", "id"], A], // these tools do not trim: the word is a script name
  [["python3", " -c", "1"], A],
  [["node", " -e", "1"], A],
  [["pwsh", "‐c", "id"], A], // U+2010 and U+2212 are not dashes to PowerShell
  [["pwsh", "−c", "id"], A],

  // -- P4B-16d fix round 1 (review p4b-16d-rev)
  // 1. a "/" prefix of an upstream server-mode switch is a parameter: it meets the unknown-option refusal as its dash spelling does
  [["pwsh", "/sshs", "-c", "id"], "pwsh"],
  [["pwsh", "/so", "/c", "id"], "pwsh"],
  [["pwsh", "/nam", "-c", "id"], "pwsh"],
  [["pwsh", "/servermode", "-c", "id"], "pwsh"],
  [["pwsh", "/ser", "/e", "aWQ="], "pwsh"],
  [["pwsh", "/sshs"], "pwsh"], // a PSRP server on stdin
  [["pwsh", "-nop", "/sshs", "-c", "id"], "pwsh"],
  [["pwsh", "-wd", "/tmp", "/sshs", "-c", "id"], "pwsh"],
  [["env", "pwsh", "/sshs", "-c", "id"], "pwsh"],
  [["op", "run", "--", "pwsh", "/sshs", "-c", "id"], "pwsh"],
  [["op", "run", "pwsh", "/sshs", "/c", "id"], "pwsh"],
  [["pwsh-preview", "/sshs", "-c", "id"], "pwsh-preview"],
  // upstream's Windows-only (and DEBUG) switches the rule does not model, spelled with "/"
  [["pwsh", "/v2so", "-c", "id"], "pwsh"],
  [["pwsh", "/to", "x", "-c", "id"], "pwsh"],
  [["pwsh", "/utc", "x", "/c", "id"], "pwsh"],
  [["pwsh", "/srv/x.ps1"], A],
  [["pwsh", "/sources/x.ps1"], A],
  [["pwsh", "/name.ps1"], A],
  [["pwsh", "/token.ps1"], A],
  // 2. -s and -se are -ServerMode upstream, not -SettingsFile (whose shortest prefix is -settings)
  [["pwsh", "-s", "x", "y.ps1"], "pwsh"],
  [["pwsh", "-se", "x", "y.ps1"], "pwsh"],
  [["pwsh", "-ServerMode", "x", "y.ps1"], "pwsh"],
  [["pwsh", "-s ", "x", "y.ps1"], "pwsh"],
  [["pwsh", "/s", "x", "y.ps1"], "pwsh"],
  [["pwsh", "-set", "x", "y.ps1"], "pwsh"], // neither upstream: no longer consumed as a value
  [["pwsh", "-setting", "x", "y.ps1"], "pwsh"],
  [["pwsh", "-SettingsFile", "s.json", "deploy.ps1"], A],
  [["pwsh", "-settings", "s.json", "deploy.ps1"], A],
  [["pwsh", "/SettingsF", "s.json", "deploy.ps1"], A],
  [["pwsh", "-sta", "deploy.ps1"], A],
  // 3. the trim is exactly .NET Char.IsWhiteSpace: U+FEFF and U+200B are not trimmed
  [["powershell", "﻿-File", "x.ps1"], "powershell"],
  [["powershell", "﻿/File", "x;calc"], "powershell"],
  [["powershell", "-File﻿", "x;calc"], "powershell"],
  [["powershell", "﻿-nop", "﻿/f", "x;calc"], "powershell"],
  [["env", "powershell", "﻿-File", "x;calc"], "powershell"],
  [["op", "run", "--", "powershell", "﻿-File", "x;calc"], "powershell"],
  [["pwsh", "﻿-c", "id"], A], // PowerShell runs a file of that name
  [["pwsh", "​-c", "id"], A],
  [["pwsh", "᠎-c", "id"], A],
  // 4. (reversed in fix round 4, T1) Windows PowerShell keeps the raw-dash reading: its parser is closed source, so a "/" or
  // white-space-led word is a positional, the command
  [["powershell", "/File", "x.ps1"], "powershell"],
  [["powershell", " -File", "x.ps1"], "powershell"],
  [["powershell", "/nop", "/File", "x.ps1"], "powershell"],
  [["pwsh", "-NoProfile ", "deploy.ps1"], A],
  // 5. a consumed value that trims to the stdin operand
  [["pwsh", "-wd", " -", "s.ps1"], "pwsh"],

  // -- P4B-16d fix round 2 (re-check R1-R2)
  // R1. PowerShell does not split a switch word at ":" (MatchSwitch is a prefix test on the whole key): a non-inline switch word with ":" refuses as an unknown option
  [["powershell", "/f:", "x;calc"], "powershell"],
  [["powershell", "/file:x", "x;calc"], "powershell"],
  [["powershell", "/nop:;calc;", "-File", "y.ps1"], "powershell"],
  [["powershell", "/wd:x", "d", "-File", "y.ps1"], "powershell"],
  [["powershell", " -f:", "x;calc"], "powershell"],
  [["env", "powershell", "/f:", "x;calc"], "powershell"],
  [["powershell", "-f:", "x;calc"], "powershell"],
  [["powershell", "-file:x", "id"], "powershell"],
  [["powershell", "-File", "C:/x.ps1"], A],
  [["pwsh", "-wd", "C:/x", "y.ps1"], A],
  [["pwsh", "/tmp:x/y.ps1"], A],
  [["pwsh", "-File", "a:b.ps1"], A],
  [["pwsh", "/c:id"], "pwsh"],
  [["pwsh", "-Command:id"], "pwsh"],
  [["op", "run", "pwsh", "-c:x"], "pwsh"],
  // R2. the unmodelled names match by upstream's minimum prefix only
  [["pwsh", "/t", "x.ps1"], A], // "to" is -Token's shortest prefix
  [["pwsh", "/ss", "x.ps1"], A], // "sshs" is -SSHServerMode's shortest prefix

  // -- P4B-16d fix round 3 (re-check 2, S1): in the later-word scan, a Windows PowerShell option the rule cannot classify is the command
  [["op", "run", "powershell", " -frob", "calc"], "powershell"],
  [["op", "run", "powershell", "/f:", "x;calc"], "powershell"],
  [["op", "run", "powershell", "/so", "calc"], "powershell"],
  [["op", "run", "powershell", "/s", "calc"], "powershell"],
  [["op", "run", "powershell", "/sshs", "calc"], "powershell"],
  [["op", "run", "powershell", " -s", "calc"], "powershell"],
  [["op", "run", "powershell", "/to", "x", "calc"], "powershell"],
  [["op", "run", "powershell", "/wd", "d", " -x", "calc"], "powershell"],
  [["op", "run", "powershell", "-s", "d", "calc"], "powershell"],
  [["op", "run", "powershell", "-nop:x", "calc"], "powershell"],
  [["docker", "run", "img", "powershell", "/f:", "x;calc"], "powershell"],
  [["uv", "run", "powershell", "/so", "calc"], "powershell"],
  [["op", "run", "powershell", "-frob", "calc"], "powershell"], // pre-existing gap of the same kind
  [["op", "run", "powershell", "-File", "x.ps1"], A],
  [["op", "run", "powershell", "/File", "x.ps1"], "powershell"], // T1: raw-dash reading for Windows PowerShell
  [["op", "run", "powershell", "-nop"], A], // no operand: the scan never refused that (review R9)
  [["brew", "install", "powershell"], A],
  [["brew", "install", "--cask", "powershell"], A],
  [["brew", "install", "powershell", "--cask"], "powershell"], // declared cost: an option after the word powershell is read as its own
  [["op", "run", "pwsh", "-l"], A], // pwsh unchanged: a non-inline option in the later-word scan stays allowed

  // -- P4B-16d fix round 4 (re-check 3, T1): Windows PowerShell reads a switch only with a raw leading dash, as 847380d did;
  // its parser is closed source and its names and minimum prefixes are not pwsh's, so anything else is the command
  [["powershell", "/l", "/File", "x;calc"], "powershell"],
  [["powershell", "/non", "/File", "x;calc"], "powershell"],
  [["powershell", "/m", "/File", "x;calc"], "powershell"],
  [["powershell", "/wd", "x;calc", "/File", "y.ps1"], "powershell"],
  [["powershell", "/cu", "p", "/File", "x;calc"], "powershell"],
  [["powershell", "/settings", "s", "/File", "x;calc"], "powershell"],
  [["powershell", "/con", "d", "/File", "x;calc"], "powershell"],
  [["env", "powershell", "/l", "/File", "x;calc"], "powershell"],
  [["op", "run", "powershell", "/l", "/File", "x;calc"], "powershell"],
  [["op", "run", "powershell", "/custompipename", "x;calc"], "powershell"],
  [["powershell", "-File", "x.ps1"], A],
  [["powershell", "-NoProfile", "-File", "x.ps1"], A],
  [["op", "run", "powershell", "-File", "x.ps1"], A],

  // -- not interpreters
  [["git", "status"], A],
  [["make", "-C", "dir"], A],
  [["cargo", "run"], A],
  [["npx", "tsx", "script.ts"], A],
  [["/usr/bin/bashful", "-c", "x"], A],
  [["shellcheck", "-x", "script.sh"], A],
];

function caseOf(row: Row): { program: string; argv: readonly string[]; verdict: Verdict } {
  if (row.length === 3) return { program: row[0], argv: row[1], verdict: row[2] };
  const [argv, verdict] = row;
  const a0 = argv[0]!;
  return { program: a0.startsWith("/") ? a0 : `/usr/bin/${a0}`, argv, verdict };
}

describe("inlineInterpreter (D25)", () => {
  it("the table has at least 60 cases, every interpreter of D25 refused at least once and allowed at least once where a script form exists", () => {
    expect(TABLE.length).toBeGreaterThanOrEqual(60);
    const refused = new Set(TABLE.map(caseOf).flatMap((c) => (c.verdict === null ? [] : [c.verdict])));
    for (const name of ["sh", "bash", "zsh", "dash", "ksh", "fish", "tcsh", "node", "nodejs", "deno", "bun", "python3", "pypy3", "ruby", "perl", "php", "lua", "luajit", "osascript", "pwsh", "powershell", "rscript"]) {
      expect(refused.has(name), name).toBe(true);
    }
  });

  for (const row of TABLE) {
    const { program, argv, verdict } = caseOf(row);
    it(`${JSON.stringify(program)} ${JSON.stringify(argv)} is ${verdict === null ? "allowed" : `refused as ${verdict}`}`, () => {
      expect(inlineInterpreter(program, argv)).toStrictEqual(verdict === null ? null : { interpreter: verdict });
    });
  }

  it("a pwsh switch with any .NET white space before or after it is refused (P4B-16d)", () => {
    // Char.IsWhiteSpace: Zs, Zl, Zp, U+0009..U+000D, U+0085
    const ws = ["\t", "\n", "\v", "\f", "\r", " ", "\u0085", " ", " ", " ", " ", " ", " ", " ", " ", " ", "　"];
    for (const c of ws) {
      const tag = `U+${c.codePointAt(0)!.toString(16).padStart(4, "0")}`;
      expect(inlineInterpreter("/usr/bin/pwsh", ["pwsh", `${c}-c`, "id"]), `${tag} before`).toStrictEqual({ interpreter: "pwsh" });
      expect(inlineInterpreter("/usr/bin/pwsh", ["pwsh", `/c${c}`, "id"]), `${tag} after`).toStrictEqual({ interpreter: "pwsh" });
      expect(inlineInterpreter("/usr/bin/pwsh", ["pwsh", "-NoProfile", `${c}${c}/EncodedCommand${c}`, "aWQ="]), `${tag} both`).toStrictEqual({ interpreter: "pwsh" });
    }
  });

  it("malformed input is refused as unclassified and never throws", () => {
    const U = { interpreter: "unclassified" };
    expect(inlineInterpreter("", ["x"])).toStrictEqual(U);
    expect(inlineInterpreter("/bin/ls", [])).toStrictEqual(U);
    expect(inlineInterpreter(undefined as unknown as string, ["ls"])).toStrictEqual(U);
    expect(inlineInterpreter("/bin/ls", "ls" as unknown as string[])).toStrictEqual(U);
    expect(inlineInterpreter("/bin/ls", ["ls", 1 as unknown as string])).toStrictEqual(U);
    const hostile = new Proxy(["ls"], {
      get() {
        throw new Error("boom");
      },
    });
    expect(inlineInterpreter("/bin/ls", hostile)).toStrictEqual(U);
  });

  it("reads each argv element once (a getter cannot change a word after it was classified)", () => {
    let reads = 0;
    const argv: string[] = ["ls", "x"];
    Object.defineProperty(argv, 1, {
      get() {
        reads++;
        return reads === 1 ? "x" : "-c";
      },
      enumerable: true,
    });
    expect(inlineInterpreter("/bin/bash", argv)).toBeNull();
    expect(reads).toBe(1);
  });

  it("the later-word scan stays linear over wrapper and shell-string words, and a bound hit refuses (review S1)", () => {
    for (const word of ["npm", "pnpm", "npx", "flock", "nix-shell", "su"]) {
      const argv = ["op", ...Array.from({ length: 20_000 }, () => word)];
      const t0 = Date.now();
      expect(inlineInterpreter("/usr/bin/op", argv), word).toStrictEqual({ interpreter: word });
      expect(Date.now() - t0, word).toBeLessThan(100);
    }
    // a body-cap-sized argv (65 536 bytes of short words)
    const cap = ["op", ...Array.from({ length: 10_900 }, (_, i) => (i % 2 === 0 ? "npm" : "x"))];
    const t1 = Date.now();
    expect(inlineInterpreter("/usr/bin/op", cap)).not.toBeNull();
    expect(Date.now() - t1).toBeLessThan(100);
  });

  it("a deep chain of wrappers and env is refused past the depth bound, and a long argv stays linear", () => {
    const deep = Array.from({ length: 40 }, () => "env");
    expect(inlineInterpreter("/usr/bin/env", [...deep, "make"])).toStrictEqual({ interpreter: "env" });
    const long = ["sudo", ...Array.from({ length: 20_000 }, (_, i) => (i % 2 === 0 ? "nice" : "x"))];
    const t0 = Date.now();
    expect(inlineInterpreter("/usr/bin/sudo", long)).toStrictEqual({ interpreter: "nice" });
    expect(Date.now() - t0).toBeLessThan(2000);
  });
});

describe("inlineInterpreter refuses node's debugger, and NODE_OPTIONS that start it or load code, at every assurance", () => {
  const refused = (argv: readonly string[], name = "node", program = argv[0]!.startsWith("/") ? argv[0]! : `/usr/bin/${argv[0]!}`) =>
    expect(inlineInterpreter(program, argv), JSON.stringify(argv)).toStrictEqual({ interpreter: name });
  const allowed = (argv: readonly string[], program = argv[0]!.startsWith("/") ? argv[0]! : `/usr/bin/${argv[0]!}`) =>
    expect(inlineInterpreter(program, argv), JSON.stringify(argv)).toBeNull();

  it("node inspect (the debugger subcommand), with or without a script, and in any case", () => {
    refused(["node", "inspect"]);
    refused(["node", "inspect", "x.js"]);
    refused(["node", "inspect", "127.0.0.1:9229"]);
    refused(["node", "--no-warnings", "inspect", "x.js"]);
    refused(["node", "Inspect", "x.js"]);
    refused(["nodejs", "inspect", "x.js"], "nodejs");
    refused(["/usr/local/bin/node", "inspect", "x.js"]);
    refused(["/usr/bin/env", "node", "inspect", "x.js"]);
    refused(["/usr/bin/env", "FOO=1", "node", "inspect", "x.js"]);
  });

  it("every debugger option, with or without a value, before the script", () => {
    for (const o of ["--inspect", "--inspect-brk", "--inspect-wait", "--inspect=9229", "--inspect=0.0.0.0:9229", "--inspect-brk=9229", "--inspect-wait=127.0.0.1:0", "--inspect-port=9229", "--debug-port=9229", "--INSPECT", "--Inspect-Brk"]) {
      refused(["node", o, "x.js"]);
      refused(["node", "--no-warnings", o, "x.js"]);
      refused(["/usr/bin/env", "node", o, "x.js"]);
    }
    for (const o of ["--inspect-port", "--debug-port"]) refused(["node", o, "9229", "x.js"]);
    refused(["node", "--inspect_brk", "x.js"]);
  });

  it("the same words in NODE_OPTIONS set by env, whatever the command it runs", () => {
    for (const v of ["--inspect", "--inspect-brk", "--inspect-wait", "--inspect=9229", "--inspect-brk=0.0.0.0:9229", "--inspect-port=9229", "--debug-port=9229", "--max-old-space-size=4096 --inspect", "  --inspect  ", "\"--inspect\"", "--inspect_brk", "--INSPECT"]) {
      refused(["env", `NODE_OPTIONS=${v}`, "node", "x.js"]);
      refused(["env", `NODE_OPTIONS=${v}`, "npm", "test"]);
      refused(["/usr/bin/env", "-i", `NODE_OPTIONS=${v}`, "./tool"]);
      refused(["env", "--", `NODE_OPTIONS=${v}`, "node", "x.js"]);
      refused(["genv", `NODE_OPTIONS=${v}`, "node", "x.js"]);
    }
  });

  it("NODE_OPTIONS that loads code (-r, --require, --import, --loader, --experimental-loader) set by env is refused too", () => {
    for (const v of ["-r ./m", "-r./m", "--require ./m", "--require=./m", "--import ./m.mjs", "--import=./m.mjs", "--loader=./m.mjs", "--experimental-loader ./m.mjs", "--experimental_loader=./m.mjs", "--max-old-space-size=4096 --require=./m"]) {
      refused(["env", `NODE_OPTIONS=${v}`, "node", "x.js"]);
      refused(["env", `NODE_OPTIONS=${v}`, "npm", "test"]);
    }
  });

  it("node with inert options, a script named like a debugger word, and NODE_OPTIONS without one, stay allowed", () => {
    allowed(["node", "x.js"]);
    allowed(["node", "./inspect"]);
    allowed(["node", "inspect.js"]);
    allowed(["node", "x.js", "inspect", "--inspect"]);
    allowed(["node", "--no-warnings", "x.js"]);
    allowed(["env", "NODE_OPTIONS=--max-old-space-size=4096", "node", "x.js"]);
    allowed(["env", "NODE_OPTIONS=", "node", "x.js"]);
    allowed(["env", "NODE_ENV=production", "node", "x.js"]);
    allowed(["env", "MY_NODE_OPTIONS=--inspect", "node", "x.js"]);
    allowed(["gh", "issue", "comment", "1", "--body", "NODE_OPTIONS=--inspect"]);
  });
});

describe("inlineInterpreter refuses every node word starting --inspect or --debug-port, and argv[0] drops every leading dash", () => {
  it("as node options and inside NODE_OPTIONS set by env", () => {
    for (const o of ["--inspect-brk-node", "--inspect-publish-uid=http", "--inspectx", "--debug-port-x=1", "--Inspect-Brk-Node", "--inspect_brk_node"]) {
      expect(inlineInterpreter("/usr/bin/node", ["node", o, "x.js"]), o).toStrictEqual({ interpreter: "node" });
      expect(inlineInterpreter("/usr/bin/env", ["env", `NODE_OPTIONS=${o}`, "npm", "test"]), o).toStrictEqual({ interpreter: "node" });
    }
    expect(inlineInterpreter("/usr/bin/node", ["node", "--frobnicate", "--inspect-brk-node", "x.js"])).toStrictEqual({ interpreter: "node" });
    expect(inlineInterpreter("/usr/bin/env", ["env", "NODE_OPTIONS=--debug", "npm", "test"])).toBeNull();
  });

  it("argv[0] --bash over another program is still classified as bash", () => {
    expect(inlineInterpreter("/usr/local/bin/x", ["--bash", "-c", "echo"])).toStrictEqual({ interpreter: "bash" });
    expect(inlineInterpreter("/usr/local/bin/x", ["---sh"])).toStrictEqual({ interpreter: "sh" });
  });
});
