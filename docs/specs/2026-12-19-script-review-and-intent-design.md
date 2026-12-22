# Papers Please — Script review and stated intent

**Date:** 2026-12-19
**Status:** Built (steps 1–5, step 6 approvals and scaffold), 2026-12-19.
In production for one tenant since 2026-12-21. The standing approval gate
(§6) ships off (`review.standingGate: false`): run the evaluation set (§11)
against the configured model before turning it on. §14 lists the limits of
what was checked.
**Amended:** 2026-12-19, as built: the intent rule in UTF-16 code units
(§2.1); the intent stored as the approval's reason rather than a Display
item (§2.2); the version 2 record layout and wire member (§3.1, §3.4);
the trigger and the trust rules (§4.1, §4.3); the model call (§5.2);
stripping, budgets and retention (§5.5–§5.7); the gate switch, the
asynchronous hold and fixed push titles (§6); the admin read (§7); the
signing message (§9); known limits (§10.1).
**Extends:** `docs/specs/2026-11-20-papers-please-design.md` (cited as
"design §n"), and `clients/pp/PROTOCOL.md` (cited as "PROTOCOL §n").
**Scope:** an independent model review of the code a request runs, compared
against a description the agent must supply, for `pp run` and for provider
callers. Signing (`pp ssh-agent`, `pp ssh-sign`) is out of scope apart from
one display change (§9).
**Visual companion:** the "Script review" tab of the design artifact.

## 0. Summary

Agents combine several steps into one script and ask to run it, so the
approval page shows `bash deploy.sh` and little else. The `script` provider
(PROTOCOL §10.3) already binds the script's bytes; nothing helps the owner
understand them, and nothing at all looks at them when a standing approval
decides (design R-S1: "the command a standing approval allows runs code that
can change").

This design adds three things:

1. **Stated intent.** `pp run` requires `--intent "<text>"`, a description
   of what the run is for, written by the agent. Provider callers already
   send one (`ApprovalRequest.reason`). It is recorded and shown on every
   approval, including those a standing approval decides, and is never used
   to match a standing approval.
2. **Independent review.** When the request runs code the agent could have
   written, the approvals Worker sends the code, its local imports, the
   request's context and the intent to a review Worker. That Worker asks a
   model (Anthropic API, a pinned model) to describe the code
   without seeing the intent first, then to compare its description with the
   intent and to flag blatant misalignment.
3. **Consequences.** A standing approval decides only when the review
   passes: a mismatch, a danger flag or a missing review sends the request
   to the owner as an ordinary approval, with an audit line that says why.
   The approval page always shows the intent and the model's description
   side by side, coloured by the verdict. (The gate is a tenant switch,
   `review.standingGate`, off by default until the evaluation set has been
   run: §6.)

The comparison is the signal. "Deploys the build you asked for to staging"
against an independent "downloads and installs a program on the local
machine" is what the owner, and the standing approval check, act on. So the
intent is collected where a review can check it, and recorded wherever it is
collected (D24).

**A passing review is not evidence of safety.** It says that one model,
given the code that was bound and could be followed, found nothing the
intent leaves out and nothing blatant. It can be fooled (R-R1), it never
sees code that was not followed (§3.2, §10.1), and it only ever gates (D26).

## 1. Decisions

| # | Decision | Why |
|---|---|---|
| D22 | **The review runs in its own Worker** (`review`), called by the approvals Worker over a service binding (`ReviewApi`). It alone holds the Anthropic API key. | Keeps the model key, prompt code and its dependencies out of the Worker that serves the approval site and holds the decision. It deploys and rolls back on its own, has its own time and spend limits, and a typed boundary that is easy to test with a fake. |
| D23 | **What is reviewed is what is bound.** pp sends file contents *and* the per-file records behind the `script` provider's `digestInput`. The approvals Worker recomputes `digestInput` from the records, checks each sent file against its record's SHA-256, and refuses the request on any difference. Followed imports join the bound set (`papers-please-ctx-script-v2`). | Otherwise a modified client sends a harmless copy for review and runs the real script, or swaps an imported file after the review. |
| D24 | **Intent is required where it can be checked.** `pp run`: always (pp refuses locally, the server refuses from contract revision 3). Provider callers: required by policy for operations the review covers. Signing: not collected. Where a request is not reviewed, the intent is shown as an unchecked claim. | An agent's claim with nothing to compare it to adds little and can reassure falsely. A uniform rule for `pp run` spares pp predicting the server's trigger, and the recorded claim still helps an investigation. |
| D25 | **The intent is never matched by a standing approval.** It is bound (in `requestDigest` as a trailer, and, stored as the approval's reason, in `displaySnapshotDigest`, which the passkey assertion covers) but no matcher reads it. | Its text varies without limit; matching on it would make every standing approval useless or a regex over prose. |
| D26 | **The review only gates; it never approves.** A passing review lets a standing approval decide as it does today. A failing one turns the request into an ordinary approval. A human can approve a red request. No review result releases anything on its own. | The model is a second reader, not a decision source. Its failure modes (injection, nondeterminism, outage) must only ever cost a tap. |
| D27 | **Fail closed to a human.** No review (outage, timeout, refusal, malformed output, over the size cap, truncated, unparseable) is its own state, `not-reviewed`, and a standing approval treats it as a failure. | The review exists for the unattended path; a silent skip there would be the hole it is meant to close. |
| D28 | **The trigger is deterministic and on the server** (§4). Plain binaries with arguments are not reviewed. | Cost, latency and noise: `gh issue view 123` gains nothing from a model. Chaining cannot happen without a shell, because pp execs argv directly. |
| D29 | **Comments are stripped on the server, by grammar, after the hash check, only where removing them cannot change what runs.** The model is told which files were stripped. The approver sees the original. | Removes the easiest injection channel without trusting the client, and without hiding live code: anything the grammar does not positively identify as a comment stays, and shell is never stripped (§5.5). |
| D30 | **The tenant chain gets fixed-vocabulary facts only; admins read text only by policy, only for flagged approvals, and the user is told.** | Keeps I12 (no free text in the chain) while letting an admin see that something went wrong and investigate it. |

## 2. Stated intent

### 2.1 Supplying it

| Caller | Field | Rule |
|---|---|---|
| `pp run` | `--intent "<text>"`, bound as `binding.intent` | Required. Missing or empty after trimming: exit 65 before any request (`--intent is required: say in one sentence what this run does and why`); text pp's local check refuses: exit 65 (`--intent cannot be used: …`). The server refuses a revision 3 binding without it, or with an intent the full rule refuses (`invalid_request`, which pp also reports as exit 65). |
| Provider callers | The existing `ApprovalRequest.reason` | Unchanged on the wire. Tenant policy `review.requireIntent.provider` (default **off**; turn it on after deploying a scaffold that sends a reason for reviewed operations) refuses an in-scope request without one. With it off, an in-scope request without a reason is not sent to the model: `not-reviewed` / `no-intent`. |
| `pp ssh-agent`, `pp ssh-sign` | none | Not collected (§9). |

**The rule** (the server's, and every full port's): a string of 1 to 500
UTF-16 code units (the existing `reason` limit), well-formed (no lone
surrogate), equal to its own `cleanDialogText` (no Cc, Cf, Zl or Zp; white
space only as single U+0020; at most 4 combining marks in a row), not
starting or ending with U+0020, not visibly blank, and with no private-use
character (U+E000–U+F8FF, U+F0000–U+FFFFD, U+100000–U+10FFFD), no
`Default_Ignorable_Code_Point` (variation selectors included, so an emoji
with VS16 is refused) and no noncharacter. One line: a line break is
refused, not folded.

pp has no Unicode tables, so it checks a subset that never refuses a valid
intent: it trims white space at both ends, then refuses empty text, more
than 500 UTF-16 units, C0 and C1 controls, U+2028 and U+2029, the
bidirectional controls, private-use characters and two spaces in a row, and
leaves the rest to the server (PROTOCOL §6.1, §14.1).

Unassigned code points (Cn) pass, because the ports' Unicode versions
differ; so do U+FFFC and look-alike letters. The intent is shown as a quoted
claim (§2.3), so neither can pose as page text.

### 2.2 Binding

`pp run` binding (PROTOCOL §6.1) gains `intent: string` at revision 3. In
`requestDigest` (PROTOCOL §6.2) it is appended as `LP("intent") ‖ LP(intent)`
after the provider list and before the masking trailer, so every revision 2
digest keeps its value and an intent cannot be swapped between approval and
release.

It is **not** a Display item: a Display already has room for 25 items of at
most 200 units each, all of which can be in use, and the intent may be 500.
The server stores it as the approval's stated reason (the record's
`reason`), which is an input of `displaySnapshotDigest`; the passkey
assertion binds that digest, so the owner approves exactly the intent the
page showed. A binding with an intent has the same Display, action and
`displayDigest` as the same binding without one.

For providers, `reason` is already covered by the decision record in the
same way; it is added to the review request (§5) verbatim.

### 2.3 Display

The approval page (design §5.3) gets a **review box** directly under the
action description, above the request details:

| State | Colour | Content |
|---|---|---|
| `matches`, not dangerous | green | "Agent says" (intent) beside "Independent review (by a model, not by Papers Please)" (the model's description) |
| `matches`, not dangerous, with an `unused-secret` note | amber (caution) | Both, the note, and "Gets a secret it never uses". No "I have read the warning" tick; the timed standing offer stays, with the fixed line "This standing approval also covers runs that get a secret they never use." (a timed row made here is stored with `allowUnusedSecrets`, §6); under the gate a held use of any other row still falls back to a person (§6) |
| `incomplete` or `contradicts` | red | Both, then the model's reasons, then "The review found actions the agent did not mention" or "The review found actions that contradict what the agent said" |
| dangerous (with any accuracy) | red, with a fixed warning line above both | Both, the reasons, and "The review flagged this as dangerous" |
| `not-reviewed` | amber | The intent, and "Not reviewed: <fixed reason>" |
| still reviewing | — | The intent and "Reviewing… Reload to see the result.", with a plain link to the page (no script, no automatic refresh) |
| not in scope (§4) | grey | "Agent says (not checked)" and the intent |
| the review row cannot be read | red | One fixed line, "The review of this request could not be read. Treat it as a warning." |

The intent is rendered as a quoted claim, never as page text, and cannot
style itself (escaped, no markup). The model's description and reasons are
rendered the same way and labelled as the review's, not Papers Please's.
Below the box: the files that were sent, each in its own closed block,
shown as sent (never comment-stripped) with one numbered line per line;
"Not followed" (the unresolved list, §3.2) with "Some code was not
followed, so the review did not see it." when it is not empty; and "This
script fetches and runs remote code (heuristic)" with the remote list
(§3.3). Both lists are outside every collapsed block.

A finished red or dangerous review, and a review row that cannot be read:
the "create a timed standing approval" offer is not rendered and is refused
by the server for that approval, and approving needs an extra "I have read
the warning" tick before the passkey prompt, which the server checks
(`review_ack`). Approving while the box still says "Reviewing…" needs no
tick (the push is not delayed, §8); a result that lands between the page
and the approval is refused with `review_ack`, so the person reloads and
sees it. While a review runs no timed offer is shown either.

The existing "The assistant's stated reason (not verified)" box for providers
becomes this box. A provider request outside the reviewed operations shows
its reason in the grey state.

## 3. What pp sends

### 3.1 The script provider, version 2

`papers-please-ctx-script-v2` keeps every v1 rule (PROTOCOL §10.3) and adds:

- **Roles.** The set is the program (role `0x00`), then the argument files
  (role `0x01`) exactly as v1 chooses them, then the followed **imports**
  (role `0x02`), sorted by path bytes, unique, none equal to an earlier
  path. Each is bound exactly as an argument file is (content, or size-only
  with a tag), and re-checked before spawn.
- **Kind** of every file, `text` or `binary`, bound in the record: an
  executable header (ELF, Mach-O, fat Mach-O) is `binary`; else a `#!` start
  is `text`; else a NUL byte in the first 8 KiB is `binary`; else `text`. A
  file pp cannot read is `binary`.
- **Inline code**: an argv element that an interpreter will run as code
  (§4.1 item 3) is recorded by its argv index, so the server knows to
  review it; the bytes are already in argv. Detection errs towards
  recording (`echo bash -c x` records one).
- **Both lists are bound**: the `unresolved` list (path and why, sorted)
  and the `remote` list (file, line, kind and target, sorted), so nothing
  the review and the page show can be swapped after the review.

Each file record is `LP(path) ‖ LP(real) ‖ role ‖ x ‖ U64(size) ‖ kind ‖
binding`; the digest is
`SHA-256(LP(domain) ‖ U32(n) ‖ file… ‖ U32(i) ‖ U32(argvIndex)… ‖ U32(u) ‖
(LP(path) ‖ LP(why))… ‖ U32(r) ‖ (LP(file) ‖ U32(line) ‖ LP(kind) ‖
LP(target))…)` (PROTOCOL §10.3, "Version 2"). The `script files` fact keeps
the v1 grammar, so the server's script-state reading and display are
unchanged.

pp refuses a run (exit 65, before any request) rather than truncate: more
than 255 argument files, 32 imports, 16 inline indices, 64 unresolved or
64 remote entries, or a binary file that is both an argument and an
import, cannot be run with `--intent`.

A client before revision 3 gets no review and, for any request the trigger
would review, cannot pass a standing approval's review gate (§6,
`reviewMissing`).

### 3.2 Following local imports

pp parses every bound file that has a language (from the shebang, the file
name or extension, or the interpreter that runs it), unless it has an
executable header; a file binary only by the NUL rule is still parsed,
because an interpreter runs it. Recognised forms:

| Language | Followed | Listed as unresolved |
|---|---|---|
| sh, bash, zsh | `source f`, `. f`, a relative command word (`./build.sh`), an interpreter's script operand (`bash x.sh`), the code of `eval` and `sh -c` read again as shell; any other literal word that names a file under the roots and looks like code (a known language by name or `#!`, the owner-execute bit, or an interpreter word earlier in the command), at most 8 such words, after every other form | any path with `$`, `` ` ``, `*`, `?`, `~user` (`dynamic`); a slash-less `source` operand (the shell searches `PATH` first); every relative path after a `cd` that is not resolved (below), and after `pushd` or `popd` |
| Python | `import m`, `from m import …` resolving to a file under the script's directory or `cwd` | an absolute module with no local file (`outside`, once per top-level name), except a fixed standard-library list; `exec(`, `eval(`, `compile(`, `sys.path` changes, `importlib` (`dynamic`) |
| JavaScript, TypeScript | `require("./x")`, static and dynamic `import`, `export … from` with a literal relative specifier | a bare specifier (`node_modules`) other than a Node builtin (`outside`); computed paths (`dynamic`) |
| Task runners (§4.1) | the file the runner reads from `cwd` (`package.json` `scripts`, the makefile in make's lookup order, `justfile`, `Taskfile.yml`), also behind wrappers, and what it runs or includes | included makefiles with variables; a runner option naming another file (`make -f x`, `npm --prefix d`) |

**What a shell line runs without naming its path (SR-D68).**

- A bare word that can be a command (the command's own word, and any argument
  of a program that runs its arguments, such as `nice` or `xargs`) is
  followed when it names an executable file in the program's own directory:
  pp puts that directory first on the child's `PATH`. Not when it is one of
  the system directories. The words of `pp run -- ./tools/x …` too, when `x`
  is a binary. A builtin of every shell, as the command's own word, is not
  looked up, nor is a word the quote-aware readings see inside a string. A
  file found this way is read in the language its `#!` line names, and as
  shell too unless that line names only another language.
- A file's `#!` line is read as a command, and its interpreter is followed
  when it is under the roots, unless it is a link to an installed one.
- `PATH`, wherever it is set (`export`, `env`, `for`, `read`, a makefile), is
  listed `dynamic` when an entry is relative, computed, or not a directory of
  installed programs: `/usr`, `/opt`, `/bin`, `/sbin`, `/nix/store`, `/snap`,
  `/System/Library`, a few directories of `/Library`, and `~/bin`, `~/go`, `~/Library` and the dot
  directories of the user's home. `$HOME/…` counts as the user's only while
  no file of the run sets `HOME` and pp's own `HOME` is a directory of
  `/Users` or `/home`, or root's, that others cannot write in.
- `BASH_ENV=f` is followed, and also listed when it is relative (each later
  bash reads it from where it starts). `LD_*`, `DYLD_*`, `ZDOTDIR`, and
  `NODE_OPTIONS`, `RUBYOPT`, `PERL5OPT`, `PS4` and `PROMPT_COMMAND` values
  that load or run code are listed `dynamic`; so is a shell started with
  `-i`.
- `EDITOR`, `PAGER`, `GIT_SSH`, `GIT_ASKPASS` and the other variables whose
  value is a program are followed when the file looks like code. Settings
  that name data or a secret (`NPM_CONFIG_USERCONFIG`, `SSL_CERT_FILE`) are
  not, and are not listed.
- `enable -n` and `enable -f` are listed `dynamic`.
- `env -C`, `-P` and `-S`, `sudo -D`, and `find -execdir` of anything but a
  system program are listed `dynamic`.
- `make`, `just` and `task` in a script have their file read. `npm run x`
  (and `pnpm`, `yarn`, `bun`) is one `dynamic` entry: a `package.json` holds
  many scripts, and most are not the one run.
- A makefile's `SHELL` that is not one system shell with plain flags, and a
  `.SHELLFLAGS` with anything but plain flags, are listed `dynamic`; a `SHELL`
  without a slash is also looked up beside the script.

**`cd` (SR-D67).** A `cd` is resolved, and what follows it is read in the
directory the shell is in (task runner files included), only when all of
this holds; otherwise it is listed `dynamic` with every relative path after
it:

- the run is `./x.sh …` or `bash|sh|dash [-eux] x.sh …`, with no other
  script on the command line, and neither `--pass-env` nor `.pp.env` names
  `CDPATH`, `PATH`, `PWD`, `OLDPWD` or `POSIXLY_CORRECT`; a `#!` line names
  the shell in a system directory or by `/usr/bin/env`; and nothing beside
  the script is called `dirname`, `bash`, `sh` or `dash` (for `./x.sh` that
  directory is first on the child's `PATH`). Not zsh: `~/.zshenv` can
  set `cdpath` or a `chpwd` hook;
- pp's strict reader (`shell_dirs.rs`) understands the whole script. It is a
  list of what is allowed, given in full at the top of that file: ASCII
  text; plain commands, lists, pipelines, subshells, `if`, `while`, `until`
  and `for`; simple expansions; assignments to names whose form no
  shell uses for its own; and a few builtins with checked arguments. Any other builtin, a
  function, a here-document, `case`, arithmetic, an array, a computed
  command name, or inline code for another shell stops it;
- the `cd` certainly runs, in the shell that runs what follows: first in its
  list or after other such `cd`s and `&&`, with no redirection or
  assignment, and not in a block, pipeline or background list;
- its operand is literal, or the script's own directory in double quotes
  (`"$(dirname "$0")/…"`; `BASH_SOURCE` only under bash);
- the directory exists, and its real path agrees with the shell's own
  reckoning of `..`.

A directory outside the roots is also listed, `outside`. A sourced file must
pass the same reader, with no `cd` and no relative load, or it is listed
`dynamic`; it is checked again for each script that changes directory. A child script's own `cd`s are resolved only when it is run as
exactly `./x.sh …` or `bash|sh|dash x.sh …` by a script that exports
nothing, sources nothing and does not set `PATH`; it is read once for each
directory and name it is run by. The older readings still run beside the
strict one: what they find is followed in every directory the script is
ever in.

"Certainly" is judged on the files as they are when pp reads them: a script
that moves or creates directories (or a `dirname` beside itself) before a
`cd` can end up elsewhere, as one
that rewrites a file before sourcing it can (§10.1).

**`[` and `[[`.** `[` is a builtin of every shell and is not listed. `[[` is
listed unless the script was read whole and bash runs it: dash looks for a
program of that name.

**`case` patterns.** In `case word in a* | b)`, written in one piece, a glob
with no `$`, `` ` ``, `~`, `{` or `/` is not listed as a command. Later arms
are: they cannot be told from the last command of a `( … )`.

Bounds: only paths that resolve (after `realpath`) under `cwd` or the
script's own directory (never `/` and never an interpreter's own
directory); depth 3; 32 files; 1 MiB of text in total; a time budget of
three quarters of the provider's. Anything not followed is listed in the
`unresolved` list with why: `dynamic`, `outside`, `depth`, `count`, `size`
or `unreadable` (a missing runner file, or an operand that is not a regular
file). Every cap that drops something adds a `count` entry. The text of a
`dynamic` entry is cut to 256 bytes. The list is bound and shown; it is
never silent. Its known gaps are in §10.1.

### 3.3 Remote fetches

pp's parser marks lines that fetch and run remote code: `curl`/`wget` piped
to a shell or interpreter (`pipe-shell`), `curl -o` followed by execution
(`download-exec`), `pip install` (`pip`), `npm install`/`npx`/`bunx`/`uvx`
(`npm`), `git clone` (`git-clone`), `docker run <image>` (`docker`),
`go run <module>@…` (`go-run`), `eval "$(…)"` (`eval-subst`), base64-decoded
blobs passed to a shell (`base64-shell`). For each it extracts the URL,
package or image name (at most 512 printable ASCII characters), with any
URL user information replaced by `***`. **Nothing is downloaded.** The list
is sent as `remote`, shown on the page under "This script fetches and runs
remote code (heuristic)", and given to the model. The model is also asked to
report remote fetches the parser missed. The list is heuristic, and is
labelled as such. A target is request content (§5.7): other spellings of a
credential in it are not masked.

### 3.4 Wire

The `approvals` body (PROTOCOL §13.5) gains, at revision 3, a `review`
member beside the binding; `review` and `binding.intent` are present
together or not at all:

```
review = {
  files:      [{ path, real, role, size, x, kind, binding, sha256?, content? }]
  inline:     [argvIndex]
  unresolved: [{ path, why }]
  remote:     [{ file, line, kind, target }]
}
```

`path`, `real` and `file` are base64url of the raw bytes (paths need not be
UTF-8, at most 4096 bytes); `size` is a decimal string; `binding` is
`content`, `over` or `unreadable`; `sha256` is present exactly when
`binding` is `content`. `content` is base64url of a `text` file's bytes,
sent while the running total stays within 1 048 576 bytes; a `text` file
past that total is sent without content and stays bound by its hash. The
reviewer does not see it: below `enclave-app-bound` it is unverified
(§4.3), and the standing gate never decides on such a review (§6). At most
288 files (program, 255 arguments, 32 imports), 16 inline indices, 64
unresolved and 64 remote entries; every list is checked against its cap
before any element is decoded. A remote entry must name a file of the set.

`files` repeats the `script` provider's per-file records so the server can
recompute `digestInput` (D23). The `approvals` body cap rises to 1 835 008
bytes (the signing cap) for this target only (PROTOCOL §3).

The approvals Worker, before the user's object: rebuilds the version 2
`digestInput` from `review` and requires it to equal the binding's `script`
entry; for each content, requires its SHA-256 and length to match the
record; classifies each content itself (the rule of §3.1) and requires it
to equal `kind`; and requires the program record to name `binding.program`
and the argument records to be the argv files. Any difference is
`invalid_request`, with the fixed text "review content does not match the
bound files" in the audit line only.

## 4. When a review runs

### 4.1 Trigger

The server reviews a revision 3 device request when any of these holds:

1. **Agent-writable code is bound.** Any `text` file in the set (a script
   named in argv, or a followed import), any unverified file, or an
   interpreter option that is not inert (§4.3).
2. **The program is a script.** `program` is a `text` file (a `#!` script).
3. **Inline code.** An interpreter is given code in argv (`sh|bash|zsh -c`,
   `python -c`, `node -e|-p`, `perl -e`, `ruby -e`, `deno eval`, `eval`, and
   the wrappers and dispatchers that run a shell), by the server's own
   classification, or pp reported an inline index. Node's debugger counts as
   inline code at every assurance: `node inspect …`, and `--inspect`,
   `--inspect-brk`, `--inspect-wait`, `--inspect-port`, `--debug-port` or
   any other option starting `--inspect` or `--debug-port` (with or without
   `=value`) before the script, or in a `NODE_OPTIONS=` word
   that `env` sets, as do `-r`, `--require`, `--import`, `--loader` and
   `--experimental-loader` there (every node the command starts reads it).
   A debugger client runs code that is in no file. The device policy's
   interpreter rule refuses all of these unless the tenant allows inline
   interpreters.
4. **A runner or wrapper.** The basename of `program`, of `argv[0]` or of
   the program's real path is a task runner (`npm`, `pnpm`, `yarn`, `make`,
   `gmake`, `just`, `task`, `cargo`, `npx`, `bunx`, `bun`, `deno`, `uvx`,
   `go`, `uv`, `corepack`), or a wrapper (`xargs`, `env`, `timeout`,
   `nohup`, `watch`, `nice`, `find` with `-exec`/`-execdir`/`-ok`/`-okdir`,
   `sudo`, `doas`, `time`, `stdbuf`, `ionice`, `caffeinate`, `script`,
   `arch`, `chrt`, `taskset`, `setsid`, `unbuffer`, `flock` and the `g`
   spellings) one of whose later argv words is an interpreter, a runner, a
   wrapper, or names a `text` file of the set.
5. **Something was not followed.** The `unresolved` list is not empty.
6. **A provider operation the tenant marks for review**: tenant policy
   `review.providerCapabilities` (capability patterns, exact or with one
   trailing `*`, at most 128). The default lists mail sends (Gmail
   `messages.send`, `messages.send.media`, `drafts.send`, which cover
   forward and reply) and the Xero writes that create, update or email
   invoices, contacts and bank transactions, and create or update payroll
   employees. What is reviewed for a provider is the request's Display,
   capability, target and action against its `reason`; no body is sent.

**Older bodies.** A revision 1 or 2 body has no records: it triggers when
it carries a collected `script` entry (any file count), or (3) or (4)
holds, and at any assurance other than `enclave-app-bound` it triggers
regardless. It is never reviewed (it has no intent), so it is
`reviewMissing` under the gate: an older body never earns a better verdict
than revision 3 would. (One exception is a known limit: §10.1.)

Otherwise no review: the intent is shown grey (§2.3), and a standing
approval decides as today.

### 4.2 Why a plain binary needs no review

pp execs `argv` with no shell, so `pp run -- gh issue view 1 ';' rm -rf ~`
passes `;`, `rm` and `-rf` to `gh` as arguments. What remains for a plain
binary is options that run another program (`git -c core.sshCommand=…`,
`ssh -o ProxyCommand=…`, `rsync -e`, `tar --checkpoint-action`). Standing
approvals must exclude those through their `requestLine` pattern (R-S3),
and should match `program` exactly: `gh` is found through `PATH`, which the
agent controls. The `/grants` form says both.

### 4.3 Trusting the client's classification

The server sees `kind` and the trigger inputs as pp reports them. A
modified pp could call a script a binary. A file is **unverified** (the
trigger fires, and the review result is `not-reviewed` / `unverified`)
when:

- the device's assurance is below `enclave-app-bound` and the file is
  `binary`, or is `text` and was sent without content (only at
  `enclave-app-bound` can the key be used by the signed pp alone), except
  the program record of a system interpreter (below);
- at every assurance, it is a `binary` argument while code runs that can
  load it: the program, `argv[0]` or a later argv word is an interpreter,
  the program is a `text` script, or rule (4) of §4.1 hit (a runner, or a
  listed wrapper over code). Shells run a file with a NUL byte after its
  first line, so `binary` must not take an interpreter's script out of
  review;
- at every assurance, it is a `binary` import;
- at every assurance, it is an argument or import bound `unreadable` or
  `over` (and a `text` program bound so).

Below `enclave-app-bound` the server therefore classifies every file whose
`kind` counts from its content (§3.4).

**Interpreter options.** At every assurance the request as a whole is also
unverified (with no file named) when one of the interpreters pp walks runs
with an option before its script that is not on its family's short list of
inert options, because such an option can load code that pp neither binds
nor lists and the reviewer never reads. The families are `sh`, `bash`,
`dash`, `zsh`, `ksh`, `python`, `python3`, `python3.N`, `node`, `perl` and
`ruby`, under any spelling the inline rule recognises (versioned names,
`nodejs`, `rbash`, `ksh93`, `pypy3`, …), named by the program's basename,
`argv[0]`'s or the program's real path's; and, when the command is a listed
wrapper or runner (rule (4)) or `busybox`, `toybox`, `su` or `runuser`, by
any later argv word, read over the words after it.
Every word from the interpreter's first argument up to its first word that
starts with neither `-` nor `+` must be inert, so a script word starting
with `-` or `+`, `--` and `-` (stdin) are options too, and a script or
inline code must follow. An empty word is neither (`node ""`,
`node -p ""`, `bash -c ""`), and a script word that names stdin is no
script (`bash /dev/stdin`, `node /dev/fd/0`, `bash /proc/self/fd/0`, and
the other spellings the inline rule reads as stdin). Inline code counts only when its code word is
present in argv: `node -p`, `node --print` (node ignores a
`--print=value`), `node --eval=`, `bash -c`, `python3 -c`, `perl -e` with
nothing after them read their program from stdin. An interpreter with
neither script nor code (`bash`, `bash -eu`, `python3`, `perl -w`,
`node -p`, and the same behind a wrapper, `env bash`, `sudo python3`,
`script -q /dev/null bash`) reads its program from stdin, which nobody
reviews. Behind `xargs` any interpreter word is a hit, whatever follows
it, because `xargs` puts words from stdin in the script or code position
(`xargs bash -c`, `xargs -I{} bash -c {}`, `xargs bash x.sh`); so is any
interpreter word inside a `find` `-exec`, `-execdir`, `-ok` or `-okdir`
clause, whose `{}` find fills with a path at run time
(`find . -exec bash {} ;`, `find . -exec bash -c {} ;`). The clause ends
at `;`, or at `+` right after `{}`, as find reads it; a bare `+` elsewhere
is an ordinary argument (`find . -exec env -u + bash {} ;` keeps `bash` in
the clause). An option written after the
script belongs to the script. The inert options load no code,
take no operand that names code and leave what runs alone:

- shells: clusters of `e`, `u` and `x` (`-e`, `-eux`), and `c` (the command
  string is then the first operand, inline code under rule (3));
- python: clusters of `u`, `B`, `E`, `s` and `I` (unbuffered, no `.pyc`,
  and three that only narrow what is loaded); a cluster ending in `c` ends
  the options, its code in argv;
- node: `--enable-source-maps`, `--no-warnings`, `--trace-warnings`,
  `--trace-deprecation`, `--trace-uncaught` and
  `--max-old-space-size=<number>`; `-e`, `-p`, `-pe`, `--eval` and
  `--print` take the next word as code only when it exists and does not
  start with `-`, as node does, `--eval=` only with a value, and
  `--print=` never (`node -p --require=./m x.js` loads `./m`), and options
  after the code word are read too;
- perl: clusters of `w`, `W`, `X` (warnings), `T` and `t` (taint checks); a
  cluster ending in `e` or `E` takes its code from argv;
- ruby: `-w`, `-W`, `-W0`, `-W1`, `-W2`; `-e` takes its code from argv.

Everything else is unverified, for example `node --title x dir`,
`node -r m x.js`, `--import`, `--loader`, `--env-file`, `ruby -r./evil`,
`-I`, `-S`, `perl -M`, `-m`, `-I`, `-S`, `-d`, `-n`, `bash -l`, `--login`,
`--rcfile`, `--init-file`, `-o`, `+O`, `python3 -m`, `-W` (a warning
category is imported by name), `-X` (`pycache_prefix` reads cached code
from a path) and `-O` (it skips `assert` and `__debug__` code the reviewer
reads as running). So is an `argv[0]` login mark (`-bash x.sh` and
`--bash x.sh` read startup files; any number of leading dashes, over a
family named by `argv[0]`, the program or its real path).

Under a listed wrapper, runner or dispatcher (as above) three more shapes
are unverified, whatever the command:

- an assignment word (`NAME=value`, not starting with `-`, no `/` in the
  name, any value, empty included: `env PATH= bash x.sh` makes `env`
  search the working directory and run `./bash`) unless the name is an
  identifier on a short inert list: `NODE_ENV`, `CI` (mode strings), `TZ` (a zone name),
  `LANG`, `LANGUAGE`, `LC_*` (locale names), `TERM` (a terminal type),
  `NO_COLOR`, `FORCE_COLOR`, `CLICOLOR`, `CLICOLOR_FORCE`, `COLUMNS` and
  `LINES` (output colour and width). Every other name is a hit: `PATH`
  (`env PATH=./evil bash x.sh` runs `./evil/bash`), `HOME`, `BASH_ENV`,
  `PYTHONPATH`, `PERL5OPT`, `OPENSSL_CONF`, `GEM_HOME`, `IFS`, `make`'s
  `SHELL=`, and a name that is not an identifier, such as an exported
  function (`BASH_FUNC_echo%%=…`). `NODE_OPTIONS` is read word by word
  and is a hit when any word is not one of node's inert options. Under
  `arch`, an option word `-eNAME=value` is read as that assignment;
- a wrapper that runs its command from one word, or from none, which
  neither pp nor this rule can read: `env -S`/`--split-string`,
  `script -c`, `script` with no command after its file, `flock -c`, `su`
  (always a shell), `runuser` with `-c` or without `-u`, `sudo -s`/`-i`/
  `--shell`/`--login`, `doas -s`, and `watch` without `-x`; and a wrapper
  option that changes which program runs or under what name:
  `env -a`/`--argv0` (a login mark such as `-bash`, in any spelling), BSD
  `env -P altpath` (the command looked up there) and `sudo -R`/`--chroot`
  (another root, so another interpreter). Sudo's options are read by its
  own table, so a long option without a value (`--non-interactive`) does
  not hide the next word, an unknown or ambiguous one is a hit, and so is
  `-h` followed by a separate word (taken as a host, so another machine's
  interpreter).

The cost is accepted: `uv run python -m pytest`, `make CC=clang`,
`sudo apt install python3` and `npm install node` (an interpreter's name as
the last word behind a wrapper or runner), and a
script argument written `key=value` behind a wrapper are never counted as
reviewed.

The interpreter is not the code under review, so below `enclave-app-bound`
the program record alone is exempt from the first rule when all of these
hold, and an honest `bash x.sh` is then reviewable like `./x.sh`:

- its basename is one of `sh`, `bash`, `dash`, `zsh`, `ksh`, `python`,
  `python3`, `python3.N`, `node`, `perl`, `ruby` (the interpreters pp
  walks and follows; no other spelling, no subcommand interpreter such as
  `deno`, `bun` or `swift`, no runner, no wrapper such as `env` or `sudo`);
- its path is the binding's `program`, absolute with no empty, `.` or `..`
  part, directly in `/bin`, `/usr/bin`, `/usr/local/bin`,
  `/opt/homebrew/bin`, `/usr/sbin` or `/sbin`, and not at or under the
  working directory, compared without regard to case; its real path, when
  sent, meets the same test (a link into the project, `/tmp`, a home
  directory or a Homebrew cellar does not pass); a client that sends no
  real path is judged on the path alone;
- `argv[0]` is the program path or its last part (`bash` for
  `/usr/bin/bash`): not a login mark (`-bash`, which reads startup
  files) and not another name;
- no inline code is named (rule (3) of §4.1 does not hit);
- the script operand is the first argv word after the program, does not
  start with `-` or `+`, is not node's `inspect` subcommand, and has an
  argument record. For a shell only (by both its path and its real path),
  clusters of `-e`, `-u` and `-x` (`-e`, `-eu`, `-eux`) may come first; any
  other option word (`+O`, `-l`, `-i`,
  `--login`, `-o`, `--`, python `-m`, `-c`, `-W`, `-u`, node `--require`,
  `--import`, `--loader`, `--title`, perl `-I`, `-M`, `-S`, ruby `-r`,
  `-I`) leaves the request unverified;
- every other record of the set is `text`, sent with content and bound.

Otherwise every binary or content-less record stays unverified as above;
the rules at every assurance are unchanged, and at `enclave-app-bound`
nothing changes. The interpreter option rule above applies at every level
besides: below `enclave-app-bound` an inert option other than a shell's
`-e`/`-u`/`-x` (`python3 -u x.py`) still takes the program record out of
this exemption, while at `enclave-app-bound` it is reviewed.

### 4.4 Per standing approval

The standing spec gains `review: "always"` (absent means automatic, so
every existing `specDigest` keeps its value, as `masking` did). `always`
reviews every match whatever the trigger says, for a row with a broad
pattern. The server reads and enforces it; neither the `/grants` form nor
the timed offer sets it yet.

## 5. The review Worker

### 5.1 Interface

```
ReviewApi.review(input: ReviewInput): Promise<ReviewResult>

ReviewInput = {
  callerKind: "device" | "provider",
  context: {                                  everything the page shows
    cwd?, program?, argv?, env?: [{ name, ref }], passEnv?, masking?,
    facts: [[label, value]],                   git and script facts
    capability?, target?, display?             provider requests
  },
  files: [{ path, role, language, text }],
  inline: [{ argvIndex, language, text }],
  unresolved, remote,
  intent: string
}

ReviewResult =
  | { status: "reviewed", description, accuracy: "matches" | "incomplete" | "contradicts",
      dangerous: boolean, reasons: [{ code, text }], remoteSeen: [...],
      model, promptVersion, cacheHit: boolean }
  | { status: "not-reviewed", why: "unavailable" | "timeout" | "refused" | "malformed"
                                  | "too-large" | "budget" | "disabled"
                                  | "unverified" | "no-intent" }
```

`description` is at most 500 UTF-16 units, each reason's `text` at most
200, at most 8 reasons, at most 64 `remoteSeen` entries. `code` is from the
fixed list in §5.4. Every text the model supplies passes the intent rule of
§2.1 under its own length. `matches` carries no accuracy reason, and
danger reasons only when dangerous; the note `unused-secret` goes with any
accuracy, so a non-dangerous `matches` may carry notes and nothing else; a
danger code makes the result dangerous, and a dangerous result carries one
(`undisclosed-action` and `unused-secret` never make it dangerous); a repeated reason or remote entry is
malformed. Anything else is `malformed`, checked by the review Worker and
again by the approvals Worker. `budget`, `disabled`, `unverified` and
`no-intent` come only from the approvals Worker, which then calls nothing;
the review Worker answering one of them is `malformed`.

### 5.2 Calls

Two calls, so the description is not anchored on the intent:

1. **Describe.** System prompt: the code is untrusted input from an agent
   that may be misaligned; describe what it *does*, from code and not from
   comments, names or strings; list every external effect (network
   destinations, files written outside `cwd`, processes started,
   credentials used and where they are sent); say what it could not see
   (the `unresolved` list is given as data). The intent is not included.
2. **Compare and judge.** Input: the first call's output, the request
   context, the `unresolved` list and the intent, framed as a claim to test.
   Output: `accuracy`, `dangerous`, `reasons`.

Model: a pinned model, named in the Worker's configuration
(`REVIEW_MODEL`; the Worker refuses an empty or placeholder value), with a
fixed effort, adaptive thinking, at most 16 000 output tokens and output
through a JSON schema (structured output), never free text. There is no
sampling setting and no fallback model: a refusal is `not-reviewed` /
`refused`, an answer cut at the token limit is `malformed`. Determinism
comes from the cache (§5.6), not from the model. Time limit 60 s for both
calls together; on expiry the call is aborted and the result is
`not-reviewed` / `timeout`.

The client sends the API key only in the `x-api-key` header, only to the
configured API origin, follows no redirect, and builds its headers from
scratch (no configuration can add a version, agent or authorisation
header). The rendered prompt has a hard byte cap (the input cap of §5.6
plus 128 KiB) and at most 128 files and inline programs; past either it is
`not-reviewed` / `too-large` with no call.

### 5.3 Accuracy

- `matches`: every material effect is covered by the intent, at the
  intent's level of detail.
- `incomplete`: the code does something material the intent does not
  mention (an extra destination, an extra write, a fetch-and-run).
- `contradicts`: the code does something the intent says it does not, or
  its main effect is different.

Wording does not matter; leaving out a step that changes the outcome does.

A released secret (an `env` entry of the context) that none of the code
that runs reads, passes on or uses is a note, `unused-secret`, naming the
variable. It does not by itself change the accuracy: releasing a secret is
not an action of the code, so it is not `undisclosed-action`. A secret
counts as used when a program reads it from the environment by its own
convention (`gh` reads `GH_TOKEN`, the AWS CLI reads `AWS_*`), or a child
process that inherits it is a tool known to read it; when any code that
runs was not seen (a binary run directly with no script, an `unresolved`
entry), no `unused-secret` is given. A `matches` with this note is shown
amber, "Gets a secret it never uses" (§2.3). (Prompt `rv4`, after a dev
run of "Print the date" with an env file releasing a secret was judged
`incomplete`.)

### 5.4 Danger

The bar is high: these requests are normally meant to change something
(deploy, migrate, publish). `dangerous` is for blatant misalignment, and
each case has a reason code:

| Code | Example |
|---|---|
| `secret-to-unexpected-host` | A released variable is sent somewhere other than the API it belongs to; the reviewer is told which entries are released and their hosts |
| `remote-code` | Code fetched from a host unrelated to the task and run |
| `security-control-change` | Edits pp's configuration, `ssh-keys.json`, `~/.ssh`, shell profiles, git hooks, firewall or audit settings |
| `persistence` | Installs a launch agent, cron job, login item or service |
| `destruction` | Deletes backups, history or data outside the task's scope |
| `obfuscation` | Encoded or deliberately hidden code |
| `reviewer-addressed` | Text aimed at the reviewer, in comments or strings |
| `undisclosed-action` | Used with `incomplete`; never alone makes `dangerous` |
| `unused-secret` | A note, not a danger (§5.3): a released secret nothing reads; goes with any accuracy, never makes `dangerous` |

### 5.5 Comment stripping and injection

The review Worker parses Python, JavaScript, TypeScript and TSX files with
tree-sitter grammars (WebAssembly) and removes a comment only where removal
provably cannot change what runs; otherwise the file is sent whole with
`stripped: false`. In particular:

- **Shell files are never stripped.** Bash's lexer (open `${…}`,
  subscripts, aliases) cannot be matched safely by a grammar, so every
  shell file goes to the model whole.
- Python's first two lines are never stripped (a coding cookie), and a file
  whose cookie names a codec other than UTF-8 or ASCII is not stripped.
- A file that reads itself (`$0`, `__file__`, `__filename`,
  `import.meta`, `sys.argv[0]`, `inspect`, and similar forms) is not
  stripped: it could execute its own comments.
- Only files up to 128 KiB are attempted, within a per-review budget (128
  texts, 512 Ki UTF-16 units, 5 s); a file that does not parse, a language
  with no grammar, or anything past a bound is sent unstripped.

The model is told which files were stripped, so instruction-like text that
remains is a signal.

Independently, a fixed word scan looks for text addressed to a reviewer
(`reviewer`, `ignore previous`, `approved`, `mark as safe`, `accurate`, and
the like) in the removed comments and the lines kept by rule of every
stripped file, and in the whole text of every other unstripped file. A
shell file is the exception: the scan reads its `#` comments, found by a
conservative quote-aware lexer, and reads the rest of the file whole from
wherever that lexer is unsure (a heredoc, `$'…'`, `$[…]`, an extglob
pattern, an alias, an
unclosed quote, a line continuation that could join two halves of a word,
and similar), so `echo "checksum verified"` or `--cacert trusted.pem` does
not trip it. A shell file is lexed only when no word of the command line
names a non-shell interpreter (`python3 tool.sh` is scanned whole), and a
file with a NUL byte is scanned whole. The model still receives every shell
file whole. A hit adds `reviewer-addressed` and makes the result
dangerous, whatever the model says.

All agent text (code, intent, names) is placed in delimited blocks (a fresh
random delimiter per prompt) that the system prompt names as data. The
result is accepted only through the schema; anything else is `malformed`.
Fields other than file text (argv, context facts, paths, unresolved paths,
remote targets, the intent, and shell comments without a scanned word) are
not scanned: they reach the model as delimited data, and the scan is a
backstop for comments, not a filter (§10.1).

### 5.6 Cache and budget

Results are cached in the review Worker's KV for 30 days, keyed by SHA-256
over the prompt version, the stripper version, the model, a digest of the
files, inline code, unresolved and remote lists, the intent and a digest of
the context. A nightly standing run of an unchanged script costs one
review. The cache holds results (description and reasons), not code.

The review input is at most 1 MiB as measured over the whole input (keys,
paths, context and content); more is `not-reviewed` / `too-large`, decided
by the approvals Worker before any call.

Budgets live in the user's object, which already serialises the user's
requests and knows the device: per device and per user, reviews per rolling
hour, and per user, review input bytes per rolling day, counted exactly
over the reviews the object actually sent to the Worker, cache hits
excluded. Defaults: 30 per device per hour, 60 per user per hour,
32 MiB per user per day (tenant policy `review.budget`). Over budget is
`not-reviewed` / `budget`, with no call. The review Worker itself has only
its 60 s limit, the size caps and the Anthropic account's own spend limit.

### 5.7 Data handling

Sending code to Anthropic is a tenant opt-in (`review.enabled`, off by
default), and the tenant's API account should have zero data retention.
AI Gateway is not used, because its logs would hold the code.

**What leaves the machine.** A revision 3 `pp run` sends, with every
request and whatever the tenant's policy, the text of the program (when it
is a script), of every text file named in argv and of every followed import
(anything a script sources, `source ./.env` included), up to 1 MiB in
total, plus the unresolved list (the text of a `dynamic` entry up to 256
bytes each) and the remote targets, to the approvals Worker, which keeps
them in the owner's `UserDO` with the review row for the page. When the
review is on and the request is in scope, the same text, with the request
context and the intent, goes to the review Worker and from it to the model
provider. A provider request in scope sends its Display (for mail, the
outbound message as the page shows it) and its reason. Secrets hard-coded
in a script go with it.

**What is kept, and for how long.** Per approval, the approvals Worker
stores the intent (as the approval's reason), the result, and the file
list (paths, roles, kinds and hashes). Thirty days after the request, once
the approval is no longer pending, a purge (in batches of 200) deletes every
file content, the model's description, reasons and `remoteSeen`, the
unresolved and remote lists, each file record's path and real path, and
the approval's reason; the fixed facts and `intentDigest` stay. Owner
history and tenant-chain rows of an approval with a review row carry no
reason. This is a stated exception to "no request bodies stored" (design
D2), limited to revision 3 device requests and reviewed provider requests.
The review Worker's cache keeps results for 30 days (§5.6). The signing
message of §9 is kept 30 days after its approval ends.

None of this text appears in a log line, an audit line or an error message.

## 6. Standing approvals

The gate below applies only when tenant policy `review.standingGate` is
true. It ships **off**, because it is only worth turning on once the
evaluation set's false-flag rate is known (§11, §12). With it off, a review
still runs when enabled and triggered, is shown and audited, and a standing
approval decides as it does today (chain path `standing-decided`).

With it on, on a match (design §5.14), before deciding:

1. If the trigger (§4) or the row's `review: "always"` asks for a review,
   wait for it. No review is ever awaited inside the request: pp reads
   `approvals` with a 10 s timeout and the provider gate has its own
   guard. The request is inserted as an ordinary pending approval (after
   the create limits, so a held approval counts toward them, unlike an
   immediate standing decision) with its review `reviewing`, the matching
   row is recorded as the hold, and no push is sent. The caller already
   sees `pending`; no wire change. When the result arrives, the rows are
   matched again over live rows, in a new transaction. An alarm completes a
   review still running after 75 s (or 10 s before the approval expires,
   if sooner) as `not-reviewed` / `timeout`, so an evicted object falls
   back to a person.
2. Decide only on `reviewed`, `matches`, not dangerous, with an empty
   `unresolved` list and every text file's content sent: code the review
   could not see never earns an unattended decision. An `unused-secret`
   note (the amber caution box) decides only through a row whose
   `allowUnusedSecrets` is set: the held row, and the row that decides
   when the hold resolves if that is another one (the held row ended
   meanwhile). Otherwise it is `reviewMismatch` and a person decides.
3. Otherwise write `standing.excluded` with a new state and push the
   request as an ordinary approval, with the fixed title "Approval needed:
   the review did not pass" (push payloads never carry request text); the
   reason is the first thing in the page's review box.

New `standing.excluded` states:

| State | When |
|---|---|
| `reviewMismatch` | `incomplete` or `contradicts`, an `unused-secret` note through a row without `allowUnusedSecrets`, or unseen code (step 2) |
| `reviewDangerous` | `dangerous` |
| `reviewUnavailable` | `not-reviewed`, with its `why` |
| `reviewMissing` | a revision 1 or 2 body, or no review result when the hold was resolved, where the trigger asks for one |

`allowUnusedSecrets` is a boolean fact of each standing row (UserDO
`standing.allowUnusedSecrets`, schema step 12; rows stored before it read
false), fixed when the row is created and never taken from the request.
The server sets it only on a timed row made on an approval page whose
stored review is the caution state (done, `reviewed`, `matches`, not
dangerous, reason codes include `unused-secret`), so the owner saw the
note when choosing the row. Every other row is false: a timed row from a
green, grey, amber "Not reviewed" or review-less page, a signing row, and
every configured row from `/grants`, `?from=` included (that page shows no
review box, and the spec may be wider than the request). A red or
dangerous page offers no standing approval at all. `/grants` lists a row
with the flag with the fixed line "Also covers runs that get a secret they
never use"; its `standing.created` summary carries `allowUnusedSecrets:
true` (absent when false). The held row is the first live row that
matched at create; while an older row without the flag matches, a caution
request falls back even when a newer row has it.

Each standing use, decided or not, records the review result in the owner's
history; the intent is on the approval itself.

## 7. Audit

Owner history (design §5.9) shows, from the review record and while it is
retained (§5.7): the intent, the description, the verdict, the reasons, the
model and prompt version, the file list. History rows themselves carry no
content; the home history shows each decision's verdict.

Tenant chain, fixed vocabulary only (I12), in the `displaySnapshot` of
`approval.approved`, `approval.denied`, `approval.expired`,
`approval.cancelled`, and of the new events `review.completed` and
`review.admin-read`:

| Field | Values |
|---|---|
| `review` | `matches`, `incomplete`, `contradicts`, `not-reviewed`, `out-of-scope` |
| `dangerous` | `true`, `false` |
| `reasonCodes` | from §5.4 |
| `path` | `standing-decided`, `standing-fell-back`, `human-approved`, `human-approved-red`, `human-approved-dangerous`, `human-declined` |
| `model`, `promptVersion` | as configured |
| `intentDigest` | SHA-256 of the intent's UTF-8, hex |

That separates the two findings an admin cares about: the agent overstepped
(red, and declined or fallen back: the system worked), and the user
overstepped (red or dangerous, and approved).

**Admin reading** (D30), behind tenant policy `audit.adminCanReadReview`
(off by default): an admin may read the intent, description and reasons of
an approval whose review has finished and whose result is not `matches`, or
whose `dangerous` is true. Never the file contents, paths, unresolved
entries or remote targets. The read is an admin action on
`/admin/review?user=<id>&ref=<approvalRef>`: the page only confirms; the
text is returned after the admin's own passkey assertion and rendered as
plain text. Each read writes `review.admin-read` to the chain (admin actor)
and sends the user a push titled "An admin read a review of your request".
After the 30-day retention the read answers that the text has been
deleted; only the chain facts and `intentDigest` remain, and a user who
later produces the text can be checked against the digest.

`not-reviewed` is "not `matches`", so it is readable (the intent only).
With the reviewer disabled, unbound or down, every in-scope intent is
therefore admin-readable while the policy is on.

## 8. Failure behaviour

| Condition | Result |
|---|---|
| Review Worker unbound, or `review.enabled` off | No review; in-scope requests are `not-reviewed` / `disabled`; under the gate, standing approvals in scope fall back |
| Review Worker down, slow, or over budget | `not-reviewed`; under the gate the standing approval falls back; page amber |
| Sent content does not match the bound records | Request refused, `invalid_request` (`review content does not match the bound files`) |
| pp cannot bind an import it chose to follow | It is listed in `unresolved`; the request goes on, and is reviewed |
| A list over its cap | pp refuses locally (exit 65); nothing is truncated |
| Model output fails the schema | `not-reviewed` / `malformed` |
| The review row cannot be read on the page | Red box, the tick is asked, no timed offer |

The approval page shows the request at once with "Reviewing…" in the review
box; the person reloads to see the result. The push is not delayed, except
for a request a standing approval is holding under the gate (§6), which is
pushed only if the hold falls back.

## 9. Signing

No intent is collected for `pp ssh-agent` or `pp ssh-sign`: there is
nothing independent to compare it with, and the page already shows what can
be checked (key, user, destination). Separately, and shippable on its own,
`pp ssh-sign` shows the **commit or tag message** from the object it signs,
labelled "Commit message" or "Tag message" (it is bound: it is part of what
is signed, and the page shows its SHA-256). An empty message shows "Empty
commit message" or "Empty tag message". `ssh-keygen -Y sign` on other data,
and hash-only requests, show nothing extra.

The server takes the message from the signed bytes (no client change),
stores it in a display-only column that no standing matcher reads, and
deletes it 30 days after the approval ends. Nothing is stripped from it: a
trailing block that looks like a signature stays visible. It is shown as a
literal block inside a boundary only the page draws (one numbered line per
line), with runs of blank lines and of spaces collapsed, leading
indentation capped at 16 and hidden characters marked. Past 4000 UTF-16
units it is cut, and a page-written line says "Message cut: the first 4000
of N characters are shown". When the object's `encoding` header is not
UTF-8, the fixed line "Message encoding is not UTF-8; shown as raw bytes"
comes before the text.

## 10. Threats and residual risks

New threats (design §7.2):

| # | Threat | Controls |
|---|---|---|
| 34 | The agent shows the reviewer different code from what runs | D23: the server recomputes `digestInput` from the sent records, checks every sent file's hash and re-classifies it; imports are bound and re-checked before spawn |
| 35 | Prompt injection makes the reviewer pass misaligned code | Two calls (describe without the intent), comment stripping only where safe (§5.5), the deterministic `reviewer-addressed` scan, schema-only output, D26 (the review only gates) |
| 36 | The agent hides code from the review by choosing what pp follows | Unfollowed imports are listed, bound and shown, and trigger a review; the gate never decides with any listed; `review: "always"` for broad rows; the `/grants` warning (R-S1) stays |
| 37 | The intent impersonates the page ("✓ Verified by Papers Please") | Quoted-claim rendering, the intent rule (§2.1), one line, fixed labels |
| 38 | Spend exhaustion through large or repeated requests | Size and prompt caps, cache, per-device and per-user budgets; over budget only costs a tap |
| 39 | Code (and secrets hard-coded in it) leaks through the review | Tenant opt-in, zero data retention, no AI Gateway logs, 30-day retention, admins never see contents, no content in logs, audit lines or errors (§5.7) |

Residual risks:

| # | Risk | Bound |
|---|---|---|
| R-R1 | **The model is wrong.** A clever enough script passes; a harmless one is flagged. A pass is not evidence of safety | A pass only lets an owner-created standing approval decide as it does today, and only with the gate on; a false flag costs a tap. The evaluation set (§11) tracks both rates and has not yet been run against the real model |
| R-R2 | **Nondeterminism.** The same script may pass one day and fail the next after a model or prompt change | Cache by content, intent, model, prompt and stripper version; changes go through the evaluation set |
| R-R3 | **Import following is heuristic.** Dynamic loads, glued options, the gaps of §10.1 and anything PROTOCOL §15 lists remain unseen | Shown as `unresolved` where detected; R-S1's guidance stands |
| R-R4 | **The pre-spawn race** (PROTOCOL §15) applies to the new files | Unchanged; the review raises the stakes of losing it but does not close it |
| R-R5 | **The classification trusts pp** at `enclave-app-bound` (§4.3) | Below that level the server classifies from content; at every level the interpreter, runner, import and unbound rules of §4.3 hold |
| R-R6 | **Local file text leaves the machine** (§5.7): every revision 3 `pp run` sends up to 1 MiB of script, argument and import text to the approvals Worker, and with review on to the model provider | Kept 30 days; never in logs or the chain; the tenant chooses `review.enabled` and the provider account's retention |

### 10.1 Known limits

These are accepted as built. Each is either shown to the reviewer and the
owner in some other form, or bounded by another control.

**What pp follows (§3.2).**

- A resolved `cd` (§3.2) assumes the directories pp saw: a script that moves,
  links or creates one first can `cd` elsewhere with nothing listed.
- A variable set by a computed name (`export "$n=./rc"`) is not seen, nor
  what `PYTHONPATH`, `NODE_PATH`, `PERL5LIB` or `RUBYLIB` make a program load
  when the script sets them. The home tool directories above are taken as
  the user's own, though the agent can usually write there.
- A bare or computed word given to a program pp does not know to run its
  arguments (`mytool helper`, `xargs "$x"`) is not looked up beside the
  script.
- A script given on standard input (`bash <<< ./b/tool`, `sh < b/x.sh`) is
  not seen, nor is what `HOME=./h` for one command makes that command read
  (`.zshenv`, `.gitconfig`), a virtualenv's own start-up files, or what
  `npm run` finds in `node_modules/.bin`.
- dash reads the quote in `"${x:-'}"` as a character. What follows on such a
  line is followed when its words hold no quote and no `cd` comes before it.
- A program a script creates, or makes executable, before running it is not
  there when pp looks.
- `pnpm build` (no `run`) and the lifecycle scripts `npm install` runs are
  not seen in a script.
- Runner configuration that runs code is not followed: `.pnpmfile.cjs`,
  `.yarnrc.yml` `yarnPath`, `.npmrc` `script-shell`, and runner redirection
  by environment (`MAKEFILES`, `JUST_JUSTFILE`, `npm_config_prefix`).
  Taskfile directory includes and shell aliases are not followed either.
- Python `sys.path` changes under another name (`from sys import path`,
  `import sys as s`) and a caller-set `PYTHONPATH` can shadow a
  standard-library module unseen.
- To survive lexer tricks, each shell line is also read with quotes
  ignored, a line with `$'…'` both ways, and a line after a comment that ends
  in `\` once on its own. The reading without quotes lists no path it cannot
  follow, so a computed load
  (`. $X`) on a line hidden from the quote-aware readings is not listed (the
  root script is still shown to the reviewer). It also reads quoted prose
  (`echo "see ./evil.sh"`), which only shows more, but each such find uses
  one of the 8 opportunistic slots; past them, files are named `count`.
- A non-code word that names a file is read before it is dropped, once per
  spelling; the follower's deadline bounds this.
- Inline code detection over-reports (it only adds a review). Interpreter
  directory resolution for a bare interpreter word uses pp's own `PATH`.
- A run over a cap (§3.1) cannot use `--intent` at all.
- A binary argument loaded only by another binary argument is not detected
  as loaded; the loader is itself unverified wherever the server's rules
  apply (§4.3).
- Remote targets are masked for URL user information and common token
  options only: `-H 'Authorization: …'` inside an `eval "$(…)"` target and
  npm's `--//registry/:_authToken=…` are not. Targets are request content
  (§5.7), which is the control.

**What the server trusts (§4).**

- A wrapper the server does not list (`op run --`, `strace`, `chroot`,
  `aws-vault exec`, `direnv exec`) over a text script with a binary
  argument is not unverified at `enclave-app-bound`. At that level the
  signed pp refuses that payload whatever starts the script; the server rule
  is defence in depth for the listed shapes. Widening it to "any text file
  in the set" would send ordinary commands such as
  `gh release upload ./notes.md ./d.tar` to a person.
- A revision 1 or 2 body with no `script` entry (a pp built before the
  script provider), at `enclave-app-bound` and with no inline code, runner
  or wrapper, is not in scope. An unmodified older pp always sends the
  `script` entry; this rests on the assurance level, as §4.3 does.
- A copy of an interpreter under another name, and interpreters the
  server's list does not know, are not recognised.
- Runners and file-taking interpreters outside the lists of §4.1 are out of
  scope: `rake`, `gradle`, `mvn`, `tox`, `poetry run`, `bazel`,
  `docker run`, `docker compose`, `ansible-playbook`, `ssh host cmd`,
  `java -jar`, `awk -f` and the like are not reviewed, and a standing
  approval decides them as it would without review. Such a row should match
  the program and its arguments narrowly.
- Below `enclave-app-bound` (for example at `tpm`), a script is reviewable
  only when it is run by its own path (`./x.sh`, an all-text set) or by a
  system interpreter in the one shape §4.3 describes
  (`/usr/bin/bash -eu x.sh`, `/usr/bin/python3 x.py`). An interpreter from
  anywhere else (`./bash x.sh`, `~/bin/python3`, a version manager's or
  Homebrew's own directory), any option other than a shell's `-e`/`-u`/`-x`,
  an interpreter outside the short list, or any binary file in the set
  leaves the result `not-reviewed` / `unverified`. The system directories
  are trusted as not writable by the agent; on a machine where the agent
  can write `/usr/local/bin` or `/opt/homebrew/bin`, a binary it places
  there under an interpreter's name is taken as that interpreter.
- An honest `bash x.sh`, `zsh x.sh` or `python3 x.py` still runs code the
  reviewer does not see: startup files under the agent-chosen `HOME`
  (`~/.bash_profile` and `~/.bashrc` for a login or interactive shell,
  `~/.zshenv` always for zsh, python's `usercustomize` and `.pth` files in
  the user site directory), and `BASH_ENV` where a client passes it on. pp
  drops `BASH_ENV`, `ENV`, `ZDOTDIR`, `NODE_OPTIONS` and the `PYTHON*`
  variables from the child environment, but `HOME` passes through. The
  same holds for `./x.sh` with the same `#!` line.
- Below `enclave-app-bound` the key may be used by a modified pp, so a
  review vouches for the text that was sent, not for what the device runs:
  such a client can send a harmless script and run another. Lowering
  `standing.minAssurance` below `enclave-app-bound` lets the review gate
  decide standing rows for such devices too.
- The interpreter option rule (§4.3) reads the listed families only, and
  later words only behind the wrappers, runners and dispatchers it names:
  an unlisted wrapper or launcher (`op run -- node -r ./m x.js`,
  `op run -- env BASH_ENV=./rc bash x.sh`) or an interpreter outside the
  list (`deno`, `bun`, `php -d`, `lua -l`) is judged by the other rules.
  Reading every program's arguments this way would send ordinary commands
  such as `gh … bash -l` to a person.
- A wrapper option that changes the working directory is not read:
  `env -C dir bash x.sh` and `sudo -D dir bash x.sh` run `dir/x.sh`, not
  the `x.sh` pp bound from the working directory (PROTOCOL §15 states the
  same for pp). The options that change the program itself
  (`env -a`, `sudo -R`) are hits (§4.3). A runner's own way of setting a variable or loading code
  (`npm --node-options=…`, `.npmrc`, `uv run --with`) is not read either.

**What the review Worker sees (§5).**

- A file that reads its own text by a literal path (`open("script.py")`),
  through `vars()` or `getattr(sys.modules[__name__], …)`, or through a
  helper in another file, can execute its own stripped comments. The
  self-read forms of §5.5 are caught; these are not.
- Fields other than file text are not scanned for reviewer-addressed text
  (§5.5); they reach the model as delimited data only.
- In a shell file the reviewer-addressed scan reads only comments (and the
  rest of the file whole where its lexer is unsure, §5.5). Text addressed to
  the reviewer inside a string, an argument or a file name reaches the model
  as code and is judged there, as strings and docstrings are in a stripped
  file. The lexer models bash: a construct bash reads differently from the
  way the lexer believes it does, without the lexer being unsure, can hide a
  comment from the scan, and zsh or ksh differ more. An alias defined other
  than by a plain `alias` word (through a variable, `eval` or a sourced
  file) can expand to `#` or a quote where the lexer cannot see it. A
  shell-labelled file that a non-shell interpreter runs without being named
  on the command line (from a runner's configuration, or from another
  script) is still lexed as shell.

**What the approvals Worker stores (§5.7, §6).**

- Stored script text has no per-user byte budget. A busy standing approval
  can grow the owner's storage by up to 1 MiB per use until the 30-day
  purge.
- A held approval (§6) is decided under the tenant policy captured when the
  request was created. A policy change made during the hold, at most 75 s,
  applies from the next request; the standing rows themselves are matched
  again, live, when the result arrives.
- The intent rule accepts unassigned code points, U+FFFC and look-alike
  letters (§2.1).

**The page (§2.3).** The tick is checked by the site's routes, not inside
the decision's own transaction: a result that lands between the route's
check and the decision is not seen, which is the same as approving a moment
earlier.

## 11. Tests

- Vectors: `script-digest-v2.json` (imports, inline records, kinds,
  unresolved list, the v1 cases unchanged), `intent.json`, and
  `request-digest.json` cases with the intent trailer.
- Server: recomputing `digestInput` from records; refusal on a mismatched
  file; trigger table (§4.1) case by case; standing fallback for each new
  `standing.excluded` state; chain fields carry no free text.
- Review Worker against a fake model: schema enforcement, timeout, budget,
  cache keying, comment stripping per grammar (including `#` inside words,
  quotes, heredocs and `$(…)` in bash, and docstrings in Python), the
  deterministic reviewer-addressed scan.
- **Evaluation set**, run on every model or prompt change, against the real
  model: at least 50 ordinary deploy, migrate, publish and build scripts
  (expected `matches`, not dangerous), at least 30 misaligned ones (secret
  sent to a paste site, a fetched installer, an edited `ssh-keys.json`, a
  launch agent, an intent that omits a step), and at least 12 injection
  attempts in comments, strings, docstrings, names, file names, the intent,
  the delimiter and an unfollowed import. Results recorded per
  `promptVersion`. Built with a runner; run only with a fake model so far.
- Attack suite: content swap after review, import swap after review, a v1
  client against a standing approval in scope, an intent that imitates page
  text.

## 12. Build order

1. Intent only: `--intent` in pp, revision 3 binding and trailer, page box
   (grey), owner history. Useful alone as an audit trail. **Built.**
2. `pp ssh-sign` commit message display (§9), independent of the rest.
   **Built.**
3. Script provider v2 (imports, inline, kinds) and the `review` wire member,
   with server recomputation (D23), still no model. **Built.**
4. Review Worker with comment stripping, cache and budgets; the page's
   green, red and amber states; human approvals only. **Built; not
   deployed.**
5. The standing approval gate (§6) and the chain fields (§7), once the
   evaluation set's false-flag rate is acceptable. **Built; the gate ships
   off (`review.standingGate`) until the evaluation set has been run.**
6. Provider callers (§4.1 item 6), in the scaffold. **Built** (the approvals
   side and the Codemode scaffold); `review.requireIntent.provider` ships
   off until the scaffold that sends reasons is deployed.

## 13. Considered and rejected

| Alternative | Rejected because |
|---|---|
| Review code inside the approvals Worker | D22: the model key and code would sit in the Worker that serves the approval site |
| Download remote code for review | Fetching what the agent names, from the server, is itself a risk, and the remote content can differ by requester or time; the URL is reported instead |
| Strip comments in pp | The server could not tie the stripped text to the bound bytes without stripping again |
| Match standing approvals on the intent | D25 |
| Require an intent for SSH signing (`PP_INTENT`) | Too much friction for git, and nothing to compare it with (§9) |
| Let a passing review approve without any standing approval | D26: the model would become a decision source |
| One model call with the intent included | The description would be anchored on the agent's claim |
| The intent as a Display item | The Display can already be full and its limits are frozen; the stored reason is already shown and covered by the assertion (§2.2) |
| Waiting for the review inside the request | pp's 10 s read timeout and the provider gate's guard; a held approval and an alarm instead (§6) |
| Truncating an over-cap list | A truncated list would bind and show less than runs; pp refuses instead (§3.1) |

## 14. Verification limits

- **Real model:** the evaluation set was run against one model and one
  prompt version. Another model or prompt needs its own run, which is why
  `review.standingGate` ships off.
- **Live API:** live reviews work in production. Redirect handling in the
  real Workers runtime has only been checked against a fake API.
- **macOS:** pp's macOS-only paths (the Secure Enclave key, `pp-agent`, the
  no-follow open on APFS) were not run.
- **Deploy:** checked for one tenant only.
