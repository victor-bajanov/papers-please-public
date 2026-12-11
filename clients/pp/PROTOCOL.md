<!-- SPDX-License-Identifier: Apache-2.0 -->

# The `pp` wire protocol

> **PROVISIONAL: to be adopted into `packages/contract` in phase 4b.** Written in phase 4a (card C1 of
> `docs/plans/2026-11-24-phase-4a-pp-client.md`). Nothing here is deployed. The phase 4b server must reproduce
> every vector in `clients/pp/testdata/` byte for byte. Any change after C1 is committed is a change to this
> file and to the vectors first, and goes through security review again (plan H5, Q24).

> **Status:** served by phase 4b, `docs/plans/2026-11-24-phase-4b-device-api.md`; vectors unchanged. The server's
> port of these encodings is `packages/contract/src/pp/`, whose tests read `clients/pp/testdata/` in place, so
> this file and the vectors stay here and stay provisional (4b plan D4). Phase 4b changed prose only: §13.8's
> `unavailable` rule (4b D27), §13.9's 404 row (4b D53) and the ticks in §16.

Design references: `docs/specs/2026-11-20-papers-please-design.md` §5.13 (the `pp` tool), §4.2 (contract), §4.5
(grants and `requestDigest`), §4.8 (action sentence), §5.10 (release), §3.3 (user codes). Plan references are
"plan Qn" and "plan En". Decisions this document takes beyond the plan are listed in Appendix A.

## Contents

0. Status and licence
1. Conventions
2. Byte primitives
3. Limits
4. The `.pp.env` file
5. Device key, device id, fingerprint, name and assurance
6. Core binding and `requestDigest`
7. Display quoting
8. Display and action sentence
9. Request signatures (RFC 9421 profile)
10. Context providers: the git and script `digestInput`
11. Release encryption (HPKE) and the server's release signature
12. Provisional server mapping and `sessionRef`
13. `DeviceApi` endpoints
14. Client behaviour, messages and exit codes
15. Security notes
16. Phase 4b adoption checklist
17. Test vectors and the generator
- Appendix A. Decisions taken in this document

---

## 0. Status and licence

- Status: **PROVISIONAL**. Every vector file carries `"provisional": true` and `"version": 1`.
- Licence: this file and everything under `clients/pp/testdata/` are Apache-2.0 (plan H8), because they are
  destined for `packages/contract`. Every JSON file carries `"spdx": "Apache-2.0"`.
- Test keys in the vectors are labelled `TEST KEY — never enrol`. Their private scalars are public. A server must
  never accept them outside tests.

## 1. Conventions

- MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.
- "Client" is `pp`. "Server" is the phase 4b `DeviceApi` (approvals Worker, plus the vault Worker for
  `release`, plan E1).
- **hex** is lower-case hexadecimal, except where a section says upper-case.
- **base64url** is RFC 4648 §5 without padding. Decoders MUST refuse padding, characters outside the
  alphabet, and non-canonical trailing bits (decode then re-encode must give the same string).
- **base64** (in `Content-Digest` and `Signature` only) is RFC 4648 §4 with padding, canonical.
- Strings are Unicode scalar values encoded as UTF-8. A JSON string that contains a lone surrogate
  (`"\ud800"`) MUST be refused wherever this protocol reads it (the contract does the same, `display.ts`).
- Lengths in §3 and §8 are in UTF-16 code units (JavaScript `String.prototype.length`), as in the contract's
  `LIMITS`, unless a limit says bytes. Every string §8 builds is ASCII except two fixed symbols (`←` and `…`,
  one code unit each), so code units, code points and characters coincide there.
- Byte order of strings ("sorted by name, byte order") is lexicographic order of the UTF-8 bytes.

## 2. Byte primitives

Exactly the primitives of `packages/contract/src/display.ts`, plus `U64`:

| Name | Encoding |
|---|---|
| `U32(n)` | 4 bytes, big-endian, `0 ≤ n ≤ 2^32 − 1` |
| `U64(n)` | 8 bytes, big-endian, `0 ≤ n ≤ 2^64 − 1` (new; used only for file sizes, §10.2, §10.3) |
| `LP(x)` | `U32(len(x)) ‖ x`. A string is its UTF-8 bytes; a byte string (a key, a digest) is used as is |
| `OPT(x)` | `0x00` when absent; `0x01 ‖ LP(x)` when present (an empty string is present) |
| `‖` | concatenation |

Where they apply: the canonical Display (§8, the contract's own encoder, unchanged), `requestDigest` (§6), the
git and script `digestInput` (§10.2, §10.3), the HPKE `info` and `aad` (§11), the signed release message (§11.5) and `sessionRef`
(§12). Where they do **not** apply:
HTTP bodies are JSON and are never canonicalised (the signature covers their exact bytes through
`Content-Digest`, §9); the signature base is RFC 9421 text (§9); `deviceId` and `approvalRef` hash plain bytes.

Every hashing input starts with `LP(domain)`, a domain string unique to that use:

| Domain | Used in |
|---|---|
| `papers-please-display-v1` | `displayDigest` (the contract's, unchanged) |
| `papers-please-pp-request-v1` | `requestDigest` (§6) |
| `papers-please-ctx-git-v1` | git `digestInput` (§10.2) |
| `papers-please-ctx-script-v1` | script `digestInput` (§10.3) |
| `papers-please-pp-release-v1` | HPKE `info` (§11) |
| `papers-please-pp-value-v1` | HPKE `aad` (§11) |
| `papers-please-pp-release-sig-v1` | the server's release signature (§11.5, card G1) |
| `papers-please-pp-session-v1` | `sessionRef` (§12) |

Vectors: `lp-primitives.json`.

## 3. Limits

| Item | Limit | Where |
|---|---|---|
| `.pp.env` size | 65 536 bytes, BOM included | §4 |
| Variables per file and per request | 1 to 25 (the Display `items` limit) | §4, §6 |
| Variable name | 1 to 128 bytes | §4 |
| Passed variables (`passEnv`) | 0 to 16 names | §6, §14.1 |
| Entry `version` (4b only) | 1 to 64 characters of `[A-Za-z0-9._-]` | §6 |
| Entry `ref` | 1 to 128 characters | §4 |
| Entry `field` | 1 to 128 bytes after percent-decoding | §4 |
| Device name | 1 to 64 characters | §5 |
| Action sentence | 160 | §8 |
| Display `headline` / `item` / `requestLine` | 200 / 200 / 340 | §8 |
| Facts | 8; label 40, value 200 | §8 |
| Provider name | 1 to 32 characters | §10 |
| Released value | 8 to 32 768 bytes; `enc` exactly 65 bytes, `ct` 24 to 32 784 bytes | §11 |
| `serverSignature` | exactly 64 bytes (`r ‖ s`), 86 base64url characters | §11.5 |
| Request body | 65 536 bytes | §13 |
| Response body (client reads at most) | 1 048 576 bytes | §13 |
| `waitMs` | 0 to 25 000 | §13.6 |
| Signature clock window / nonce memory | ±60 s / until `created + 60` has passed (integer seconds) | §9 |
| Wait deadline / `--timeout` | `min(expiresAt, now + 900 s)` / 1 to 3600 s | §14.1 |
| `pollAfterSeconds` / `retryAfterSeconds` | an integer ≥ 1 (`0` is refused, 71), used as `min(value, 60)`: 1 to 60 s | §13.3, §13.6, §14.1 |
| Server nonce store | capped (fail closed when full); `enrol` rate-limited before step 9 | §9.3, §16 |

## 4. The `.pp.env` file

Maps environment variable names to vault entries (design §5.13; plan Q5). The client parses it; the server
never sees the file, only the resulting mapping in the binding (§6).

### 4.1 Grammar

```abnf
; The file is octets. Before the grammar applies: the whole file is at most 65536 octets;
; one leading UTF-8 BOM (EF BB BF) is removed; the rest is split into lines at LF, and one
; CR immediately before each LF is removed. The final line may lack its LF. Line numbers
; start at 1 and count LFs (the BOM does not change them).
line          = blank / comment / mapping
blank         = *WSP
comment       = *WSP "#" *any-char          ; ignored; there are no inline comments
mapping       = name "=" value
name          = (ALPHA / "_") *(ALPHA / DIGIT / "_")          ; 1..128 octets
value         = reference / DQUOTE reference DQUOTE / "'" reference "'"
reference     = "vault://" ref "/" field                       ; "vault" is lower-case only
ref           = 1*128ref-char                                  ; and not "." or ".."
ref-char      = ALPHA / DIGIT / "." / "_" / "~" / "-"
field         = 1*(unreserved / pct-encoded)                   ; see 4.2 for the decoded form
unreserved    = ALPHA / DIGIT / "-" / "." / "_" / "~"
pct-encoded   = "%" HEXDIG HEXDIG                              ; either case
WSP           = SP / HTAB
any-char      = any Unicode scalar value except the controls of 4.2
```

No whitespace around `=`, no `export ` prefix, no escapes inside quotes, no interpolation (`${…}`), no query
(`?`) and no fragment (`#`) in a reference. There is no `version` in the grammar; the binding carries an
`OPT(version)` slot for phase 4b (§6), and a 4a client never sets it.

### 4.2 Semantics

- **Controls.** Any line (comments included) that contains U+0000–U+0008, U+000A–U+001F, U+007F or
  U+0080–U+009F after CR removal is an error. A CR that is not directly before an LF is therefore an error.
  HTAB is allowed (only blank and comment lines can use it).
- **Field decoding.** `field` is percent-decoded to octets. The result MUST be 1 to 128 octets, valid UTF-8,
  contain no control character (the set above, plus HTAB), contain no `/`, and not be `.` or `..`. The decoded
  string is what the binding carries. Its display form is canonical (§8): `%41` in the file and `A` in the file
  are the same mapping.
- **Names** are case-sensitive (`A` and `a` are two variables). A duplicate name is an error. `PATH` and every
  name on the refused list of §14.1 (exact names and `*` prefixes, the same list `--pass-env` refuses) are
  errors (`reserved_name`, C11 F1): a released value would otherwise reach the child under a name that changes
  what it loads or where it connects. Allow-listed names (`HOME`, `TERM`, `LC_*`, …) may be mapped; the
  released value overrides them by design.
- **Count.** At least 1 and at most 25 mappings.
- **Result**: the mappings in file order, each `{ line, name, ref, field }`. The binding sorts them (§6), so
  line order never changes a digest.

### 4.3 Errors

Parsing stops at the first error. Whole-file checks (`too_large`) come first; then lines are processed in
order, and within a line the checks run in the order of this table. `no_variables` is checked at the end.

| Code | Line | Meaning |
|---|---|---|
| `too_large` | `null` | over 65 536 bytes |
| `invalid_utf8` | n | the line is not valid UTF-8 |
| `control_character` | n | a control character (4.2), including a bare CR |
| `missing_equals` | n | a non-blank, non-comment line without `=` |
| `bad_name` | n | the text before the first `=` is not a `name` |
| `name_too_long` | n | the name is over 128 bytes |
| `bad_quotes` | n | a quoted value whose quotes do not match, or that contains its own quote |
| `not_a_vault_reference` | n | the value does not start with `vault://` |
| `query_or_fragment` | n | `?` or `#` after `vault://` |
| `missing_field` | n | no `/` after the ref |
| `bad_ref` | n | the ref is empty, too long, `.`/`..`, or has a character outside `ref-char` |
| `bad_field` | n | the field fails `field` or 4.2 |
| `reserved_name` | n | the name is `PATH` or on the refused list of §14.1 (4.2); `name` gives it |
| `duplicate_name` | n | second occurrence; `firstLine` gives the first |
| `too_many_variables` | n | the 26th mapping |
| `no_variables` | `null` | no mapping at all |

An error is `{ code, line }`, plus `name` **only** for `reserved_name`, `duplicate_name` and `too_many_variables`
(all three raised after the whole line was accepted as a mapping), and `firstLine` for `duplicate_name`. **An error never carries
any other text from the file**, in the structure or in the message the client prints: a user may paste a real
token, and a token can look like a name (`c2VjcmV0dG9rZW4xMjM0NTY3OA==` and `ghp_…=x` both have a valid name
before their `=`); the agent reads `pp`'s stderr. Exit 65 (§14).

The `reserved_name` message is `.pp.env line <n>: variable <NAME> can change what the command loads or where it
connects, and cannot be mapped`.

Vectors: `env-file.json` (78 cases; `inputHex` is normative). The generator checks that no error echoes any
8-character substring of its input, other than the name for the three codes above.

## 5. Device key, device id, fingerprint, name and assurance

- **Key.** ECDSA P-256 (design §5.13). The public key is the 65-byte SEC1 uncompressed point
  `0x04 ‖ X ‖ Y`. A server MUST refuse anything else: a compressed point, a wrong length or prefix, a
  coordinate ≥ p, or a point not on the curve.
- **deviceId** (plan Q4) `= "ppd_" ‖ base64url(SHA-256(point))`: 47 characters, matching
  `^ppd_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`. It is also the RFC 9421 `keyid` (§9). Rotating a key means a new
  device.
- **Fingerprint**, shown by `pp enrol` and on `/devices`: the first 10 bytes of the same SHA-256, upper-case
  hex, in five groups of four joined by `-` (`EFAA-8143-65E5-7924-3A85`).
- **Device name.** 1 to 64 characters of `[A-Za-z0-9._-]` and single interior spaces
  (`^[A-Za-z0-9._-]+( [A-Za-z0-9._-]+)*$`), and no space-separated word equal to `with` in any case (so a
  name cannot imitate the action's variable list: `MacBook with NPM_TOKEN` and `x WITH y` are refused,
  `Withers laptop` is allowed). It is shown verbatim (not display-quoted) in the action, headline and `device`
  fact, so both sides MUST enforce this grammar at enrolment.
- **Assurance**: `enclave-app-bound` | `tpm` | `software` (design §5.13). Self-reported at enrolment and
  confirmed by the owner on `/devices`. `software` is a key file (§15); `enclave-app-bound` is a Secure Enclave
  key held by `pp-agent` on macOS 14 or later, which `pp` reaches over XPC (`docs/plans/2026-11-27-pp-agent.md`).

Vectors: `device-id.json` (four valid points, six refused).

## 6. Core binding and `requestDigest`

### 6.1 The binding

```
binding = {
  deviceId:     string            §5; MUST equal the request's keyid (§9)
  recipientKey: base64url         65-byte P-256 point of this run's HPKE key (§11)
  cwd:          string            physical absolute path (getcwd), UTF-8
  program:      string            absolute path that will be exec'd (6.3)
  argv:         [string]          exactly as given, argv[0] unresolved; at least 1 element
  env:          [{ name, ref, field, version? }]        1..25, names unique; §4
  passEnv:      [string]          names passed through from pp's environment (§14.1); always present;
                                  0..16, sorted by byte order, unique
  context:      [provider]        providers whose detect() was true, in configured order (§10)
}
provider = { name, status: "collected", digestInput: base64url (32 bytes), facts: [[label, value]] }
         | { name, status: "unavailable", reason }
```

Refused (client: exit 65 before any request; server: `refused`/`invalid_request`): any string that is not
valid UTF-8 or contains NUL; a relative `cwd` or `program`; an empty `argv`; 0 or more than 25 variables, a
duplicate name, or a `name`/`ref`/`field` that §4 would refuse; a `version` member that is not a string matching
`^[A-Za-z0-9._-]{1,64}$` (`null`, `""`, a number, `a/b` are all refused; a 4a client never sends `version`); a
`deviceId` that fails the §5 pattern; a `recipientKey` that is not a valid point; a `passEnv` that is missing,
unsorted, has a duplicate, has more than 16 names, has a name that fails the §4 `name` grammar, names an
allow-listed variable or `PATH` (§14.1), or names a variable that is also mapped in `env`; a provider that §10.1
would refuse.

### 6.2 `requestDigest`

```
requestDigest = hex(SHA-256(
    LP("papers-please-pp-request-v1")
  ‖ LP(deviceId)
  ‖ LP(recipientKey)                       65 raw bytes, not the base64url text
  ‖ LP(cwd)
  ‖ LP(program)
  ‖ U32(argc) ‖ LP(argv[0]) ‖ … ‖ LP(argv[argc-1])
  ‖ U32(n) ‖ ( LP(name) ‖ LP(ref) ‖ OPT(version) ‖ LP(field) )…      sorted by name, byte order
  ‖ U32(k) ‖ LP(passEnv[0]) ‖ … ‖ LP(passEnv[k-1])                   sorted; U32(0) when empty
  ‖ U32(p) ‖ provider…                                                in binding order
))
provider = LP(name) ‖ 0x01 ‖ LP(digestInput) ‖ U32(f) ‖ ( LP(label) ‖ LP(value) )…   collected
         | LP(name) ‖ 0x00 ‖ LP(reason)                                               unavailable
```

`field` is the decoded string. With no provider, `U32(0)` ends the input: the request is the core binding
alone (design §5.13). The server recomputes `requestDigest` from its parsed view of the body and compares; JSON
spelling and member order are not covered and do not need to be. The server MUST refuse a body with duplicate
JSON members (`invalid_request`). `recipientKey` is bound so that a grant can release
only to the process that asked (§11). The provider facts are inside, so what the page shows from them is bound
too.

Vectors: `request-digest.json` (12 cases plus 35 refusals, including the five reserved provider names and a reserved mapping name; the two "two variables" cases give the same
digest).

### 6.3 Resolving the program (plan Q7)

The client resolves `argv[0]` before asking, binds the result as `program`, shows it (§8), and later execs
exactly that path with `arg0 = argv[0]`:

1. If `argv[0]` contains `/`: absolute as given, otherwise `cwd + "/" + argv[0]`. No normalisation: `.` and
   `..` segments and symlinks are kept, because the kernel resolves them identically at exec time and lexical
   normalisation can change the meaning of `..` across a symlink.
2. Otherwise each entry of `PATH` (from `pp`'s own environment) in order; **empty and relative entries are
   skipped** (POSIX treats an empty entry as the current directory, which the agent controls). The candidate
   is `entry + "/" + argv[0]`. An unset `PATH` finds nothing.
3. A candidate qualifies when it is a regular file (following symlinks) and `access(X_OK)` succeeds. The first
   qualifying candidate wins. None found: exit 127. Found but none executable: exit 126. Both before any
   request.

## 7. Display quoting

Every shown string built from local data (each argv element, `cwd`, `program`, the last component of `cwd`,
the basename of `argv[0]`) goes through `q(s)` (plan Q8):

1. `s` empty → `''`.
2. Every character in `[A-Za-z0-9_@%+=:,./-]` → `s` (bare).
3. Every character printable ASCII (U+0020–U+007E) **other than the backtick** (U+0060), and no two
   consecutive spaces → `'` + `s` with each `'` written `'\''` + `'`.
4. Otherwise `$'` + per code point + `'`:
   - `\` → `\\`; `'` → `\'`; `` ` `` → `\u0060`;
   - U+0021–U+007E (other than those three) → itself;
   - U+0020 → itself when it is the first space of a run, `\u0020` for the second and later spaces of a run;
   - any other code point ≤ U+FFFF → `\uHHHH`, above → `\UHHHHHHHH` (upper-case hex, fixed width).

No output of `q` contains a backtick, so `q` output can never close or open the backticks that delimit the
action's command and directory (§8.1). The output is printable ASCII with no two consecutive spaces, so the contract's `cleanDialogText` leaves it
unchanged on every Unicode version (the server refuses shown text that cleaning would change, phase 1 G7). It
defeats bidi overrides (U+202E), zero-width characters (U+200B) and homoglyphs (Cyrillic `а`) in exactly the
text the owner must read. Cost: non-ASCII arguments and paths are shown escaped. Inputs never contain a lone
surrogate (refused in §6.1).

Vectors: `display-quoting.json` (38 cases; `inputCodePoints` is normative).

## 8. Display and action sentence

The server builds the Display and the action in 4b from `binding` plus its own device row (`name`,
`assurance`). The client builds the same from its config, for `pp run --dry-run` and for the vectors (plan
Q9). Let `env` be the mapping sorted by name (byte order) and `n = len(env)`.

### 8.1 Action (≤ 160, never truncated)

```
action = "Run " CMD " in " DIR " on " deviceName " with " vars
CMD    = "`" cmd0 [ " " argv[1] ] "`"      or the fixed text  "a command"
DIR    = "`" dir "`"                       or the fixed text  "a directory"
```

- `cmd0`: `q(argv[0])` if that is at most 24 units. Otherwise, when `argv[0]` contains `/` and its basename (the
  text after the last `/`) is non-empty, `"…/" + q(basename)` if that is at most 24 units. If neither fits, CMD
  is `a command`, with no backticks and no `argv[1]`.
- `argv[1]` is appended (inside the backticks) only when CMD is not `a command` and `argv[1]` matches
  `^[A-Za-z0-9][A-Za-z0-9._:-]{0,14}$` (a subcommand of at most 15 characters, bare-safe, so it needs no
  quoting). A flag such as `--env=prod` is not appended.
- `dir`: `/` when `cwd` is `/`, else `q(last component of cwd)` if that is at most 24 units. Otherwise DIR is
  `a directory`, with no backticks. Not `~/…`: the server cannot know `$HOME`; the full path is the `directory`
  fact.
- `vars`: the names of `env` joined by `, `. If the action exceeds 160 units, `vars` becomes `1 secret` or
  `<n> secrets`.
- Worst case, exactly 160: `"Run "` 4 + CMD (2 + 24 + 1 + 15 = 42) + `" in "` 4 + DIR (2 + 24 = 26) + `" on "` 4
  + device name 64 + `" with "` 6 + `25 secrets` 10 = 160. Both builders assert `≤ 160`; a violation is an
  internal error, never a reason to truncate.
- The only backticks in an action are the delimiters of CMD and DIR (4, 2 or 0 of them): `q` never emits one
  (§7), argv[1] cannot contain one, and a device name cannot (§5). The full command and path are always in
  `requestLine` and in the `directory` and `program` facts.

Design §4.8 asks for "static text plus target"; §5.13's own example includes the command, directory and
variable names, and this follows §5.13 (plan E4), with every local part display-quoted and bounded.

### 8.2 The Display

| Field | Value |
|---|---|
| `headline` | `Run a command with <n> vault secret` (n = 1) or `… vault secrets` (n > 1) + ` on <deviceName>, <assurance> key` |
| `items` | one per `env` entry, in order: `<name> ← vault://<ref>/<field%>`, plus ` @<version>` when `version` is set; `field%` is the decoded field re-encoded canonically: unreserved octets bare, every other octet `%HH` upper-case |
| `requestLine` | `q(argv[0]) + " " + q(argv[1]) + …` (single spaces) |
| `facts` | below |
| `query`, `attachments`, `opaqueBody` | absent |

Facts, in this order (labels are lower-case and never integer-like, so `Object.entries` order equals this
order):

1. `directory` = `q(cwd)`
2. `program` = `q(program)`
3. `device` = `<deviceName> (<assurance>)`
4. `passed variables` = `(none)`, or the `passEnv` names joined by `, ` (§14.1); `(none)` cannot be a name, so
   passing a variable called `none` stays distinguishable
5. Then, if `context` is empty: `context` = `No repository context`. Otherwise, per provider in binding order:
   its facts as given (collected), or `<provider name>` = `unavailable: <reason>` (unavailable).

With the git provider there are 7 facts; with git and script (§10.3), the defaults, 8, the maximum: so the script provider gives exactly one fact. All fact values are strings (tag `s`). The fixed lines of §5.13 ("approving a command approves the code it
runs", "a command can be written to leak") are static page text in 4b, not part of the Display.

### 8.3 `displayDigest`

`displayDigest = displayDigestHex(display, action)` from `packages/contract/src/display.ts`, unchanged. The
vectors include the contract's own known vector (`e879d84a…`, `packages/contract/test/display.test.ts`) as an
anchor that also exercises the `n` and `b` tags.

### 8.4 Refusals

Never truncated: the owner approves the command and paths verbatim, so anything that does not fit is refused
(client: exit 65 with a fixed message, e.g. `command too long to show on the approval page (340 characters)`;
server: `refused`/`invalid_request`).

| Code | When |
|---|---|
| `request_line_too_long` | `requestLine` over 340 |
| `item_too_long` | an item over 200 |
| `fact_too_long` | a fact value over 200 (for example a long `cwd`, or many passed variables) |
| `too_many_facts` | more than 8 facts |
| `headline_too_long` | headline over 200 (cannot happen with §5 names; kept for completeness) |
| `bad_device_name` | §5 grammar (including the word `with`) |
| `bad_assurance` | not one of the three levels |

Vectors: `display.json` (23 built cases, 10 refusals, 1 contract anchor). The generator checks every action
against an expected string where one is listed, for length ≤ 160 and for backticks only as delimiters. `factList` repeats the facts as
ordered pairs for decoders that do not keep JSON object order.

## 9. Request signatures (RFC 9421 profile)

Every `DeviceApi` request except `hello` (§13.2) is signed by the device key (design §5.13; plan Q12). There is
exactly one profile; anything else is refused.

### 9.1 What the client sends

- Method `POST`, a JSON body, **no query string**.
- `Content-Digest: sha-256=:<base64(SHA-256(body bytes))>:` (RFC 9530) over the exact bytes sent.
- `Signature-Input: pp=("@method" "@authority" "@path" "content-digest");created=<unix seconds>;nonce="<nonce>";keyid="<deviceId>";alg="ecdsa-p256-sha256";tag="papers-please-device-v1"`
  - `created`: integer seconds, decimal, no leading zeros.
  - `nonce`: base64url of 16 fresh random bytes (22 characters).
  - This exact serialisation: one label `pp`, these four components in this order with no component
    parameters, these five parameters in this order, no whitespace other than the single spaces between
    components.
- `Signature: pp=:<base64 of the 64-byte r ‖ s>:`; ECDSA P-256 with SHA-256 over the signature base, raw
  `r ‖ s` (IEEE P1363, which is also WebCrypto's format), **low-S** (`s ≤ (n − 1) / 2`). The Enclave's DER
  signature is converted to `r ‖ s`, normalised to low-S and verified against the device key by `pp-agent`;
  `pp` then checks the length (64 bytes), low-S and the signature again before sending it.

### 9.2 Signature base (RFC 9421 §2.5)

Five lines joined by LF, no trailing LF:

```
"@method": POST
"@authority": <authority>
"@path": <path>
"content-digest": <the Content-Digest header value>
"@signature-params": <the Signature-Input value after "pp=">
```

`@authority` is the lower-cased host. It omits the port only for `https` on 443; the `http` test origin always
carries its explicit port (`127.0.0.1:8787`), and port 80 is not used. The verifier uses its **configured**
authority (the tenant host it is deployed for), **never the request's `Host` header** or any other value taken
from the request: a verifier that rebuilds the base from `Host` accepts a request captured for tenant A and
replayed to tenant B with `Host: A`, which defeats the point of `@authority` (C6 review M1). A configured
authority that is not in this canonical form (upper case, `:443`, empty, whitespace, a line break) is a server
misconfiguration and the verifier refuses every request (`pp-sign` reports `bad_signature`). It is added to the design's component list so
that a signature for one tenant host cannot be replayed to another, where the same key could be enrolled and the
nonce store is separate. `@path` is the raw request target, which MUST be one of the seven exact targets of §13 (byte comparison, no
normalisation, no percent-decoding); anything else is 404 before verification (§13.1). `tag` scopes the signature to
this protocol.

### 9.3 Verification (server, and `pp-sign`'s verifier used by the fakes)

Checks in this order; the first failure is the result:

| # | Check | Error |
|---|---|---|
| 1 | method is `POST` | `method_not_allowed` |
| 2 | no query string at all (even `?` alone) | `query_not_allowed` |
| 3 | `Content-Digest`, `Signature-Input` and `Signature` present | `missing_header` |
| 4 | `Signature-Input` is byte-for-byte the 9.1 serialisation (regex: `^pp=\("@method" "@authority" "@path" "content-digest"\);created=(0\|[1-9][0-9]{0,14});nonce="([A-Za-z0-9_-]{21}[AQgw])";keyid="(ppd_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])";alg="ecdsa-p256-sha256";tag="papers-please-device-v1"$`) | `bad_signature_input` |
| 5 | `\|now − created\| ≤ 60` | `stale` |
| 6 | `keyid` names a known key (enrolled; for `enrol`, the body's `publicKey`, §13.3; for `enrol/status`, the pending key) | `unknown_key` |
| 7 | `Content-Digest` equals `sha-256=:<base64(SHA-256(received body))>:` exactly | `bad_content_digest` |
| 8 | `Signature` matches `^pp=:([A-Za-z0-9+/]{85}[AQgw]==):$` (canonical), `0 < r < n`, `0 < s ≤ (n − 1)/2`, and ECDSA verifies over the base rebuilt from the received request | `bad_signature` |
| 9 | `(keyid, nonce)` not already recorded; then record it until `now > created + 60` | `replayed_nonce` |

`now` is integer Unix seconds (floor). A record kept for at least `created + 61 − now` seconds, or a flat 180 s,
is sufficient: after that, step 5 refuses the request as `stale`. The nonce is recorded only after the
signature verifies, so an unauthenticated caller cannot burn nonces. The verifier never throws: any decoding
failure in step 8 is `bad_signature`. The server rate-limits by client address before step 6 (HTTP 429), which
limits use of `unknown_device` as an enrolment oracle.

**Nonce store bounds** (C6 review L3, R1). On `enrol` the key is the body's own `publicKey` (step 6), so anyone can
produce requests that pass step 8 with fresh keys and nonces: "an unauthenticated caller cannot burn nonces"
holds only for the other targets. The store is therefore **capped**: when full, a new pair is refused as
`replayed_nonce` (fail closed; `pp-sign`'s `NonceStore` holds at most 100 000 pairs by default), and the server
MUST rate-limit `enrol` (by client address, before step 9) so that the cap is never reached by a flood. Expiry
is measured against a high-water mark of `now` that only rises; one far-future `now` (a bad clock step, later
corrected) would make every honest request look replayed until real time catches up. A durable server store
MUST bound that mark (refuse a request whose `now` is more than a few minutes ahead of the mark, instead of
raising it) or let an operator reset it (§16). High-S signatures are refused (WebCrypto accepts them, so the server checks `s`
itself; one BigInt comparison). Mapping to HTTP: §13.9.

Signatures in the vectors use the RFC 6979 deterministic nonce and are then normalised to low-S, so a
deterministic signer (RustCrypto `p256`) reproduces them byte for byte. A randomised signer (the Secure Enclave,
WebCrypto) produces different bytes; a verifier MUST accept any valid low-S signature.

Vectors: `signature.json` (3 signing cases, 41 verification cases; each negative case names its error and the
step that produces it; test keys as PKCS#8 base64 and `d`).

## 10. Context providers: the git and script `digestInput`

### 10.1 Provider entries (plan Q10)

- `name`: `^[a-z][a-z0-9-]{0,31}$`, unique within `context`, and not one of `directory`, `program`, `device`,
  `passed`, `context` (refused, `invalid_request`), so that no provider fact can imitate a core fact.
- Collected: `digestInput` is exactly 32 bytes (a digest; the raw data never leaves the laptop). Each fact
  label MUST start with `<name> ` (so a provider cannot forge `directory`, `program` or `device`), be unique,
  and be at most 40; each value at most 200. Labels and values are "clean ASCII": printable ASCII, single
  interior spaces, no leading or trailing space (`^[\x21-\x7e]+( [\x21-\x7e]+)*$`).
- Unavailable: `reason` is clean ASCII of at most 187 characters (so `unavailable: <reason>` fits 200). The
  client's reasons are fixed strings: `timed out after <n> s` (the budget rounded up to whole seconds),
  `git failed`, `git not found`, and `provider failed` (a provider panicked or returned facts that break these
  rules); the script provider (§10.3) adds `program cannot be read` and `program over 256 MiB`. pp never sends an
  unavailable `script` entry: it refuses before the request instead (§10.3, exit 65).
- A provider that was unavailable at request time is not re-checked before spawn (design §5.13: "without a
  provider there is no such check").

### 10.2 The git provider (plan Q11, redesigned after the C1 review and again after the C5 review; untracked contents bound by card G2) ⚑

`detect` finds the nearest ancestor of the canonical `cwd` (or `cwd` itself) that contains a `.git` entry,
by `lstat` only; call it `root`. It never walks down and never starts a process.

**Design.** Everything under `root`, `.git` included, is writable by the agent that runs `pp`, and so is any
file `pp` itself writes (same user). The provider therefore uses **no index file** and **no git comparison**:
it reads `HEAD`'s commit and trees as objects, verifies every object id itself, and compares each tracked path
with the work tree by hashing the raw bytes itself. Filters, attributes (`ident`, `text`, `eol`,
`working-tree-encoding`, `attr.tree`), hooks, the stat cache, skip-worktree and assume-unchanged flags, sparse
checkout and replace refs then have nothing to act on. Git is used only to resolve `HEAD`, to print objects,
and to list untracked paths; pp reads and hashes untracked files itself.

**Which `git`.** Not found through `PATH`, which the agent controls. The provider uses the first existing
executable among `/usr/bin/git`, `/usr/local/bin/git`, `/opt/homebrew/bin/git`, `/bin/git`, or exactly the
absolute path `providers.git.path` in `config.json`. None found: `unavailable` (`git not found`).

**Environment.** Built from nothing for every `git` that pp runs (with `--no-pager`, `root` as the working
directory, stdin closed except for `cat-file`, stderr discarded): `PATH=/usr/bin:/bin`, `LC_ALL=C`,
`GIT_DIR=<root>/.git` (a gitfile is followed by git), `GIT_WORK_TREE=<root>`, `GIT_INDEX_FILE=/pp-no-such-dir/index`
(a path only root can create: before use pp requires `/` to be owned by root and not group- or world-writable,
and `/pp-no-such-dir` to be absent, else `git failed`; git then reads no index at all), `GIT_NO_REPLACE_OBJECTS=1`, `GIT_NO_LAZY_FETCH=1`,
`GIT_ALLOW_PROTOCOL=none`, `GIT_OPTIONAL_LOCKS=0`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`,
`GIT_ATTR_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0`, and through `GIT_CONFIG_COUNT`/`KEY`/`VALUE`:
`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.untrackedCache=false`, `core.ignoreCase=false`,
`core.precomposeUnicode=false`, `core.sparseCheckout=false`, `index.sparse=false`, `core.bare=false`,
`protocol.allow=never`. Nothing else from `pp`'s environment (`GIT_*`, `HOME`, `LD_PRELOAD`, …) reaches git.

**Steps.**

1. `head` = `git rev-parse --verify -q HEAD`: 40 or 64 lower-case hex digits. Exit 1 with no output while
   `git symbolic-ref -q HEAD` succeeds means no commit yet: `head` is empty. Anything else: `git failed`. The
   object format is SHA-1 for 40 digits and SHA-256 for 64.
2. **Tree integrity.** pp reads the commit `head`, then breadth first every tree it names, through
   `git cat-file --batch` (object ids on stdin). For every object pp recomputes the id as
   `H("<type> <decimal size>\0" ‖ content)` and requires it to equal the id it asked for, and requires the
   type it expects; otherwise `git failed`. So neither a forged object file, an alternate, a pack nor a
   replace ref can make "commit X" mean another tree. The commit must start with `tree <id>\n`. A tree entry
   is `<mode> <name>\0<raw id>`; the mode is one of `40000` (tree), `100644`, `100664` (file), `100755`
   (executable file), `120000` (symbolic link), `160000` (gitlink); the name is not empty, contains no `/`,
   is not `.` or `..`, is not `.git` in any letter case, and is unique in its tree. Anything else:
   `git failed`. A walk of more than 1 000 000 entries is `git failed`.
3. **Tracked paths.** For every non-tree entry `path` of `HEAD`'s tree, pp `lstat`s `root/path` (a leading
   directory that is not a real directory, a symbolic link included, makes the path absent) and decides
   whether it is **changed**:
   - file modes: unchanged only if it is a regular file whose git blob id over its raw bytes
     (`H("blob <size>\0" ‖ bytes)`, read once, streamed) equals the entry's id and whose owner-execute bit
     is set exactly when the mode is `100755`;
   - `120000`: unchanged only if it is a symbolic link whose blob id over its target bytes equals the id;
   - `160000`: unchanged if it is an empty directory (not initialised) or a directory whose `.git` entry
     exists and whose `git rev-parse --verify -q HEAD` (run with the same environment, `GIT_DIR` and
     `GIT_WORK_TREE` set to it) equals the id. The submodule's own work tree is not compared.
4. **Untracked paths** = the union of `git ls-files -z --others --exclude-per-directory=.gitignore` and
   `git ls-files -z --others -- ':(glob,icase)**/.gitignore'`, both with **no index** (so every non-ignored
   path is listed, tracked or not), minus every path of `HEAD`'s tree and minus `<g>/` for every gitlink `g`.
   `.git/info/exclude` and `core.excludesFile` are not applied; every `.gitignore` in the work tree is. An
   untracked `.gitignore` (any letter case) is always counted, even one that ignores itself. A listed nested
   repository `<d>/` that is not a gitlink while some path of `HEAD`'s tree starts with `<d>/` is
   `git failed` (a `.git` planted in a tracked directory would otherwise turn it into one opaque entry).
   **Ignored files stay excluded:** a path that any `.gitignore` in the work tree matches is not listed, is
   not read and does not count towards the limit below (an untracked `.gitignore` itself always is).
5. **Untracked nested repositories are walked** (review R2-1). For every listed `<d>/` that `lstat` (on `<d>`,
   without the trailing `/`) shows as a directory, pp itself walks its work tree and adds every entry that is
   not a directory as an untracked path `<d>/<rest>`; `<d>/` itself stays an entry (`0x03`). The walk skips
   every entry named `.git` (at any depth), never follows a symbolic link (a link to a directory is one
   symbolic-link entry), and applies **no** ignore rule: neither the nested repository's own `.gitignore`
   files nor its `info/exclude` (decided: pp does not run git in an agent-made repository, and parsing ignore
   rules itself would be a second, divergent implementation; ignored build output in a nested repository
   therefore counts towards the limit and can push the set into the fallback, which shows). A directory or
   entry that cannot be read during the walk makes the set **special** (below). More than 1 000 000 entries
   in all is `git failed`.
6. **Untracked contents, up to 32 MiB.** pp `lstat`s every untracked path (an error, `ENOENT` included, is
   `git failed` for a listed path). The untracked set is in one of three modes, decided in this order:
   - **special** (`m = 0x02`): some entry is neither a regular file, a symbolic link nor a directory (a FIFO,
     a socket, a device; `git ls-files` never lists these outside a nested repository), or some entry could
     not be read (a walk error, a file that cannot be opened or read, a symbolic link that cannot be read, or
     a path that is no longer the regular file `lstat` saw). Each path enters with its `lstat` size, no
     further file is read, and the `git untracked` fact carries the warning
     `(contents not bound: special or unreadable file)`.
   - **over the limit** (`m = 0x00`): the `lstat` sizes of the regular files among the entries (symbolic
     links, directories do not count) total more than **33 554 432 bytes (32 MiB)**. Each path enters with
     its `lstat` size, no untracked file is opened, and the fact carries `(contents not bound: over 32 MiB)`.
   - **bound** (`m = 0x01`): otherwise each untracked path enters `digestInput` with `wt(path)` as defined
     below, so a regular file by its bytes (read once, streamed, as for tracked files) and its owner-execute
     bit (`0x01` or `0x04`), a symbolic link by its target bytes, not followed (`0x02`), and a nested
     repository's `<d>/` entry as `0x03`.

   Every file pp hashes, tracked or untracked, is opened with `O_NOFOLLOW | O_NONBLOCK` and must have the
   device and inode `lstat` reported (review R2-3), so neither a symbolic link nor a FIFO swapped in after
   `lstat` is followed or blocks. There is no separate count limit beyond the walk's; the listing is bounded
   by the 64 MiB cap on git's output, and reading and hashing are part of the budget (an overrun is the usual
   `timed out`, never a fallback to sizes).

Before the first commit there is no tree: nothing is changed and every listed file is untracked (contents bound
up to the limit, as above).

Paths are bytes exactly as git printed them or as the tree names them (relative to `root`; not necessarily
UTF-8). A path with an empty, `.` or `..` component, or a leading `/`, is `git failed`.

```
digestInput = SHA-256(
    LP("papers-please-ctx-git-v1")
  ‖ LP(head)
  ‖ U32(c) ‖ ( LP(path) ‖ wt(path) )…      changed, sorted by path bytes, unique
  ‖ m ‖ U32(u) ‖ ( LP(path) ‖ ut(path) )…  untracked, sorted by path bytes, unique
)                                          32 raw bytes
m        = 0x01, ut(path) = wt(path)       bound: no special entry, regular files total ≤ 32 MiB
         | 0x00, ut(path) = U64(size)      sizes only (lstat): over 32 MiB
         | 0x02, ut(path) = U64(size)      sizes only (lstat): a special or unreadable entry
wt(path) = 0x00                                    absent: lstat fails with ENOENT or ENOTDIR, or a leading
                                                   directory is not a real directory
         | 0x01 ‖ U64(size) ‖ LP(SHA-256(bytes))   regular file, owner-execute bit clear
         | 0x02 ‖ LP(SHA-256(readlink bytes))      symbolic link (not followed)
         | 0x03                                    anything else (a directory, a FIFO, a non-empty directory
                                                   without .git where a gitlink is, …)
         | 0x04 ‖ U64(size) ‖ LP(SHA-256(bytes))   regular file, owner-execute bit set
         | 0x05 ‖ LP(subhead)                      gitlink directory with .git, checked out at subhead (its
                                                   `rev-parse` result, or empty when that fails)
```

`size` in `wt` is the number of bytes read. For a tracked path, any other `lstat` or read error makes the
provider `unavailable` (`git failed`); for an untracked one it makes the set special (step 6). Files are hashed as they are read, so memory stays bounded; hashing every tracked file is part
of the budget, and overrunning it gives the usual `timed out` result.

**Facts**, in this order: `git commit` = `head`, or `none` when empty; `git tree` = `dirty` when any path is
changed, else `clean`; `git untracked` = `1 file` or `<u> files` (`<u>` counts every untracked entry, walked
ones included) followed, when contents are not bound, by exactly ` (contents not bound: over 32 MiB)` (`m = 0x00`)
or ` (contents not bound: special or unreadable file)` (`m = 0x02`). `<u>` is in plain decimal digits. The value
therefore matches exactly
`^(1 file|(0|[1-9][0-9]*) files)( \(contents not bound: (over 32 MiB|special or unreadable file)\))?$`.

**Machine-readable state (review R2-2, decided).** The mode is bound twice: as `m` in `digestInput` and as the
fixed suffix of the `git untracked` fact. No separate structured flag is added to the context entry: the
entry shape is generic for every provider (`name`, `status`, `digestInput`, `facts`), and the Display's canonical
encoding is the contract's own encoder, which phase 4a does not change. A server reads the state from the
`git untracked` fact of the `git` entry by the exact grammar above (a fixed enumeration of three values, not a
heuristic); it is covered by the signature and `requestDigest` like every fact. §16 lists what 4b must do with
it.

Consequences, also in §15:

- Content is compared as raw bytes: a work tree that git would normalise (`text=auto` with CRLF, an LFS
  pointer replaced by its content, `$Id$` expanded by an `ident` attribute at checkout) shows `dirty`.
- Ignored paths (`node_modules/`, `dist/`, anything matched by any `.gitignore` in the work tree) are never
  covered. An untracked `.gitignore` is itself counted, so creating one shows, but the files it hides are not.
- A submodule's commit is covered; its work tree is not. An untracked nested repository is walked by pp and its
  files are covered like any untracked file (its own ignore rules are not applied); files under any directory
  named `.git` below the root are never listed.
- Untracked files are covered by content (bytes, owner-execute bit, symbolic link target) while no untracked
  entry is special or unreadable and the untracked regular files total at most 32 MiB; otherwise by size only,
  and the `git untracked` fact says which.
- `git ls-files` never lists a FIFO, socket or device outside a nested repository, so such an entry in the
  work tree is not covered at all (a command that reads one reads whatever its writer sends, like any input).
- Object ids are checked with plain SHA-1 in SHA-1 repositories (no collision detection).
- On a case-insensitive file system a tracked path is found under any letter case of its name.

Vectors: `git-digest.json`. `objects`: SHA-1 and SHA-256 ids of a blob, two trees (every mode) and a commit,
with parsed entries and the commit's tree id; `refusedTrees`: trees pp must refuse. `cases` (19): every `wt`
tag, a deleted path, a symlink, an executable file, a submodule, byte-sorted changed paths, untracked paths with
a non-UTF-8 path and a size over 4 GiB (sizes only, with the warning), untracked regular files one byte over
32 MiB in total (a symbolic link not counted), bound untracked contents of every `ut` kind (file, executable
file, symbolic link, empty nested repository), a walked nested repository (its `.gitignore` not applied), a
special file (mode `0x02`, its own warning), a same-size untracked rewrite that changes `digestInput`, an
untracked nested `.gitignore`, deduplication of the two listings, removal of tracked paths and gitlink
directories, no commits yet, a SHA-256 head. Each untracked entry carries its `kind` (`file`, `exec`, `symlink`,
`other`, `special`) and, where pp reads it, `contentHex` or `targetHex`; `untrackedWalked` holds the entries pp
found by walking nested repositories; `expect` gives `untrackedMode` and each path's `ut` bytes.

### 10.3 The script provider (binds the files the command names) ⚑

The git provider pins a work tree; outside one, `program` and the scripts a command names were bound by path
only (§15), so an agent could rewrite `/tmp/deploy.sh` after the owner approved `bash /tmp/deploy.sh`. The
`script` provider binds their **contents**, so they are covered by `digestInput`, `requestDigest` and the `once`
grant, and re-checked immediately before spawn like every provider (§14.1: any change, exit 70, released
values zeroized).

**On by default, always, and never unavailable in a request.** `script` runs for every `pp run`, after the
configured providers. `config.json` `providers` may name it (`"script"` in the list, or `"script": {}` in the
object form; it takes no options) only to place it; a list that does not name it gets it appended, so `["git"]`,
`[]` and configurations written before this provider existed all run it. An unavailable provider is never
re-checked (§10.1), so **pp refuses before any request (exit 65)** when the `script` entry is unavailable:
`the files the command names could not be bound (<reason>); nothing was requested` (`<reason>` is `no script provider` for a missing entry: it cannot happen with
this client, but the check fails closed). The reasons are `timed out after <n> s` (the budget, `budgetMs`, ran
out: an agent can force this by setting `budgetMs` to 1 or naming a file on a slow file system, and then only gets a refusal; an owner on a slow file system raises
`budgetMs`, up to 60 000), `program cannot be read`, `program over 256 MiB` (below) and `provider failed`. No
floor is put on `budgetMs`: with the refusal a tiny budget can only stop a run, never weaken one. So a request
carries a collected `script` entry or none (a client older than this section), never an unavailable one.

`detect` is true whenever `program` is not empty, which is always in `pp run`. Providers are given `cwd`,
`program` (§6.3) and `argv` (§6.1).

**Which files.** The **set** is:

1. the resolved `program` (§6.3), always, as the first file; then
2. every `argv[i]`, `i ≥ 1`, that, taken as a path (absolute as given when it starts with `/`, otherwise
   `cwd + "/" + argv[i]`; no normalisation, exactly the §6.3 step 1 rule), names an existing **regular file**
   after following symbolic links (`stat`, not `lstat`). The candidate paths are made unique by path bytes (a
   repeated path and the program's own path count once) before anything is `stat`ed; an element that names
   nothing, a directory, a FIFO, a socket or a device is skipped (it is not code a command loads by path; a
   command that reads such an entry reads whatever its writer sends, like any input). The argument files are
   **sorted by path bytes**.

The set is decided again by the re-check, so a file that appears, disappears or changes kind under a named
argument after the request changes `digestInput`. Options with glued values (`--file=/tmp/x`, `-f/tmp/x`) are
not parsed, interpreter flags are not interpreted, and files a script loads itself are not followed (§15).

**Per file.** `path` is the path bytes as used (above; for the program, `program`). `real` is the final target,
`realpath(path)` (every symbolic link resolved, absolute); it is bound so that retargeting a symbolic link at a
file with the same bytes still shows. `size` is the `stat` size and `x` the owner-execute bit, both from the
`stat` that selected the file. Each file then has **its own binding**, decided in this order:

- **unreadable** (tag `0x02`): `stat` failed or does not show a regular file (only possible for the program,
  which vanished or changed kind since §6.3), `realpath` failed, or the read below failed;
- **over the limit** (tag `0x00`): its `size` is over **268 435 456 bytes (256 MiB)** (the limit is per file and
  inclusive); it is never opened. The limit is large enough that an interpreter such as `node` (about
  100 MiB) binds by content;
- **content** (tag `0x01`): otherwise pp reads the file once, streamed, and binds the SHA-256 of its bytes. It
  opens `real` with `O_NOFOLLOW | O_NONBLOCK`, requires the descriptor to be a regular file with the device
  and inode of that `stat` (as the git provider does, review R2-3), and requires exactly `size` bytes to be
  read; otherwise the file is **unreadable**. So a symbolic link, a FIFO or another file swapped in after
  `stat` is neither followed nor waited on, and a file that grows or shrinks while being read, or whose `stat`
  size is not its length (procfs, sysfs), is not bound by bytes `stat` did not describe.

The fallback is per file: an unreadable or huge **argument** is bound by its size and tag alone, and every other
file keeps its content binding, so one such argument never unbinds the script beside it. The **program**
itself must be bound by content: when it is unreadable (an execute-only binary, one that vanished) or over the
limit, the provider is unavailable with `program cannot be read` or `program over 256 MiB`, and pp refuses as
above. Reading and hashing are part of the budget, checked between files and between 64 KiB chunks; there is no
separate file count limit (the set is bounded by `argc`, which the operating system bounds).

```
digestInput = SHA-256(
    LP("papers-please-ctx-script-v1")
  ‖ U32(n) ‖ file…                          n ≥ 1: the program first (always tag 0x01), then the argument
)                                           files sorted by path bytes, unique, none equal to the program's path
                                            32 raw bytes
file     = LP(path) ‖ LP(real) ‖ x ‖ U64(size) ‖ b
x        = 0x01                             owner-execute bit clear
         | 0x04                             owner-execute bit set
b        = 0x01 ‖ LP(SHA-256(bytes))        content
         | 0x00                             over 256 MiB: size only
         | 0x02                             unreadable: size only
```

For an unreadable file, `real` is empty (`LP("")`) when it could not be resolved, and `size` is 0 and `x` is
`0x01` when `stat` failed; such a file can only be an argument in a collected entry (an unreadable program
makes the provider unavailable). Paths are bytes (`program` and `argv` themselves are UTF-8 by §6.1; `real`
may not be).

**Fact**, exactly one (the Display allows 8 facts and `directory`, `program`, `device`, `passed variables` plus
the three git facts take 7): `script files` = `1 file` or `<n> files`, then `, program <id>` where `<id>` is the
first 12 lower-case hex digits of the program's SHA-256, then, when `k ≥ 1` files are bound by size only,
` (<k> not bound: <why>)` where `<why>` is `over 256 MiB`, `unreadable`, or `over 256 MiB, unreadable` (each
reason present when at least one file has it, in that order). The value therefore matches exactly
`^(1 file|[1-9][0-9]* files), program [0-9a-f]{12}( \([1-9][0-9]* not bound: (over 256 MiB|unreadable|over 256 MiB, unreadable)\))?$`
and is at most about 90 characters. Paths are not repeated: the program and argv are already shown (§8.2),
quoted, and paths are not clean ASCII. With one fact the owner cannot tell from the page **which** arguments
were bound: an argument that named no regular file at request time (a typo, a path resolved elsewhere by the
command, §15) is skipped and only the count hints at it. The size-only state is bound twice, in each file's
tag and in the fact's suffix, and a server reads it from the `script files` fact of the `script` entry by this
grammar (§16).

Vectors: `script-digest.json`, 10 collected cases and 3 refusals. Cases: an interpreter and a script (the main
scenario), a script exec'd directly, a symbolic-linked program and an argument with `..` (path and `real` both
bound), deduplication (a repeated path, the program's own path) and byte order of argument files, a same-size
rewrite and an owner-execute-bit change (both change `digestInput`), a non-UTF-8 path, an argument over
256 MiB and an unreadable argument (each size only, the script beside it still bound by content, its suffix),
and both kinds together (both reasons, fixed order). Refusals: an execute-only program, a program that vanished
after it was resolved (`real` empty, size 0, `x` = `0x01`), and a program over 256 MiB. Each lists the program
and the argument files in argv order as pp found them (`pathHex`, `realHex`, `size`, `executable`, `kind` =
`file` or `unreadable`, and `contentHex` where pp read it); `expect` gives each file of the set with its
binding and record bytes, the fact and `digestInput`; a refusal gives its `reason`. The inclusive 256 MiB bound
is tested by the client only (a vector would need 256 MiB of content). Which `argv` elements name a regular file
is a file-system question and is tested by the client (`pp-context/tests/script_provider.rs`), not by vectors.

## 11. Release encryption (HPKE) and the server's release signature

### 11.1 Suite (plan Q13)

RFC 9180, **mode_base**, `DHKEM(P-256, HKDF-SHA256)` (KEM `0x0010`), `HKDF-SHA256` (KDF `0x0001`),
`AES-128-GCM` (AEAD `0x0001`). One single-shot seal per value, each with its own fresh ephemeral key
(`enc`, 65 bytes) and so its own key and nonce; a value is the sequence-0 message of its own context. No PSK,
no exporter use.

The client generates the recipient key pair once per `pp run`, in memory; sends the public key as
`recipientKey` (base64url of the 65-byte point) in the binding, where it is bound into `requestDigest` (§6),
and again in `release`; and zeroizes it when it exits.

### 11.2 `info` and `aad`

```
info = LP("papers-please-pp-release-v1") ‖ LP(deviceId) ‖ LP(approvalId) ‖ LP(requestDigest)
aad  = LP("papers-please-pp-value-v1")   ‖ LP(name) ‖ LP(ref) ‖ OPT(version) ‖ LP(field)
```

`requestDigest` is the 64-character hex string. `name`, `ref`, `version` and `field` are those of the mapping
entry (decoded field). `info` ties every ciphertext to this device, this approval and this exact request;
`aad` ties each ciphertext to its variable and its entry, so an honest server cannot mis-assign a value to the
wrong variable or entry. **Base mode does not authenticate the sender:** anyone who can see the request (an
active TLS interceptor) can seal values of its choosing that open correctly. The sender is therefore
authenticated separately, by the server's signature over `info` and every value (§11.5; E5, decided by the owner,
card G1, Appendix A17).

### 11.3 Implementations

- **Client (Rust):** `hpke =0.15.1` (`DhP256HkdfSha256`, `HkdfSha256`, `AesGcm128`), plan Q2.
- **Server (Workers), either of:**
  - `@hpke/core 1.10.1` (npm, MIT, built on WebCrypto, one dependency `@hpke/common`), which implements this
    suite: `new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm() })`
    and `suite.seal({ recipientPublicKey, info }, plaintext, aad)`, returning `{ enc, ct }` (API per its
    documentation; not run here).
  - **Plain WebCrypto, no dependency**: `testdata/gen/lib/hpke.mjs` is a complete base-mode implementation in
    about 125 lines (ECDH P-256 `deriveBits(256)` for DH, HMAC-SHA-256 for `LabeledExtract`/`LabeledExpand`,
    AES-GCM with a 128-bit tag). Its use of the BigInt code in `p256.mjs` serves only the vectors'
    deterministic `DeriveKeyPair`; a server with a generated ephemeral key needs none of it. It reproduces every RFC 9180 A.3.1 value. It ran on Node 22's WebCrypto, not
    in workerd. One trap: WebCrypto refuses a zero-length HMAC key, and HPKE extracts with an empty salt;
    HMAC pads a short key with zeros to the block size, so 32 zero bytes is the same key (RFC 2104 §2).
  - The server's ephemeral key comes from `crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" })`;
    `enc` is its raw export. Only the vectors use `DeriveKeyPair(ikmE)` (RFC 9180 §7.1.3), to be deterministic.
  - `recipientKey` MUST be checked as a valid uncompressed point (§5) before use; WebCrypto's `raw` import
    does this.

### 11.4 Client checks on a `release` response

In this order; the first failure is the result, and on any failure every value already opened is zeroized and
the child never starts:

| # | Check | Code | Exit |
|---|---|---|---|
| 1 | no name appears twice | `duplicate_name` | 71 |
| 2 | the set of names equals the mapping's (nothing missing, nothing extra) | `name_set_mismatch` | 71 |
| 3 | before any open, every value: `enc` and `ct` are canonical base64url, `enc` decodes to exactly 65 bytes and `ct` to 24 to 32 784 bytes (8 + 16 to 32 768 + 16) | `open_failed` | 71 |
| 4 | before any open: `serverSignature` is present, canonical base64url of 64 bytes, and the key pinned at enrolment verifies it over the §11.5 message (card G1) | `bad_server_signature` | 71 |
| 5 | per value, in name order: `enc` is a valid point and the value opens with `info` and its own `aad` | `open_failed` | 71 |
| 6 | the plaintext is at least 8 bytes (design §5.10 `too_short`, checked again; masking needs it) | `too_short` | 69 |
| 7 | the plaintext is at most 32 768 bytes | `too_long` | 69 |
| 8 | the plaintext contains no NUL (it goes into an environment variable) | `contains_nul` | 69 |

Checks 6–8 run per value right after its open. Given check 3, checks 6 and 7 cannot fail (AES-GCM adds exactly
16 bytes); they are kept as defence in depth. A 7-byte or a 32 769-byte value is therefore refused by size at
check 3, before any open, as `open_failed`. Checks 1–3 come before the signature because they need no key and
the message of §11.5 needs unique names and decoded bytes; every failure of check 4 (missing, malformed, another
key, another `info`, a substituted or reordered value) is the one code `bad_server_signature`, and its message
is fixed: `the release response is not signed by the enrolled server key`.

Vectors: `hpke-rfc9180-a3.json` (the CFRG entry for this suite, with source URL, commit
`b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb` and file SHA-256); `hpke-release.json` (`info`/`aad` bytes, two sealed
values, 14 single opens of which 11 must fail, including `info` with another `deviceId` or `requestDigest` and
an `aad` differing only in `ref` or only in `field`, and an `aad` with a `version`; 16 whole-response cases,
including the size refusals of check 3, which the generator confirms happen before any open; every response
carries the test server key's `serverSignature` over the values it holds, with the signed message as
`signedMessageHex`); `release-signature.json` (§11.5).

### 11.5 The server's release signature (card G1, plan E5)

The server holds a P-256 signing key. Its public key reaches the client once, in the completed `enrol/status`
answer (§13.4), and is pinned in `config.json` (`serverKey`, `serverKeyId`); it never changes without enrolling
again. Every `{ ok: true }` `release` response carries `serverSignature`, the server's ECDSA P-256 / SHA-256
signature over

```
message = LP("papers-please-pp-release-sig-v1") ‖ LP(info) ‖ U32(n)
          ‖ for each value in name order: LP(name) ‖ LP(enc) ‖ LP(ct)
```

- `info` is exactly the HPKE `info` of §11.2 (so the signature is bound to this device, this approval and this
  request, and through `requestDigest` to this run's `recipientKey`); `n` is the number of values. For `n = 0`
  the message is `LP(domain) ‖ LP(info) ‖ U32(0)` and nothing follows; it is well defined and pinned by a vector
  (review R2-7), but a server MUST NOT send an empty release and a client never accepts one: every mapping has
  1 to 25 names (§3), so check 2 refuses an empty `values` (`name_set_mismatch`) before the signature is looked
  at.
- Name order is the byte order of the UTF-8 names (§1); the server sorts, the client sorts, the response may list
  the values in any order. `name` is the response's name; `enc` and `ct` are the **decoded** bytes (65 and 24 to
  32 784), not their base64url text (check 3 has made the two equivalent).
- `serverSignature` is base64url (§1, canonical, no padding) of the raw 64-byte `r ‖ s` (IEEE P1363), which is
  WebCrypto's ECDSA output: `crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, message)`.
- The client requires `0 < r < n` and `0 < s < n` and accepts **both S forms** (unlike §9.3, which refuses
  high-S): WebCrypto does not normalise S, and a response signature is never stored, compared or used as an
  identifier, so malleability gives an attacker nothing; requiring low-S would make the server carry BigInt code
  or fail half its releases.
- `serverKeyId = "pps_" ‖ base64url(SHA-256(point))` (47 characters, the `deviceId` formula with its own
  prefix). The client recomputes it from `serverKey` and refuses a mismatch. The release response does not name a
  key: there is one per enrolment.
- `leaseSeconds` and `ok: false` responses are not signed. The client ignores `leaseSeconds`; a forged refusal
  only denies service, which an interceptor can do by dropping the connection.
- What it gives: a value substituted on the path (sealed to `recipientKey` with the right `info` and `aad`,
  which base mode cannot detect), a release of another approval, values swapped between names and an unsigned
  response are all refused before any value is opened. What it does not give: protection from the server
  itself, or from whoever holds its signing key (§15).

Vectors: `release-signature.json`: the test server key (`d`, PKCS#8, point, `serverKeyId`, fingerprint) and a
second one; the main scenario's message bytes and signature (RFC 6979 nonce, S left as computed: it is high-S);
17 byte-level verification cases (both S forms, another key, a device key, another `info`, response order,
flipped bits, `r` or `s` equal to 0 or `n`, wrong lengths, a signed empty value set); 9 `serverSignature`
encodings; 15 whole responses in the §11.4 order (one of them a validly signed empty set, refused at check 2) with the `hpke-release.json` recipient, including an interceptor's substituted value that would
open without the signature. The generator also signs with WebCrypto itself (randomised, not written) and checks
that the client's rule accepts the result in both S forms.

## 12. Provisional server mapping and `sessionRef`

Phase 4a does not implement this; it records what 4b builds the `ApprovalRequest` (design §4.2) from:

| Field | Value |
|---|---|
| `caller.principal` | the device owner's principal (4b) |
| `caller.sessionRef` | `sessionRef` below |
| `capability` | `pp:run` |
| `target` | `{ kind: "device", value: deviceId }` |
| `display`, `action` | §8, built by the server from `binding` and the device row |
| `requestDigest` | §6, recomputed by the server; `digest_mismatch` if it differs from the body's |
| `displayDigest` | §8.3, computed by the server |
| `tier`, `minTier` | 2, 2 (passkey; design §5.13 policy defaults) |
| `grant` | `"once"` |
| `channel` | `"push"` |
| `idempotencyKey` | `requestDigest ‖ displayDigest ‖ sessionRef` (string concatenation, 144 characters) |
| `release` | the set of `(ref, version, field)` of `binding.env` (plan E2, E3: a contract change) |

```
sessionRef = hex(SHA-256(LP("papers-please-pp-session-v1") ‖ LP(deviceId) ‖ LP(recipientKey)))[0..16]
```

`recipientKey` is the 65 raw bytes. One `pp` process is one session: a retry from the same process returns the
open approval; a new process (new recipient key) asks again.

Vectors: `session-ref.json`.

## 13. `DeviceApi` endpoints

### 13.1 Common rules

- Base URL `https://<tenant approval host>/device/v1/`. `http://127.0.0.1:<port>` (loopback, explicit port) is
  accepted only by **test builds** of the client (`pp-api` feature `fake`); a shipped build refuses every
  `http` origin (C8 review L4).
- Every call is `POST` with `Content-Type: application/json`, a JSON object body, camelCase members, no query.
  Signed per §9, except `hello`.
- Request bodies at most 65 536 bytes. The server refuses unknown request members (`invalid_request`). The
  client ignores unknown response members and reads at most 1 MiB of a response.
- Binary values are base64url (§1); digests are 64-character hex; times are RFC 3339 UTC with `Z` (fractional
  seconds allowed, as `Date#toISOString` writes them).
- Protocol outcomes are HTTP 200 with a JSON body. HTTP-level errors are §13.9.
- **Exact targets.** The server accepts only these seven raw request targets, compared byte for byte (no
  normalisation, no percent-decoding): `/device/v1/hello`, `/device/v1/enrol`, `/device/v1/enrol/status`,
  `/device/v1/approvals`, `/device/v1/approvals/get`, `/device/v1/approvals/cancel`, `/device/v1/release`. The
  same string is `@path` (§9.2). Anything else (`/device/v1//approvals`, `/device/v1/%61pprovals`,
  `/device/v1/approvals/`) is 404 `not_found` before verification.
- **Duplicate JSON members** make a body `invalid_request` (the server's parsed view must be the only view).
- **`approvalId`** matches `^[A-Za-z0-9_-]{21}[AQgw]$` (16 random bytes, as the approvals service issues them,
  `packages/approval/src/util/ids.ts`). The client refuses any other id in a response (71); the server refuses
  any other in a request (`invalid_request`).
- **Ownership.** Every endpoint that takes an `approvalId` answers `not_found` unless the approval was created by
  `keyid`. This check runs before any other, and a foreign approval is indistinguishable from a missing one.
- **Server text never reaches the terminal raw** (client): every `status`, `code` and `reason` is mapped to fixed
  text, and an unknown value is `unexpected response` (71). `action`, `url` and `enrolUrl` are never printed
  (§13.5, §14.1).

### 13.2 `hello`

Request `{}`, **unsigned** (it is called before enrolment, and returns nothing tenant-specific; a server
ignores signature headers on it). Response `{ contract, minContract, features }` (design §4.3). The client
requires `"pp-v1"` in `features` and `minContract ≤ 1 ≤ contract`; otherwise exit 71.

### 13.3 `enrol`

Request `{ publicKey, name, assurance, platform }`: `publicKey` base64url of the 65-byte point; `name` per §5;
`assurance` per §5; `platform` = `macos` | `linux` | `other`. Signed by the new key itself: the server derives
`deviceId(publicKey)`, requires `keyid` to equal it, and verifies with that key (proof of possession).
Responses:

- `{ status: "pending", userCode, expiresAt, pollAfterSeconds }`; `userCode` MUST match
  `^[ABCDEFGHJKMNPQRSTVWXYZ23456789]{8}$` (design §3.3, phase 1 Q10), else the client exits 71. Single-use, valid
  10 minutes, 5 attempts. `pollAfterSeconds` is the delay between `enrol/status` polls: a JSON integer ≥ 1,
  which the client uses as `min(value, 60)`. `0`, a negative or fractional value (`1.5`, `5.0`), a string,
  `null` or a missing member is an unexpected response (71), so a server cannot make the client poll with no
  delay (C8 review L2).
- `{ status: "rate_limited", retryAfterSeconds }` (`retryAfterSeconds` as in §14.1: an integer ≥ 1)
- `{ status: "refused", code: "invalid_request" | "policy" }`

States: `enrol` for a key whose enrolment is still pending returns a **new** `userCode` and invalidates the old
one; `enrol` for an already enrolled key is `refused`/`policy`. A `keyid` that is not `deviceId(publicKey)` fails
proof of possession: HTTP 401 `invalid_signature`.

The client prints `Enter code <userCode> on <configured server>/devices` (its own configured server URL, never a
server-supplied URL), `Fingerprint <fingerprint>` and the assurance. Once enrolled it prints
`Server key <fingerprint> (compare with the approval page)`, the §5 fingerprint of the pinned `serverKey` (§13.4),
so the owner can check it against the one `/devices` shows.

`pp enrol --server-key=<fingerprint>` (review R2-4) makes that comparison a check for an owner who has the
server key's fingerprint out of band (from the approval page on another device, or from the operator). The value
is the §5 format, `XXXX-XXXX-XXXX-XXXX-XXXX`, hex in either case (anything else is a usage error, 64, before any
key is created or request sent). If the `enrolled` answer's key has another fingerprint, `pp` exits 71 with one
line, `the approval server's key <got> does not match --server-key <expected>; config.json was not written (a
possible interception: revoke this device on the approval page)`, and pins nothing. The server has already
enrolled the device by then (the owner entered the code), so the owner revokes it there. On a match the line
reads `Server key <fingerprint> (matches --server-key)`.

### 13.4 `enrol/status`

Request `{}`, signed by the pending key. Response `{ status: "pending" | "enrolled" | "expired" }`. `expired`
is for a pending record past its `expiresAt` that has not been purged. `enrolled` carries the server's
release-signing key (card G1, §11.5): `{ status: "enrolled", serverKey, serverKeyId }`, `serverKey` base64url of
the 65-byte uncompressed P-256 point, `serverKeyId = "pps_" ‖ base64url(SHA-256(point))`. The client refuses
(71, nothing written) an `enrolled` answer whose `serverKey` is missing, not canonical base64url, not a valid
uncompressed point (compressed, off the curve), or whose `serverKeyId` is missing or not the key's own; it then
writes both to `config.json` (0600, in the 0700 config directory, refused at load unless owned by the user and
not group- or world-writable, like every other member) and prints the key's fingerprint (§13.3). The key is
trusted on first use: an interceptor present at enrolment could substitute its own, which the owner sees as a
fingerprint different from the one the approval page shows, or which `pp enrol --server-key` refuses (§13.3).
Rotation is by enrolling again. A key that is neither pending nor enrolled
(including after a purge) gets HTTP 401 `unknown_device`.

### 13.5 `approvals`

Request `{ binding, requestDigest }` (§6). The server checks `binding.deviceId == keyid` (else
`refused`/`invalid_request`), validates the binding (§6.1, else `invalid_request`), recomputes `requestDigest`
(else `digest_mismatch`) and builds the Display (§8). A `passEnv` containing a code-loading name (the §14.1
list) is `refused` with `code: "policy"` unless the tenant enables it (plan E6); the client never sends one.
Responses (design §4.2 `RequestResult` minus `link_required`, plus `refused`):

- `{ status: "pending", approvalId, action, expiresAt, tier, url, notified }`
- `{ status: "not_enrolled", enrolUrl }` (the owner has no passkey)
- `{ status: "cooling_down" | "rate_limited" | "session_locked", retryAfterSeconds }`
- `{ status: "refused", code: "invalid_request" | "policy" | "digest_mismatch" }`

The client checks only that `action` is a string of at most 160 code units (else 71) and otherwise ignores it:
it prints its own locally built action (§14.1). It never prints `url` or `enrolUrl`.

### 13.6 `approvals/get`

Request `{ approvalId, waitMs }` (`0 ≤ waitMs ≤ 25000`, long poll). Response
`{ status: ApprovalState | "not_found", expiresAt?, retryAfterSeconds? }` where `ApprovalState` is
`pending | approved | denied | expired | failed | cancelled` (design §4.2). `retryAfterSeconds`, when present, is
a JSON integer ≥ 1 (§14.1); `0` is refused (71).

### 13.7 `approvals/cancel`

Request `{ approvalId }`. Response `{ status: ApprovalState | "not_found" }` (the state after the call;
cancelling a decided approval returns its decided state).

### 13.8 `release`

Request `{ approvalId, requestDigest, recipientKey }`. The server (vault Worker, plan E1) verifies the signature,
checks that the approval belongs to `keyid`, is `approved`, and that `requestDigest` and `recipientKey` equal the
approval's binding, then redeems the `once` grant and releases **every** mapped entry in this one call, all or
nothing (plan E2). The client never sees a `grantId`. Responses:

- `{ ok: true, leaseSeconds, values: [{ name, enc, ct }], serverSignature }`: one entry per mapped variable,
  `enc` and `ct` base64url (§11); `serverSignature` the server's signature over `info` and the values (§11.5),
  checked before any value is opened (§11.4 check 4). `leaseSeconds` is informational; the client does not use
  it.
- `{ ok: false, code: "no_grant" | "not_found" | "entry_inactive" | "too_short" | "unavailable" | "policy", retryAfterSeconds? }`

Rules, after the ownership check of §13.1 (another device's approval: `not_found`):

- `requestDigest` or `recipientKey` differs from the approval's: `no_grant`;
- the approval is not (yet) `approved`: `no_grant`;
- the grant was already redeemed (including a repeat after a lost response): `no_grant`;
- `unavailable` before verification (no vault connection or credential, no release key or a mismatched one, the
  approvals service unreachable) marks nothing, so a retry after `retryAfterSeconds` may succeed;
- verification redeems the grant, and it stays redeemed: a later failure to fetch or check a value is answered
  with its code (`not_found`, `entry_inactive`, `too_short`, `policy`, or `unavailable` for a transport failure
  or timeout), so a retry gets `no_grant` (69) and only a new `pp run`, approved again, releases the values. A
  verifier answer lost after it redeemed the grant has the same effect (4b plan D27).

### 13.9 HTTP-level errors

The same on every path; bodies are JSON.

| HTTP | Body | When |
|---|---|---|
| 400 | `{ error: "invalid_request" }` | malformed JSON, schema violation, duplicate JSON member, query string |
| 401 | `{ error: "unauthorized", reason: "unknown_device" }` | §9.3 `unknown_key` |
| 401 | `{ error: "unauthorized", reason: "stale" }` | §9.3 `stale` (the client says its clock is off) |
| 401 | `{ error: "unauthorized", reason: "invalid_signature" }` | every other §9.3 failure, replays included |
| 403 | `{ error: "revoked" }` | the key verified but the device is revoked or expired |
| 404 | `{ error: "not_found" }` | any target other than the seven of §13.1, byte for byte, or a tenant that does not serve `pp` (every target but `hello`, whose `features` is then empty, §13.2; 4b plan D53) |
| 405 | `{ error: "method_not_allowed" }` | not `POST` |
| 413 | `{ error: "too_large" }` | body over 64 KiB; the server stops reading at 65 537 bytes whatever `Content-Length` says |
| 429 | `{ error: "rate_limited", retryAfterSeconds }` | limit by client address, applied before §9.3 step 6 |
| 5xx | `{ error: "unavailable", retryAfterSeconds? }` (or no body) | transient |

In the 429 and 5xx bodies `retryAfterSeconds` is only a hint: the client reads it leniently, and a missing,
`0` or unreadable value means no hint (it then uses its own backoff, §14.1). In every 200 body it is strict
(§14.1). The server SHOULD send an integer from 1 to 60 everywhere.

`unknown_device` reveals whether a `deviceId` is enrolled; a `deviceId` is a hash of a public key, so this
is accepted for the diagnosis it gives (`pp: this device is not enrolled`).

Vectors: `wire/*.json`: one signed example request per endpoint (exact `bodyText`, headers, the test key that
signed it) and example responses, all consistent with the other files (the `approvals` binding is the main
scenario of `request-digest.json` and `display.json`; the `release` response is `hpke-release.json`). Hostile
responses carry `client: { exit: 71, rule }` (or what the client prints instead). `negativeRequests` are
requests the server must refuse, each with the rule, the server state it assumes, and the answer.
`wire/errors.json` also lists the accepted and refused request targets and a duplicate-member body.

## 14. Client behaviour, messages and exit codes

### 14.1 Flow and child environment (plan Q15, Q16 as amended)

`pp run --env-file=<path> [--pass-env=NAME]… [--timeout=<s>] [--dry-run] -- <command> [args…]`:

parse §4 → resolve §6.3 → run providers §10 (each is given `cwd`, the resolved `program` and `argv`; an unavailable `script` entry: exit 65, §10.3) → build binding and Display (refusals: exit 65) → `approvals` →
print one line `Waiting for approval <approvalRef>: <action>`, where `<action>` is the **locally built** action
(§8, from `config.json`'s device name and assurance), never the response's → long-poll `approvals/get`
(`waitMs = 25000`; a poll that returns early is re-issued) until a final state or the deadline → on timeout or
SIGINT/SIGTERM while waiting, `approvals/cancel` (best effort, 3 s cap) → on `approved`: `release`, §11.4,
re-check providers **immediately before spawning** (any change: zeroize, exit 70; first, the bound `cwd` path
must still name pp's own working directory by device and inode, since pp reads relative and `/proc/self/cwd`
paths through `.` while the child is started at the path: a mismatch is 65 at request time and 70 here) → spawn `program` with
`arg0 = argv[0]`, `cwd`, and the environment below → mask the child's stdout and stderr → exit with the child's
status (or re-raise its signal).

**Waiting.** The deadline is `min(expiresAt, now + 900 s)` by default; `--timeout=<s>` replaces it and must be 1
to 3600 (else 64). Only network failures (connection refused or reset, DNS, connect or read timeout, a body
cut short) and 5xx back off 1, 2, 4, 8, then 15 s. These are **not retried** and fail at once (71): a TLS
handshake or certificate failure (a possible interceptor, E5; fixed text "the TLS connection to the approval
server was refused (certificate or handshake)", never "unavailable"), plain HTTP from an `https` origin, a
malformed HTTP response, oversize headers, a redirect. `retryAfterSeconds` (and `pollAfterSeconds` during
enrolment, §13.3) in a 200 body must be a JSON integer ≥ 1 and is used as `min(value, 60)`; `0`, a negative or
fractional value (`5.0` included) or a string is an unexpected response (71).

**Child environment** ⚑ (decided by the orchestrator after C1 review rounds 1 and 2; supersedes plan Q16's
"pp's environment plus the released variables"). Built from nothing, in this order:

1. **Allow-list**, copied from `pp`'s environment when set: `HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM`, `LANG`,
   every `LC_*` (`^LC_[A-Z]+$`), `TZ`, `TMPDIR`.
2. **`PATH`**, never taken from `pp`'s environment: the directory of the bound `program` (the text before its last
   `/`; left out if it contains `:`), followed by a fixed system list:
   - macOS: `/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`;
   - Linux and every other Unix: `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`.

   Because `program` is bound and shown and the list is fixed here, the child's `PATH` is fully determined by
   the binding: an agent-chosen directory cannot supply the `node` that an `#!/usr/bin/env node` line runs. The
   cost: tools that rely on other `PATH` directories (for example a `node` under `~/.nvm`) must be invoked by
   absolute path, or be in the program's own directory. Program resolution (§6.3) still searches `pp`'s own
   `PATH`; only the child's `PATH` is fixed. `--pass-env=PATH` is a usage error (64).
3. **Passed names**: each `--pass-env=NAME`, with its value from `pp`'s environment. The names are bound
   (`passEnv`, §6) and shown (fact `passed variables`, §8.2); their values are not.
4. **Released variables**, which override any of the above.

Nothing else is passed: `LD_PRELOAD`, `NODE_OPTIONS`, `PP_*` and the rest are dropped silently.

**Starting the child** (card G3; owner decision, plan §13.8). `pp` starts the child with `posix_spawn` (never
`posix_spawnp`: the bound `program` is an absolute path and is used as is, with no `PATH` search), not with
the Rust standard library's `Command`:

- `argv` (`arg0 = argv[0]`, then `argv[1..]`) and `envp` (the four steps above, a released variable replacing
  any earlier entry of the same name, so each name appears once) are built in buffers `pp` allocates once at
  their final size. Each released value is copied from its zeroizing holder straight into the `envp` buffer;
  `pp` never puts a value in its own environment, a `String` or a formatted message. Both buffers are
  overwritten with zeros as soon as `posix_spawn` returns, whether it succeeded or not, and zeroized again
  when freed. After that the only copy of the child's environment block is the one the kernel gave the child.
- stdin is inherited; stdout and stderr are new pipes, read by `pp` and masked (§15). Every other descriptor
  is closed in the child, with or without close-on-exec: `posix_spawn_file_actions_addclosefrom_np(3)` on
  Linux (glibc 2.34 or later), `POSIX_SPAWN_CLOEXEC_DEFAULT` with stdin kept by
  `posix_spawn_file_actions_addinherit_np(0)` on macOS.
- The child changes into the bound `cwd` through `posix_spawn_file_actions_addchdir_np` (glibc 2.29 or later,
  macOS 10.15 or later), so `pp` never changes its own working directory, which is process-wide and would
  race its other threads.
- The child's signal mask is empty and every signal except `SIGKILL` and `SIGSTOP` is at its default
  disposition (`POSIX_SPAWN_SETSIGMASK`, `POSIX_SPAWN_SETSIGDEF`), whatever `pp` ignores (`SIGPIPE`, as
  every Rust program does) or handles, and whatever its own parent left ignored.
- Resource limits are inherited unchanged, so the child keeps `RLIMIT_CORE = 0` (§15).
- A start failure gives 127 when the program or the directory is missing, 126 when it is not executable,
  else 71; the child never ran. `pp` reaps the child itself with `waitpid`.

**`--pass-env=NAME`** may be repeated up to 16 times; `NAME` follows the §4 `name` grammar.

- Usage error (64): an allow-listed name or `PATH`, a name also mapped in `.pp.env`, the same name twice, more
  than 16, or a name outside the grammar.
- Refused locally (65): a name not set in `pp`'s environment (so that what is shown actually passes):
  `pp: variable <NAME> is not set`.
- Refused locally (65), **names that can load code or redirect traffic**: `pp: <NAME> can change what the
  command loads or where it connects, and cannot be passed`. Matched on the exact name, or on the prefix where
  marked `*`:
  - `LD_*`, `DYLD_*`, `GCONV_PATH`, `GLIBC_TUNABLES`, `MALLOC_*`;
  - `NODE_OPTIONS`, `NODE_PATH`, `NPM_CONFIG_*`, `npm_config_*`;
  - `PYTHON*`;
  - `RUBYOPT`, `RUBYLIB`;
  - `PERL5OPT`, `PERL5LIB`, `PERLLIB`;
  - `BASH_ENV`, `ENV`, `SHELLOPTS`, `BASHOPTS`, `PS4`, `PROMPT_COMMAND`, `ZDOTDIR`;
  - `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `CLASSPATH`;
  - `LUA_INIT*`, `LUA_PATH*`, `LUA_CPATH*`;
  - `GIT_*`, `PP_*`;
  - `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`, `https_proxy`, `http_proxy`, `all_proxy`, `no_proxy`;
  - `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`;
  - `EDITOR`, `VISUAL`, `PAGER`, `XDG_CONFIG_HOME`, `TERMINFO`.

  The list is best effort; the shown `passed variables` fact is the real control. The same list, and `PATH`,
  cannot be mapped in `.pp.env` either (§4.2 `reserved_name`, 65). Vectors: `child-env.json`
  (37 names with their verdicts, and the child `PATH` for six programs).

### 14.2 Messages

`pp` writes nothing of its own to stdout. Each failure prints exactly one line to stderr, `pp: <reason>`, made
of fixed text plus names, references and ids from the binding, never a value or a line of `.pp.env`. A
`release` refused `not_found` names every mapping of the release as `vault://<ref>/<field%>[ @<version>]` (the §8.2
item spelling) with its variable name, and the approvalRef: the server does not say which entry failed, and
the same code answers an approval it no longer knows (§13.1). `pp`
prints `approvalRef(approvalId) = hex(SHA-256(UTF-8 approvalId))[0..12]` (the contract's
`approval-ref.ts`), never the full `approvalId`: the full id is what `release` takes. Vectors:
`approval-ref.json`.

### 14.3 Exit codes (plan Q22)

When the child ran, `pp` exits with its status, or re-raises the signal that killed it (falling back to
`128 + N`). When it never ran:

| Code | Meaning | Triggers in this protocol |
|---|---|---|
| 64 | usage error | flags (`--server-key` not a fingerprint included); `--pass-env` naming an allow-listed, mapped or repeated name; `--timeout` outside 1 to 3600 |
| 65 | refused locally | §4 errors, §6.1 refusals, §8.4 refusals, config; `--pass-env` of an unset or code-loading name; the `script` provider unavailable (§10.3: a budget overrun, a program that cannot be read or is over 256 MiB); the working directory swapped at its path while pp started |
| 66 | not enrolled, refused or revoked device | `not_enrolled`; HTTP 401 `unknown_device`; HTTP 403; `pp-agent` holds no device key |
| 67 | approval declined | `denied`, `cancelled` |
| 68 | expired | `expired`, `--timeout`, enrolment code `expired` |
| 69 | unavailable, rate limited, release refused, bad value | `cooling_down`, `rate_limited`, `session_locked`, `refused`/`policy`, `failed`, every `release` `ok: false`, §11.4 checks 6–8, 5xx past the deadline |
| 70 | context changed before start | provider re-check; the working directory swapped at its path after the request |
| 71 | internal or protocol error | `hello` out of range, HTTP 401 `stale`/`invalid_signature`, `refused`/`invalid_request`/`digest_mismatch`, `not_found` for our own approval, §11.4 checks 1–5 (the server signature included), an `enrolled` answer without a valid `serverKey` or whose key does not match `pp enrol --server-key`, a bad `userCode`, `approvalId`, `action`, `pollAfterSeconds` or `retryAfterSeconds` (including `0`), an unknown `status`/`code`/`reason`, unexpected response, TLS handshake or certificate refused (not retried), malformed HTTP response or redirect; `pp-agent` unreachable (not installed or not running, or a code-signature pin refused either way), timing out, refusing to sign, failing to use its key, already holding a key on create, or answering malformed; a request or signature base outside the profile, refused by `pp` before signing (a method, path or authority off §9.2, or a base over 4096 bytes); the Enclave key on a platform without `pp-agent` |
| 126 / 127 | program not executable / not found | §6.3, before any request |
| 130 | interrupted while waiting | after a best-effort cancel |

## 15. Security notes

**Bound** (by `requestDigest`, and so by the `once` grant and by `info`): the device, this process's recipient
key, `cwd` as a path, `program` as a path, `argv`, every variable → entry mapping, the names passed through with
`--pass-env`, and each provider's facts and `digestInput`; through the `script` provider (§10.3), the
**contents** of `program` and of every argument that names a regular file (path, final target, size,
owner-execute bit and, per file, the SHA-256 of the bytes, or for an unreadable or over-256-MiB argument its
size with a tag). **Shown** (by `displayDigest`): the same, display-quoted.

**Not bound, stated plainly:**

- **Everything `program` and the named scripts load** (modules, `source`d or `require`d files, configuration,
  dependencies in `cwd`, shared libraries). The `script` provider (§10.3) binds the bytes of `program` and of
  every argument that names a regular file, and the re-check refuses a change to them between request and
  spawn (70), inside a repository or not. It does not follow what those files load: `bash /tmp/x.sh` binds
  `bash` and `x.sh`, not a `lib.sh` that `x.sh` sources (the git provider covers such files inside a
  repository, within §10.2's limits). Design R17: approving a command approves the code it runs. Further
  limits of the script provider, stated plainly:
  - **The race between the re-check and `exec` is winnable on purpose.** The re-check reads every bound file,
    and those reads are observable to a process of the same user (inotify on Linux, kqueue on macOS, or
    simply access times). A process that waits for the re-check's read of a script and then renames another
    file over it wins reliably, not by luck: pp still reads the files after it, builds the environment and
    spawns, and the interpreter still has to start before it opens the script. The attack suite pins this
    (`script_race.rs`, by access times). The re-check stops edits that are not timed to it; it does not stop
    an agent that times them. The same holds for the git provider. (Executing the hashed descriptor of the
    program, `execveat` with `AT_EMPTY_PATH`, would close the window for the program itself but not for
    argument files; not done in this version.)
  - **The `#!` interpreter is not bound.** `pp run -- ./tool.sh` binds `tool.sh`, not the interpreter its
    first line names (`#!/usr/bin/env python3` loads whatever `python3` is first in the child's `PATH`).
  - **Glued option values and interpreter flags are not parsed.** Only whole `argv` elements are taken as
    paths: `--file=/tmp/x`, `-f/tmp/x` and `-Ilib` bind nothing, and interpreter flags that change what is
    loaded are not interpreted: `python -m mod` binds no file for `mod`, `perl -Ilib x.pl` binds `x.pl` but
    nothing in `lib` (`node -r ./hook.js` does bind `./hook.js`, only because it is a separate element that
    names a file). An inline program (`sh -c '…'`, `python -c '…'`) binds the interpreter alone, and refusing
    interpreters with inline code stays a server policy (§16). The attack suite pins the glued case.
  - **Arguments a command resolves somewhere other than `cwd`.** pp takes a relative argument relative to
    `cwd`. Commands that change directory or search first (`make -C dir -f Makefile`, `git -C dir`,
    `env --chdir=dir`, `tar -C`, and `bash x.sh` when `./x.sh` does not exist, since bash then searches
    `PATH`) read another file than the one pp bound, or one pp skipped; the file count in the fact can then
    look like coverage that is not there.
  - **Paths whose meaning depends on the reader** are bound as pp sees them: `/proc/self/…` and `/dev/fd/N`
    name pp's own process when pp reads them and the child's when the child does (one case is closed: pp checks by
    device and inode that the bound `cwd` path still names its own working directory, at request time and
    at the re-check, so `sh /proc/self/cwd/x.sh` with the directory swapped at its path is refused), and a file system the agent
    serves (FUSE, a network mount it controls) can answer pp and the child differently for the same inode and
    size. Most procfs files fail the exact-length rule and are bound by size only; the rest is not detectable.
  - **Size-only arguments.** An argument over 256 MiB or one pp cannot read (mode 000, procfs) is bound by its
    size and tag only, so a same-size rewrite of **that file** is not seen; the fact then ends with
    `(<k> not bound: over 256 MiB)` or `(… unreadable)`. The script and every other readable file keep their
    content binding (the fallback is per file), and a program that cannot be bound by content is refused
    (65). The attack suite pins the same-size rewrite of a size-only argument.
  - **Budget.** A collection that overruns the budget makes the provider unavailable, and pp refuses (65)
    rather than send a request it could not re-check; an agent that forces this (`budgetMs: 1`) gets no run.
    A git provider that overruns is still shown as unavailable and not re-checked (§10.1, unchanged).
- **The values of the child's environment.** The child's environment is an allow-list, `PATH`, the names passed
  with `--pass-env` and the released variables (§14.1); everything else, `LD_PRELOAD` and `NODE_OPTIONS`
  included, is dropped. The passed **names** are bound and shown. The **values** of allow-listed and passed
  variables are not: `pp` received them from the agent. `HOME` in particular selects the configuration files
  many tools read (`~/.npmrc`, `~/.gitconfig`), `SHELL` is the shell some tools start, and `TMPDIR` is where
  they write and read temporary files; all three are the same class as files in `cwd` (R17). The refused list
  of §14.1 is best effort; it applies both to `--pass-env` and to the names mapped in `.pp.env` (§4.2), so a
  released value cannot arrive as `NODE_OPTIONS`, `LD_PRELOAD` or `PATH`. A released value may still override
  an allow-listed variable such as `HOME`; the mapped name is shown.
- **`PATH`** is fully determined by the binding (the bound program's directory plus a fixed list, §14.1), not
  by the agent. Program resolution still uses `pp`'s `PATH`, and its result is bound and shown as `program`.
- **Git context limits** (§10.2): ignored paths (`node_modules/`, `dist/`, anything matched by any `.gitignore`
  in the work tree, committed or not) are never covered, although an untracked `.gitignore` is itself counted;
  untracked files, those inside an untracked nested repository included (pp walks it, without its own ignore
  rules), are covered by content only while no untracked entry is special or unreadable and the untracked
  regular files total at most 32 MiB; otherwise they are covered by size only (a same-size rewrite after
  approval is not seen) and the `git untracked` fact ends with `(contents not bound: over 32 MiB)` or
  `(contents not bound: special or unreadable file)`. An agent can force either on purpose (a sparse 33 MiB
  file costs nothing; a FIFO in a nested repository, an unreadable file), so the fallback is only as good as
  the owner's attention to that fact until 4b renders it as a warning and lets policy act on it (§16); a FIFO,
  socket or device elsewhere in the work tree is never listed by git and so not covered; a
  submodule's checked-out commit is covered but its work tree is not; before the first commit every file is
  untracked; tree objects are verified with plain SHA-1 in SHA-1 repositories (no collision detection); a work
  tree that git would normalise (CRLF under `text=auto`, Git LFS) shows `dirty`. The check runs before the
  child starts: a change made after the re-check and before exec, or by the child itself, is not seen. A
  process of the same user can race `pp`'s own reads (change a file between being hashed and the child
  reading it); the git context narrows what an agent can change unseen, it does not stop a same-user process
  that times its writes. Files under any directory named `.git` below the root (for example `src/.git/x.js`)
  are never listed; nothing loads them by itself.
- **Released values are confidential against the path and authenticated by the server's signature** (E5, card
  G1, §11.5). HPKE base mode alone does not authenticate the sender, so an active TLS interceptor could seal values
  of its own (for example its own `CLOUDFLARE_API_TOKEN`) that open correctly; the signature over `info` and every
  value, by the key pinned at enrolment and checked before any open, refuses them. Residuals: the key is trusted
  on first use (an interceptor at enrolment time can pin its own key). The owner's defences are comparing the
  fingerprint `pp enrol` prints with the approval page's, or, with the fingerprint in hand beforehand,
  `pp enrol --server-key=<fingerprint>`, which refuses a different key before pinning it (§13.3, review R2-4).
  Without the flag nothing enforces the comparison, so the approval page showing the fingerprint is a ship
  condition (§16); whoever holds the server's signing key (the server, or
  a thief of that key) can still sign values of its choosing, so it must be kept like the vault's own keys; and an
  interceptor can still deny service (drop or forge `ok: false`, which is not signed).
- **Value length.** `ct` length is value length + 16, so an observer of the decrypted TLS stream learns each
  secret's length. Padding is not used in v1: the only such observer is an active TLS interceptor, who since
  card G1 can no longer substitute values but still learns their lengths (and can deny service). Accepted for v1
  because a length says little about a token; padding would be a wire change (⚑ for the owner if lengths matter).
- **Released values while the child runs.** They sit in the child's environment, readable by processes of the
  same user where the OS allows (`/proc/<pid>/environ` on Linux, `ps eww` on some systems) and by the child
  itself, which may print, store or send them. As with `op run`, the secret ends up in a process the agent
  started (design §5.13).
- **The child's environment block in `pp`.** Closed by card G3 (earlier builds used `std::process::Command`,
  which kept its own `NAME=value` copy and freed it without zeroizing). `pp` builds `envp` in its own buffer
  and zeroizes it as soon as `posix_spawn` returns (§14.1, "Starting the child"); the attack suite reads
  `pp`'s memory after the spawn and finds no `NAME=value` entry. What remains in `pp` while the child runs is
  each value itself, in its zeroizing holder and in the masker, until the purge.
- **Masking residuals** (plan Q17, spike A33): a value split between stdout and stderr; transformed output
  (compression, reversal, other encodings, partial prints); the edge characters of an unaligned base64 form;
  anything the child writes to a file or the network. Masking is best effort (design R17).
- **A `software` key is a file** readable by the user's own processes, the agent included. Anything on the
  machine can already run `pp`; the passkey decision on the phone is the safeguard (design §5.13). Assurance is
  self-reported and confirmed by the owner, not attested, in 4a.
- **An `enclave-app-bound` key** (macOS, `pp-agent`, 2026-11-27) is generated in the Secure Enclave and cannot
  be exported. It is created after-first-unlock with `.privateKeyUsage` only: no prompt on use, usable from the
  first unlock after boot until the next restart, including while the screen is locked (spike A32; the check on
  the real agent is `docs/runbooks/pp-agent.md` §6). `pp-agent` serves it over XPC only to a caller whose code
  signature is the genuine `pp` (team `U8Q784665S`, identifier `dev.papers-please.pp`, no `get-task-allow`, no
  dyld-environment or library-validation opt-out), and `pp` pins the agent with the same clauses and the
  identifier `dev.papers-please.pp-agent`. The agent signs only a §9.2 base it has checked itself: this exact
  shape, its own `keyid`, `created` within ±60 s of its clock, a signed target of §13. It checks the shape, not
  the content: the body is bound only by the `content-digest` the caller supplies. **The signing identity is
  the real boundary for development builds:** Xcode's automatic signing issues a wildcard development profile
  (`keychain-access-groups = [U8Q784665S.*]`), so anything that can get a signature from the team's Apple
  Development identity can build an app that uses the device key directly, bypassing the agent's caller pin
  and base check. Assurance stays self-reported, not attested. Threats by attacker position, and what is not
  verified: `docs/plans/2026-11-27-pp-agent-key-class-review.md`.
- **Grant racing.** Another same-user process holding the device key and the full `approvalId` could call
  `release` first: it would consume the `once` grant (denial of service), but the values are sealed to `pp`'s
  in-memory recipient key. Whether that process can read the key out of `pp`'s memory depends on the build, not
  on `pp`'s own calls (owner decision after C12): on macOS a same-user process can read another process's memory
  with `task_for_pid` (a self-signed `com.apple.security.cs.debugger` entitlement is enough, no root), and
  `PT_DENY_ATTACH` does not stop it. Only a **hardened-runtime** build (`codesign -o runtime`, no
  `get-task-allow`, no debugger entitlements) keeps same-user `task_for_pid` out, so shipped macOS `pp` MUST be
  one (§16). On Linux `PR_SET_DUMPABLE=0` keeps same-user `ptrace` and `/proc/<pid>/mem` out unless the user has
  `CAP_SYS_PTRACE`. `PT_DENY_ATTACH` and `PR_SET_DUMPABLE` are defence in depth only. **Unhardened development
  builds are exposed:** a same-user process can read the recipient key and every released value from their
  memory. `pp` never prints the full `approvalId`.
- **Display quoting** removes invisible and look-alike characters from local data, but a long or obfuscated
  command remains hard to read; the owner must read it (design §5.13 "a command can be written to leak").
  Policy that refuses interpreters with inline code is a 4b server feature.
- **Clock.** The ±60 s window needs a roughly correct clock; the server reports `stale` so the client can say so.
- **`@authority` is the configured authority** (§9.2). The cross-tenant replay defence holds only if the
  verifier never takes the authority from the request's `Host` header.
- **Nonce store exhaustion and lock-up** (§9.3). `enrol` signatures are self-certified, so an unauthenticated
  flood can fill the nonce store: it is capped and fails closed, and the server must rate-limit `enrol` before
  step 9. A single far-future `now` raises the store's high-water mark and makes honest requests look replayed
  until real time catches up (in the 4a fake: until restart); a durable 4b store must bound or reset it.
- **TLS failures are not "unavailable"** (§14.1). A refused certificate or handshake fails at once (71) with its
  own message instead of being retried until the deadline, so a possible interception (E5) is not hidden.
- **The `http` loopback origin** (§13.1) exists only in test builds. In such a build a local process on that
  port could answer without TLS; requests stay signed and bound to `127.0.0.1:<port>`, so they cannot be
  replayed to a real tenant. Shipped builds refuse `http`.

## 16. Phase 4b adoption checklist

- [ ] Move this file and `testdata/` into `packages/contract` (Apache-2.0); drop the PROVISIONAL banner and
      `"provisional": true` only after the server reproduces every vector. **Not moved** (4b D4): the
      contract's tests read the vectors in place; dropping `"provisional"` waits for the dev exit.
- [x] Port the encodings to TypeScript: `requestDigest` (§6), display quoting and the Display builder (§7, §8,
      reusing `displayDigestHex`), `sessionRef` (§12), `deviceId`/fingerprint (§5), the strict RFC 9421
      verifier (§9, with the low-S check), HPKE seal (§11, `@hpke/core` or `gen/lib/hpke.mjs`). The git
      and script `digestInput` (§10.2, §10.3) are computed by the client only; the server just carries them. **P4B-01, P4B-02**
      (`packages/contract/src/pp/`, WebCrypto HPKE without `@hpke/core`, 4b D5).
- [x] A test in the contract that runs every vector file in full (a skipped case fails the test). **P4B-01,
      P4B-02.**
- [x] `DeviceApi` routes (§13, the seven exact targets) and the nonce store ((keyid, nonce), kept until
      `created + 60` has passed), rate limiting by client address before key lookup. **P4B-10** (six targets,
      approvals Worker), **P4B-08** (`release`, vault Worker), **P4B-03** (store), **P4B-06, P4B-09** (use);
      4b D15-D17, D47.
- [x] Verify with the **configured** authority of the tenant, never the request's `Host` header (§9.2, C6 M1);
      refuse a non-canonical configured authority at start-up. **P4B-02, P4B-10, P4B-11** (4b D14: a
      non-canonical configured host is refused per request, 404 and one `config.invalid` line).
- [x] Cap the nonce store and fail closed when full (§9.3, C6 L3); rate-limit `enrol` by client address before
      signature verification step 9, since any caller can make an `enrol` signature verify. **P4B-03, P4B-06,
      P4B-10** (4b D16, D17, D40, D47, D49).
- [x] Bound the nonce store's high-water mark of `now` (§9.3, C6 re-check R1): refuse a request whose `now` is
      more than a few minutes ahead of the previous mark instead of raising it, or give operators a reset. A
      durable store would otherwise stay locked after one far-future clock step. **P4B-03**, differently: there
      is no high-water mark; each row expires from its own `created` (4b D16, D47).
- [x] Send `pollAfterSeconds` and `retryAfterSeconds` as integers from 1 to 60 (§13.3, §13.6, §14.1); the client
      refuses `0` in a 200 body (71). **P4B-10, P4B-08.**
- [ ] Keep TLS and protocol failures non-retryable in any other client (§14.1), and keep the `http` loopback
      origin out of shipped builds (§13.1). Client side: phase 4b ships no other client (its TypeScript device
      client is test-only) and does not change `pp`.
- [x] E5 (decided by the owner, card G1; §11.5): one P-256 release-signing key per tenant, generated with
      WebCrypto (`generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"])` or imported from a
      secret), stored like the vault's own keys and never exported; return its raw point and `serverKeyId` in
      the `enrolled` answer of `enrol/status` (§13.4); sign every `{ ok: true }` `release` with
      `crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, message)` over the §11.5 message (no S
      normalisation needed). Rotation is re-enrolment: a new key invalidates every pinned device, so it is a
      key-compromise procedure, not routine. Reproduce `release-signature.json` in the contract tests.
      **P4B-02, P4B-05, P4B-08, P4B-10, P4B-19** (4b D20, D37: the private key is a vault Worker secret imported
      non-extractable; the approvals Worker holds only the point).
- [x] **Ship condition** (review R2-4): show the server key's fingerprint (§5 formula over the point) on
      `/devices` next to the device being enrolled, so the owner can compare it with what `pp enrol` printed, or
      copy it into `pp enrol --server-key=<fingerprint>` (§13.3, §15). Without it trust on first use has no
      enforcement point. **P4B-12.**
- [x] E6 ⚑: refuse a `passEnv` containing a code-loading name with `refused`/`policy`, unless a tenant setting
      allows it (§13.5). **P4B-07, P4B-09** (`allowCodeLoadingPassEnv`, 4b D23).
- [x] Refuse a binding whose `env` mapping uses `PATH` or a §14.1 refused name (`invalid_request`), so the
      client's `.pp.env` `reserved_name` check is not the only gate (§4, C11 review I4). **P4B-01**
      (`validateBinding`, 4b D31).
- [x] `device` rows: public key, name (§5 grammar), assurance, enrolling assertion, expiry; `/devices`
      enrolment by user code plus fingerprint; revocation effective on the next request. **P4B-06, P4B-07,
      P4B-09, P4B-12** (4b D12, D13, D18, D19, D33).
- [x] E1: route `/device/v1/release` to the vault Worker (narrow, signed-only) or decide otherwise. **P4B-08,
      P4B-14** (4b D2: one zone route on the tenant host, dev only; the vault verifies nothing itself, D3).
- [x] E2/E3: one `once` grant releases the set of entries bound by `requestDigest`; `ApprovalRequest.release`
      becomes a set or gains a device variant, behind a `features` flag. **P4B-09**, without the contract
      change: `ApprovalRequest` is unchanged and the set is server-internal, all or nothing (4b D7, D8).
- [x] E4: accept that the action carries command, directory and names (§8.1). **P4B-01** (4b D11).
- [x] Policy defaults of design §5.13: tier 2, `once`, per-device allow-list of entries, minimum assurance per
      entry, refusal of interpreters with inline code. **P4B-07** (rules), **P4B-09** (checked at `approvals`
      and again at `release`); 4b D23-D25, D50, D52. The interpreter rule is best effort; the shown argv is
      the control.
- [x] Untracked contents not bound (§10.2 step 6, review R2-2): when the `git` entry's `git untracked` fact ends
      with `(contents not bound: over 32 MiB)` or `(contents not bound: special or unreadable file)` (matched by
      the exact grammar of §10.2, never by substring), the approval page renders a visible warning next to the
      facts ("files in this repository can be changed after you approve without pp noticing"), not just the
      fact text; and policy may refuse the request or raise its tier on that state. Put the parsed state in
      the approval record so policy and audit need not re-parse display text. **P4B-07, P4B-09, P4B-13**
      (4b D32: policy may refuse, `refuseUnboundContext`; it does not raise the tier).
- [x] Script files bound by size only (§10.3, §15): when the `script` entry's `script files` fact ends with
      ` (<k> not bound: …)` (matched by the exact grammar of §10.3, never by substring), render a visible
      warning next to the facts ("<k> of the files this command names can be changed after you approve without
      pp noticing"; the fact gives how many files are bound by size only, not which, so the warning must not
      name a file or imply it is a data file rather than the script), and let the `refuseUnboundContext` policy refuse the request or raise its tier on that
      state, as for `git untracked`. pp never sends an unavailable `script` entry (it refuses locally, §10.3),
      so refuse one as `invalid_request`; a request with no `script` entry comes from a client older than
      §10.3 and can be shown or refused as such. Put the parsed state in the approval record. The `script`
      `digestInput` is computed by the client only; the server carries it and reproduces `script-digest.json`
      (cases and refusals) in the contract tests like every other vector file. **Branch
      `feat/script-unbound-warning`** (4b D65): `scriptState ∈ none | bound | unbound-<k>` on the approval row;
      a collected entry off the grammar is `invalid_request` too; a request with no `script` entry is accepted
      (`none`, no warning); `refuseUnboundContext` refuses at create and at release, it does not raise the
      tier; `packages/contract/test/pp/script-digest.test.ts` reproduces the file with a test-only reference.
- [ ] Decide Appendix A items marked ⚑: A12 (child environment), A16 (git digest redesign), A17 (E5 details) and A20
      (fixed child `PATH`) above all. Open, for the owner: phase 4b serves the client as written (4b B1).
- [x] Run the HPKE seal in workerd against `hpke-release.json` (only Node's WebCrypto was used here).
      **P4B-08.**
- [x] macOS (owner decision): ship `pp` only as a hardened-runtime-signed binary (`codesign -o runtime`),
      verified in the release pipeline (for example `codesign -d --entitlements - pp` shows no `get-task-allow` or
      debugger entitlements, and `codesign -dv pp` shows the `runtime` flag). This is a hard requirement, not a
      side effect of notarisation: without it a same-user process reads `pp`'s memory with `task_for_pid`, and
      `PT_DENY_ATTACH` does not prevent that (§15). Development builds are exposed to same-user memory reads.
      Not in phase 4b: the client release pipeline needs a Mac (4b plan §13). Done 2026-12-04:
      `scripts/release/pp-macos.sh` signs `pp` and `pp-agent` with Developer ID (`-o runtime --timestamp`),
      runs these checks and notarises both (`docs/runbooks/pp-agent.md` §11).

## 17. Test vectors and the generator

All files are `{ "spdx": "Apache-2.0", "provisional": true, "version": 1, "spec", "description", … }`.

| File | Covers |
|---|---|
| `lp-primitives.json` | §2 |
| `env-file.json` | §4 |
| `device-id.json` | §5 |
| `request-digest.json` | §6 |
| `display-quoting.json` | §7 |
| `display.json` | §8 (with the contract's `e879d84a…` anchor) |
| `signature.json` | §9 |
| `git-digest.json` | §10.2 |
| `script-digest.json` | §10.3 |
| `hpke-rfc9180-a3.json` | §11, RFC 9180 A.3.1 |
| `hpke-release.json` | §11 |
| `release-signature.json` | §11.5, §11.4 check 4 (card G1) |
| `session-ref.json` | §12 |
| `approval-ref.json` | §14.2 |
| `child-env.json` | §14.1 (`--pass-env` verdicts, child `PATH`) |
| `wire/*.json` | §13 |

**Generator** (plan Q3): `testdata/gen/gen-vectors.mjs`, Node ≥ 22, no npm dependency, WebCrypto plus BigInt,
independent of the Rust crates. It imports `canonicalDisplayBytes`, `displayDigestHex` and `approvalRef` from
`packages/contract/src` (read only) and lies outside the pnpm workspace.

```
node --experimental-strip-types clients/pp/testdata/gen/gen-vectors.mjs             # write
node --experimental-strip-types clients/pp/testdata/gen/gen-vectors.mjs --check     # compare; exit 1 on a difference
node --experimental-strip-types clients/pp/testdata/gen/gen-vectors.mjs --self-test # also: one flipped byte in any file is reported for that file
```

Before writing or comparing, it checks itself (exit 2 on failure): its HPKE reproduces every RFC 9180 A.3.1
value (DeriveKeyPair, encap, key schedule, the six listed encryptions, the three exports, a single-shot open);
its RFC 6979 signer reproduces RFC 6979 A.2.5 (P-256, SHA-256, "sample" and "test"); its BigInt public keys
equal WebCrypto's; the contract's base Display gives `e879d84a…`; every signature verifies with WebCrypto and
every negative case fails with its stated error and step; every refusal is refused; every shown string is
printable ASCII (plus `←`, `…`) with no double space; no `q` output contains a backtick; every action is at most
160 and has backticks only as its delimiters; no `.pp.env` error echoes an 8-character substring of its input;
the git and script formulas, composed independently, agree with the library; size refusals of a `release` response happen
before any open; every release signature verifies with WebCrypto, the signed message composed independently
agrees with the library, every signature refusal happens before any open, and WebCrypto's own (randomised)
signatures pass the client's rule in both S forms; userCode and approvalId grammars, and the `pollAfterSeconds`/`retryAfterSeconds` bound (an
integer ≥ 1 in a 200 body), agree with each hostile response's verdict. Everything is
deterministic, so `--check` compares every byte.

**The RFC 9180 vector** was taken by script (not transcribed by hand) from
`https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb/test-vectors.json`
(commit `b1f7cb0cdeab6906c61b3d6574e8bdfdbe1cd3fb`, the repository's `master` on 2026-11-23; file SHA-256
`61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6`): the entry with mode 0, KEM 16, KDF 1,
AEAD 1, which is RFC 9180 Appendix A.3.1. It is kept in `gen/lib/rfc9180-a3.mjs`.

---

## Appendix A. Decisions taken in this document

Beyond the plan's Q1–Q24. ⚑ = for the owner to check.

- **A1 Deterministic signatures in the vectors.** The plan let the generator sign randomly and verify in
  `--check`. Decided: RFC 6979 nonces plus low-S, because then `--check` compares every byte, and Rust's
  `p256` (also RFC 6979) reproduces the signatures exactly; checked against RFC 6979 A.2.5.
- **A2 High-S is refused** by the verifier (§9.3), because the client always sends low-S, and a single
  accepted form removes signature malleability; the cost for the server is one comparison.
- **A3 `Signature-Input` is matched byte for byte** (one label, fixed order, no optional whitespace) rather
  than parsed leniently, because a strict profile with one serialisation leaves nothing to canonicalise.
- **A4 Verification order and the nonce recorded only after a valid signature** (§9.3), so unauthenticated
  requests cannot burn nonces and the reported error is deterministic.
- **A5 ⚑ `hello` is unsigned** (§13.2), because it is called before any key is enrolled and returns nothing
  tenant-specific. The plan said every call is signed.
- **A6 ⚑ HTTP errors and 401 reasons** (§13.9): `unknown_device` and `stale` are distinguished from
  `invalid_signature`, because "not enrolled" and "clock off" need different user action; this reveals
  whether a `deviceId` is enrolled.
- **A7 `.pp.env` details** (§4): control characters refused anywhere (including comments and bare CR); `.` and
  `..` refused as ref or field (path-traversal hygiene for the vault side); a file with no mapping is an error;
  errors stop at the first line; the error codes of §4.3; an error carries `name` only for `reserved_name`,
  `duplicate_name` and `too_many_variables` (C1 review M-3: a token can look like a name).
- **A8 ⚑ Program resolution** (§6.3): empty and relative `PATH` entries are skipped (unlike `execvp`), because
  the agent controls `cwd`; no path normalisation, because the kernel's own resolution is what runs.
- **A9 Device name grammar** (§5), so that the name can be shown unquoted in the action; it may not contain the
  word `with` (C1 review N-4).
- **A10 Display details** (§8): the action is never truncated; its variable parts are bounded (24, 15, 24) or
  replaced by `a command` / `a directory`, with a 160-unit worst case (C1 review H-1); `q` never emits a
  backtick; items show the field re-encoded canonically and ` @<version>` when set; `1 secret` singular; `git
  untracked` says `1 file` (kept singular, though the review wrote `<u> files`); provider fact labels must start
  with the provider name; provider text is clean ASCII; the `passed variables` fact; refusal codes of §8.4.
- **A11 ⚑ Released value at most 32 768 bytes and no NUL** (§11.4), checked by the client, with `enc` and `ct`
  sizes checked before any open (C1 review L-2); NUL cannot be in an environment variable, and the bound keeps
  masking cheap. The server should refuse the same at `release`.
- **A12 ⚑ Child environment: allow-list plus `--pass-env`, names bound and shown** (§14.1, §6, §8.2). Decided by
  the orchestrator, supersedes plan Q16's "pp's environment plus released variables", because it upholds H4
  "what is approved is what runs" and is a digest and wire change that is cheap now and costly after 4b.
  Code-loading and traffic-redirecting names are refused locally; the server refuses them by policy (E6).
- **A20 ⚑ The child's `PATH` is fixed** (§14.1): the bound program's directory plus a per-OS system list,
  never `pp`'s `PATH`. Decided by the orchestrator (C1 review R1-5), because it closes the `env`-shebang route
  without putting an unreadable `PATH` on the approval page. Cost: other tools must be invoked by absolute path.
- **A21 Amendments routed from the C6 and C8 reviews** (card PN): `@authority` is the configured authority,
  never `Host` (§9.2); the nonce store is capped, `enrol` is rate-limited before step 9 and the high-water mark
  must be bounded in 4b (§9.3); `pollAfterSeconds` and `retryAfterSeconds` are integers ≥ 1 in 200 bodies,
  lenient in 429/5xx bodies (§13.3, §13.6, §13.9, §14.1, new hostile vectors for `0`); TLS and protocol errors
  are not retried (§14.1, §14.3); the `http` loopback origin is test-build only (§13.1).
- **A13 `requestDigest` enters `info` as its hex string**, the same form as on the wire.
- **A14 The client checks the shape of `release` before opening** (§11.4 order), so a malformed response is a
  protocol error (71) and a bad value is a release failure (69).
- **A15 Exit-code mapping of each protocol outcome** (§14.3), which the plan's Q22 left implicit: `failed` and
  `refused`/`policy` are 69; `not_found` for our own approval is 71.
- **A16 ⚑ git digest v1 redesigned before commit** (§10.2). Supersedes plan Q11 (`diff`, `status`, pin
  list). History:
  - C1 review H-2: skip-worktree, assume-unchanged, `info/exclude` and a clean filter driver each made a
    modified tree report `clean`, so `diff` went and pp hashed changed paths itself.
  - C1 round 2: a private index from `read-tree HEAD` and a pinned `GIT_WORK_TREE`.
  - C5 review, which reproduced hooks rewriting that index, a same-user race on it, `core.ignoreCase`, a
    forged sub-tree object, `attr.tree`/`ident` attributes, and parser divergence: **no index file and no
    git comparison at all.** pp reads `HEAD`'s commit and every tree through `cat-file --batch`, re-hashes
    each object (SHA-1 or SHA-256), and compares every tracked path with the work tree as raw bytes (git
    blob id plus the owner-execute bit; a submodule by its checked-out commit). Git only resolves `HEAD`,
    prints objects and lists untracked paths, with no index, an environment built from nothing and
    pinned overrides (`core.hooksPath`, `core.ignoreCase=false`, …).

  `digestInput` drops the status hash, and `wt` gains `0x04` (executable file) and `0x05` (submodule
  commit). The domain stays `-v1` because nothing is deployed.
  - Owner decision after PR review (card G2, closing the C11 review M1 residual that an untracked
    file rewritten at the same size passed the re-check): untracked contents are bound while the untracked
    regular files total at most 32 MiB (`lstat` sizes; symbolic links and directories do not count), each
    untracked path entering as `wt(path)` (SHA-256 of the bytes plus the owner-execute bit, a symbolic link
    by its target bytes, anything else `0x03`); above that, size only, as before, with the fixed fact
    `<u> files (contents not bound: over 32 MiB)`. A mode byte (`0x01` bound, `0x00` sizes only) precedes
    the untracked count so the two forms can never share an encoding. SHA-256, not a git blob id, because
    there is no object format before the first commit and `wt` already uses it. `.gitignore`d files stay
    excluded (only the work tree's `.gitignore` files apply). The domain still stays `-v1`: nothing is
    deployed.
  - Review R2 (round 2 of G2): an untracked nested repository was one opaque `0x03` entry inside a "bound"
    set, so a script in it could change unseen (R2-1). pp now walks its work tree (skipping `.git`, not
    following links, applying no ignore rule) under the same 32 MiB budget, and any special or unreadable
    entry forces a third mode, `0x02`, with its own fixed warning, never a silent "bound". The state stays
    machine-readable through the fact's exact grammar, not a new wire field, because the context entry is
    generic and the Display encoder is the contract's (R2-2); §16 makes 4b render it as a warning. Files are
    opened with `O_NOFOLLOW | O_NONBLOCK` (R2-3).
- **A17 E5: authenticate `release`, decided by the owner after PR review; card G1** (§11.2, §11.4,
  §11.5, §13.4, §15). Base-mode HPKE gives confidentiality, not sender authentication. Decided: the server pins a
  P-256 signing key at enrolment and signs `info ‖ values`, chosen over HPKE mode_auth because it needs only
  plain ECDSA, which WebCrypto on Workers does natively, and the client already has a strict P-256 verifier.
  Details decided in card G1 (⚑ for the owner to check):
  - its own domain `papers-please-pp-release-sig-v1`, because §2 gives every hashing input a domain of its own
    and the signed message must never be confusable with an HPKE `info` (which starts with the
    `-release-v1` domain);
  - `enc` and `ct` enter as decoded bytes, because that is what the server holds before encoding and check 3 has
    made text and bytes equivalent; values in UTF-8 name order, with `U32(n)`, so that the message is one
    unambiguous encoding whatever order the response lists them in;
  - both S forms accepted, because WebCrypto does not normalise S and a response signature is never an
    identifier (§11.5); range checks `0 < r, s < n` still apply;
  - check 4 after the shape checks 1–3 and before any open, one code `bad_server_signature` (71) for every
    signature failure including a missing one, because one message is enough for the owner and the code is a
    protocol error like checks 1–3; `pp-api` passes `serverSignature` through untouched so the order is enforced
    in one function, `open_release`, which cannot be called without a verifier;
  - `serverKeyId = "pps_" ‖ base64url(SHA-256(point))`, derived and checked rather than chosen by the server,
    because then it carries no server text and a mismatch is detectable; not repeated in `release`, because
    there is one key per enrolment;
  - `pp enrol` prints `Server key <fingerprint> (compare with the approval page)`, because trust on first use is
    only as good as the owner's chance to notice a substituted key, and the fingerprint formula of §5 is
    already what the owner compares for the device; `pp enrol --server-key=<fingerprint>` (review R2-4) refuses
    a mismatch with 71 before pinning, 71 because a different key is a possible interception, like a refused
    TLS certificate;
  - `n = 0` is a defined message but never a valid release (review R2-7): refused at check 2, because a mapping
    always has at least one name;
  - `serverKey`/`serverKeyId` are required in `config.json` (65 without them), because nothing has been deployed
    and a config without them could only be one that skips the check.
- **A18 Server-supplied text is never printed raw** (§13.1, §13.3, §13.5, §14.1): the waiting line uses the
  local action; `userCode` and `approvalId` have grammars; `url`/`enrolUrl` are never printed.
- **A19 Protocol tightening from C1 review**: `Signature` regex ends in `[AQgw]==` and the verifier never throws;
  nonces kept until `created + 60`; the seven exact `@path` targets; ownership answers `not_found`; `release`
  rules (`no_grant` for mismatch, not approved or redeemed; `unavailable` before verification does not redeem; after it the grant stays
  redeemed, §13.8, 4b D27); enrolment states;
  bounded waits; `version` grammar.
- **A22 ⚑ The script provider** (§10.3; decided by the owner's brief, details here). Binds the contents of
  `program` and of every `argv[1..]` element that names a regular file, so a script swapped between approval
  and spawn is refused (70) outside a repository too. Details decided here:
  - `real` is the `realpath` of the file, not the chain of link targets: one string, the file that is actually
    opened, and a retargeted link shows even when the bytes are the same;
  - one fact, not two (`script files` carries the count and the program's 12-digit content id), because
    the Display allows 8 facts and core plus git already take 7;
  - the binding is per file (fix round 1, review pp-script-rev finding 2): each file is bound by content, or
    by size with a tag (`0x00` over 256 MiB, `0x02` unreadable; the byte values are git's), so one unreadable
    or huge argument never unbinds the script beside it; the limit is 256 MiB per file, inclusive, so common
    interpreters bind by content; the program itself must be bound by content, else pp refuses (65);
  - a file must read as exactly its `stat` size, so procfs and sysfs files (and files changed while being read)
    are unreadable rather than bound by bytes `stat` did not describe;
  - always on: `config.json` can name it to place it, never leave it out (a list without it gets it appended),
    so configurations written before it existed run it and an edited configuration cannot opt out silently;
    `pp enrol` writes `["git", "script"]`;
  - an unavailable `script` entry (a budget overrun, a program that cannot be bound by content) is refused
    before any request (65, fix round 1, review finding 1), because an unavailable provider is never
    re-checked; no floor on `budgetMs`, since a tiny budget can then only stop a run; no separate file-count
    limit (the set is bounded by `argc`, and candidates are deduplicated before any `stat`);
  - fix round 2: a missing `script` entry refuses like an unavailable one; the bound `cwd` path must name
    pp's own working directory (device and inode) at request time (else 65) and at the re-check (else 70),
    which closes `/proc/self/cwd` paths read through a directory swapped at its path;
  - the re-check-to-`exec` window is stated as reliably winnable by a same-user process (review finding 3)
    and pinned by the attack suite; executing the hashed program descriptor (`execveat`) is left for later;
  - the exit-70 message now reads `the repository or the files the command names changed after approval …`,
    since either provider can trip it.
