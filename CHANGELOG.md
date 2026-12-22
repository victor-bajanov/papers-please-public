# Changelog

Curated notes for each public release. Each release's pull request in this
repository also lists the commits it carries.

## v0.8.1

A documentation release for `@papers-please/contract`. Its README on npm
stopped at 0.7.0; it now has a usage example, covers what 0.8.0 added
(stated intent, script digest version 2 and script review) and lists the
current contract versions. A test keeps the README in step with the code.

No code or contract version changes, and nothing to deploy.

## v0.8.0

The first public release since v0.5.1. It includes v0.6.0 (below), which was
never published on its own; npm goes from 0.5.1 to 0.8.0. The main changes:
script review with a stated intent, SSH signing with vault keys,
`pp run --no-masking`, and standing approvals for site release sets.

`pp run` now requires `--intent "<text>"`, one sentence from the agent on
what the run does and why, and requests that run code the agent could have
written can be reviewed by an independent model before anyone decides
(script review spec, `docs/specs/2026-12-19-script-review-and-intent-design.md`;
PROTOCOL.md §6.1, §6.2, §10.3, §13.2, §13.5, §14.1, §14.3, §15; design
§5.3, §5.9, §5.13, §5.14). The contract goes to 0.8.0 and
`DEVICE_CONTRACT` to 3, with `minContract` 1, so `pp` clients built before
it keep working, unreviewed. The review is off until the tenant turns it
on, and its gate on standing approvals ships off.

Deploy order:

1. **The approvals Worker before `pp`.** A new `pp` always asks `hello`
   first (except `--dry-run`) and, facing a contract below 3, exits 69 with
   `pp: the approval server does not support --intent; deploy the approvals
   Worker first`. Every `pp run` now needs `--intent`: update scripts and
   agent instructions with `pp`. In dev, deploy `review-dev` first:
   `approvals-dev` binds it, and the platform refuses an unresolved
   binding.
2. **The review Worker (`apps/review`) before setting `review.enabled`.**
   The shipped `approvals` config binds `REVIEW` to `review` in production,
   and the platform refuses an unresolved binding, so deploy `review` before
   `approvals`, or remove the `services` entry. Without the binding, every
   in-scope request is shown "Not reviewed: review is turned off".
3. **The Codemode scaffold that sends reasons before setting
   `review.requireIntent.provider`.**
4. **`review.standingGate` last**, after the evaluation set has been run
   against the configured model and its false-flag rate accepted.

`USER_SCHEMA` gains steps 10, `sign message`, and 11, `script review`
(schema version 12); a build without them refuses the stored schema, so
roll forward only. A tenant that sets the new `review` or `audit` policy
sections cannot roll back to a build that predates them.

- **Stated intent.** `--intent` is bound as `binding.intent`, appended to
  `requestDigest` after the providers and before the masking trailer, and
  stored as the approval's reason, so the passkey assertion covers it. It
  is not a Display item, so the Display, action and `displayDigest` are
  unchanged, and no standing approval matches on it. The intent is 1 to 500
  UTF-16 code units of one line of clean text: no control, bidirectional,
  private-use or invisible characters. pp checks a subset and leaves the
  rest to the server: missing or empty is exit 65 before any request, and
  an intent the server refuses (`invalid_request` on `approvals`) is exit 65,
  as is every other `invalid_request` there (it was 71).
- **Script provider version 2.** The `script` entry
  (`papers-please-ctx-script-v2`) also binds the local files the scripts
  load (`source`, Python and JavaScript imports, task runner files, depth 3,
  at most 32), each file's kind (text or binary), inline code in argv, a
  list of what pp could not follow and a heuristic list of remote fetches.
  Revision 3 `approvals` bodies carry a `review` member with the file
  records and the text of text files (up to 1 MiB); the approvals Worker
  recomputes `digestInput` from it, checks every hash and classifies every
  file itself, and refuses any difference. The `approvals` body cap is now
  1 835 008 bytes. pp refuses a run over a list cap rather than truncate
  (exit 65).
- **`cd` is followed.** When pp's strict reader understands a whole bash, sh
  or dash script, a `cd` in it is resolved and the files after it are read
  from there. Otherwise the `cd` is listed as not followed (spec §3.2).
- **Files that run without being named.** Programs beside the script (pp
  puts that directory first on `PATH`), local `PATH` and `BASH_ENV` settings,
  a `#!` interpreter inside the repository, commands started in another
  directory (`env -C`, `find -execdir`) and the files `make`, `just` and
  `task` read are sent or listed as not followed. Following is still
  best-effort: the known gaps are in spec §10.1.
- **What leaves the machine.** Every revision 3 `pp run` sends that text to
  the approvals Worker, whatever the policy, including anything a script
  sources (`source ./.env` too), with what pp could not follow (up to 256
  bytes each) and the remote targets it found. With review on, the same
  text, the request's context and the intent go to the review Worker and the
  model provider. It is kept 30 days, never in a log, audit line or error.
- **Review Worker.** New `packages/review` and deployable `apps/review`
  (`ReviewApi`, called only by the approvals Worker over a service binding;
  no route). It describes the code with a pinned model without seeing the
  intent, then judges the description against the intent (`matches`,
  `incomplete`, `contradicts`, and a separate danger flag with fixed reason
  codes), through structured output, in 60 s. Comments are stripped with
  tree-sitter for Python, JavaScript and TypeScript only where removing
  them cannot change what runs (shell is never stripped), and a fixed word
  scan flags text addressed to a reviewer. Results are cached in KV for 30
  days. Every fault is `not-reviewed` with a fixed reason; nothing a review
  says approves anything. The model is set by `REVIEW_MODEL` (a
  placeholder in the committed config) and the key by the
  `ANTHROPIC_API_KEY` secret.
- **What is reviewed.** A `pp run` whose files include a script or a text
  file, a script program, inline code, a task runner or wrapper over code,
  or anything pp could not follow; and provider requests whose capability
  is in `review.providerCapabilities` (default: Gmail sends and the Xero
  writes that create or change invoices, contacts, bank transactions and
  payroll employees), whose Display is reviewed against their reason.
  Plain binaries are not reviewed. A binary file an interpreter, runner or
  listed wrapper may load, a binary import, and below `enclave-app-bound`
  any binary or content-less file, make the result "not reviewed".
- **The page.** A review box directly under the action replaces "The
  assistant's stated reason (not verified)": "Agent says" beside the
  model's description, green, red, dangerous red, amber "Gets a secret it
  never uses" (a match whose released secret nothing reads: no tick, the
  standing offer stays), amber "Not reviewed", or grey "Agent says (not
  checked)", with "Reviewing… Reload to see the
  result." while it runs. The files sent, what was not followed and the
  remote list are shown below it. A finished red or dangerous review hides
  the timed standing offer and needs an "I have read the warning" tick,
  checked by the server. The home history shows each decision's verdict.
- **Standing approval gate, off by default.** With `review.standingGate` on,
  a standing approval that would decide a reviewed request holds it (no
  push), and decides only on `matches`, not dangerous, nothing unfollowed
  and every text file's content sent; an `unused-secret` note decides only
  through a timed standing approval made on an amber "Gets a secret it
  never uses" page (stored with `allowUnusedSecrets`, a new standing
  column; its offer and its `/grants` row say so in a fixed line); anything else writes
  `standing.excluded` (`reviewMismatch`, `reviewDangerous`,
  `reviewUnavailable`, `reviewMissing`) and pushes "Approval needed: the
  review did not pass". A review still running after 75 s, or 10 s before
  the approval expires if that is sooner, falls back to a person. With the
  gate off, rows decide as before and the review is still shown and audited.
  A standing spec may carry `review: "always"`; nothing on `/grants` sets it
  yet.
- **Tenant policy `review` and `audit`.** `review { enabled: false,
  standingGate: false, requireIntent: { provider: false },
  providerCapabilities, budget: { perDevicePerHour: 30, perUserPerHour: 60,
  inputBytesPerUserPerDay: 33554432 } }` and `audit { adminCanReadReview:
  false }`. Absent reads as the defaults; present, every key is required
  and unknown keys are refused; a section at its default is not stored.
  Over budget is "not reviewed", with no model call.
- **Audit.** History and chain lines of an approval with a review row
  (reviewed, not reviewed or out of scope) carry fixed facts in
  `displaySnapshot` (`review`: result, danger flag, reason codes, how it
  was decided, model, prompt version and the SHA-256 of the intent), never
  the intent or any text, and no `reason`. New events
  `review.completed` and `review.admin-read`. After 30 days the file
  contents, the review text, the lists, the file paths and the intent are
  deleted; the facts stay.
- **Admin read.** With `audit.adminCanReadReview` on, an admin can read the
  intent, description and reasons of a review that was not `matches` or was
  dangerous (a "not reviewed" one included), never the files, through
  `/admin/review` and a passkey assertion. Each read writes a chain row and
  pushes the user "An admin read a review of your request".
- **Signing message.** `pp ssh-sign` approvals for a git commit or tag now
  show the whole message, "Commit message" or "Tag message", as a numbered
  literal block cut at 4000 characters, with fixed lines when it was cut or
  its encoding is not UTF-8. It is taken from the signed bytes on the
  server (no `pp` change), never read by a standing matcher, and deleted 30
  days after the approval ends.

`pp ssh-agent` replaces a stale socket at its path, one a killed agent left
behind, instead of refusing to start, and says so on stderr. Each agent holds
a lock on `<socket>.lock` while it runs, so a live agent's socket is never
touched, even one too busy or stopped to answer, and of two agents started
together only one goes on; a symlink, a file or another user's socket is never
removed. A launchd `KeepAlive` restart after a crash or an upgrade now starts
cleanly; the README gives a LaunchAgent for it (PROTOCOL.md §13).

Sign-in no longer gets stuck after a cancelled request. Each request fetches
the Access signing keys for itself, where a browser that went away in the
middle of the shared fetch used to leave every later request with a 403 page
for up to a minute. A refused sign-in now writes one `identity.refused` audit
line with a fixed reason code. Token checks are unchanged.

`pp run --no-masking` passes the child's stdout and stderr through
unmasked, for commands whose job is to hand a secret to their caller
(papers-please #77; PROTOCOL.md §6.1, §6.2, §8.2, §14.1, §15; design §5.13).
`DEVICE_CONTRACT` goes to 2 with `minContract` 1, so `pp` clients built
before it keep working. Deploy the approvals Worker before using the flag: a
`pp` given `--no-masking` asks `hello` first and, facing contract 1, exits 69
with `pp: the approval server does not support --no-masking`. The flag is
refused for every entry until the tenant's policy lists it.

- **Bound.** The binding gains an optional `masking`, exactly `"off"` when
  present; absent means masked, and any other value is `invalid_request`.
  An unmasked request appends `LP("masking-off")` to `requestDigest`, so a
  grant for a masked run never releases to an unmasked one, and the
  reverse. Every masked request's digests, and every existing vector, are
  unchanged.
- **Shown.** The Display headline gains `, output not masked`, so
  `displayDigest` differs, and the approval page shows the fixed line
  "Output is not masked: this command can print the secret."
- **Standing approvals match it exactly.** The device matcher gains
  `masking`: absent means on and adds no key, so every existing spec keeps
  its `specDigest` and never decides an unmasked request; `"off"` decides
  only unmasked ones. A timed standing approval copies the request; a
  configured one sets it with a checkbox on `/grants`, which shows the same
  fixed line for such a row. Offering a timed approval on an unmasked
  request adds the fixed line "Later runs also print the secret, without
  asking."
- **Tenant policy `device.noMasking`.** `{ entries, minAssurance }`, default
  `{ entries: [], minAssurance: "enclave-app-bound" }`. `entries` is `[]`,
  `["*"]` (every entry) or up to 64 vault refs. An unmasked request is
  refused (`device.refused`, `refusal` `masking`) unless every mapped ref is
  listed and the device meets `noMasking.minAssurance` as well as
  `device.minAssurance` and the entry's `entryMinAssurance`. It is checked
  at create, before any standing approval and with no prompt, and again at
  release. A document without the key reads as the default, and the default
  is not stored; a tenant that sets it cannot roll back to an earlier
  build, which refuses the unknown key.
- **Audit.** The approval row stores the flag (`USER_SCHEMA` step 8,
  `approval.masking`, NULL for masked). History and tenant-chain lines of
  an unmasked device approval, and of every standing use that decides one,
  carry `masking: "off"` in `displaySnapshot`; masked rows are unchanged.
  The admin audit view, which never shows the snapshot, marks such rows
  "unmasked". A release whose stored flag and stored binding disagree is
  refused.
- **Client stdio.** With the flag the child inherits `pp`'s stdout and
  stderr (no pipes), so colour, pagers and progress bars behave as they do
  without `pp`. `--dry-run` prints `masking: on` or `masking: off` after the
  action. Without the flag nothing changes.

`pp` can now sign with SSH keys that stay in the vault: `pp ssh-agent` serves
`SSH_AUTH_SOCK`, `pp ssh-sign` is git's `gpg.ssh.program`, and each signature
is approved on the phone (papers-please #46; design §5.10 "SSH signing",
PROTOCOL.md §6.4, §13.10, §13.11, §14.4; README "SSH signing with `pp`"). The
contract goes to 0.7.0 and `VAULT_CONTRACT` to 3: deploy the approvals Worker
before the vault Worker (a vault at 3 facing an approvals build at 2 is
refused with `contract_mismatch`). Signing is off until the tenant's policy
turns it on.

- **Signing, never release.** New device targets `POST
  /device/v1/approvals/sign` (approvals Worker) and `POST /device/v1/sign`
  (vault Worker); `DEVICE_TARGETS` is now 9, `DEVICE_CONTRACT` stays 1, and
  a 404 on `approvals/sign` tells `pp` the server cannot sign. The approval
  has capability `pp:ssh-sign` and target kind `ssh-sign`, and is verified
  by a separate `verifyDeviceSign` (contract `GrantVerifierSignApi`), so a
  signing grant is never a release grant and the reverse. The vault reads
  the key, checks it against the request, signs and returns only the SSH
  signature; bodies are capped at 1 835 008 bytes.
- **`pp-agent` signs the new targets.** PPAgent.app now signs
  `approvals/sign` and `sign`, every target but `hello` (PROTOCOL.md §9.2,
  §13.1). An agent built before this change refuses both, so on an
  `enclave-app-bound` device (the signing policy's default minimum)
  `pp ssh-sign` exits 71 and `pp ssh-agent` answers every sign request with
  a failure, each printing `pp-agent refused to sign this request`.
  Update the agent (a new PPAgent.app) before signing on such a device.
- **Key types.** `ssh-ed25519` (a 1Password SSH Key item) and the hybrid
  `ssh-mldsa44-ed25519` (a concealed field labelled `ssh-private-key`
  holding the OpenSSH private key file in base64 on one line). No RSA or
  ECDSA keys.
- **Release never returns an SSH key.** The release mapping now skips any
  field whose label is, loosely, `ssh-private-key`, whatever its type, and
  refuses an item whose released value holds an OpenSSH private key.
- **Everything shown is re-derived from the bytes.** Both Workers parse the
  SSH userauth request and every `session-bind@openssh.com` (host signatures
  verified), or the SSHSIG blob, and the page shows the key, the
  destination host key, the hop chain of a forwarded login, or the
  namespace, hash and git details. The repository is marked as reported by
  the device. A login without a session bind is refused.
- **Hash-only signing over the socket.** An SSHSIG request reaching
  `pp ssh-agent` (`ssh-keygen -Y sign` direct or forwarded) carries only a
  hash. The page shows a fixed warning, the namespace and the full hash in
  groups of 8 hex digits; it is approved once, never by a standing
  approval. The requester computes the hash from its own data first (README
  has the recipes for files, commits and tags). `pp ssh-agent pending
  [--check <hash> [--namespace <ns>]]` lists the waiting hash-only requests
  and exits 0, 1 or 2 for exactly one, none or several matches (64 usage, 65
  no socket to ask, 69 no pp agent; `--help` lists them).
- **Standing approvals for signing.** A new matcher kind `sign`: device,
  entry and key fingerprint exact; for a login the SSH user, the destination
  host key (one, or a set on `/grants`) and the hop chain, and only for the
  `publickey-hostbound-v00@openssh.com` method; for git signing the
  repository, only through `pp ssh-sign`. A timed offer ("24 h in this
  repo") appears for a hostbound login and for a git commit or tag with a
  repository, and only when such a row could match under the current
  policy (standing approvals and signing on, the device's assurance, the
  algorithm, forwarding, the entry not never-auto-approved);
  never for a hash-only request. `/grants` gains a Signing kind (device,
  key, then a login's user, destination host keys and hop chain, or a
  repository) with its own rate box, pre-filled with and bounded by
  `sign.usesPerHour`.
- **The signing approval page.** It shows facts derived from the signed
  bytes, plus the vault title below: the key (hybrid keys as "hybrid post-quantum") and vault
  entry; a login's user, destination and every hop, with a fixed warning
  when forwarded; an SSHSIG's namespace, message SHA-256 and git details,
  with the repository under "Reported by your device". A hash-only page
  shows its warning before every fact, the full hash in groups of 8, and,
  when forwarded, "This request came through forwarded connections. Every
  hop is listed above. If you do not recognise one, do not approve."
- **The key's vault title.** Once the vault has signed with a key for an
  entry, later approvals for that entry and key name it by the 1Password
  item's title: the `key` fact gains `, vault title '…'` (quoted, never
  in the action or headline) and the page a "Key name" row, quoted as a
  literal and set large and bold on an accented panel so it stands out, with
  "the vault entry's title when this key last signed" on a muted line below. A title
  the fact would cut is shortened by code point, ended in "…", to what the
  fact carries whole, and the page shows that text; quoting escapes
  non-ASCII, so a non-ASCII title keeps only about 17 characters (emoji
  about 10) against about 105 ASCII. After each
  signature the vault reports the title from its own read of the item
  that signed, through the new `GrantVerifierSignApi.noteSignKeyLabel`
  (`VAULT_CONTRACT` stays 3); approvals accepts it only for a signing
  approval whose grant that vault consumed and stores it under that
  approval's entry and key fingerprint, so the title is bound to both. A
  note whose grant was consumed before the stored title's is ignored, so a
  late or replayed note cannot restore an older title. The
  first approval for a key has no title, and a renamed item shows the old
  title until the key signs again. The title is display-only and in no log
  line. Deploy the approvals Worker before the vault Worker (in the other
  order the vault's note is refused and swallowed, and no title shows).
  Step 9 of `USER_SCHEMA`, `sign key labels` (schema version 10), adds a
  table; a build without it refuses the stored schema, so roll forward
  only.
- **Tenant policy `sign`.** `enabled` (default `false`), `algorithms` (a
  subset of the two, default both), `usesPerHour` (1..3600, default 60; the
  ceiling and default of a signing standing approval, separate from
  `standing.usesPerHour`), `allowForwarded` (default `true`) and
  `minAssurance` (default `enclave-app-bound`), checked on every request
  and again at sign. A document without the section reads as the defaults.
- **Audit.** The vault writes one `vault.device-sign` line per answer (key
  fingerprint, algorithm, purpose, destination fingerprint and hop count, or
  namespace and a repository digest); the approvals Worker's `device.refused`
  lines gain `sign_disabled`, `sign_algorithm` and `sign_forwarded`. No
  signed data, message, signature or SSH user name is logged.
- **Hardening.** The contract's strict JSON reader refuses text nested
  deeper than 32 with one scan before parsing, so a 1.75 MiB nested body
  is refused at once rather than built. The vault lets go of a parsed
  signing key on every path after the parse (`drop()`), refusals included.
  `pp`'s git runner now also sets `protocol.<name>.allow=never` for `file`,
  `ext`, `ssh`, `git`, `http` and `https`, because a repository's own
  `protocol.<name>.allow` outranks `protocol.allow=never`.
- **Compatibility flag.** `apps/vault` alone now runs with
  `compatibility_flags: ["webcrypto_modern_algorithms"]` (ML-DSA in
  WebCrypto); every other app stays flag-free.

A standing approval can now decide a site release set, but only one whose
spec names exactly that set (papers-please #72; design §5.14 "Site release
sets are matched exactly"). No contract change and no storage migration.

- **The provider matcher gains `releases`.** A standing spec may carry
  `releases`: 2 to 16 entries of `{ host, ref, version? }`, with target
  kind `site` and an exact site. The rules are the request's: every host
  on the one site, its registrable domain, in strict host byte order (a
  list out of order is refused, never re-sorted). `release` and `releases`
  together are refused, and target kind `site` is accepted only with
  `releases`. At most 8 of a set spec's refs may be patterns.
- **Exact match, position by position.** A spec with `releases` matches
  only a request with the same hosts in the same order, each ref by its
  matcher and each pinned version equal. A spec without `releases` (with
  or without `release`) never matches a set, so a matcher written for
  single requests cannot decide one.
- **Timed offer for a set.** The approval page now offers a timed standing
  approval for a set approval, built from the stored set with exact refs
  and the stored versions pinned. Its block shows a fixed line, "Later
  requests are approved only for exactly these hosts and vault entries.",
  and no any-body line. A `neverEntries` ref anywhere in the set still
  excludes it.
- **Configured set rows on `/grants`.** The New form has a host-list editor
  for target kind `site`, and `?from=` a set approval prefills it. Fewer
  than two rows, hosts out of sorted byte order or a bad version are shown
  as problems on the form's fields; rows are never re-sorted. The form's
  fixed line reads "Later requests are approved only for exactly these
  hosts, each with the vault entry or pattern given." A set row is listed as one "Release set" line with every host, ref and version.
- **Unchanged.** An auto-approved set mints one `once` grant for the set,
  the live-hosts cap still applies at release, and a set is one request
  for the rate limits and one use of the standing row.
- **`releaseSet` is historical.** The pre-exclusion is gone and the reason
  is no longer written; `standing.excluded` lines with it written by
  v0.6.0 builds stay valid. Existing standing rows keep their digests. A row
  created before v0.6.0 with target kind `site` is still read as damaged;
  revoke it and create a set row.
- **Ended standing approvals are collapsed on `/grants`.** Revoked and
  expired rows are listed after the live ones in one section, "Ended
  standing approvals (N)", closed by default.

`pp` now prints the real wait when a request is refused by a limit
(papers-please #56; PROTOCOL.md §13.5, §14.1).

- **The real wait, not 60 s.** An `approvals` create refusal
  (`cooling_down`, `rate_limited`, `session_locked`) now carries the time
  until the limit frees, from 1 s to a day. Before, the server and `pp`
  both capped it at 60 s, so after six `pp` runs in 10 minutes `pp` said
  "try again in 60 s" when the real wait could be up to 10 minutes.
- **Minutes over a minute.** `pp` prints the wait in seconds up to 60 s,
  else in whole minutes rounded up, for example "try again in 3 min".
- **Unchanged.** Every other wait hint (polls, enrolment, HTTP 429 and
  503) is still 1 to 60 s. An older `pp` still caps the new value at 60.

## v0.6.0 (contract)

One approval can now release the sign-in entries of several hosts on one
site, and the approvals Worker caps how many hosts a provider session
holds live at once (papers-please #70; design §4.2, §5.10). The contract
types change additively: `APPROVAL_CONTRACT` stays 1, `VAULT_CONTRACT` stays
2, and no frozen contract file changed. The change is not purely additive
for callers, though: target kind `"site"` is now reserved for release sets,
so a plain request on it (without `releases`) is `invalid_request` where an
earlier build accepted it. A plain approval already stored on kind `site`
by an earlier build still lists, expires and fails as before.

- **Site release sets.** `SiteReleaseApprovalRequest` is an exclusive
  union: a plain `ApprovalRequest` without `releases`, or a set with
  `target: { kind: "site", value: <site> }`, `releases` (2 to 16 entries
  of `{ host, ref, version? }` in strict host byte order) and no
  `release`. Every host must be on the one site (its registrable domain
  under the public-suffix list, which the approvals Worker now carries),
  and `display.items` must list every host, one item per entry in order;
  a set that would hide or cut a host is refused. A set asks for a `once`
  grant at tier 2 and counts as one request for every rate limit.
- **The set ref.** `siteReleaseSetRefOf(site, entries)` binds the site and
  every host, ref and version under its own domain label. The grant is
  bound to it, so only the exact set approved is released; a changed,
  reordered, added or removed entry is refused. An idempotent retry with
  the same key and a different set is refused.
- **Standing approvals never decide a set.** A new pre-exclusion,
  `releaseSet`; a standing spec with target kind `site` is refused; no
  timed offer is made for a set.
- **Vault `releaseSet`, all or nothing.** `ConsumerApi.releaseSet` checks
  every host with the adapter, verifies the set with the new
  `GrantVerifierApi.verifySiteRelease`, fetches every entry and checks each
  against its own host. Any refusal returns no value at all. A grant that
  expires while the vault is fetching releases nothing, on `release` as
  well as `releaseSet`.
- **The cap on live released hosts.** New tenant policy limit
  `limits.liveReleasedHostsPerSession`: default 5, 1 to 100, optional in
  stored policies, and stored only when it differs from the default. A
  host is live from its release until the grant is
  revoked or `MAX(expiresAt, releaseNotAfter, releasedAt + lease)` passes;
  approved but unreleased grants never count. The cap counts distinct
  hosts and is enforced at release, in the same transaction that marks the
  grant released, for single releases and sets alike, so the first of two
  competing releases wins. The approvals Worker reads the cap from the
  current policy on every verify; a damaged value fails closed
  (`unavailable`). A set grant whose stored host list cannot be read, or is
  not the set's hosts, is `unavailable` rather than counted as one host.
  Device releases are never counted.
- **New refusal code `too_many_live_hosts`.** It always carries
  `retryAfterSeconds`: the earliest time at which enough of the other live
  grants have ended for this grant's hosts to fit under the cap (hosts it
  shares with them counted once), in whole seconds, at least 1 and at most
  3600. 3600 means "not within the hour, or never": room opens only an hour
  or more from now, or the grant's own hosts alone exceed the cap. The
  retry-after is advice for a new request, not a promise about the refused
  grant: a consumer revokes the refused grant and asks again with a new
  approval after that wait, so the grant's own release deadline does not
  bound it. The vault clamps it to 1 to 3600 and passes it through on
  `release` and `releaseSet`.
- **A set larger than the cap is refused at create.** A set with more
  entries than the tenant's `limits.liveReleasedHostsPerSession` could
  never be released, so `requestApproval` refuses it with `invalid_request`
  and one audit line, before any approval is created or the owner is
  notified.
- **Set hosts are limited to 200 characters.** Every host must be shown
  whole as a Display item, and an item is at most 200 characters, below
  the 253 the contract's `checkSiteReleaseSet` accepts for a host. A set
  with a longer host is refused `invalid_request`; use the single-host
  release for it.
- **Feature flag `release-set`.** The approvals Worker's `hello()` lists
  `release` and `release-set` for a served tenant; the vault's `hello()`
  lists `release-set`. Send `releases` or call `releaseSet` only once the
  flag is listed.
- **Audit: one line per operation.** The vault writes one
  `vault.release-set` line per `releaseSet` call, success or refusal, with
  the set ref and the site as digests and the host count; a registry
  mismatch writes its own `consumer.registry-mismatch` line instead. The
  approvals Worker writes one line per verify; a cap refusal is a
  `verifier.refused` line with code `live_hosts`.
- **Storage.** User object schema step 6 adds `approval.siteEntries` and
  `grant.releaseHosts`. The approval page has a `site-release` kind that
  names the site and lists every stored host.

**Deploy order: the vault first, then approvals.** An older vault in front
of a newer approvals Worker reads `too_many_live_hosts` as `no_grant`; a
newer vault in front of an older approvals Worker answers a `releaseSet`
`unavailable`. Both fail closed.

**Rollback.** A policy saved with the cap at its default stores no
`liveReleasedHostsPerSession`, so an earlier build still reads it. A tenant
that sets a non-default cap cannot roll back to a build without this
feature: the earlier build refuses the unknown key and every request for
that tenant answers `unavailable` until the policy is saved again without
it.

Known limits, kept in the backlog (plan
`docs/plans/2026-12-13-provider-release-set.md` §10): no early cap refusal
at create on the session's live state; no cap on device-API releases; no refresh script for the
public-suffix list; the vault's audit sink fails open; a declined set and
a single release on one of its hosts do not share a cool-down; the device
`releaseSetRefOf` has no upper bound on its entries.

## v0.5.1

- `@papers-please/contract` 0.5.1 has a README on npm: what the package
  is, its exports by area, how the contract versions work, and its
  licence. No code changes.
- New versions of the contract are staged on npm by the publish workflow
  and go live once the owner approves them with 2FA (`npm stage publish`).
  This is the first version published through the workflow with
  provenance.

## v0.5.0: first public release

Papers Please gives agents on Cloudflare Workers out-of-band human approval
and approval-gated secret release. A caller asks for approval over a service
binding; the approver reviews a plain description of the action on their phone
and approves with a passkey; the caller then replays the exact request with a
grant bound to it. Secrets come from a separate vault Worker, only against a
grant the approvals Worker confirms.

Built so far (phases 1 to 4 of the design in `docs/specs/`):

- The approvals Worker (`packages/approval`, `apps/approvals`): requests,
  passkey approval, web push notifications and grants bound to the exact
  request.
- Standing approvals: the owner can approve a bounded class of requests
  ahead of time, so repeat requests inside it are granted without a phone
  prompt.
- The Codemode scaffold's approval gate, the first caller. With no binding
  configured, approval falls back to MCP elicitation.
- The vault Worker (`packages/vault`, `apps/vault`), with 1Password Connect
  running in a Cloudflare Container.
- `pp`, the command-line caller for macOS (`clients/pp`, `clients/pp-agent`):
  a Secure Enclave key, Developer ID signed and notarised. It runs a command
  with secrets from the vault once the owner approves it.
- OpenTofu for tenant hostnames and Access applications (`infra`).

Phase 5, the browser provider, is built as a consumer in the Codemode
scaffold rather than in this repository. It reads vault credentials through
the same approval gate.

`@papers-please/contract` 0.5.0 is its first version on npm. New versions
are published to npm from this repository. The GitHub Packages channel is
retired: no new versions will be published there.

Operator configs ship as `apps/*/wrangler.example.jsonc`. Copy one to
`wrangler.jsonc` and paste your values. The upgrade scripts in
`scripts/upgrade/` refuse to deploy while a `PASTE_` value they need is
left.
