# Papers Please

Out-of-band human approval and approval-gated secret release for agents on
Cloudflare Workers.

A caller (an MCP provider, or any Worker in the same Cloudflare account) asks
for approval over a service binding. The approver is notified on their phone,
reviews a plain description of the action and its details, and approves with
a passkey. The caller then replays the exact request with a grant bound to
it. Secrets are released by a separate vault Worker, only against a grant the
approvals Worker confirms.

Status (2026-12-22): in production for one tenant. Phases 1–4 of
the design (`docs/specs/`, §11) are built: the approvals Worker, the
Codemode scaffold's approval gate, the vault Worker with 1Password Connect in
a Cloudflare Container, and the `pp` command-line caller on macOS (Secure
Enclave key, Developer ID signed and notarised). Gmail and Xero approve
through it in dev and production, and `pp` releases secrets from the
production vault. Since then, standing approvals, site release sets, SSH
signing with `pp`, `pp run --no-masking` and script review with a stated
intent (`pp run --intent`) have been added; script review is in use in
production. Phase 5, the
browser provider, is built as a consumer in the Codemode scaffold and
registered with the approvals and vault Workers. No approval has yet been
checked on an iPhone. Implementation plans, results
and operator runbooks are kept privately.

## Public mirror

Development happens in a private repository. Tagged releases are scrubbed
and mirrored here: each release arrives as a pull request listing its
changes (see `CHANGELOG.md`).

- Operator configs ship as `apps/*/wrangler.example.jsonc`. Copy one to
  `wrangler.jsonc` next to it and paste your values. The upgrade scripts
  in `scripts/upgrade/` refuse to deploy while a `PASTE_` value they need
  is left (the placeholders they fill in themselves excepted).
- The attack suites, runbooks and implementation plans are private.
- `@papers-please/contract` is published to npm from this repository. Once
  a release pull request is merged, the owner tags `main` here with
  `vX.Y.Z`, and `.github/workflows/publish-contract.yml` stages that
  version on npm with provenance (`npm stage publish`); it goes live once
  the owner approves it on npm with 2FA. A version already on npm is skipped.

## Layout

| Path | What | Licence |
|---|---|---|
| `packages/contract` | Contract types and constants imported by callers | Apache-2.0 |
| `packages/approval` | Approvals Worker library | BUSL-1.1 |
| `packages/vault` | Vault Worker library and vault adapters | BUSL-1.1 |
| `apps/approvals` | Deployable approvals Worker | BUSL-1.1 |
| `apps/vault` | Deployable vault Worker | BUSL-1.1 |
| `packages/review` | Review Worker library: model client, prompts, comment stripping, evaluation set | BUSL-1.1 |
| `apps/review` | Deployable review Worker | BUSL-1.1 |
| `apps/test-caller`, `apps/stub-consumer`, `apps/fake-connect` | Test Workers for the dev checks | BUSL-1.1 |
| `clients/pp` | `pp` command-line caller (Rust) and its wire protocol | BUSL-1.1 |
| `clients/pp-agent` | macOS helper holding `pp`'s Secure Enclave key | BUSL-1.1 |
| `infra` | OpenTofu: tenant hostnames, Access applications | BUSL-1.1 |

## Callers

The first caller is the Codemode MCP scaffold. It works without Papers Please:
with no binding configured, approval falls back to MCP elicitation as before.
Its Gmail and Xero deployments are bound.

The second caller is `pp`, which runs a command on a Mac with secrets from
the vault once the owner approves it on their phone:

```sh
pp run --env-file=.pp.env --intent="Deploy the current build to staging" -- ./deploy.sh staging
```

```
pp run --env-file=<path> --intent=<text> [--pass-env=NAME]… [--timeout=<s>] [--no-masking] [--dry-run] -- <command> [args…]
```

`--intent` is required: one plain sentence, written by whoever asks (an
agent, usually), saying what the run does and why. It is shown to the
owner, bound to the approval, and checked by the script review below; it
never decides anything on its own. Missing or empty is exit 65 before
anything is sent, and a `pp` this new needs an approvals Worker that
supports it (exit 69 otherwise). Every flag, message and exit code is in
`clients/pp/PROTOCOL.md` §14.

## Script review

When a request runs code the agent could have written (a script, a file a
script sources or imports, inline code such as `bash -c`, a task runner),
the approvals Worker can send that code, the request's details and the
stated intent to a separate review Worker. It asks a pinned Claude model to
describe what the code does without seeing the intent, then to compare that
description with the intent. The approval page shows the intent ("Agent
says") beside the model's description, coloured by the verdict, and the
model's reasons; a red or dangerous result needs an extra tick to approve.
Provider requests the tenant lists (by default mail sends and Xero writes
to invoices, contacts, bank transactions and employees) are reviewed the
same way against the assistant's stated reason. The design is
`docs/specs/2026-12-19-script-review-and-intent-design.md`.

- **It is off by default.** The tenant turns it on with `review.enabled`
  once the review Worker (`apps/review`) is deployed and bound. A separate
  switch, `review.standingGate` (off), makes standing approvals decide only
  when the review passes; turn it on only after running the evaluation set
  (`packages/review/eval`) against the configured model.
- **Only the runners and interpreters the server lists are reviewed.**
  Others (`rake`, `gradle`, `docker run`, `ssh host cmd`, `java -jar`,
  `awk -f` and the like) are not; the spec's known limits list them.
- **A passing review is not evidence of safety.** It is one model's reading
  of the code that was bound and could be followed. It can be fooled, it
  does not see code that `pp` could not follow (listed on the page as "Not
  followed"), and it only ever gates: no review result approves, releases
  or signs anything.
- **Local file text leaves the machine.** From this version, every
  `pp run` sends the text of the script it runs, of every text file named
  in its arguments and of every file those scripts source or import
  (`source ./.env` included), up to 1 MiB in total, plus short excerpts of
  what it could not follow (up to 256 bytes each) and the remote URLs,
  packages or images its scripts fetch, to the approvals Worker,
  which keeps it in the owner's storage for 30 days for the approval page.
  This happens whether or not review is on. With review on, the same text,
  with the request's details and the intent, also goes to the review Worker
  and the model provider (use an API account with zero data retention).
  Secrets written into those files go with them. None of it is written to
  logs or the tenant audit chain.

## SSH signing with `pp`

`pp ssh-agent` is an SSH agent whose keys stay in the vault: `ssh`, `git` and
`ssh-keygen -Y sign` use it like any agent, each signature is approved on the
owner's phone (or by a standing approval the owner created), and the vault
Worker returns only the signature. `pp ssh-sign`
is the same for git commit and tag signing, with the repository reported to
the phone. The wire and every message and exit code are in
`clients/pp/PROTOCOL.md` §6.4, §13.10, §13.11 and §14.4.

**Setup.** The tenant's policy must turn signing on (`sign.enabled`; off by
default), and the device's allow-list must include the key's vault entry. The
vault entry is a 1Password SSH Key item (`ssh-ed25519`), or for a hybrid
`ssh-mldsa44-ed25519` key a concealed field labelled `ssh-private-key` holding
the OpenSSH private key file in base64 on one line. List the keys `pp` may use
in `ssh-keys.json` in `pp`'s config directory (mode 0600, at most 16 keys):

```json
{ "keys": [ { "entry": "ssh-key", "publicKey": "ssh-ed25519 AAAA… user@example" } ] }
```

From the key's second signature on, the phone also names the key by its
1Password item title, as the vault read it when the key last signed; the
first approval names the key only by its fingerprint and vault entry.

**`pp ssh-agent`** runs in the foreground and never exits on its own. Once it
listens it prints `SSH_AUTH_SOCK=<path>; export SSH_AUTH_SOCK;` and keeps
running, so `eval "$(pp ssh-agent)"` hangs. Run it in its own terminal (where
its waiting lines also appear) or as a service, and point other shells at the
printed path:

```sh
pp ssh-agent                     # terminal 1; prints the path and keeps running
export SSH_AUTH_SOCK="$HOME/.config/pp/ssh/agent.sock"   # terminal 2: the printed path
ssh-add -l                       # the keys of ssh-keys.json
ssh host.example                 # asks the phone
```

To keep it running across logins, run it as a launchd agent. A socket left by
a killed agent is replaced on the next start, so `KeepAlive` restarts work. Its
log names every request it waits on, so keep it in a folder only you can read:

```sh
mkdir -m 700 -p ~/Library/Logs/pp
cat > ~/Library/LaunchAgents/dev.papers-please.pp-ssh-agent.plist <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.papers-please.pp-ssh-agent</string>
  <key>ProgramArguments</key><array><string>$HOME/.local/bin/pp</string><string>ssh-agent</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>$HOME/Library/Logs/pp/ssh-agent.log</string>
  <key>StandardErrorPath</key><string>$HOME/Library/Logs/pp/ssh-agent.log</string>
</dict></plist>
PLIST
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.papers-please.pp-ssh-agent.plist
```

Use pp's real path in `ProgramArguments`. Its waiting lines go to the log, and
`launchctl bootout gui/$(id -u)/dev.papers-please.pp-ssh-agent` stops it.
Replacing the `pp` binary kills a running agent; launchd starts the new one.

A login needs an OpenSSH 8.9 or later client (it must send
`session-bind@openssh.com`); one without it is refused.

**Git.** Git runs `gpg.ssh.program` as a single executable path, not as a
command line, so point it at a one-line wrapper script:

```sh
mkdir -p ~/bin
printf '#!/bin/sh\nexec pp ssh-sign "$@"\n' > ~/bin/pp-ssh-sign   # use pp's full path if git's PATH may lack it
chmod 755 ~/bin/pp-ssh-sign
git config --global gpg.format ssh
git config --global gpg.ssh.program ~/bin/pp-ssh-sign
git config --global user.signingKey ~/.ssh/id_ed25519.pub   # the .pub of a key in ssh-keys.json
git config --global commit.gpgSign true
```

The phone then shows the commit's author, first line and parents (or the
tag's name and object), the repository as reported by the device, and the
message's SHA-256, and, when the tenant allows standing approvals, can offer a
timed standing approval for that repository ("24 h in this repo"). Verifying (`git log --show-signature`) is handed to
`ssh-keygen` in `/usr/bin`, `/usr/local/bin` or `/opt/homebrew/bin`.

**Signing through the socket is hash-only.** `ssh-keygen -Y sign` talking to
`pp ssh-agent` (directly, through a forwarded agent, or as git's default
`gpg.ssh.program`) sends the agent only the hash of the data. The phone then
shows a fixed warning ("Only the hash of what will be signed is known. If you
did not start this or do not recognise it, do not approve."), the namespace,
the hash algorithm and the full hash in groups of 8 hex digits. Such a request
is approved once; no standing approval answers it. **Whoever asks computes
the hash from its own data before asking, and shows it to the user**, who
compares it with the phone (on macOS, `shasum -a 512` in place of
`sha512sum`):

- a file: `sha512sum <file>` (or `shasum -a 512 <file>`), then
  `ssh-keygen -Y sign -n file -f <key>.pub <file>`;
- a git commit: `git commit --no-gpg-sign …` (unsigned even with
  `commit.gpgSign` on, so nothing is signed before the hash is shown), then
  ```sh
  git cat-file commit HEAD | sha512sum
  GIT_COMMITTER_DATE="$(git log -1 --format=%cd --date=raw)" git commit --amend --no-edit -S
  ```
  with nothing staged in between, so the signed payload is byte for byte the
  object whose hash was shown;
- a tag: `git tag -a --no-sign <name> -m <message>` (unsigned even with
  `tag.gpgSign` on), then
  ```sh
  git cat-file tag <name> | sha512sum
  GIT_COMMITTER_DATE="$(git for-each-ref --format='%(taggerdate:raw)' refs/tags/<name>)" git tag -f -s <name> -m <the same message>
  ```

The same commit and tag recipes with `sha256sum` give the "message SHA-256"
the phone shows when git signs through `pp ssh-sign`.

`pp ssh-agent` also prints each hash-only request's namespace and hash on its
stderr, followed by `pp: do not use this line to identify your own request;
compare the hash you computed from your own data with the phone`. That line is
for diagnosis only: another process asking at the same moment prints one too.

**`pp ssh-agent pending [--check <hash> [--namespace <ns>]]`** asks the running
agent (at `$SSH_AUTH_SOCK`, or `--socket=<path>`) which hash-only requests it is
waiting on, and prints a warning and instructions before the list. With
`--check` it exits:

| Code | Meaning |
|---|---|
| 0 | exactly one waiting request has the hash (and the namespace, with `--namespace`) |
| 1 | none has |
| 2 | more than one has: do not ask the user to approve |
| 64 | usage error |
| 65 | no socket to ask: no `--socket`, no `$SSH_AUTH_SOCK` and no config directory for the default |
| 69 | no agent answers at the socket, or it is not a `pp ssh-agent` |

Scripts should always pass `--namespace`, and tell the user both the hash and
the namespace. A request is listed only once the server has answered, so check
again for a few seconds before concluding it is not there. Limits to keep in
mind:

- A `pending` answer is only as trustworthy as the socket asked; the hash on
  the phone is what decides.
- While a request waits, the agent cancels its approval when the requester
  hangs up. It cannot see the hang-up while unread bytes from the requester
  wait on the connection, so such a request stays listed until it times out;
  and a client that half-closes its write side while waiting has its approval
  cancelled.
- A connection that sent session binds sees only the requests asked on exactly
  its own binds; a forwarder that sends no session bind sees the whole list.
- A request with no session bind is shown as "no session bind (local, or
  forwarded by a client that does not bind)", never as local. For SSHSIG, the
  policy's `sign.allowForwarded: false` stops only bound forwarding.

**For AI agents** driving `git` or `ssh-keygen` against `pp ssh-agent`:

1. Before asking for a signature, compute the hash of the exact bytes to be
   signed with the recipe above (for git, make the commit or tag unsigned
   first, with `--no-gpg-sign` or `--no-sign`). Never take the hash from
   `pp`'s output.
2. Start the signing command (`ssh-keygen -Y sign …` or the amend or tag
   command above) in the background: it waits until the owner decides.
3. Run `pp ssh-agent pending --check <hash> --namespace <ns>` (`file` for
   files, `git` for commits and tags), retrying for a few seconds while it
   exits 1.
4. Go on only if it exits 0 and reports no other request waiting (`0 other
   request(s) waiting that do not match`, and no `pp: N other request(s)
   waiting` line). Then tell the user: "look for this hash in your approval:
   <hash>, in namespace <ns>".
5. On any other exit code (1 after retrying, 2, 64, 65, 69 or anything else),
   or if any other request is waiting: tell the user what you found and do
   not ask them to approve.
6. Remind the user that the phone decides: approve only if the hash and
   namespace there are the ones you gave.

With git's `gpg.ssh.program` set to `pp ssh-sign`, `pending` lists nothing:
tell the user the commit's first line and repository instead (and the
`sha256sum` of the unsigned commit, if you used the amend recipe).
