# Papers Please

Out-of-band human approval and approval-gated secret release for agents on
Cloudflare Workers.

A caller (an MCP provider, or any Worker in the same Cloudflare account) asks
for approval over a service binding. The approver is notified on their phone,
reviews a plain description of the action and its details, and approves with
a passkey. The caller then replays the exact request with a grant bound to
it. Secrets are released by a separate vault Worker, only against a grant the
approvals Worker confirms.

Status (2026-12-08): in production for one tenant. Phases 1–4 of
the design (`docs/specs/`, §11) are built: the approvals Worker, the
Codemode scaffold's approval gate, the vault Worker with 1Password Connect in
a Cloudflare Container, and the `pp` command-line caller on macOS (Secure
Enclave key, Developer ID signed and notarised). Gmail and Xero approve
through it in dev and production, and `pp` releases secrets from the
production vault. Phase 5 (the browser provider) is not started, and no
approval has yet been checked on an iPhone. Implementation plans, results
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
| `apps/test-caller`, `apps/stub-consumer`, `apps/fake-connect` | Test Workers for the dev checks | BUSL-1.1 |
| `clients/pp` | `pp` command-line caller (Rust) and its wire protocol | BUSL-1.1 |
| `clients/pp-agent` | macOS helper holding `pp`'s Secure Enclave key | BUSL-1.1 |
| `infra` | OpenTofu: tenant hostnames, Access applications | BUSL-1.1 |

## Callers

The first caller is the Codemode MCP scaffold. It works without Papers Please:
with no binding configured, approval falls back to MCP elicitation as before.
Its Gmail and Xero deployments are bound.

The second caller is `pp`, which runs a command on a Mac with secrets from
the vault once the owner approves it on their phone.
