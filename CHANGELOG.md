# Changelog

Curated notes for each public release. Each release's pull request in this
repository also lists the commits it carries.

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
