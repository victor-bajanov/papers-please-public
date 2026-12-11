# infra

OpenTofu for Papers Please (design §8.3): per tenant and environment, the
identity gateway application that guards the tenant's approval site and the
bypass applications for the service worker, manifest and icons and for the
device API.

## Layout

| Path | What |
|---|---|
| `main.tf`, `variables.tf`, `outputs.tf` | Root. One module instance per tenant and environment: `module.approvals_your_tenant_dev` (tenant `your-tenant-dev`, environment `dev`, host `approve-your-tenant-dev.example.com`) and `module.approvals_your_tenant_prod` (tenant `your-tenant`, environment `prod`, host `approve-your-tenant.example.com`). Both keep the default `device_api = true`. |
| `tests/root.tftest.hcl` | Root test with a mock provider: each module is wired with its host, identity kind and emails; dev and prod each have their own device bypass, prod's site application is unchanged, and the rate-limit rule lists both hosts. |
| `modules/approvals/` | The tenant module. Creates the gateway resources only when `identity_kind` is `access`; the device bypass only when `device_api` (default `true`). Outputs `host`, `access_aud` and `device_app_id`. |
| `modules/approvals/access/` | The gateway sub-module (site, static and device bypass, and admin applications) and `check.sh`. It is the only place in `infra/` that names the gateway's own domains, headers or cookies (static test P9). |

The device bypass application (`<name>-device`, destination
`<host>/device/v1/*`) lets the `pp` client, which has no browser session, reach
the device API; it is safe because the Workers authenticate the device API
themselves: every request except the unauthenticated `hello` is signed, and
acting on an approval or a release requires a signature by an enrolled device
key. Dev and production both have a `pp` client (production runs the vault),
so both keep the bypass and both hosts are in `local.device_ratelimit_hosts`,
the D55 zone rate-limit rule on `/device/v1/`. A future deployment with no
`pp` client would set `device_api = false`: no device application or policy is
created, `/device/v1/*` stays behind the site application, and the host is left
out of `local.device_ratelimit_hosts`. The device resources' `moved` blocks keep the
addresses they had before the switch, so dev's plan is unchanged.

The Worker's custom domain is not created here: `wrangler deploy` creates it
from `routes` in `apps/approvals/wrangler.jsonc` (`env.dev.routes` for dev,
the top-level `routes` for production).

## Variables

The root takes the variables `codemode-mcp/infra/.env` already sets as
`TF_VAR_*`: `cloudflare_account_id`, `allowed_emails`, `extra_allowed_emails`
(keyed by Worker name: `approvals-dev` for dev, `approvals` for production) and `access_allowed_idp_ids`. Both
`allowed_emails` and `access_allowed_idp_ids` must be non-empty (validated at
plan time). The provider authenticates with `CLOUDFLARE_API_TOKEN` from
`infra/.env`: the `papers-please-infra` token (see Tokens).

## Tokens

Two Cloudflare tokens, kept apart:

| Token | Used by | Grants |
|---|---|---|
| `codemode-mcp-deploy` (`codemode-mcp/infra/create-api-token.sh`) | `wrangler deploy`, `wrangler secret put`, `wrangler containers push` and `list` | Workers scripts and routes, KV, D1, R2, Workers Containers Read and Write (the vault Worker's Connect Container and its image in the account's registry; vault-backend plan §2, A7 README finding 6) (and, until codemode's own tofu moves over, Access) |
| `papers-please-infra` (`infra/create-infra-token.sh`) | `tofu` in `infra/`, through `infra/tofu.sh` | Access apps and policies (read/write), Access identity providers (read); Zone WAF (read/write) on `example.com` |

The infra token can change the identity gateway in front of the approval site
and the zone's WAF, so it never goes to a deploy. To mint it: create a
single-use token by hand with only *User → API Tokens → Edit*, then

```sh
CF_CREATE_TOKEN='<single-use token>' infra/create-infra-token.sh
```

store the printed value in 1Password as item *Cloudflare API Token - papers-please-infra*,
field `credential`, run `cp infra/.env.example infra/.env`, and delete the
single-use token. Re-running the script updates the token in place.

## Running

Never run `tofu` here directly with credentials in the shell. Every command
that reaches Cloudflare runs through the wrapper, which uses 1Password:

```sh
infra/tofu.sh <command>     # op run --env-file=<codemode-mcp/infra/.env> --env-file=infra/.env -- tofu -chdir=infra <command>
```

The wrapper refuses to run without `infra/.env`, or when its token is not an
`op://` reference, so `tofu` never falls back to the deploy token. Only one
line of `infra/.env` that is not a comment may name the token, and it is the
plain reference line: an `export`ed, indented or second one is refused.

The one exception is the prod vault script's pp mode
(`scripts/upgrade/vault-prod.sh --pp-env-file=… --pp-tfvars=…`;
its runbook is kept privately): there the infra token comes from
Papers Please's `pp run` (the `INFRA_CLOUDFLARE_API_TOKEN` mapping of the
operator's `.pp.env`), and the script runs `tofu -chdir=infra` itself, inside
that one `pp run`, with the infra token as `CLOUDFLARE_API_TOKEN` for tofu's
process only and the variables from the `--pp-tfvars` file (`-var-file`) instead
of `TF_VAR_*`. It refuses the step when the infra token was not released, so
the deploy token never drives tofu there either. `infra/tofu.sh` itself is
unchanged and op-only.

The phase 1 upgrade script below predates the split and still runs `tofu` with
the shared file only (the deploy token). Use `infra/tofu.sh` for new changes.
This script and the prod approvals script below are the owner's one-off
deploy scripts: they stay private and are not in the public mirror.

```sh
scripts/upgrade/2026-11-23-phase-1-approvals-dev.sh --dry-run   # print everything, run nothing
scripts/upgrade/2026-11-23-phase-1-approvals-dev.sh             # pass 1: stops at paste-check (exit 3)
# paste the printed values into env.dev in apps/approvals/wrangler.jsonc, commit
scripts/upgrade/2026-11-23-phase-1-approvals-dev.sh --bootstrap # pass 2: deploy, secrets, check, bootstrap
```

Its `access` step runs `init`, then
`plan -detailed-exitcode -target=module.approvals_your_tenant_dev` into a temporary
plan file, and applies that saved plan only after you answer `yes`. A plan with
no changes applies nothing. No step destroys anything.

Production has its own script, which runs `tofu` through `infra/tofu.sh`
(its runbook is kept privately):

```sh
scripts/upgrade/2026-11-27-approvals-prod.sh --dry-run    # print everything, run nothing
scripts/upgrade/2026-11-27-approvals-prod.sh              # pass 1: stops at paste-check (exit 3)
# paste the aud and VAPID key into the top level of apps/approvals/wrangler.jsonc, commit
scripts/upgrade/2026-11-27-approvals-prod.sh --bootstrap  # pass 2: deploy, secrets, check, bootstrap
```

Its `access` step plans the prod access targets into a temporary file and
applies that saved plan only after `yes`; the aud comes from the
`approvals_your_tenant_prod_aud` output. Its key file is
`apps/approvals/.vapid-keys.prod.json` (gitignored).

Prod access needs two targets, the prod module and the zone rate-limit rule:

```sh
-target=module.approvals_your_tenant_prod -target=cloudflare_ruleset.device_ratelimit
```

The `access` steps of both prod scripts (`2026-11-27-approvals-prod.sh` and
`vault-prod.sh`) target both, in that order, so the prod device
bypass and the prod host in the rate-limit rule always change together (plan
R57). Never apply `-target=module.approvals_your_tenant_prod` on its own.

If `apps/approvals/.vapid-keys.dev.json` is lost, the `vapid` step generates a
new pair and leaves a gitignored marker, so the `secrets` step replaces the
remote `VAPID_PRIVATE_KEY` (paste the new public key when `paste-check` asks).

Before the first run, settle escalation E1: the API token must have Workers
Routes and DNS write on the `example.com` zone (the token's zone is
the one named by `CF_TRIAL_ZONE_ID`).

State is local (`infra/terraform.tfstate`, gitignored, as is `.terraform/`).
The root `infra/.terraform.lock.hcl` is committed: it pins the Cloudflare
provider's version and hashes, so `tofu init` refuses any other provider binary.

## Checking the gateway

```sh
infra/modules/approvals/access/check.sh approve-your-tenant-dev.example.com
infra/modules/approvals/access/check.sh approve-your-tenant.example.com
```

Anonymous HTTPS requests only, no credentials. It passes when `/sw.js`,
`/manifest.webmanifest` and `/icons/icon-192.png` answer 200 without a session
and `/`, `/grants` and an approval page redirect to the gateway's login page
for this host. It prints the team domain seen in that redirect.
With `--expect-team-domain <origin>` (the upgrade script's `check` step passes
env.dev's `teamDomain`), a different live team domain is a failure.
`check.sh --is-team-domain <origin>` checks only the shape of a team origin
and makes no request; the `paste-check` step uses it.

The host has no DNS until `wrangler deploy` creates the custom domain, so on
the first pass read `teamDomain` from the Zero Trust dashboard (Settings,
Custom Pages); after the deploy, `check.sh` confirms it.

## Tests

```sh
pnpm test:infra   # module and root tests (mock provider), then the token-script and wrapper tests (stubbed curl/op); no credentials
```
