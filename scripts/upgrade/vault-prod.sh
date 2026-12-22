#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# 2026-11-27 vault-backend phase C: the production vault (Worker "vault",
# tenant your-tenant, host approve-your-tenant.example.com) with its
# Connect Container and pp turned on — plan VB-18; C11, C17, C19, C20, C21,
# N7, N8; R43-R47. Modelled on the prod approvals script.
#
# Usage: CONNECT_CREDENTIALS_REF=op://… CONNECT_TOKEN_REF=op://… \
#        APPROVER_REF=<pin> CONNECT_VAULT_ID=<vault id> \
#        [BROWSER_PRINCIPAL=<principal>] \
#        scripts/upgrade/vault-prod.sh [options]
#
#   CONNECT_CREDENTIALS_REF  op:// reference to the prod Connect server's
#                            1password-credentials.json (U6: freshly issued,
#                            never the dev server's); read with op read
#   CONNECT_TOKEN_REF        op:// reference to that server's Connect token
#                            for slot u1 (the owner); read with op read
#   APPROVER_REF             the owner's vault pin from the prod approvals
#                            site's /admin page (32 lower-case hex)
#   CONNECT_VAULT_ID         the prod 1Password vault's id (26 characters,
#                            a-z and 0-9), the namespace of the owner's
#                            device scope
#   BROWSER_PRINCIPAL        optional: codemode-mcp's prod browser provider
#                            (Worker browser, tenant your-tenant, provider
#                            browser) principal, the owner's Cloudflare user
#                            id: the principalId of browser's first AUDIT
#                            line (wrangler tail browser). Set, the vault
#                            step registers browser as a consumer with the
#                            owner's scope (step 9); unset, browser is left
#                            out and every browser release stays refused.
#                            Never committed (a leak-guarded id): give it on
#                            every vault step run, or browser is dropped again
#
#   --dry-run             print every command (with <plan-file> placeholders)
#                         and run nothing remote; no confirmations are asked,
#                         nothing is read from 1Password, no key is made and
#                         no file is written
#   --step=<name>         run one step only: preflight, tests, access,
#                         paste-check, release-key, session, token,
#                         approvals, vault, check
#   --rotate-release-key  make a new release key even when the prod vault
#                         holds one: every pp device enrolled with the old
#                         key refuses releases until it enrols again
#   --rotate-session      put OP_SESSION again even when the prod vault
#                         holds it (C12)
#   --rotate-token        put OP_TOKEN_U1 again even when the prod vault
#                         holds it (C12)
#   --yes                 answer every question yes: the preflight question,
#                         the question a remote step run alone with --step
#                         asks, and the apply question (the plan is still
#                         printed; a failed or empty plan applies nothing)
#   --pp-env-file=<file>  pp mode: Papers Please's own pp run, not op, is the
#                         secret source (see "pp mode" below); <file> is the
#                         operator's .pp.env
#   --pp-tfvars=<file>    pp mode only, needed when the access step runs: a
#                         tofu variable file (see "pp mode" below)
#   --help                print this header
#
# Steps, in order (design §8.4 rules 1 and 2: tofu, approvals, then vault),
# each safe to re-run:
#   1. preflight    tools present; infra/.env (the infra token) exists; no
#                   variable or file that points wrangler or tofu elsewhere
#                   (see below); no
#                   stray wrangler.json, wrangler.toml or
#                   .wrangler/deploy/config.json in or above apps/approvals
#                   and apps/vault; both references start with op://;
#                   APPROVER_REF is 32 lower-case hex and CONNECT_VAULT_ID 26
#                   characters of a-z0-9; BROWSER_PRINCIPAL, when set, is 1
#                   to 256 printable ASCII characters, no quote or
#                   backslash, no space at either end, no PASTE_ (never
#                   echoed); prints the phase D prerequisites
#                   (C21) and what is read from 1Password and put where,
#                   and asks, naming the vault and the tenant
#   2. tests        pnpm -r typecheck, pnpm -r test, pnpm test:infra (local)
#   3. access       infra/tofu.sh init, then plan with -detailed-exitcode
#                   for module.approvals_your_tenant_prod and
#                   cloudflare_ruleset.device_ratelimit only, into a
#                   temporary file; applies that saved plan only after a
#                   yes; no changes applies nothing
#   4. paste-check  reads apps/vault/wrangler.jsonc (JSONC, comments left
#                   out); exits 3 with now/want unless the top level's
#                   containers[0].images.connect.image is prod's own pin, a
#                   digest reference into registry.cloudflare.com/<account
#                   id>/vault-connect, where the account is the CF_ACCOUNT_ID
#                   of infra/create-infra-token.sh (exit 1 when that file
#                   does not define it once, as 32 lower-case hex), and the
#                   top level holds no PASTE_
#                   value; env.dev's image is shown, never compared (R60:
#                   a dev rebuild does not move prod's pin)
#   5. release-key  lists the prod vault's secrets (a missing Worker vault
#                   gets the base deploy below first); when PP_RELEASE_KEY_PROD
#                   is absent, or with --rotate-release-key, makes a P-256
#                   key in memory (scripts/upgrade/lib/pp-release-key.mjs),
#                   pipes its private JWK into that secret and writes the
#                   public point and its id to
#                   apps/vault/.pp-release-key.public.prod (mode 0644,
#                   gitignored, not secret); otherwise keeps both. Prints
#                   the key's fingerprint, for pp enrol --server-key
#   6. session      when OP_SESSION is absent, or with --rotate-session,
#                   pipes op read "$CONNECT_CREDENTIALS_REF" | base64 |
#                   tr -d '\n' into the prod vault's OP_SESSION secret (C11);
#                   a missing Worker vault gets the base deploy below first
#   7. token        the same for OP_TOKEN_U1 from CONNECT_TOKEN_REF, without
#                   base64 (or --rotate-token); the same base deploy
#   8. approvals    refused while the top level of apps/approvals/wrangler.jsonc
#                   holds an empty or PASTE_ value or a teamDomain that is
#                   not a team origin; deploys the prod approvals Worker with
#                   --var DEVICE_SERVER_KEYS:{"your-tenant":{serverKey,serverKeyId}}
#                   from the public file
#   9. vault        refused unless paste-check passes, the top level routes
#                   approve-your-tenant.example.com/device/v1/release,
#                   and the prod vault holds PP_RELEASE_KEY_PROD, OP_SESSION
#                   and OP_TOKEN_U1; deploys the prod vault with
#                   --var DEVICE_RELEASE:{"your-tenant":{host,keySecret,serverKeyId}}
#                   and --var DEVICE_SCOPES:{"your-tenant":{"<APPROVER_REF>":
#                   {slot u1, adapter onepassword-connect, user owner,
#                   container {endpoint https://connect.internal,
#                   namespace <CONNECT_VAULT_ID>}}}} (C19), built with jq.
#                   With BROWSER_PRINCIPAL set (refused before anything
#                   remote when malformed; dry run: says so and prints no
#                   deploy) it also passes
#                   --var CONSUMERS:{"browser":{"tenant":"your-tenant",
#                   "provider":"browser"}} and --var SCOPES:{"browser":
#                   {"<BROWSER_PRINCIPAL>":{slot u1, adapter
#                   onepassword-connect, user owner, approverRef
#                   <APPROVER_REF>, container {endpoint
#                   https://connect.internal, namespace
#                   <CONNECT_VAULT_ID>}}}}: the owner's device scope, pinned
#                   (one scope, one approver). Unset, it deploys as before
#                   (CONSUMERS and SCOPES stay the committed "{}") and says
#                   browser releases stay refused
#  10. check        the prod vault's secret list has the three names (run
#                   alone with --step, a missing Worker vault gets the base
#                   deploy below first); of the account's container
#                   applications, those of the prod vault (named for its
#                   Worker, not env.dev's; names compared in lower case) are
#                   exactly one, vault-connectcontainer (R47); anonymous curl of the prod
#                   host: an unsigned POST /device/v1/hello is 200 and
#                   announces pp-v1, an unsigned POST /device/v1/release is
#                   401 invalid_signature, and GET /v1/vaults, /heartbeat and
#                   /health are not served by the vault (302, the approvals
#                   site's Access gate redirecting to its login; anything
#                   else fails)
# Then: docs/runbooks/vault-prod-bringup.md.
#
# The committed configs keep DEVICE_SERVER_KEYS, DEVICE_RELEASE and
# DEVICE_SCOPES at "{}" (pp off), and the vault's CONSUMERS and SCOPES at
# "{}" (no consumer), and are never written: a deploy without this script
# (the owner's approvals upgrade script included) turns pp off again (4b D45; fail
# closed, a 404) and drops the browser consumer, and re-running the
# approvals and vault steps (the vault step with BROWSER_PRINCIPAL) turns
# them back on. The prod approvals PROVIDERS lists browser in the committed
# config, like gmail and xero.
#
# The base deploy: on a first bring-up the Worker vault may not exist yet,
# and wrangler cannot list or put its secrets. When the secret list fails
# with wrangler's missing-Worker error (both lines of it, for the Worker
# vault; any other failure stops the script), the release-key, session and
# token steps, and the check step run alone, say so, run the guards again
# (the wrangler environment, the stray configs, and paste-check: exit 3
# unless the top level is on a vault-connect digest), ask (--yes answers), and
# deploy the committed top level as it is: -c apps/vault/wrangler.jsonc, no
# --var, no --env, so pp stays off (DEVICE_RELEASE and DEVICE_SCOPES "{}").
# Then the list runs again. At most once per run; declining stops with
# nothing deployed and nothing put. The vault step never does it.
# The approvals and vault steps stop while the release-key step's .new
# marker exists (the prod vault may hold a key the public file does not
# match), until --step=release-key --rotate-release-key.
#
# The secrets: op read runs on this machine with the operator's own
# 1Password session. Its output goes down a pipe to a node filter that holds
# it in memory and starts the put only when op read (and base64)
# succeeded and the whole value arrived: a failed or cut-off read starts no
# put at all. The release key's private JWK is held in one shell variable
# and piped by printf (a builtin). No Connect value is ever in a shell
# variable, a file, an argv or the output (N7).
#
# tofu runs through infra/tofu.sh (the papers-please-infra token; see
# infra/README.md). In op mode every wrangler command runs as
#   op run --env-file=/path/to/codemode-mcp/infra/.env -- <command>
# with no --env: production is the top level of each config. Each names its
# app's wrangler.jsonc with -c, except the secret puts, which the V1 static
# check confines to exactly --filter @apps/vault with no --env and no -c in
# this file; the stray-config check keeps those on apps/vault/wrangler.jsonc.
# No step deletes anything.
#
# Refused before anything remote (preflight, and every step that runs
# wrangler or tofu, also under --yes): any name in PP_WRANGLER_ENV_NAMES
# (lib/common.sh: the variables that retarget wrangler, and a Cloudflare
# account id or credential, which reach wrangler and tofu only through op
# run --env-file) set in the environment, even empty; a .env or .env.* file
# (in any case) in apps/approvals or apps/vault; and, for tofu, everything
# pp_check_tofu_env (lib/common.sh) refuses: the account names, the
# provider's host, path, extra credential and log names, any TF_* or TOFU_*
# variable, TERRAFORM_CONFIG, PP_SHARED_ENV_FILE or PP_INFRA_ENV_FILE, and
# an XDG_CONFIG_HOME or XDG_DATA_HOME holding a tofu CLI config or plugin
# directory, or relative.
#
# pp mode (--pp-env-file; op mode, without it, is the default and is
# unchanged). Every secret comes from one pp run per invocation, so one phone
# approval: the script checks its inputs, then re-executes itself once as
#   pp run --env-file=<temporary .pp.env> --intent=<what the steps do>
#     --pass-env=VAULT_PROD_PP_MARKER
#     --pass-env=VAULT_PROD_PATH --pass-env=CLOUDFLARE_ACCOUNT_ID
#     [--pass-env=APPROVER_REF --pass-env=CONNECT_VAULT_ID
#      --pass-env=BROWSER_PRINCIPAL, each when set] -- <this script> <args>
# and every step runs in that child: wrangler under the env -i builder with
# the released deploy token (no op run), tofu directly in infra/ (not
# infra/tofu.sh) with the released infra token as its CLOUDFLARE_API_TOKEN
# and -var-file=<--pp-tfvars> on plan, and the session and token puts from
# the released values (printf of an unexported copy into the same
# whole-value gate; never in an argv, a file or the output). The steps that
# need no secret (preflight, tests, paste-check, each run alone) run without
# pp. The temporary .pp.env (0600, removed on exit) maps only what the steps
# run need:
#   name                         what                       steps
#   CLOUDFLARE_API_TOKEN         the deploy token           release-key,
#                                (from --pp-env-file)       session, token,
#                                                           approvals, vault,
#                                                           check
#   INFRA_CLOUDFLARE_API_TOKEN   the papers-please-infra    access
#                                token (from --pp-env-file)
#   CONNECT_CREDENTIALS          CONNECT_CREDENTIALS_REF    session
#   CONNECT_TOKEN                CONNECT_TOKEN_REF          token
# The operator's .pp.env holds only the first two names, each mapped to a
# vault://<item id>/<field> reference (the exact lines are in
# docs/runbooks/vault-prod-bringup.md, "pp mode"); any other line, a literal
# value or a repeated name is refused without echoing the line. In pp mode
# CONNECT_CREDENTIALS_REF and CONNECT_TOKEN_REF are vault:// references
# (op:// ones are refused; op mode refuses vault:// ones). pp releases only
# concealed fields: the credentials file must be stored as a concealed field
# holding the raw JSON of 1password-credentials.json (the session step
# base64-encodes it, as in op mode). The account id comes from
# infra/create-infra-token.sh (as paste-check reads it), passed by name. The
# operator's shell may still not set any name the guards refuse: the child
# lets through exactly CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID, and
# only after it checks VAULT_PROD_PP_MARKER, a one-shot nonce the parent
# writes 0600 into its private vault-prod-pp.* directory in TMPDIR; the child
# deletes it on reading. A marker that is anything else stops the script,
# in either mode. pp gives its child a fixed PATH; the parent's comes back
# through VAULT_PROD_PATH. The pp run's exit status is the script's.
#
# Refused before anything at all, --dry-run included (exit 1): tracing
# (the -x option, or xtrace or verbose in an exported SHELLOPTS); allexport
# or noglob (the -a or -f option, or either in an exported SHELLOPTS); and a
# set BASH_ENV or ENV. An exported CDPATH, DRY_RUN or ASSUME_YES is ignored.
#
# Exit codes: 0 done, 1 a step failed or was declined, 2 bad usage, 3 values
# to paste into apps/vault/wrangler.jsonc (paste, commit, re-run);
# 129/130/143 hangup, interrupt or terminate.
# Targets macOS /bin/bash 3.2.

set -euo pipefail
case "$0" in */*) ;; *) echo "error: run this script by its path (such as ./$0), not by a bare name" >&2; exit 1 ;; esac
# By path only: run by a bare name through PATH, $0 has no slash, dirname "$0"
# is ".", and the source line below would read a file in the current directory.
# The shared helper. Sourcing it refuses tracing (the -x option, or xtrace or
# verbose in an exported SHELLOPTS: it would print the release key's private
# JWK and the references), allexport and noglob, and a set BASH_ENV or ENV,
# before anything else; it un-exports SHELLOPTS so no bash child imports this
# script's options, unsets CDPATH, and starts DRY_RUN and ASSUME_YES at 0.
# Sourced from the checkout's root by its literal path, then back to the
# directory the script was started in. CDPATH would send a relative cd
# elsewhere.
START_DIR="$PWD"
unset CDPATH
cd "$(dirname "$0")/../.."
# shellcheck source-path=SCRIPTDIR/../.. source=scripts/upgrade/lib/common.sh
. scripts/upgrade/lib/common.sh
cd "$START_DIR"

INFRA_ENV=infra/.env
TARGETS=(-target=module.approvals_your_tenant_prod -target=cloudflare_ruleset.device_ratelimit)
PUBLIC_FILE=apps/vault/.pp-release-key.public.prod
# Exists only between a release-key put and its rename: a leftover means the
# prod vault may hold a key the public file does not match. Gitignored by
# the .pp-release-key.public* pattern.
PUBLIC_NEW="$PUBLIC_FILE.new"
SECRET_NAME="PP_RELEASE_KEY_PROD"
TENANT="your-tenant"
HOST="approve-your-tenant.example.com"
DEVICE_ROUTE="$HOST/device/v1/release"
# The container application wrangler 4.166.0 names for the top level's
# ConnectContainer entry (<worker>-<class>, lower case; R47).
APP_NAME="vault-connectcontainer"
# Prod's image: a digest reference into this repository of the account's
# registry (the one the dev Connect script pushes to; R60), the account
# being infra/create-infra-token.sh's (H3; the helper's pp_is_account_image).
REGISTRY="registry.cloudflare.com"
IMAGE_NAME="vault-connect"
RUNBOOK=docs/runbooks/vault-prod-bringup.md
STEPS="preflight tests access paste-check release-key session token approvals vault check"

DRY_RUN=0
ONLY_STEP=""
ROTATE_KEY=0
ROTATE_SESSION=0
ROTATE_TOKEN=0
ASSUME_YES=0
# pp mode: the operator's .pp.env and tofu variable file (absolute), and the
# arguments the re-executed child gets (the two paths made absolute).
PP_ENV_FILE=""
PP_TFVARS=""
CHILD_ARGS=()
add_child_arg() {
  CHILD_ARGS[${#CHILD_ARGS[@]}]="$1"
}

# A path made absolute against the directory the script was started in.
abs_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "$PWD" "$1" ;;
  esac
}

# Succeeds when the argument is this script's own pp run marker (see below),
# and deletes the marker file: <TMPDIR>/vault-prod-pp.*/marker, a regular
# file (not a link) the user owns, holding exactly the 32 lower-case hex
# after the last colon.
check_pp_marker() {
  local v="$1" f nonce got dir
  case "$v" in *:*) ;; *) return 1 ;; esac
  f="${v%:*}"
  nonce="${v##*:}"
  dir="${TMPDIR:-/tmp}"
  dir="${dir%/}"
  [ "${#nonce}" = 32 ] || return 1
  (
    LC_ALL=C
    case "$nonce" in *[!0-9a-f]*) exit 1 ;; esac
  ) || return 1
  case "$f" in "$dir"/vault-prod-pp.*/marker) ;; *) return 1 ;; esac
  case "${f#"$dir"/}" in */*/*) return 1 ;; esac
  [ -f "$f" ] && [ ! -L "$f" ] && [ -O "$f" ] || return 1
  got="$(cat -- "$f")" || return 1
  [ "$got" = "$nonce" ] || return 1
  rm -f -- "$f"
}

for arg in "$@"; do
  # The two paths, made absolute for the child.
  case "$arg" in --pp-env-file=?*)
    PP_ENV_FILE="$(abs_path "${arg#--pp-env-file=}")"
    add_child_arg "--pp-env-file=$PP_ENV_FILE"
    continue
    ;;
  esac
  case "$arg" in --pp-tfvars=?*)
    PP_TFVARS="$(abs_path "${arg#--pp-tfvars=}")"
    add_child_arg "--pp-tfvars=$PP_TFVARS"
    continue
    ;;
  esac
  case "$arg" in
    --help | -h) pp_usage; exit 0 ;;
    --dry-run) DRY_RUN=1 ;;
    --rotate-release-key) ROTATE_KEY=1 ;;
    --rotate-session) ROTATE_SESSION=1 ;;
    --rotate-token) ROTATE_TOKEN=1 ;;
    --yes) ASSUME_YES=1 ;;
    --step=*)
      ONLY_STEP="${arg#--step=}"
      case " $STEPS " in *" $ONLY_STEP "*) ;;
        *) echo "unknown argument: $arg (steps: $STEPS)" >&2; exit 2 ;;
      esac
      ;;
    *) echo "unknown argument: $arg (see --help)" >&2; exit 2 ;;
  esac
  add_child_arg "$arg"
done
if [ -n "$PP_TFVARS" ] && [ -z "$PP_ENV_FILE" ]; then
  echo "--pp-tfvars is for pp mode only (with --pp-env-file); op mode takes the tofu inputs from the op run env files" >&2
  exit 2
fi
[ -z "$PP_ENV_FILE" ] || PP_SECRETS=pp

# The child of this script's own pp run (pp mode only). The parent passes
# VAULT_PROD_PP_MARKER=<its private directory>/marker:<32 hex>, a one-shot
# nonce it wrote 0600 into that file; the child accepts it only when the file
# is in a vault-prod-pp.* directory of TMPDIR, a regular file it owns, and
# holds exactly that nonce, then deletes it, so the value cannot be reused or
# set by accident. Anything else stops here: the marker is what lets the
# guards accept the Cloudflare names pp injected (PP_ENV_INJECTED).
PP_CHILD=0
unset pp_marker
if [ -n "${VAULT_PROD_PP_MARKER+x}" ]; then
  pp_marker="$VAULT_PROD_PP_MARKER"
  unset VAULT_PROD_PP_MARKER
  if ! check_pp_marker "$pp_marker"; then
    echo "error: VAULT_PROD_PP_MARKER is set but is not the marker of this script's own pp run (it exists only in the child that pp run starts); unset it, then re-run" >&2
    exit 1
  fi
  pp_marker=""
  PP_CHILD=1
  # pp gives its child a fixed PATH; the parent's comes back (the tools it
  # found, as op mode uses them), then the name is gone.
  if [ -z "${VAULT_PROD_PATH:-}" ]; then
    echo "error: the pp run child has no VAULT_PROD_PATH" >&2
    exit 1
  fi
  PATH="$VAULT_PROD_PATH"
  unset VAULT_PROD_PATH
  PP_ENV_INJECTED="CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID"
fi
# The values pp released that only one command may see: the infra token
# (tofu's process only) and the two Connect values (the session and token
# puts' printf only). Held in unexported copies, the environment names
# removed, so no other child (node, jq, curl, pnpm, tofu) inherits them.
# Read only in the child; every name is unset before it is assigned.
unset PP_INFRA_TOKEN PP_INFRA_SET PP_CONNECT_CREDENTIALS PP_CREDENTIALS_SET PP_CONNECT_TOKEN PP_TOKEN_SET
PP_INFRA_TOKEN=""
PP_INFRA_SET=""
PP_CONNECT_CREDENTIALS=""
PP_CREDENTIALS_SET=""
PP_CONNECT_TOKEN=""
PP_TOKEN_SET=""
if [ "$PP_CHILD" = 1 ]; then
  PP_INFRA_SET="${INFRA_CLOUDFLARE_API_TOKEN+1}"
  PP_INFRA_TOKEN="${INFRA_CLOUDFLARE_API_TOKEN-}"
  PP_CREDENTIALS_SET="${CONNECT_CREDENTIALS+1}"
  PP_CONNECT_CREDENTIALS="${CONNECT_CREDENTIALS-}"
  PP_TOKEN_SET="${CONNECT_TOKEN+1}"
  PP_CONNECT_TOKEN="${CONNECT_TOKEN-}"
fi
unset INFRA_CLOUDFLARE_API_TOKEN CONNECT_CREDENTIALS CONNECT_TOKEN

# N7: the two references reach op read as its argument and nothing else.
# Plain (unexported) copies, and the environment names removed, so no child
# (op run, wrangler, tofu, curl) inherits them. A name that arrived exported
# stays exported when assigned, so every name is unset before it is
# assigned: the inputs go through temporaries, then all four input and copy
# names are unset, then the copies are set, then the temporaries are unset.
unset PP_IN_CREDENTIALS_REF PP_IN_TOKEN_REF
PP_IN_CREDENTIALS_REF="${CONNECT_CREDENTIALS_REF:-}"
PP_IN_TOKEN_REF="${CONNECT_TOKEN_REF:-}"
unset CONNECT_CREDENTIALS_REF CONNECT_TOKEN_REF CREDENTIALS_REF TOKEN_REF
CREDENTIALS_REF="$PP_IN_CREDENTIALS_REF"
TOKEN_REF="$PP_IN_TOKEN_REF"
unset PP_IN_CREDENTIALS_REF PP_IN_TOKEN_REF
# A value that is not a reference (the token itself, pasted where its
# reference belongs) is never echoed, in a dry run either (M1-a F4):
# pp_check_ref refuses the emptied value the same way.
# pp mode takes vault://<ref>/<field> references (the .pp.env grammar), op
# mode op:// ones; neither takes the other's.
PP_VAULT_REF_RE='^vault://[A-Za-z0-9._~-]{1,128}/([A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})+$'
pp_valid_vault_ref() {
  (
    LC_ALL=C
    [ "${#1}" -le 400 ] && [[ "$1" =~ $PP_VAULT_REF_RE ]]
  )
}
valid_input_ref() {
  if [ "$PP_SECRETS" = pp ]; then pp_valid_vault_ref "$1"; else pp_valid_ref "$1"; fi
}
valid_input_ref "$CREDENTIALS_REF" || CREDENTIALS_REF=""
valid_input_ref "$TOKEN_REF" || TOKEN_REF=""
# The release key's private JWK is held in jwk. Under bash 3.2 a "local jwk"
# keeps the export flag of a jwk the operator's shell exported, which would
# hand the key to every child; unset here, it is never exported.
unset jwk
PIN="${APPROVER_REF:-}"
VAULT_ID="${CONNECT_VAULT_ID:-}"
# codemode-mcp's prod browser principal: set (even empty, which is refused)
# or not. Never echoed unless it is well formed (then only in the deploy line).
BROWSER_P="${BROWSER_PRINCIPAL-}"
BROWSER_SET="${BROWSER_PRINCIPAL+1}"

cd "$(dirname "$0")/../.."
ROOT="$(pwd -P)"
APPROVALS_CONFIG="$ROOT/apps/approvals/wrangler.jsonc"
VAULT_CONFIG="$ROOT/apps/vault/wrangler.jsonc"
APPROVALS_WRANGLER=(pnpm --filter @apps/approvals exec wrangler)
VAULT_WRANGLER=(pnpm --filter @apps/vault exec wrangler)

# The access step's saved plan: one file in a private temporary directory,
# both removed on every exit.
WORK_DIR=""
PLAN_FILE=""
# The secret list's captured stderr: one file in its own private temporary
# directory, removed the same way.
LIST_DIR=""
LIST_ERR=""
# pp mode's parent: the temporary .pp.env and the marker, in one private
# temporary directory, removed the same way.
PP_RUN_DIR=""
# shellcheck disable=SC2329 # reached from the EXIT trap, through pp_exit_trap
# Every step runs; a failed rm fails the script (pp_exit_trap runs the
# cleanup with errexit off, so it keeps the failure in rc itself).
cleanup() {
  local rc=0
  if [ -n "$PLAN_FILE" ]; then rm -f "$PLAN_FILE" || rc=1; fi
  if [ -n "$WORK_DIR" ]; then rmdir "$WORK_DIR" 2>/dev/null || true; fi
  if [ -n "$LIST_ERR" ]; then rm -f "$LIST_ERR" || rc=1; fi
  if [ -n "$LIST_DIR" ]; then rmdir "$LIST_DIR" 2>/dev/null || true; fi
  if [ -n "$PP_RUN_DIR" ]; then
    rm -f "$PP_RUN_DIR/run.pp.env" "$PP_RUN_DIR/marker" || rc=1
    rmdir "$PP_RUN_DIR" 2>/dev/null || true
  fi
  return "$rc"
}
trap 'pp_exit_trap cleanup' EXIT
# Explicit, so the plan directory is removed on every exit path (bash 3.2 too).
pp_traps

# --- pp mode (--pp-env-file) ------------------------------------------------

# Whether a step runs in this invocation.
step_in() {
  [ -z "$ONLY_STEP" ] || [ "$ONLY_STEP" = "$1" ]
}

# What this invocation's steps need released: the deploy token (every step
# that runs wrangler), the infra token (access), the Connect credentials
# (session) and token (token).
PP_NEED_DEPLOY=0
PP_NEED_INFRA=0
PP_NEED_CREDENTIALS=0
PP_NEED_TOKEN=0
for s_ in release-key session token approvals vault check; do
  if step_in "$s_"; then PP_NEED_DEPLOY=1; fi
done
if step_in access; then PP_NEED_INFRA=1; fi
if step_in session; then PP_NEED_CREDENTIALS=1; fi
if step_in token; then PP_NEED_TOKEN=1; fi
unset s_

# The operator's .pp.env, read strictly: blank lines, # comments, and at most
# one mapping each of the deploy token (CLOUDFLARE_API_TOKEN) and the infra
# token (INFRA_CLOUDFLARE_API_TOKEN) to a vault://<ref>/<field> reference.
# Sets PP_DEPLOY_REF and PP_INFRA_REF (references, never values). Names a
# line by its number and an allowed name only, never its text.
PP_DEPLOY_REF=""
PP_INFRA_REF=""
read_pp_env_file() {
  local l n=0 name ref
  PP_DEPLOY_REF=""
  PP_INFRA_REF=""
  [ -f "$PP_ENV_FILE" ] && [ -r "$PP_ENV_FILE" ] || pp_die "--pp-env-file: $PP_ENV_FILE is not a readable file"
  while IFS= read -r l || [ -n "$l" ]; do
    n=$((n + 1))
    case "$l" in "" | "#"*) continue ;; esac
    name="${l%%=*}"
    ref="${l#*=}"
    case "$name" in
      CLOUDFLARE_API_TOKEN | INFRA_CLOUDFLARE_API_TOKEN) ;;
      *) pp_die "$PP_ENV_FILE line $n: not a mapping of CLOUDFLARE_API_TOKEN or INFRA_CLOUDFLARE_API_TOKEN (the Connect references come from CONNECT_CREDENTIALS_REF and CONNECT_TOKEN_REF); the line is not shown" ;;
    esac
    if [ "$l" = "$name" ] || ! pp_valid_vault_ref "$ref"; then
      pp_die "$PP_ENV_FILE line $n: $name must be a vault://<ref>/<field> reference, never a value; the line is not shown"
    fi
    if [ "$name" = INFRA_CLOUDFLARE_API_TOKEN ]; then
      [ -z "$PP_INFRA_REF" ] || pp_die "$PP_ENV_FILE line $n: a second $name"
      PP_INFRA_REF="$ref"
    else
      [ -z "$PP_DEPLOY_REF" ] || pp_die "$PP_ENV_FILE line $n: a second $name"
      PP_DEPLOY_REF="$ref"
    fi
  done <"$PP_ENV_FILE"
}

# A Connect reference input: op mode as before (pp_check_ref, op://); pp
# mode a vault:// reference before pp run, and in the child the released
# value (the reference itself stays in the parent).
# argv: NAME value released-flag what scope
check_connect_ref() {
  if [ "$PP_SECRETS" != pp ]; then
    pp_check_ref "$1" "$2" "$4" "$5"
    return
  fi
  if [ "$PP_CHILD" = 1 ]; then
    [ -n "$3" ] && return 0
    pp_refuse "pp released no value for $1 (the $4): nothing was put"
    return
  fi
  pp_valid_vault_ref "$2" && return 0
  pp_refuse "$1 must be a vault://<ref>/<field> reference to the $4 in pp mode ($5), as $RUNBOOK gives it"
}

# pp mode's inputs, checked before pp run (dry run: says what it would refuse).
pp_check_inputs() {
  local ok=1
  read_pp_env_file
  if [ "$PP_NEED_DEPLOY" = 1 ] && [ -z "$PP_DEPLOY_REF" ]; then
    pp_refuse "$PP_ENV_FILE maps no CLOUDFLARE_API_TOKEN (the deploy token): every wrangler step needs it" || ok=0
  fi
  if [ "$PP_NEED_INFRA" = 1 ]; then
    if [ -z "$PP_INFRA_REF" ]; then
      pp_refuse "$PP_ENV_FILE maps no INFRA_CLOUDFLARE_API_TOKEN (the papers-please-infra token): tofu runs only with it, never with the deploy token" || ok=0
    fi
    if [ -z "$PP_TFVARS" ]; then
      pp_refuse "the access step in pp mode needs --pp-tfvars=<file>: the tofu variables (see infra/README.md)" || ok=0
    elif [ ! -f "$PP_TFVARS" ] || [ ! -r "$PP_TFVARS" ]; then
      pp_refuse "--pp-tfvars: $PP_TFVARS is not a readable file" || ok=0
    fi
  fi
  if [ "$PP_NEED_CREDENTIALS" = 1 ]; then
    check_connect_ref CONNECT_CREDENTIALS_REF "$CREDENTIALS_REF" "" "prod Connect server's credentials file" U6 || ok=0
  fi
  if [ "$PP_NEED_TOKEN" = 1 ]; then
    check_connect_ref CONNECT_TOKEN_REF "$TOKEN_REF" "" "prod Connect server's Connect token for slot u1" U6 || ok=0
  fi
  if step_in preflight || step_in vault; then
    check_pin || ok=0
    check_vault_id || ok=0
    check_browser_principal || ok=0
  fi
  [ "$ok" = 1 ]
}

# The names this invocation's pp run releases, space separated.
pp_released_names() {
  local out=""
  if [ "$PP_NEED_DEPLOY" = 1 ]; then out="$out CLOUDFLARE_API_TOKEN"; fi
  if [ "$PP_NEED_INFRA" = 1 ]; then out="$out INFRA_CLOUDFLARE_API_TOKEN"; fi
  if [ "$PP_NEED_CREDENTIALS" = 1 ]; then out="$out CONNECT_CREDENTIALS"; fi
  if [ "$PP_NEED_TOKEN" = 1 ]; then out="$out CONNECT_TOKEN"; fi
  printf '%s\n' "${out# }"
}

# The temporary .pp.env's lines: only what the steps need (references only).
pp_run_env_lines() {
  if [ "$PP_NEED_DEPLOY" = 1 ]; then printf '%s=%s\n' CLOUDFLARE_API_TOKEN "$PP_DEPLOY_REF"; fi
  if [ "$PP_NEED_INFRA" = 1 ]; then printf '%s=%s\n' INFRA_CLOUDFLARE_API_TOKEN "$PP_INFRA_REF"; fi
  if [ "$PP_NEED_CREDENTIALS" = 1 ]; then printf '%s=%s\n' CONNECT_CREDENTIALS "$CREDENTIALS_REF"; fi
  if [ "$PP_NEED_TOKEN" = 1 ]; then printf '%s=%s\n' CONNECT_TOKEN "$TOKEN_REF"; fi
}

# The pp run's --intent (pp refuses a run without one): one plain sentence
# saying what this invocation does remotely, shown on the phone.
pp_intent() {
  case "$ONLY_STEP" in
    "") printf '%s\n' "Upgrade production with vault-prod.sh: apply the Access settings with tofu, set the release signing key, put the 1Password Connect credentials and token into the vault Worker, deploy the approvals and vault Workers with pp device release turned on for tenant your-tenant, and check them" ;;
    access) printf '%s\n' "Apply the production Access settings with tofu (vault-prod.sh step access)" ;;
    release-key) printf '%s\n' "Set the production release signing key on the vault Worker (vault-prod.sh step release-key)" ;;
    session) printf '%s\n' "Put the 1Password Connect credentials into the production vault Worker (vault-prod.sh step session)" ;;
    token) printf '%s\n' "Put the 1Password Connect token into the production vault Worker (vault-prod.sh step token)" ;;
    approvals) printf '%s\n' "Deploy the production approvals Worker with wrangler and set its release public key (DEVICE_SERVER_KEYS), which turns pp device release on for tenant your-tenant (vault-prod.sh step approvals)" ;;
    vault) printf '%s\n' "Deploy the production vault Worker with wrangler and set its device release config and owner device scope, plus the browser consumer when BROWSER_PRINCIPAL is set, which turns pp device release on for tenant your-tenant (vault-prod.sh step vault)" ;;
    check) printf '%s\n' "Check the production approvals and vault Workers (vault-prod.sh step check)" ;;
    *) printf '%s\n' "Run the production checks of vault-prod.sh step $ONLY_STEP" ;;
  esac
}

# The parent: checks everything it can before the phone is asked, then runs
# this script once under pp run (one approval) and exits with its status. In
# a dry run it prints that line and the steps go on, printing only.
run_under_pp() {
  local nonce rc=0 n self names pass intent
  # pp passes these names from its own environment to the child (shown on the phone, values not).
  pass=(--pass-env=VAULT_PROD_PP_MARKER --pass-env=VAULT_PROD_PATH --pass-env=CLOUDFLARE_ACCOUNT_ID)
  self="$ROOT/scripts/upgrade/${0##*/}"
  if [ "$DRY_RUN" = 0 ]; then
    command -v pp >/dev/null 2>&1 || pp_die "missing tools: pp (pp mode runs every step under one pp run)"
    # The operator's shell may still not set a Cloudflare name: only pp does.
    pp_check_wrangler_env approvals vault
    pp_check_tofu_env
  fi
  pp_check_inputs || [ "$DRY_RUN" = 1 ] || pp_die "pp mode refused (see above); pp was not run"
  pp_load_account_id
  for n in APPROVER_REF CONNECT_VAULT_ID BROWSER_PRINCIPAL; do
    if [ -n "${!n+x}" ]; then pass[${#pass[@]}]="--pass-env=$n"; fi
  done
  names="$(pp_released_names)"
  intent="$(pp_intent)"
  if [ "$DRY_RUN" = 1 ]; then
    echo "dry run: a real run executes the steps below inside one pp run (one phone approval), releasing $names:"
    echo "+ pp run --env-file=<temporary .pp.env> --intent='$intent' ${pass[*]} -- $self ${CHILD_ARGS[*]:-}"
    return 0
  fi
  # The same base check_pp_marker derives: TMPDIR without its trailing slash
  # (macOS sets one), so the marker's path has no "//" the child would refuse.
  local tmp_base="${TMPDIR:-/tmp}"
  tmp_base="${tmp_base%/}"
  PP_RUN_DIR="$(mktemp -d "$tmp_base/vault-prod-pp.XXXXXX")" || pp_die "cannot make a temporary directory"
  (
    umask 077
    pp_run_env_lines >"$PP_RUN_DIR/run.pp.env"
  ) || pp_die "cannot write the temporary .pp.env"
  nonce="$(LC_ALL=C od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  [ "${#nonce}" = 32 ] || pp_die "cannot make the pp run marker"
  (
    umask 077
    printf '%s\n' "$nonce" >"$PP_RUN_DIR/marker"
  ) || pp_die "cannot write the pp run marker"
  echo "+ pp run --env-file=$PP_RUN_DIR/run.pp.env --intent='$intent' ${pass[*]} -- $self ${CHILD_ARGS[*]:-}"
  echo "one phone approval releases $names; every step below runs inside it"
  VAULT_PROD_PP_MARKER="$PP_RUN_DIR/marker:$nonce" VAULT_PROD_PATH="$PATH" CLOUDFLARE_ACCOUNT_ID="$PP_ACCOUNT_ID" pp run --env-file="$PP_RUN_DIR/run.pp.env" --intent="$intent" "${pass[@]}" -- "$self" ${CHILD_ARGS[@]+"${CHILD_ARGS[@]}"} || rc=$?
  if [ "$rc" != 0 ]; then echo "error: the pp run ended with exit $rc (see above)" >&2; fi
  exit "$rc"
}

# tofu in infra/: op mode through infra/tofu.sh (pp_run_tofu); pp mode
# directly, with the released infra token as CLOUDFLARE_API_TOKEN for tofu's
# process only (never the deploy token, which the child also holds).
run_tofu() {
  if [ "$PP_SECRETS" != pp ]; then
    pp_run_tofu "$@"
  else
    echo "+ tofu -chdir=infra $*"
    [ "$DRY_RUN" = 1 ] && return 0
    [ -n "$PP_INFRA_SET" ] && [ -n "$PP_INFRA_TOKEN" ] \
      || pp_die "pp released no INFRA_CLOUDFLARE_API_TOKEN: tofu runs only with the papers-please-infra token, never with the deploy token; nothing was planned or applied"
    CLOUDFLARE_API_TOKEN="$PP_INFRA_TOKEN" tofu -chdir="$ROOT/infra" "$@"
  fi
}

# The preflight question, naming the Worker, the tenant and the host.
confirm_q() {
  pp_confirm "Upgrade the production vault (Worker vault) and turn pp on for tenant $TENANT on $HOST, with every prerequisite above met?"
}

# A step that changes something remote, run alone with --step, still asks
# (preflight did not run).
gate_single_step() {
  [ -n "$ONLY_STEP" ] || return 0
  confirm_q || pp_die "--step=$ONLY_STEP declined (--yes answers it)"
}

# The pattern is anchored by case and the length is exact, so a newline or any other byte fails.
check_pin() {
  if [ "${#PIN}" = 32 ] && (
    LC_ALL=C
    case "$PIN" in *[!0-9a-f]*) exit 1 ;; esac
  ); then
    return 0
  fi
  pp_refuse "APPROVER_REF must be the owner's vault pin (32 lower-case hex) from the prod approvals site's /admin page ($RUNBOOK)"
}

check_vault_id() {
  if [ "${#VAULT_ID}" = 26 ] && (
    LC_ALL=C
    case "$VAULT_ID" in *[!0-9a-z]*) exit 1 ;; esac
  ); then
    return 0
  fi
  pp_refuse "CONNECT_VAULT_ID must be the prod 1Password vault's id (26 characters of a-z and 0-9; op vault list shows it)"
}

# browser's principal, only when BROWSER_PRINCIPAL is set: 1 to 256 printable
# ASCII characters (LIMITS.principal), no quote or backslash, no space at
# either end, not a placeholder; the same rule as the dev scripts'
# BROWSER_DEV_PRINCIPAL. Never echoed.
check_browser_principal() {
  [ -n "$BROWSER_SET" ] || return 0
  if (
    LC_ALL=C
    [ "${#BROWSER_P}" -ge 1 ] && [ "${#BROWSER_P}" -le 256 ] || exit 1
    case "$BROWSER_P" in *[![:print:]]* | *'"'* | *\\* | *PASTE_* | ' '* | *' ') exit 1 ;; esac
  ); then
    return 0
  fi
  pp_refuse "BROWSER_PRINCIPAL is not a principal (1 to 256 printable ASCII characters, no quote or backslash, no space at either end): set it to the principalId of browser's first AUDIT line (wrangler tail browser), or unset it to leave browser's scope out"
}

# A wrangler config as plain JSON: comments outside strings are stripped by
# the helper's PP_JSONC_JS.
config_json() {
  node -e "$PP_JSONC_JS"'process.stdout.write(out);' "$1"
}

# The vault config, read as JSONC (comments outside strings are stripped),
# into TOP_IMAGE and DEV_IMAGE (containers[0].images.connect.image of the
# top level and of env.dev, empty when absent), TOP_PASTES (every PASTE_
# word in the top level's values and keys, env left out, space separated)
# TOP_ROUTE (1 when the top level's routes name the prod device route) and
# TOP_NAME and DEV_NAME (the two Worker names).
TOP_IMAGE=""
DEV_IMAGE=""
TOP_PASTES=""
TOP_ROUTE=0
TOP_NAME=""
DEV_NAME=""
read_vault_config() {
  local out
  out="$(config_json "$VAULT_CONFIG" | node scripts/upgrade/lib/wrangler-values.mjs vault "$DEVICE_ROUTE")" \
    || pp_die "cannot read apps/vault/wrangler.jsonc"
  TOP_IMAGE="$(printf '%s\n' "$out" | sed -n 1p)"
  DEV_IMAGE="$(printf '%s\n' "$out" | sed -n 2p)"
  TOP_PASTES="$(printf '%s\n' "$out" | sed -n 3p)"
  TOP_ROUTE="$(printf '%s\n' "$out" | sed -n 4p)"
  TOP_NAME="$(printf '%s\n' "$out" | sed -n 5p)"
  DEV_NAME="$(printf '%s\n' "$out" | sed -n 6p)"
}

# Succeeds when the top level's image is prod's own pin, a digest reference
# into the account's vault-connect repository (the account of
# infra/create-infra-token.sh; dies when it cannot be read), and the top level holds no
# PASTE_ (N8: by digest). env.dev's image is not compared (R60: prod's pin
# is independent of dev's, so a dev rebuild never moves it).
is_prod_image() {
  pp_is_account_image "$1" "$IMAGE_NAME"
}
vault_pasted() {
  read_vault_config
  [ -z "$TOP_PASTES" ] && is_prod_image "$TOP_IMAGE"
}

# Refuses (exit 3; dry run: says so and returns 1) until paste-check passes.
require_pasted() {
  vault_pasted && return 0
  pp_stop3 "the top level of apps/vault/wrangler.jsonc does not reference a $IMAGE_NAME digest, or holds a PASTE_ value: run --step=paste-check"
}

# The approvals top level's VAPID public key, team domain and aud, one per
# line, then ".".
read_approvals_values() {
  config_json "$APPROVALS_CONFIG" | node scripts/upgrade/lib/wrangler-values.mjs approvals "$TENANT"
}

# The prod vault's secret names, one per line, into SECRET_NAMES (never
# values: wrangler lists names only). A failing or unparsable list stops the
# script, except that with "may-create" a missing Worker vault gets the base
# deploy (see the header), once per run, and the list runs again.
BASE_DEPLOYED=0
BASE_NOTED=0
list_vault_secrets() {
  local raw rc=0 missing=0
  echo "+ $(pp_shown_cf "${VAULT_WRANGLER[@]}" secret list --format json -c "$VAULT_CONFIG")"
  if [ "$DRY_RUN" = 1 ]; then
    SECRET_NAMES=""
    if [ "${1:-}" = may-create ] && [ "$BASE_NOTED" = 0 ]; then
      BASE_NOTED=1
      echo "(dry run: only if the Worker vault does not exist yet, after a question: $(pp_shown_cf "${VAULT_WRANGLER[@]}" deploy -c "$VAULT_CONFIG"))"
    fi
    return 0
  fi
  if [ -z "$LIST_DIR" ]; then
    LIST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vault-prod-list.XXXXXX")" || pp_die "cannot make a temporary directory"
    LIST_ERR="$LIST_DIR/secret-list.err"
  fi
  raw="$(pp_remote_capture "${VAULT_WRANGLER[@]}" secret list --format json -c "$VAULT_CONFIG" 2>"$LIST_ERR")" || rc=$?
  cat "$LIST_ERR" >&2
  # wrangler 4.166.0's error for API codes 10007 and 10090, with no --env
  # (the backquotes are wrangler's own text, not a command).
  # shellcheck disable=SC2016
  if [ "$rc" != 0 ] && grep -qF 'Worker "vault" not found.' "$LIST_ERR" \
    && grep -qF 'If this is a new Worker, run `wrangler deploy` first to create it.' "$LIST_ERR"; then
    missing=1
  fi
  rm -f "$LIST_ERR"
  if [ "$rc" != 0 ]; then
    if [ "$missing" = 1 ] && [ "${1:-}" = may-create ] && [ "$BASE_DEPLOYED" = 0 ]; then
      base_deploy
      list_vault_secrets may-create
      return 0
    fi
    pp_die "wrangler secret list failed"
  fi
  pp_parse_secret_names "$raw"
}

# Creates the missing Worker vault from the committed top level, pp off.
base_deploy() {
  echo "the Worker vault does not exist yet on this account: wrangler cannot list or put its secrets until a first deploy creates it"
  pp_check_wrangler_env approvals vault
  pp_check_configs vault
  require_pasted
  pp_confirm "Create the Worker vault with a first deploy of the committed top level of apps/vault/wrangler.jsonc (no --var: pp stays off)?" \
    || pp_die "base deploy declined: nothing was deployed and no secret was put"
  BASE_DEPLOYED=1
  pp_deploy "${VAULT_WRANGLER[@]}" deploy -c "$VAULT_CONFIG"
}

# Validates the public file and prints "fingerprint XXXX-…" (PROTOCOL §5).
check_public() {
  node scripts/upgrade/lib/pp-release-key.mjs check "$PUBLIC_FILE" || pp_die "$PUBLIC_FILE is not a valid release key public file; re-run with --step=release-key --rotate-release-key (enrolled pp devices must enrol again)"
}

# DEVICE_SERVER_KEYS (approvals) and DEVICE_RELEASE (vault) from the public
# file. Under --dry-run with no file yet it fills placeholders.
DEVICE_SERVER_KEYS=""
DEVICE_RELEASE=""
read_public() {
  local fp
  # A leftover marker: the prod vault may sign with a key this file does not hold.
  if [ "$DRY_RUN" = 0 ] && [ -e "$PUBLIC_NEW" ]; then
    pp_die "$PUBLIC_NEW is left from a release-key run that stopped after putting a key, so the prod vault may hold a key $PUBLIC_FILE does not match; nothing was deployed; run --step=release-key --rotate-release-key first (enrolled pp devices must enrol again)"
  fi
  if [ ! -f "$PUBLIC_FILE" ]; then
    if [ "$DRY_RUN" = 1 ]; then
      echo "(dry run) $PUBLIC_FILE does not exist yet: the release-key step makes it"
      DEVICE_SERVER_KEYS="<{\"$TENANT\":{serverKey,serverKeyId}} from $PUBLIC_FILE>"
      DEVICE_RELEASE="<{\"$TENANT\":{host,keySecret,serverKeyId}} from $PUBLIC_FILE>"
      return 0
    fi
    pp_die "$PUBLIC_FILE is missing: run --step=release-key first"
  fi
  if [ "$DRY_RUN" = 0 ]; then
    fp="$(check_public)"
    echo "release key $fp (from $PUBLIC_FILE)"
  fi
  DEVICE_SERVER_KEYS="$(jq -c --arg t "$TENANT" '{($t): {serverKey: .serverKey, serverKeyId: .serverKeyId}}' "$PUBLIC_FILE")" \
    || pp_die "cannot read $PUBLIC_FILE"
  DEVICE_RELEASE="$(jq -c --arg t "$TENANT" --arg h "$HOST" --arg s "$SECRET_NAME" '{($t): {host: $h, keySecret: $s, serverKeyId: .serverKeyId}}' "$PUBLIC_FILE")" \
    || pp_die "cannot read $PUBLIC_FILE"
}

# The gate between op read and the put (N7): whole_value and VALUE_END are
# the helper's (lib/common.sh); the session and token steps' put lines use them.

# --- steps ------------------------------------------------------------------

step_preflight() {
  local ok=1 infra_ok=1
  if [ "$PP_SECRETS" = pp ]; then
    if [ "$PP_CHILD" = 1 ]; then
      pp_require_tools tofu pnpm node jq curl base64
    else
      pp_require_tools pp tofu pnpm node jq curl base64
    fi
    read_pp_env_file
    if [ -n "$PP_INFRA_REF" ]; then
      echo "$PP_ENV_FILE maps INFRA_CLOUDFLARE_API_TOKEN: tofu runs with the infra token"
    else
      infra_ok=0
      pp_refuse "$PP_ENV_FILE maps no INFRA_CLOUDFLARE_API_TOKEN: tofu runs only with the papers-please-infra token (see infra/README.md, Tokens)" || true
    fi
  else
    pp_require_tools op tofu pnpm node jq curl base64
    if [ -f "$INFRA_ENV" ]; then
      echo "$INFRA_ENV present: tofu runs with the infra token"
    else
      infra_ok=0
      pp_refuse "$INFRA_ENV is missing: tofu runs only with the papers-please-infra token (see infra/README.md, Tokens)" || true
    fi
  fi
  pp_check_configs approvals vault
  echo "no stray wrangler config in or above apps/approvals and apps/vault"
  pp_check_wrangler_env approvals vault || ok=0
  pp_check_tofu_env || ok=0
  [ "$ok" = 1 ] && echo "no variable or .env file that points wrangler or tofu elsewhere"
  check_connect_ref CONNECT_CREDENTIALS_REF "$CREDENTIALS_REF" "$PP_CREDENTIALS_SET" "prod Connect server's credentials file" U6 || ok=0
  check_connect_ref CONNECT_TOKEN_REF "$TOKEN_REF" "$PP_TOKEN_SET" "prod Connect server's Connect token for slot u1" U6 || ok=0
  check_pin || ok=0
  check_vault_id || ok=0
  check_browser_principal || ok=0
  if [ "$PP_CHILD" = 1 ]; then
    [ "$ok" = 1 ] && echo "inputs: the two Connect values pp released, an approver pin and a vault id of the right shape${BROWSER_SET:+, and a browser principal}"
  elif [ "$PP_SECRETS" = pp ]; then
    [ "$ok" = 1 ] && echo "inputs: two vault:// references, an approver pin and a vault id of the right shape${BROWSER_SET:+, and a browser principal}"
  else
    [ "$ok" = 1 ] && echo "inputs: two op:// references, an approver pin and a vault id of the right shape${BROWSER_SET:+, and a browser principal}"
  fi
  cat <<EOF

Before phase D (C21, $RUNBOOK §0), each must be true:
  - phase B's exit checklist is ticked (dev ran this image and these steps)
  - U7's rulings are recorded: D56 accepted for prod, D60(a)/D62(a) and
    D63(b)/D64(g)(2) accepted as risks
  - the prod tenant's minimum device assurance is tpm: a Mac needs the signed
    pp-agent and its Secure Enclave key (U3, branch feat/pp-agent)
  - the prod Connect server and its token are freshly issued, never the
    spike's or dev's (U6); the token lives 90 days, with a reminder (U5)
  - the prod Connect server is scoped to that vault only, its token read-only,
    and the vault holds only entries meant for pp (R15): the owner's device
    scope covers the whole vault (U1)
  - APPROVER_REF is the owner's vault pin from the prod approvals /admin
    page, and CONNECT_VAULT_ID the prod 1Password vault the owner releases
    from: ${PIN:-<APPROVER_REF>} and ${VAULT_ID:-<CONNECT_VAULT_ID>}

EOF
  if [ "$PP_SECRETS" = pp ]; then
    cat <<EOF
From Papers Please (pp run: this whole run is one pp run, one phone
approval), each into one secret of the prod vault Worker over stdin only
(never printed, never in a file or an argv):
  from ${CREDENTIALS_REF:-CONNECT_CREDENTIALS, as pp released it}
    -> base64 -> secret OP_SESSION (the session step)
  from ${TOKEN_REF:-CONNECT_TOKEN, as pp released it}
    -> secret OP_TOKEN_U1, the slot u1 token (the token step)
EOF
  else
    cat <<EOF
From 1Password (op read, on this machine, with your own session), each into
one secret of the prod vault Worker over stdin only (never printed, never in
a variable, a file or an argv):
  from ${CREDENTIALS_REF:-<CONNECT_CREDENTIALS_REF>}
    -> base64 -> secret OP_SESSION (the session step)
  from ${TOKEN_REF:-<CONNECT_TOKEN_REF>}
    -> secret OP_TOKEN_U1, the slot u1 token (the token step)
EOF
  fi
  cat <<EOF
Each is put only when the prod vault lacks it (--rotate-session,
--rotate-token), and the release-key step makes $SECRET_NAME and writes its
public half to $PUBLIC_FILE.

Deploy order: tofu (the prod device bypass and the rate-limit rule), then the
prod approvals Worker (DEVICE_SERVER_KEYS), then the prod vault
(DEVICE_RELEASE, DEVICE_SCOPES for tenant $TENANT), both from the same release
key. Redeploying prod approvals any other way (for example with a plain
wrangler deploy) turns pp off until this script's approvals step runs again.

EOF
  if [ "$ok" = 0 ] || [ "$infra_ok" = 0 ]; then
    [ "$DRY_RUN" = 1 ] && return 0
    pp_die "preflight refused (see above)"
  fi
  confirm_q || pp_die "preflight declined"
}

step_tests() {
  pp_run_local pnpm -r typecheck
  pp_run_local pnpm -r test
  pp_run_local pnpm test:infra
}

step_access() {
  local rc=0
  # pp mode: the tofu variables come from --pp-tfvars (op mode: the op run env files).
  local var_file=""
  if [ "$PP_SECRETS" = pp ]; then
    [ -n "$PP_TFVARS" ] || pp_refuse "the access step in pp mode needs --pp-tfvars=<file>: the tofu variables (see infra/README.md)" || return 0
    var_file="-var-file=$PP_TFVARS"
  fi
  pp_check_tofu_env || true
  run_tofu init
  if [ "$DRY_RUN" = 1 ]; then
    run_tofu plan -detailed-exitcode "${TARGETS[@]}" ${var_file:+"$var_file"} "-out=<plan-file>"
    pp_confirm "Apply this plan?"
    run_tofu apply "<plan-file>"
    return 0
  fi
  WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vault-prod-upgrade.XXXXXX")"
  PLAN_FILE="$WORK_DIR/vault-prod.tfplan"
  run_tofu plan -detailed-exitcode "${TARGETS[@]}" ${var_file:+"$var_file"} "-out=$PLAN_FILE" || rc=$?
  case "$rc" in
    0) echo "no changes: nothing to apply"; return 0 ;;
    2) ;;
    *) pp_die "tofu plan failed (exit $rc)" ;;
  esac
  pp_confirm "Apply this plan?" || pp_die "apply declined; nothing applied"
  run_tofu apply "$PLAN_FILE"
}

step_paste_check() {
  # R13: this step reads the config with a bare node (vault_pasted) and has no
  # wrangler call of its own, so the node names are checked here.
  pp_check_node_env || true
  pp_check_configs vault
  # The account first, in this shell: a bad infra/create-infra-token.sh stops
  # with exit 1 even when the top level also holds a PASTE_ value.
  pp_load_account_id
  if vault_pasted; then
    echo "the top level of apps/vault/wrangler.jsonc references $TOP_IMAGE (prod's own pin)"
    echo "env.dev references ${DEV_IMAGE:-<missing>} (not compared; R60)"
    return 0
  fi
  cat <<EOF

Paste prod's image reference into the top level (production) of the file
named here, commit, then re-run this script:

  in apps/vault/wrangler.jsonc, containers[0].images.connect.image (top level)
    now:  ${TOP_IMAGE:-<missing>}
    want: $REGISTRY/$(pp_account_id)/$IMAGE_NAME@sha256:<64 hex>
  Use an image dev has soaked: env.dev references ${DEV_IMAGE:-<missing>}
  (see $RUNBOOK); the top level may hold no PASTE_ value${TOP_PASTES:+ (now: $TOP_PASTES)}.

EOF
  pp_stop3 "paste-check: the top level of apps/vault/wrangler.jsonc does not reference a $IMAGE_NAME digest" || return 0
}

step_release_key() {
  local have=0 jwk fp put_failed
  pp_check_configs vault
  pp_check_wrangler_env approvals vault || true
  gate_single_step
  if [ "$DRY_RUN" = 1 ]; then
    list_vault_secrets may-create
    echo "(dry run: kept when the prod vault holds $SECRET_NAME and $PUBLIC_FILE exists, unless --rotate-release-key)"
    if [ "$PP_SECRETS" = pp ]; then
      echo "+ node scripts/upgrade/lib/pp-release-key.mjs generate --public-out $PUBLIC_NEW | pnpm --filter @apps/vault exec wrangler secret put $SECRET_NAME"
    else
      echo "+ node scripts/upgrade/lib/pp-release-key.mjs generate --public-out $PUBLIC_NEW | op run --env-file=$OP_ENV_FILE -- pnpm --filter @apps/vault exec wrangler secret put $SECRET_NAME"
    fi
    echo "+ mv $PUBLIC_NEW $PUBLIC_FILE (mode 0644)"
    return 0
  fi
  list_vault_secrets may-create
  pp_has_secret "$SECRET_NAME" && have=1
  if [ -e "$PUBLIC_NEW" ] && [ "$ROTATE_KEY" = 0 ]; then
    pp_die "$PUBLIC_NEW is left from a run that stopped after putting a key, so the prod vault may hold a key $PUBLIC_FILE does not match; re-run with --step=release-key --rotate-release-key (enrolled pp devices must enrol again)"
  fi
  if [ "$have" = 1 ] && [ "$ROTATE_KEY" = 0 ]; then
    [ -f "$PUBLIC_FILE" ] \
      || pp_die "the prod vault holds $SECRET_NAME but $PUBLIC_FILE is missing, so its public key is unknown; re-run with --step=release-key --rotate-release-key (enrolled pp devices must enrol again)"
    fp="$(check_public)"
    echo "$SECRET_NAME already on vault and $PUBLIC_FILE present: kept (--rotate-release-key replaces both)"
    echo "release key $fp"
    return 0
  fi
  rm -f "$PUBLIC_NEW"
  if [ "$PP_SECRETS" = pp ]; then
    echo "+ node scripts/upgrade/lib/pp-release-key.mjs generate --public-out $PUBLIC_NEW | pnpm --filter @apps/vault exec wrangler secret put $SECRET_NAME"
  else
    echo "+ node scripts/upgrade/lib/pp-release-key.mjs generate --public-out $PUBLIC_NEW | op run --env-file=$OP_ENV_FILE -- pnpm --filter @apps/vault exec wrangler secret put $SECRET_NAME"
  fi
  # The private JWK lives only in this variable and on the pipe (printf is a
  # builtin, so it is never in an argv).
  jwk="$(node scripts/upgrade/lib/pp-release-key.mjs generate --public-out "$PUBLIC_NEW")" || {
    rm -f "$PUBLIC_NEW"
    pp_die "key generation failed"
  }
  [ -n "$jwk" ] || {
    rm -f "$PUBLIC_NEW"
    pp_die "key generation gave nothing"
  }
  put_failed=0
  if [ "$PP_SECRETS" = pp ]; then
    if ! printf '%s' "$jwk" | "${PP_PNPM_CF[@]}" --filter @apps/vault exec wrangler secret put "$SECRET_NAME" >/dev/null; then
      put_failed=1
    fi
  else
    if ! printf '%s' "$jwk" | op run --env-file="$OP_ENV_FILE" -- "${PP_PNPM_CF[@]}" --filter @apps/vault exec wrangler secret put "$SECRET_NAME" >/dev/null; then
      put_failed=1
    fi
  fi
  if [ "$put_failed" = 1 ]; then
    jwk=""
    # A failed exit does not prove the upload did not happen. With a public
    # file in place, keep the .new marker: the next run then refuses until a
    # rotation instead of keeping a key the public file may not match. With
    # none (a first run), drop it: the next run either finds no key and makes
    # one, or finds a key with no public file and refuses until a rotation.
    if [ -f "$PUBLIC_FILE" ]; then
      pp_die "the $SECRET_NAME put failed: the prod vault may or may not hold the new key, so $PUBLIC_FILE may not match it ($PUBLIC_NEW is kept as the marker); re-run with --step=release-key --rotate-release-key"
    fi
    rm -f "$PUBLIC_NEW"
    pp_die "the $SECRET_NAME put failed; no public file was written; re-run --step=release-key (it refuses, asking for --rotate-release-key, if the key landed on the prod vault after all)"
  fi
  jwk=""
  echo "+ mv $PUBLIC_NEW $PUBLIC_FILE (mode 0644)"
  mv -f "$PUBLIC_NEW" "$PUBLIC_FILE" \
    || pp_die "cannot move $PUBLIC_NEW to $PUBLIC_FILE after the put; re-run with --step=release-key --rotate-release-key"
  chmod 644 "$PUBLIC_FILE"
  fp="$(check_public)"
  echo "put $SECRET_NAME on vault; its public key is in $PUBLIC_FILE"
  echo "release key $fp"
  if [ "$have" = 1 ]; then
    echo "rotated: every pp device enrolled with the old key refuses releases until it enrols again; the approvals and vault steps deploy the new key's public half"
  fi
}

step_session() {
  pp_check_configs vault
  pp_check_wrangler_env approvals vault || true
  check_connect_ref CONNECT_CREDENTIALS_REF "$CREDENTIALS_REF" "$PP_CREDENTIALS_SET" "prod Connect server's credentials file" U6 || true
  require_pasted || true
  gate_single_step
  list_vault_secrets may-create
  if [ "$DRY_RUN" = 1 ]; then
    echo "(dry run: put only when the prod vault lacks OP_SESSION, unless --rotate-session)"
  elif pp_has_secret OP_SESSION && [ "$ROTATE_SESSION" = 0 ]; then
    echo "OP_SESSION already on vault: kept (--rotate-session replaces it)"
    return 0
  fi
  if [ "$PP_SECRETS" = pp ]; then
    printf '%s\n' "+ printf '%s' \"\$CONNECT_CREDENTIALS\" | base64 | tr -d '\\n' | <whole value or nothing> | pnpm --filter @apps/vault exec wrangler secret put OP_SESSION"
    [ "$DRY_RUN" = 1 ] && return 0
    # The value pp released, from its unexported copy, by printf (a builtin).
    if ! { printf '%s' "$PP_CONNECT_CREDENTIALS" | base64 | tr -d '\n' && printf '\n%s\n' "$VALUE_END"; } | whole_value session "${PP_PNPM_CF[@]}" --filter @apps/vault exec wrangler secret put OP_SESSION >/dev/null; then
      pp_die "the OP_SESSION put did not complete (see above); re-run --step=session --rotate-session"
    fi
    echo "put OP_SESSION on vault"
    return 0
  fi
  printf '%s\n' "+ op read \"${CREDENTIALS_REF:-<CONNECT_CREDENTIALS_REF>}\" | base64 | tr -d '\\n' | <whole value or nothing> | op run --env-file=$OP_ENV_FILE -- pnpm --filter @apps/vault exec wrangler secret put OP_SESSION"
  [ "$DRY_RUN" = 1 ] && return 0
  # One line, exactly as V1's PROD_PUT_SHAPES spells it.
  if ! { op read "$CREDENTIALS_REF" | base64 | tr -d '\n' && printf '\n%s\n' "$VALUE_END"; } | whole_value session op run --env-file="$OP_ENV_FILE" -- "${PP_PNPM_CF[@]}" --filter @apps/vault exec wrangler secret put OP_SESSION >/dev/null; then
    pp_die "the OP_SESSION put did not complete (see above); re-run --step=session --rotate-session"
  fi
  echo "put OP_SESSION on vault"
}

step_token() {
  pp_check_configs vault
  pp_check_wrangler_env approvals vault || true
  check_connect_ref CONNECT_TOKEN_REF "$TOKEN_REF" "$PP_TOKEN_SET" "prod Connect server's Connect token for slot u1" U6 || true
  require_pasted || true
  gate_single_step
  list_vault_secrets may-create
  if [ "$DRY_RUN" = 1 ]; then
    echo "(dry run: put only when the prod vault lacks OP_TOKEN_U1, unless --rotate-token)"
  elif pp_has_secret OP_TOKEN_U1 && [ "$ROTATE_TOKEN" = 0 ]; then
    echo "OP_TOKEN_U1 already on vault: kept (--rotate-token replaces it)"
    return 0
  fi
  if [ "$PP_SECRETS" = pp ]; then
    echo "+ printf '%s' \"\$CONNECT_TOKEN\" | <whole value or nothing> | pnpm --filter @apps/vault exec wrangler secret put OP_TOKEN_U1"
    [ "$DRY_RUN" = 1 ] && return 0
    # The value pp released, from its unexported copy, by printf (a builtin).
    if ! { printf '%s' "$PP_CONNECT_TOKEN" && printf '\n%s\n' "$VALUE_END"; } | whole_value token "${PP_PNPM_CF[@]}" --filter @apps/vault exec wrangler secret put OP_TOKEN_U1 >/dev/null; then
      pp_die "the OP_TOKEN_U1 put did not complete (see above); re-run --step=token --rotate-token"
    fi
    echo "put OP_TOKEN_U1 on vault"
    return 0
  fi
  echo "+ op read \"${TOKEN_REF:-<CONNECT_TOKEN_REF>}\" | <whole value or nothing> | op run --env-file=$OP_ENV_FILE -- pnpm --filter @apps/vault exec wrangler secret put OP_TOKEN_U1"
  [ "$DRY_RUN" = 1 ] && return 0
  # One line, exactly as V1's PROD_PUT_SHAPES spells it.
  if ! { op read "$TOKEN_REF" && printf '\n%s\n' "$VALUE_END"; } | whole_value token op run --env-file="$OP_ENV_FILE" -- "${PP_PNPM_CF[@]}" --filter @apps/vault exec wrangler secret put OP_TOKEN_U1 >/dev/null; then
    pp_die "the OP_TOKEN_U1 put did not complete (see above); re-run --step=token --rotate-token"
  fi
  echo "put OP_TOKEN_U1 on vault"
}

step_approvals() {
  local cfg n
  pp_check_configs approvals
  pp_check_wrangler_env approvals vault || true
  cfg="$(read_approvals_values)" || pp_die "cannot read the top level of apps/approvals/wrangler.jsonc"
  for n in 1 2 3; do
    if pp_has_placeholder "$(printf '%s\n' "$cfg" | sed -n "${n}p")"; then
      pp_refuse "the top level of apps/approvals/wrangler.jsonc has an empty or PASTE_ placeholder value: paste the prod approvals values (VAPID public key, Access teamDomain and aud) and deploy the prod approvals Worker first; nothing was deployed" || return 0
    fi
  done
  # The approvals Worker trusts teamDomain as the token issuer: refuse anything but a team origin.
  if ! infra/modules/approvals/access/check.sh --is-team-domain "$(printf '%s\n' "$cfg" | sed -n 2p)"; then
    pp_refuse "the prod teamDomain in apps/approvals/wrangler.jsonc is not a team origin; nothing was deployed" || return 0
  fi
  gate_single_step
  read_public
  pp_deploy "${APPROVALS_WRANGLER[@]}" deploy -c "$APPROVALS_CONFIG" --var "DEVICE_SERVER_KEYS:$DEVICE_SERVER_KEYS"
}

step_vault() {
  local device_scopes consumers scopes ok=1 n
  local browser_vars=()
  pp_check_configs vault
  pp_check_wrangler_env approvals vault || true
  require_pasted || true
  check_pin || ok=0
  check_vault_id || ok=0
  # A malformed principal deploys nothing (dry run: says so, prints no deploy).
  check_browser_principal || return 0
  # require_pasted read the config above: TOP_ROUTE is set.
  if [ "$TOP_ROUTE" != 1 ]; then
    pp_refuse "the top level of apps/vault/wrangler.jsonc has no route \"$DEVICE_ROUTE\" (C19, VB-17): without it no device release reaches the prod vault; use a tree that has it" || ok=0
  fi
  gate_single_step
  list_vault_secrets
  if [ "$DRY_RUN" = 0 ]; then
    for n in "$SECRET_NAME" OP_SESSION OP_TOKEN_U1; do
      pp_has_secret "$n" || pp_die "the prod vault has no $n secret: run the release-key, session and token steps first (without it every device release is unavailable)"
    done
    echo "$SECRET_NAME, OP_SESSION and OP_TOKEN_U1 are on vault"
  fi
  read_public
  # C19: the owner's device scope, slot u1 of the prod Connect server, in the prod vault.
  device_scopes="$(jq -nc --arg t "$TENANT" --arg p "${PIN:-<APPROVER_REF>}" --arg ns "${VAULT_ID:-<CONNECT_VAULT_ID>}" \
    '{($t): {($p): {slot: "u1", adapter: "onepassword-connect", user: "owner", container: {endpoint: "https://connect.internal", namespace: $ns}}}}')" \
    || pp_die "cannot build DEVICE_SCOPES"
  # codemode-mcp's prod browser provider: a consumer of tenant your-tenant whose
  # principal has the owner's device scope, pinned to the owner (jq takes the
  # principal, the pin and the vault id as data).
  if [ -n "$BROWSER_SET" ]; then
    consumers="$(jq -nc --arg t "$TENANT" '{browser: {tenant: $t, provider: "browser"}}')" \
      || pp_die "cannot build CONSUMERS"
    scopes="$(jq -nc --arg p "$BROWSER_P" --arg pin "${PIN:-<APPROVER_REF>}" --arg ns "${VAULT_ID:-<CONNECT_VAULT_ID>}" \
      '{browser: {($p): {slot: "u1", adapter: "onepassword-connect", user: "owner", approverRef: $pin, container: {endpoint: "https://connect.internal", namespace: $ns}}}}')" \
      || pp_die "cannot build SCOPES"
    browser_vars=(--var "CONSUMERS:$consumers" --var "SCOPES:$scopes")
  else
    echo "BROWSER_PRINCIPAL is not set: browser is left out of the prod vault's CONSUMERS and SCOPES (both stay \"{}\"), so every browser release stays refused; re-run with BROWSER_PRINCIPAL=<the principalId of browser's first AUDIT line> to add it"
  fi
  [ "$ok" = 1 ] || [ "$DRY_RUN" = 1 ] || pp_die "vault step refused (see above)"
  pp_deploy "${VAULT_WRANGLER[@]}" deploy -c "$VAULT_CONFIG" \
    --var "DEVICE_RELEASE:$DEVICE_RELEASE" --var "DEVICE_SCOPES:$device_scopes" ${browser_vars[@]+"${browser_vars[@]}"}
}

# One anonymous POST to the prod host: no ~/.curlrc (-q), no proxy, no
# credential, a JSON body of {}. Sets CURL_STATUS and CURL_BODY; prints
# neither.
CURL_STATUS=""
CURL_BODY=""
probe_post() {
  local out
  echo "+ curl -q --noproxy '*' -s --max-time 10 -X POST -H 'content-type: application/json' --data '{}' -w ' %{http_code}' https://$HOST$1"
  [ "$DRY_RUN" = 1 ] && return 0
  out="$(curl -q --noproxy '*' -s --max-time 10 -X POST -H 'content-type: application/json' --data '{}' -w ' %{http_code}' "https://$HOST$1" || true)"
  CURL_STATUS="${out##* }"
  CURL_BODY="${out% *}"
}

# One anonymous GET to the prod host; sets CURL_STATUS only.
probe_get() {
  local out
  echo "+ curl -q --noproxy '*' -s --max-time 10 -o /dev/null -w '%{http_code}' https://$HOST$1"
  [ "$DRY_RUN" = 1 ] && return 0
  out="$(curl -q --noproxy '*' -s --max-time 10 -o /dev/null -w '%{http_code}' "https://$HOST$1" || true)"
  CURL_STATUS="${out%% *}"
}

step_check() {
  local ok=1 raw n p apps feature reason
  pp_check_configs vault
  pp_check_wrangler_env approvals vault || true
  # Run alone, the check may find a Worker vault that does not exist yet.
  if [ -n "$ONLY_STEP" ]; then list_vault_secrets may-create; else list_vault_secrets; fi
  if [ "$DRY_RUN" = 1 ]; then
    pp_run_remote "${VAULT_WRANGLER[@]}" containers list --json -c "$VAULT_CONFIG"
    probe_post /device/v1/hello
    probe_post /device/v1/release
    for p in /v1/vaults /heartbeat /health; do probe_get "$p"; done
    return 0
  fi
  for n in OP_SESSION OP_TOKEN_U1 "$SECRET_NAME"; do
    if pp_has_secret "$n"; then echo "$n is on vault"; else echo "FAIL: $n is not on vault"; ok=0; fi
  done
  # The account lists every container application. wrangler names them
  # <worker>-<class>[-<env>], so the prod vault's start with the top-level
  # Worker's name and a dash, and the dev Worker's (whose name starts the same
  # way) with its own name and a dash; both names come from the config.
  read_vault_config
  [ "$TOP_NAME" = vault ] || pp_die "the top level of apps/vault/wrangler.jsonc is not the Worker vault"
  echo "+ $(pp_shown_cf "${VAULT_WRANGLER[@]}" containers list --json -c "$VAULT_CONFIG")"
  raw="$(pp_remote_capture "${VAULT_WRANGLER[@]}" containers list --json -c "$VAULT_CONFIG")" || pp_die "wrangler containers list failed"
  raw="$(printf '%s\n' "$raw" | sed -n '/^[[:space:]]*\[/,$p')"
  apps="$(printf '%s\n' "$raw" | jq -c --arg top "$TOP_NAME-" --arg dev "$DEV_NAME-" 'if type == "array" then [.[] | select(type == "object") | .name | strings | ascii_downcase | select(startswith($top) and (startswith($dev) | not))] else error("not a list") end')" \
    || pp_die "cannot parse the containers list"
  if [ "$apps" = "[\"$APP_NAME\"]" ]; then
    echo "one container application $APP_NAME"
  else
    echo "FAIL: the prod vault's container applications are $apps (want [\"$APP_NAME\"])"
    ok=0
  fi
  probe_post /device/v1/hello
  feature="$(printf '%s' "$CURL_BODY" | jq -r 'if type == "object" and (.features | type) == "array" and (.features | index("pp-v1")) != null then "pp-v1" else empty end' 2>/dev/null || true)"
  if [ "$CURL_STATUS" = 200 ] && [ "$feature" = pp-v1 ]; then
    echo "POST /device/v1/hello: 200 pp-v1"
  else
    echo "FAIL: POST /device/v1/hello: $CURL_STATUS${feature:+ $feature}, want 200 announcing pp-v1"
    ok=0
  fi
  probe_post /device/v1/release
  reason="$(printf '%s' "$CURL_BODY" | jq -r 'if type == "object" and .error == "unauthorized" and .reason == "invalid_signature" then "invalid_signature" else empty end' 2>/dev/null || true)"
  if [ "$CURL_STATUS" = 401 ] && [ "$reason" = invalid_signature ]; then
    echo "POST /device/v1/release (unsigned): 401 invalid_signature"
  else
    echo "FAIL: POST /device/v1/release (unsigned): $CURL_STATUS, want 401 invalid_signature"
    ok=0
  fi
  for p in /v1/vaults /heartbeat /health; do
    probe_get "$p"
    case "$CURL_STATUS" in
      302) echo "GET $p: 302 (not served by the vault: the approvals site's Access gate redirects to its login)" ;;
      *) echo "FAIL: GET $p: ${CURL_STATUS:-no answer}, want 302 (the Access gate's redirect; a 401 or 403 could be the vault's own)"; ok=0 ;;
    esac
  done
  [ "$ok" = 1 ] || pp_die "check failed (see FAIL lines above)"
}

# --- main -------------------------------------------------------------------

# pp mode's parent: when a step needs a secret, everything runs inside one pp
# run (run_under_pp exits with its status; a dry run prints it and goes on).
if [ "$PP_SECRETS" = pp ] && [ "$PP_CHILD" = 0 ]; then
  if [ "$PP_NEED_DEPLOY$PP_NEED_INFRA$PP_NEED_CREDENTIALS$PP_NEED_TOKEN" != 0000 ]; then
    run_under_pp
  fi
fi

n=0
for step in $STEPS; do
  n=$((n + 1))
  if [ -n "$ONLY_STEP" ] && [ "$step" != "$ONLY_STEP" ]; then continue; fi
  echo "=== $n. $step …"
  case "$step" in
    preflight) step_preflight ;;
    tests) step_tests ;;
    access) step_access ;;
    paste-check) step_paste_check ;;
    release-key) step_release_key ;;
    session) step_session ;;
    token) step_token ;;
    approvals) step_approvals ;;
    vault) step_vault ;;
    check) step_check ;;
  esac
done

if [ -z "$ONLY_STEP" ]; then
  echo
  echo "Next: $RUNBOOK"
fi
exit 0
