#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# 2026-11-24 phase 4b: the server side of pp on approvals-dev and vault-dev
# (the dev release-signing key, DEVICE_SERVER_KEYS, DEVICE_RELEASE and
# DEVICE_SCOPES) — plan P4B-19, D20, D37, D45, D48.
#
# Usage: [APPROVER_REF=<pin>] [BROWSER_DEV_PRINCIPAL=<principal>] scripts/upgrade/device-dev.sh [options]
#
#   APPROVER_REF          the owner's vault pin from approvals-dev's /admin
#                         page (32 lower-case hex, as for the phase-3 script);
#                         the vault step needs it
#   BROWSER_DEV_PRINCIPAL optional: codemode-mcp's browser-dev principal, the
#                         principalId of browser-dev's first AUDIT line (1 to
#                         256 printable ASCII characters, no quote or
#                         backslash); the vault step renames vault-dev's
#                         PASTE_BROWSER_DEV_PRINCIPAL SCOPES key to it. Unset,
#                         browser-dev's scope is left out of the deployed
#                         SCOPES and every browser-dev release is refused
#
#   --dry-run             print every command and run nothing remote; no
#                         confirmations are asked, no key is made and no
#                         file is written
#   --step=<name>         run one step only: preflight, tests, release-key,
#                         approvals, vault
#   --rotate-release-key  make a new release key even when vault-dev holds
#                         one: every pp device enrolled with the old key
#                         refuses releases until it enrols again
#   --yes                 answer the preflight question yes (it is asked by
#                         preflight, and by --step=<name> for each step that
#                         changes something remote: release-key, approvals,
#                         vault)
#   --help                print this header
#
# Steps, in order (design §8.4 rule 1: approvals, then vault), each safe to
# re-run:
#   1. preflight    tools present; no stray wrangler.json, wrangler.toml or
#                   .wrangler/deploy/config.json in or above apps/approvals
#                   and apps/vault; refuses while env.dev of
#                   apps/approvals/wrangler.jsonc holds a PASTE_ placeholder;
#                   prints the tofu apply reminder for the /device/v1/*
#                   Access bypass (P4B-04; never run here) and asks; then
#                   refuses (exit 3) while env.dev of apps/vault/wrangler.jsonc
#                   holds a PASTE_ placeholder other than PASTE_APPROVER_REF
#                   and PASTE_BROWSER_DEV_PRINCIPAL (the vault step's check,
#                   so a full run stops before anything remote)
#   2. tests        pnpm -r typecheck, pnpm -r test (local)
#   3. release-key  lists vault-dev's secrets; when PP_RELEASE_KEY_DEV is
#                   absent, or with --rotate-release-key, makes a P-256 key
#                   in memory (scripts/upgrade/lib/pp-release-key.mjs), pipes
#                   its private JWK into vault-dev's PP_RELEASE_KEY_DEV
#                   secret and writes the public point and its id to
#                   apps/vault/.pp-release-key.public.dev (mode 0644,
#                   gitignored, not secret); otherwise keeps both. Prints the
#                   key's fingerprint, for pp enrol --server-key
#   4. approvals    deploys approvals-dev with
#                   --var DEVICE_SERVER_KEYS:{"your-tenant-dev":{serverKey,serverKeyId}}
#                   from the public file (refused while a PASTE_ remains)
#   5. vault        refuses (exit 3) while env.dev of apps/vault/wrangler.jsonc
#                   holds a PASTE_ placeholder other than PASTE_APPROVER_REF
#                   and PASTE_BROWSER_DEV_PRINCIPAL in any value (today:
#                   PASTE_CONNECT_IMAGE, pasted after the image step of
#                   scripts/upgrade/vault-connect-dev.sh);
#                   refuses unless APPROVER_REF is 32 lower-case hex,
#                   BROWSER_DEV_PRINCIPAL (when set) is well formed, the
#                   vault config has the /device/v1/release route (P4B-14)
#                   and vault-dev holds PP_RELEASE_KEY_DEV; deploys vault-dev
#                   with --var SCOPES:… with every entry pinned to
#                   APPROVER_REF and browser-dev's key renamed to
#                   BROWSER_DEV_PRINCIPAL (or its scope left out while that
#                   is unset), exactly as the phase-3 script does, plus
#                   --var DEVICE_RELEASE:… and --var DEVICE_SCOPES:… (the
#                   owner's SCOPES entry's slot, adapter, user and container,
#                   for the same approver: every entry is the same scope)
# Then: docs/runbooks/phase-4b-pp-check.md.
#
# The committed configs keep DEVICE_SERVER_KEYS, DEVICE_RELEASE and
# DEVICE_SCOPES at "{}" (pp off) and are never written: re-running the
# phase-1 or phase-3 deploy turns pp off again (D45; fail closed), and
# re-running this script's approvals and vault steps turns it back on.
#
# Every command that reaches Cloudflare runs as
#   op run --env-file=/path/to/codemode-mcp/infra/.env -- <command>
# and every wrangler command names its app's wrangler.jsonc with -c. The
# private key travels on stdin only: it is never printed, never in argv and
# never in a file. No step deletes anything, and no step runs tofu.
#
# Refused before anything remote, on a full run and every step, also under
# --yes (the shared helper's guard): any name in PP_WRANGLER_ENV_NAMES
# (lib/common.sh: the variables that retarget wrangler, and a Cloudflare
# account id or credential) set in the environment, even empty; a .env or
# .env.* file (in any case) in apps/approvals or apps/vault.
#
# Refused before anything at all, --dry-run included (exit 1): tracing
# (the -x option, or xtrace or verbose in an exported SHELLOPTS); allexport
# or noglob; and a set BASH_ENV or ENV.
#
# Exit codes: 0 done, 1 a step failed or was declined, 2 bad usage, 3 a
# placeholder in env.dev of apps/vault/wrangler.jsonc must be pasted first;
# 129/130/143 hangup, interrupt or terminate.
# Targets macOS /bin/bash 3.2.

set -euo pipefail
case "$0" in */*) ;; *) echo "error: run this script by its path (such as ./$0), not by a bare name" >&2; exit 1 ;; esac
# By path only: run by a bare name through PATH, $0 has no slash, dirname "$0"
# is ".", and the source line below would read a file in the current directory.
# The shared helper. Sourcing it refuses tracing (it would print the release
# key's private JWK), allexport and noglob, and a set BASH_ENV or ENV, before
# anything else; it un-exports SHELLOPTS, unsets CDPATH, starts DRY_RUN and
# ASSUME_YES at 0 and sets OP_ENV_FILE.
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

# Kept for the two release-key failure lines, whose text names the put (no
# line that holds those words changes); everything else calls pp_die.
die() {
  pp_die "$@"
}

KEYGEN="scripts/upgrade/lib/pp-release-key.mjs"
PUBLIC_FILE="apps/vault/.pp-release-key.public.dev"
# Exists only between a release-key put and its rename: a leftover means
# vault-dev may hold a key the public file does not match. Gitignored by the
# .pp-release-key.public* pattern.
PUBLIC_NEW="$PUBLIC_FILE.new"
SECRET_NAME="PP_RELEASE_KEY_DEV"
TENANT="your-tenant-dev"
HOST="approve-your-tenant-dev.example.com"
DEVICE_ROUTE="$HOST/device/v1/release"
RUNBOOK="docs/runbooks/phase-4b-pp-check.md"
STEPS="preflight tests release-key approvals vault"
APPS="approvals vault"

DRY_RUN=0
ONLY_STEP=""
ROTATE_KEY=0
ASSUME_YES=0

for arg in "$@"; do
  case "$arg" in
    --help | -h) pp_usage; exit 0 ;;
    --dry-run) DRY_RUN=1 ;;
    --rotate-release-key) ROTATE_KEY=1 ;;
    --yes) ASSUME_YES=1 ;;
    --step=*)
      ONLY_STEP="${arg#--step=}"
      case " $STEPS " in
        *" $ONLY_STEP "*) ;;
        *) echo "unknown argument: $arg (steps: $STEPS)" >&2; exit 2 ;;
      esac
      ;;
    *) echo "unknown argument: $arg (see --help)" >&2; exit 2 ;;
  esac
done

# The release key's private JWK is held in jwk. Under bash 3.2 a "local jwk"
# keeps the export flag of a jwk the operator's shell exported, which would
# hand the key to every child; unset here, it is never exported.
unset jwk

cd "$(dirname "$0")/../.."
ROOT="$(pwd -P)"
APPROVALS_CONFIG="$ROOT/apps/approvals/wrangler.jsonc"
VAULT_CONFIG="$ROOT/apps/vault/wrangler.jsonc"
APPROVALS_WRANGLER=(pnpm --filter @apps/approvals exec wrangler)
VAULT_WRANGLER=(pnpm --filter @apps/vault exec wrangler)

pp_traps

# --- checks and readers -------------------------------------------------------

# env.dev of the approvals config (everything from its "env" key on, comment
# lines left out) must hold no PASTE_ placeholder: the phase-1 exit pasted
# them. The top level (production) keeps its own placeholders. Under
# --dry-run it says so and returns 1 instead of stopping.
check_no_paste() {
  local dev
  dev="$(sed -n '/^[[:space:]]*"env"[[:space:]]*:/,$p' "$APPROVALS_CONFIG" | grep -v '^[[:space:]]*//' || true)"
  [ -n "$dev" ] || pp_die "cannot find env.dev in apps/approvals/wrangler.jsonc"
  case "$dev" in
    *PASTE_*)
      pp_refuse "env.dev in apps/approvals/wrangler.jsonc still holds a PASTE_ placeholder: finish the phase-1 exit (docs/runbooks/phase-1-phone-check.md) first; nothing was deployed"
      return 1
      ;;
  esac
  echo "no PASTE_ placeholder in env.dev of apps/approvals/wrangler.jsonc"
}

# vault-backend VB-07: env.dev of the vault config may hold no PASTE_
# placeholder but PASTE_APPROVER_REF and PASTE_BROWSER_DEV_PRINCIPAL (which
# check_vault_pin replaces or leaves out), in any
# value (a JSON-string var such as SCOPES included). The committed
# PASTE_CONNECT_IMAGE stays until the dev Connect script's image step prints
# the reference to paste; deploying around it is that script's job. Values
# are read with node from the parsed JSONC (comments dropped), never grepped.
# Refuses with exit 3 (paste needed) before any remote call. Under --dry-run
# it reads nothing (no node) and says what a real run checks.
VAULT_CONNECT_SCRIPT="scripts/upgrade/vault-connect-dev.sh"
check_vault_no_paste() {
  local found
  if [ "$DRY_RUN" = 1 ]; then
    echo "(dry run) would refuse (exit 3) while env.dev of apps/vault/wrangler.jsonc holds a PASTE_ placeholder other than PASTE_APPROVER_REF and PASTE_BROWSER_DEV_PRINCIPAL"
    return 0
  fi
  # The program is JavaScript: its ${…} are template literals, not shell expansions.
  # shellcheck disable=SC2016
  found="$(node -e "$PP_JSONC_JS"'const dev = JSON.parse(out).env?.dev;
if (typeof dev !== "object" || dev === null) process.exit(1);
const hits = [];
const walk = (v, path) => {
  if (typeof v === "string") {
    for (const m of new Set(v.match(/PASTE_[A-Za-z0-9_]*/g) ?? [])) if (m !== "PASTE_APPROVER_REF" && m !== "PASTE_BROWSER_DEV_PRINCIPAL") hits.push(`env.dev${path} holds ${m}`);
  } else if (Array.isArray(v)) v.forEach((x, k) => walk(x, `${path}[${k}]`));
  else if (typeof v === "object" && v !== null) for (const [k, x] of Object.entries(v)) { if (k.includes("PASTE_")) hits.push(`env.dev${path} has the key ${k}`); walk(x, `${path}.${k}`); }
};
walk(dev, "");
process.stdout.write(hits.join("\n"));
' "$VAULT_CONFIG")" || pp_die "cannot read env.dev of apps/vault/wrangler.jsonc"
  if [ -z "$found" ]; then
    echo "no PASTE_ placeholder but PASTE_APPROVER_REF and PASTE_BROWSER_DEV_PRINCIPAL in env.dev of apps/vault/wrangler.jsonc"
    return 0
  fi
  {
    echo "error: env.dev of apps/vault/wrangler.jsonc still holds a placeholder:"
    printf '  %s\n' "$found"
    echo "paste the value and commit it (the image reference comes from the image step of $VAULT_CONNECT_SCRIPT, which deploys vault-dev with its Container); nothing was deployed"
  } >&2
  exit 3
}

# M1-a F5: env.dev's Connect image must be a digest reference into the
# account's vault-connect repository (the account of
# infra/create-infra-token.sh, loaded before the first step), as the dev
# Connect script requires: another account's image, another repository in
# ours, a tag or another registry would receive the dev Connect session
# secret. Stops with exit 3 before any remote call. Under --dry-run it reads
# nothing (no node) and says what a real run checks.
check_vault_image() {
  local image repo="registry.cloudflare.com/$PP_ACCOUNT_ID/vault-connect"
  if [ "$DRY_RUN" = 1 ]; then
    echo "(dry run) would stop with exit 3 unless env.dev's image is a digest reference in $repo"
    return 0
  fi
  image="$(node -e "$PP_JSONC_JS"'const image = JSON.parse(out).env?.dev?.containers?.[0]?.images?.connect?.image ?? "";
if (typeof image !== "string" || /[\n\r]/.test(image)) process.exit(1);
process.stdout.write(image);
' "$VAULT_CONFIG")" || pp_die "cannot read env.dev's image in apps/vault/wrangler.jsonc"
  if pp_is_account_image "$image" vault-connect; then
    echo "env.dev's image is a digest reference in $repo"
    return 0
  fi
  pp_stop3 "env.dev of apps/vault/wrangler.jsonc has no digest reference for the image in $repo: paste the one the image step of $VAULT_CONNECT_SCRIPT prints, commit, re-run; nothing was deployed"
}

# vault-dev's secret names, one per line, into the helper's SECRET_NAMES
# (never values: wrangler lists names only). Under --dry-run it only prints
# the command and lists nothing, so each caller decides nothing from it
# there (its own dry-run branch).
list_vault_secrets() {
  pp_list_secret_names "${VAULT_WRANGLER[@]}" secret list --env dev --format json -c "$VAULT_CONFIG"
}

# Validates the public file and prints "fingerprint XXXX-…" (PROTOCOL §5).
check_public() {
  node "$KEYGEN" check "$PUBLIC_FILE" || pp_die "$PUBLIC_FILE is not a valid release key public file; re-run with --step=release-key --rotate-release-key (enrolled pp devices must enrol again)"
}

# DEVICE_SERVER_KEYS (approvals) and DEVICE_RELEASE (vault) from the public
# file, and prints its fingerprint. Under --dry-run with no file yet it
# fills placeholders, and it never runs node.
DEVICE_SERVER_KEYS=""
DEVICE_RELEASE=""
read_public() {
  local fp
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

# --- steps ------------------------------------------------------------------

step_preflight() {
  pp_require_tools op pnpm node jq
  # Word splitting is wanted: APPS is a fixed word list.
  # shellcheck disable=SC2086
  pp_check_configs $APPS
  echo "no stray wrangler config in or above apps/{${APPS// /,}}"
  check_no_paste || true
  cat <<EOF

P4B-04: the Access bypass application for /device/v1/* (Cloudflare Access,
infra/modules/approvals/access/main.tf) must be applied before pp can reach
either Worker; without it Access answers every device call with its login.
This script never runs tofu. Apply it yourself, reading the plan first:
    op run --env-file=$OP_ENV_FILE -- tofu -chdir=infra plan -target=module.approvals_your_tenant_dev
    op run --env-file=$OP_ENV_FILE -- tofu -chdir=infra apply -target=module.approvals_your_tenant_dev
($RUNBOOK §0 has the check.)

Deploy order: approvals-dev first (DEVICE_SERVER_KEYS), then vault-dev
(DEVICE_RELEASE, DEVICE_SCOPES), both from the same release key. vault-dev
must already run with its Connect Container: the dev Connect script
($VAULT_CONNECT_SCRIPT) deployed it and put the dev Connect token and
session secret on it. The owner's vault pin must be known (APPROVER_REF).

D45: the committed configs keep the device vars at "{}". A later phase-1 or
phase-3 deploy turns pp off again (fail closed); re-run this script's
approvals and vault steps to turn it back on.

EOF
  confirm_q || pp_die "preflight declined"
  # After the question, so a declined preflight runs nothing; before any step
  # that reaches Cloudflare, so a full run that would end refused at the vault
  # step stops here instead of after the release-key and approvals steps.
  check_vault_no_paste
  check_vault_image
}

# The preflight question; --yes answers it.
confirm_q() {
  pp_confirm_yes_first "Is the phase-3 exit done and the /device/v1/* Access bypass applied (P4B-04)?"
}

# A step that changes something remote, run alone with --step, still asks
# (preflight did not run).
gate_single_step() {
  [ -n "$ONLY_STEP" ] || return 0
  confirm_q || pp_die "--step=$ONLY_STEP declined (--yes answers it)"
}

step_tests() {
  pp_run_local pnpm -r typecheck
  pp_run_local pnpm -r test
}

step_release_key() {
  local have=0 jwk fp
  pp_check_configs vault
  gate_single_step
  if [ "$DRY_RUN" = 1 ]; then
    list_vault_secrets
    echo "(dry run: kept when vault-dev holds $SECRET_NAME and $PUBLIC_FILE exists, unless --rotate-release-key)"
    echo "+ node $KEYGEN generate --public-out $PUBLIC_NEW | op run --env-file=$OP_ENV_FILE -- ${VAULT_WRANGLER[*]} secret put $SECRET_NAME --env dev -c $VAULT_CONFIG"
    echo "+ mv $PUBLIC_NEW $PUBLIC_FILE (mode 0644)"
    return 0
  fi
  list_vault_secrets
  pp_has_secret "$SECRET_NAME" && have=1
  if [ -e "$PUBLIC_NEW" ] && [ "$ROTATE_KEY" = 0 ]; then
    pp_die "$PUBLIC_NEW is left from a run that stopped after putting a key, so vault-dev may hold a key $PUBLIC_FILE does not match; re-run with --step=release-key --rotate-release-key (enrolled pp devices must enrol again)"
  fi
  if [ "$have" = 1 ] && [ "$ROTATE_KEY" = 0 ]; then
    [ -f "$PUBLIC_FILE" ] \
      || pp_die "vault-dev holds $SECRET_NAME but $PUBLIC_FILE is missing, so its public key is unknown; re-run with --step=release-key --rotate-release-key (enrolled pp devices must enrol again)"
    fp="$(check_public)"
    echo "$SECRET_NAME already on vault-dev and $PUBLIC_FILE present: kept (--rotate-release-key replaces both)"
    echo "release key $fp"
    return 0
  fi
  rm -f "$PUBLIC_NEW"
  echo "+ node $KEYGEN generate --public-out $PUBLIC_NEW | op run --env-file=$OP_ENV_FILE -- ${VAULT_WRANGLER[*]} secret put $SECRET_NAME --env dev -c $VAULT_CONFIG"
  # The private JWK lives only in this variable and on the pipe (printf is a
  # builtin, so it is never in an argv).
  jwk="$(node "$KEYGEN" generate --public-out "$PUBLIC_NEW")" || {
    rm -f "$PUBLIC_NEW"
    pp_die "key generation failed"
  }
  [ -n "$jwk" ] || {
    rm -f "$PUBLIC_NEW"
    pp_die "key generation gave nothing"
  }
  if ! printf '%s' "$jwk" | op run --env-file="$OP_ENV_FILE" -- "${PP_PNPM_CF[@]}" "${VAULT_WRANGLER[@]:1}" secret put "$SECRET_NAME" --env dev -c "$VAULT_CONFIG" >/dev/null; then
    jwk=""
    # A failed exit does not prove the upload did not happen. With a public
    # file in place, keep the .new marker: the next run then refuses until a
    # rotation instead of keeping a key the public file may not match. With
    # none (a first run), drop it: the next run either finds no key and makes
    # one, or finds a key with no public file and refuses until a rotation.
    if [ -f "$PUBLIC_FILE" ]; then
      die "secret put $SECRET_NAME failed: vault-dev may or may not hold the new key, so $PUBLIC_FILE may not match it ($PUBLIC_NEW is kept as the marker); re-run with --step=release-key --rotate-release-key"
    fi
    rm -f "$PUBLIC_NEW"
    die "secret put $SECRET_NAME failed; no public file was written; re-run --step=release-key (it refuses, asking for --rotate-release-key, if the key landed on vault-dev after all)"
  fi
  jwk=""
  echo "+ mv $PUBLIC_NEW $PUBLIC_FILE (mode 0644)"
  mv -f "$PUBLIC_NEW" "$PUBLIC_FILE" \
    || pp_die "cannot move $PUBLIC_NEW to $PUBLIC_FILE after the put; re-run with --step=release-key --rotate-release-key"
  chmod 644 "$PUBLIC_FILE"
  fp="$(check_public)"
  echo "put $SECRET_NAME on vault-dev; its public key is in $PUBLIC_FILE"
  echo "release key $fp"
  if [ "$have" = 1 ]; then
    echo "rotated: every pp device enrolled with the old key refuses releases until it enrols again; the approvals and vault steps deploy the new key's public half"
  fi
}

step_approvals() {
  pp_check_configs approvals
  check_no_paste || return 0
  gate_single_step
  read_public
  pp_deploy "${APPROVALS_WRANGLER[@]}" deploy --env dev -c "$APPROVALS_CONFIG" --var "DEVICE_SERVER_KEYS:$DEVICE_SERVER_KEYS"
}

# vault-dev's SCOPES entries must pin the owner's approverRef (P3-14). The
# committed wrangler.jsonc keeps the placeholder PASTE_APPROVER_REF in every
# entry; the operator gives the pin in APPROVER_REF and the deploy supplies
# the pinned SCOPES with --var, exactly as the phase-3 script does (the same
# function). browser-dev's entry is keyed by PASTE_BROWSER_DEV_PRINCIPAL
# (plan F6): renamed to BROWSER_DEV_PRINCIPAL when that is set, left out
# while it is unset. Sets VAULT_SCOPES and VAULT_PIN. Refuses (dry run: says
# so and skips the vault step) while APPROVER_REF is not 32 lower-case hex or
# a set BROWSER_DEV_PRINCIPAL is malformed.
VAULT_SCOPES=""
VAULT_PIN=""
VAULT_PIN_OK=0
check_vault_pin() {
  local hint="sign in to approvals-dev's /admin page, copy the owner's \"Vault pin\", then re-run with APPROVER_REF=<pin> ($RUNBOOK §1)"
  local pin="${APPROVER_REF:-}" principal="${BROWSER_DEV_PRINCIPAL-}" principal_set="${BROWSER_DEV_PRINCIPAL+1}" lines line raw n
  VAULT_PIN_OK=0
  VAULT_SCOPES=""
  VAULT_PIN=""
  # The pattern is anchored by case, so a newline or any other byte fails.
  if [ "${#pin}" != 32 ] || ! (
    LC_ALL=C
    case "$pin" in *[!0-9a-f]*) exit 1 ;; esac
  ); then
    pp_refuse "APPROVER_REF is not set to the owner's vault pin (32 lower-case hex): $hint" || return 0
  fi
  # browser-dev's principal (plan F6), only when set: 1 to 256 printable ASCII
  # characters (LIMITS.principal), no quote or backslash, no space at either
  # end, not a placeholder.
  # Never echoed.
  if [ -n "$principal_set" ] && ! (
    LC_ALL=C
    [ "${#principal}" -ge 1 ] && [ "${#principal}" -le 256 ] || exit 1
    case "$principal" in *[![:print:]]* | *'"'* | *\\* | *PASTE_* | ' '* | *' ') exit 1 ;; esac
  ); then
    pp_refuse "BROWSER_DEV_PRINCIPAL is not a principal (1 to 256 printable ASCII characters, no quote or backslash, no space at either end): set it to the principalId of browser-dev's first AUDIT line (npx wrangler tail browser-dev), or unset it to leave browser-dev's scope out" || return 0
  fi
  # The committed vault-dev SCOPES: the one config line that holds the quoted
  # placeholder (the backslashes are literal: it sits in an escaped JSON string).
  lines="$(grep -F '\"approverRef\":\"PASTE_APPROVER_REF\"' "$VAULT_CONFIG" || true)"
  n="$(printf '%s' "$lines" | grep -c '^' || true)"
  [ "$n" = 1 ] || pp_die "apps/vault/wrangler.jsonc must hold vault-dev's SCOPES, with its PASTE_APPROVER_REF placeholders, on exactly one line (found $n lines); the pin comes from APPROVER_REF, not the file: restore the committed config"
  line="$(printf '%s\n' "$lines" | sed -n 's/^[[:space:]]*\("SCOPES":[[:space:]]*".*"\)[[:space:]]*,\{0,1\}[[:space:]]*$/\1/p')"
  [ -n "$line" ] || pp_die "cannot find vault-dev's SCOPES in apps/vault/wrangler.jsonc"
  raw="$(printf '{%s}' "$line" | jq -r '.SCOPES | if type == "string" then . else error("not a string") end')" \
    || pp_die "cannot read vault-dev's SCOPES in apps/vault/wrangler.jsonc"
  # Every entry is the owner's (the same owner and tenant give the same pin):
  # every approverRef is the placeholder, there is at least one, and the
  # placeholder is nowhere else.
  n="$(printf '%s' "$raw" | jq '[.. | objects | select(has("approverRef")) | .approverRef] as $r | if ($r | length) >= 1 and all($r[]; . == "PASTE_APPROVER_REF") and ([tojson | scan("PASTE_APPROVER_REF")] | length) == ($r | length) then 1 else 0 end')" \
    || pp_die "vault-dev's SCOPES in apps/vault/wrangler.jsonc is not JSON"
  [ "$n" = 1 ] || pp_die "every approverRef in vault-dev's SCOPES must be PASTE_APPROVER_REF in the committed config, and the placeholder nowhere else; the pin comes from APPROVER_REF, not the file"
  # browser-dev's key (plan F6) is only ever the placeholder in the file,
  # whether BROWSER_DEV_PRINCIPAL is set or not: browser-dev holds the single
  # key PASTE_BROWSER_DEV_PRINCIPAL, and no other deployment holds it. It is
  # renamed to BROWSER_DEV_PRINCIPAL when that is set; while it is unset it is
  # dropped (and browser-dev with it), so browser-dev releases stay refused.
  # jq takes the pin and the principal as data (--arg).
  n="$(printf '%s' "$raw" | jq 'if ((.["browser-dev"] | type) == "object") and ((.["browser-dev"] | keys) == ["PASTE_BROWSER_DEV_PRINCIPAL"]) and ([.[] | objects | select(has("PASTE_BROWSER_DEV_PRINCIPAL"))] | length) == 1 then 1 else 0 end')" \
    || pp_die "vault-dev's SCOPES in apps/vault/wrangler.jsonc is not JSON"
  [ "$n" = 1 ] || pp_die "vault-dev's SCOPES in apps/vault/wrangler.jsonc must hold browser-dev with the single key PASTE_BROWSER_DEV_PRINCIPAL; the principal comes from BROWSER_DEV_PRINCIPAL, not the file: restore the committed config"
  # place renames or drops the key inside browser-dev's map; browser-dev, left
  # empty, is dropped. (One line, as every jq program here, so a recorded argv
  # stays one line.)
  VAULT_SCOPES="$(printf '%s' "$raw" | jq -c --arg pin "$pin" --arg p "$principal" --arg set "$principal_set" 'def place: if $set == "" then del(.PASTE_BROWSER_DEV_PRINCIPAL) else with_entries(if .key == "PASTE_BROWSER_DEV_PRINCIPAL" then .key = $p else . end) end; (.. | objects | select(has("approverRef")) | .approverRef) |= $pin | with_entries(if (.value | type) == "object" and (.value | has("PASTE_BROWSER_DEV_PRINCIPAL")) then (.value |= place) | select(.value != {}) else . end)')" \
    || pp_die "cannot build vault-dev's SCOPES from apps/vault/wrangler.jsonc and BROWSER_DEV_PRINCIPAL"
  case "$VAULT_SCOPES" in
    "" | *PASTE_*)
      VAULT_SCOPES=""
      pp_die "vault-dev's SCOPES would still hold a PASTE_ placeholder: restore the committed config"
      ;;
  esac
  if [ -z "$principal_set" ]; then
    echo "BROWSER_DEV_PRINCIPAL is not set: browser-dev's scope is left out of vault-dev's SCOPES, so every browser-dev release stays refused; re-run with BROWSER_DEV_PRINCIPAL=<the principalId of browser-dev's first AUDIT line> to add it"
  fi
  VAULT_PIN="$pin"
  VAULT_PIN_OK=1
}

# D2: vault-dev serves POST /device/v1/release only through the route
# P4B-14 adds to apps/vault/wrangler.jsonc. Without it the client's release
# reaches approvals-dev instead and is refused. Under --dry-run it says so and
# returns 1.
check_device_route() {
  if grep -qF "\"$DEVICE_ROUTE\"" "$VAULT_CONFIG"; then
    echo "apps/vault/wrangler.jsonc routes $DEVICE_ROUTE to vault-dev"
    return 0
  fi
  pp_refuse "apps/vault/wrangler.jsonc has no route \"$DEVICE_ROUTE\" for vault-dev (P4B-14, D2): without it no device release reaches vault-dev; use a tree that has it"
}

step_vault() {
  local device_scopes slots
  pp_check_configs vault
  check_vault_no_paste
  check_vault_image
  check_vault_pin
  [ "$VAULT_PIN_OK" = 1 ] || return 0
  check_device_route || return 0
  gate_single_step
  read_public
  # D28: the device scope of the owner is the owner's SCOPES entry, for the
  # same approver: same slot, adapter, user label and container. Every entry
  # is the owner's (browser-dev's too), so without their pins they are one.
  device_scopes="$(printf '%s' "$VAULT_SCOPES" | jq -c --arg t "$TENANT" --arg p "$VAULT_PIN" \
    '[.[] | .[] | select(.approverRef == $p) | del(.approverRef)] | unique | if length == 1 then {($t): {($p): .[0]}} else error("not exactly one entry") end')" \
    || pp_die "cannot build DEVICE_SCOPES from vault-dev's SCOPES"
  slots="$(printf '%s' "$device_scopes" | jq -r '[.[][] | .slot] | join(" ")')" || pp_die "cannot read DEVICE_SCOPES"
  if [ "$DRY_RUN" = 1 ]; then
    list_vault_secrets
  else
    list_vault_secrets
    pp_has_secret "$SECRET_NAME" \
      || pp_die "vault-dev has no $SECRET_NAME secret: run --step=release-key first (without it every device release is unavailable)"
    echo "$SECRET_NAME is on vault-dev"
  fi
  cat <<EOF
D48: DEVICE_SCOPES uses slot(s) $slots of vault-dev's SCOPES, whose upstream
token is the dev Connect token that $VAULT_CONNECT_SCRIPT put on vault-dev
(with the Connect session secret). Before it verifies a device release the
vault requires every DEVICE_SCOPES slot of the tenant to have its token: one
missing token turns device release off for the whole tenant. This script
does not name vault token secrets (the V1 static check keeps them in the dev
Connect script); $RUNBOOK §1 checks it.
EOF
  pp_deploy "${VAULT_WRANGLER[@]}" deploy --env dev -c "$VAULT_CONFIG" \
    --var "SCOPES:$VAULT_SCOPES" --var "DEVICE_RELEASE:$DEVICE_RELEASE" --var "DEVICE_SCOPES:$device_scopes"
}

# --- main -------------------------------------------------------------------

# Once, before the first step and its first command, also under --yes and for
# a step run alone: the environment that could point wrangler elsewhere.
pp_guard_env approvals vault
# The account of the Connect image's registry (check_vault_image), read in
# this shell: dies (exit 1) on a missing or malformed infra/create-infra-token.sh.
pp_load_account_id

n=0
for step in $STEPS; do
  n=$((n + 1))
  if [ -n "$ONLY_STEP" ] && [ "$step" != "$ONLY_STEP" ]; then continue; fi
  echo "=== $n. $step …"
  case "$step" in
    preflight) step_preflight ;;
    tests) step_tests ;;
    release-key) step_release_key ;;
    approvals) step_approvals ;;
    vault) step_vault ;;
  esac
done

if [ -z "$ONLY_STEP" ]; then
  echo
  echo "Next: $RUNBOOK"
fi
