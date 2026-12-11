#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# First-admin bootstrap for an approvals deployment (plan Q15, design §5.7).
#
# Usage: scripts/bootstrap-approvals.sh --env=dev|prod [--dry-run]
#
#   dev  approvals-dev (wrangler --env dev), approve-your-tenant-dev.example.com
#   prod approvals (the top-level config, wrangler with no --env),
#        approve-your-tenant.example.com
#
#   1. generates a random key (openssl rand -base64 32) and pipes it into
#      wrangler secret put APPROVALS_BOOTSTRAP_KEY (stdin only, never argv)
#   2. prints the key once and https://<host>/admin/bootstrap: open it in a
#      browser signed in as the first admin and paste the key
#   3. waits for Enter, then deletes APPROVALS_BOOTSTRAP_KEY; the delete also
#      runs on Ctrl-C, SIGTERM, SIGHUP or any error after the put, and is
#      confirmed by checking the secret list
#
# Every wrangler command runs as
#   op run --env-file=/path/to/codemode-mcp/infra/.env -- <command>
# --dry-run prints the commands and calls nothing.
#
# Exit codes: 0 done, 1 a command failed (including the delete: the script
# prints the command to run by hand), 2 bad usage, 129/130/143 hangup,
# interrupt or terminate (the delete still runs).
# Targets macOS /bin/bash 3.2.

set -euo pipefail
case "$0" in */*) ;; *) echo "error: run this script by its path (such as ./$0), not by a bare name" >&2; exit 1 ;; esac
# By path only: run by a bare name through PATH, $0 has no slash, dirname "$0"
# is ".", and the source line below would read a file in the current directory.
# The upgrade scripts' shared helper. Sourcing it refuses tracing (the -x
# option, or xtrace or verbose in an exported SHELLOPTS: it would print the
# key), allexport and noglob, and a set BASH_ENV or ENV, before anything
# else; it un-exports SHELLOPTS, unsets CDPATH, starts DRY_RUN at 0, and sets
# OP_ENV_FILE (the deploy token's env file).
# shellcheck source-path=SCRIPTDIR source=upgrade/lib/common.sh
. "$(dirname "$0")/upgrade/lib/common.sh"

# The key is held in KEY. A KEY the operator's shell exported would stay
# exported when assigned, handing the key to op and wrangler; unset here, it
# is never exported.
unset KEY

SECRET_NAME="APPROVALS_BOOTSTRAP_KEY"
WRANGLER=(pnpm --filter @apps/approvals exec wrangler)

usage() {
  pp_usage >&2
  exit 2
}

ENV_NAME=""
for arg in "$@"; do
  case "$arg" in
    --env=*) ENV_NAME="${arg#--env=}" ;;
    --dry-run) DRY_RUN=1 ;;
    --help | -h) pp_usage; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; usage ;;
  esac
done

# Production is wrangler's top-level config: no --env flag at all.
case "$ENV_NAME" in
  dev) HOST="approve-your-tenant-dev.example.com"; ENV_FLAG=" --env dev" ;;
  prod) HOST="approve-your-tenant.example.com"; ENV_FLAG="" ;;
  *) echo "unsupported --env: '${ENV_NAME}' (dev or prod)" >&2; usage ;;
esac
# The same flag as words. Bash 3.2 with set -u refuses "${ENV_ARGS[@]}" when
# it is empty, so it is always expanded as ${ENV_ARGS[@]+"${ENV_ARGS[@]}"}.
ENV_ARGS=()
if [ -n "$ENV_FLAG" ]; then ENV_ARGS=(--env "$ENV_NAME"); fi

cd "$(dirname "$0")/.."
ROOT="$(pwd -P)"

# Before anything else, the dry run included: refuses (a dry run says so and
# goes on) an environment that could point wrangler elsewhere (CLOUDFLARE_ENV,
# which would send --env=prod, run with no --env, to env.dev; the Worker name
# override; an account id or credential), or an apps/approvals/.env* file.
pp_guard_env approvals

OP_PREFIX="op run --env-file=$OP_ENV_FILE --"
PUT_CMD="${WRANGLER[*]} secret put $SECRET_NAME$ENV_FLAG"
DELETE_CMD="${WRANGLER[*]} secret delete $SECRET_NAME$ENV_FLAG"
# Built here, not in the traps: were a trap to run with an empty IFS,
# "${WRANGLER[*]}" would join the words with no spaces.
LIST_CMD="${WRANGLER[*]} secret list$ENV_FLAG"
URL="https://$HOST/admin/bootstrap"

if [ "$DRY_RUN" = 1 ]; then
  echo "+ openssl rand -base64 32 | $OP_PREFIX $PUT_CMD"
  echo "(dry run: would print the key once and $URL, then wait for Enter)"
  echo "+ $OP_PREFIX $DELETE_CMD </dev/null"
  echo "+ $OP_PREFIX $LIST_CMD --format json"
  exit 0
fi

PUT_STARTED=0
DELETED=0

# Succeeds when the secret list can be read and does not name the secret.
# shellcheck disable=SC2329 # reached from the EXIT trap
secret_gone() {
  local raw json names
  raw="$(op run --env-file="$OP_ENV_FILE" -- "${PP_PNPM_CF[@]}" "${WRANGLER[@]:1}" secret list ${ENV_ARGS[@]+"${ENV_ARGS[@]}"} --format json </dev/null)" || return 1
  # wrangler may print banners before the JSON: take it from the first line starting with "[".
  json="$(printf '%s\n' "$raw" | sed -n '/^[[:space:]]*\[/,$p')"
  [ -n "$json" ] || return 1
  names="$(printf '%s\n' "$json" | jq -r 'if type == "array" then .[].name else error("not a list") end')" || return 1
  case "
$names
" in *"
$SECRET_NAME
"*) return 1 ;; esac
  return 0
}

# Deletes the secret once, if a put was attempted, then checks the secret list:
# wrangler 4.87.0 has no --yes for secret delete and answers its prompt with
# its non-interactive default (yes) when stdin is /dev/null, so its exit code
# alone is not trusted.
# shellcheck disable=SC2329 # reached from the EXIT trap
delete_secret() {
  [ "$PUT_STARTED" = 1 ] || return 0
  [ "$DELETED" = 0 ] || return 0
  DELETED=1
  echo "+ $OP_PREFIX $DELETE_CMD </dev/null"
  if op run --env-file="$OP_ENV_FILE" -- "${PP_PNPM_CF[@]}" "${WRANGLER[@]:1}" secret delete "$SECRET_NAME" ${ENV_ARGS[@]+"${ENV_ARGS[@]}"} </dev/null \
    && secret_gone; then
    echo "deleted $SECRET_NAME (no longer listed)"
    return 0
  fi
  {
    echo "error: $SECRET_NAME may still be set. Delete it by hand now, then check it is not listed:"
    echo "  $OP_PREFIX $DELETE_CMD"
    echo "  $OP_PREFIX $LIST_CMD"
  } >&2
  return 1
}

# Once exiting, further INT/TERM/HUP are ignored (dispositions survive exec), so
# a second Ctrl-C cannot kill op or wrangler mid-delete.
# shellcheck disable=SC2329 # reached from the EXIT trap
on_exit() {
  pp_exit_status "$?"
  local rc="$PP_EXIT_RC"
  trap - EXIT
  trap '' INT TERM HUP
  delete_secret || rc=1
  exit "$rc"
}
trap on_exit EXIT
pp_traps

KEY="$(openssl rand -base64 32)"
[ -n "$KEY" ] || { echo "error: openssl produced no key" >&2; exit 1; }

echo "+ openssl rand -base64 32 | $OP_PREFIX $PUT_CMD"
PUT_STARTED=1
# printf is a builtin: the key travels on stdin only, never in an argv.
printf '%s' "$KEY" | op run --env-file="$OP_ENV_FILE" -- "${PP_PNPM_CF[@]}" "${WRANGLER[@]:1}" secret put "$SECRET_NAME" ${ENV_ARGS[@]+"${ENV_ARGS[@]}"}

echo
echo "Bootstrap key (shown once): $KEY"
KEY=""
echo "Open $URL in a browser signed in as the first admin and paste the key."
echo "Press Enter here when done (or Ctrl-C) to delete $SECRET_NAME."
# Not `IFS= read`: a trap that runs during the read would see an empty IFS,
# and the unquoted ${ENV_ARGS[@]+...} expansions in it would join their words.
read -r _ || true

# The EXIT trap deletes (with INT/TERM/HUP ignored) and sets the exit status.
exit 0
