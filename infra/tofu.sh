#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -euo pipefail
case "$0" in */*) ;; *) echo "error: run this script by its path (such as ./$0), not by a bare name" >&2; exit 1 ;; esac
# By path only: run by a bare name through PATH, $0 has no slash, dirname "$0"
# is ".", and the source line below would read a file in the current directory.
# The upgrade scripts' shared helper. Sourcing it refuses tracing (the -x
# option, or xtrace or verbose in an exported SHELLOPTS), allexport and
# noglob, and a set BASH_ENV or ENV, before anything else; it un-exports
# SHELLOPTS (tofu's provider plugins and op see none) and unsets CDPATH.
# shellcheck source-path=SCRIPTDIR source=../scripts/upgrade/lib/common.sh
. "$(dirname "$0")/../scripts/upgrade/lib/common.sh"

# Runs tofu in infra/ under 1Password with the infra token:
#   op run --env-file=<shared> --env-file=<infra> -- tofu -chdir=infra <args>
# The shared file (codemode-mcp/infra/.env) supplies the TF_VAR_* values; the
# infra file (infra/.env, gitignored, from infra/.env.example) comes last, so
# its CLOUDFLARE_API_TOKEN (papers-please-infra) wins over the deploy token
# the shared file also sets. With no infra file it refuses: it never falls
# back to the deploy token.
#
#   infra/tofu.sh plan
#   infra/tofu.sh apply -target=cloudflare_ruleset.device_ratelimit
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SHARED_ENV="${PP_SHARED_ENV_FILE:-$OP_ENV_FILE}"
INFRA_ENV="${PP_INFRA_ENV_FILE:-$ROOT/infra/.env}"

# Refuses a shell that could steer tofu or its Cloudflare provider: any TF_*
# or TOFU_* (extra arguments and targets, workspace, data directory, CLI
# configuration, variables, logs: the TF_VAR_* values come only from the
# shared env file under op run), or a Cloudflare account id or credential,
# even empty. PP_SHARED_ENV_FILE and PP_INFRA_ENV_FILE are this wrapper's
# own inputs (--wrapper) and are read above.
pp_check_tofu_env --wrapper

if [ ! -f "$INFRA_ENV" ]; then
  echo "error: no $INFRA_ENV. Mint the token with infra/create-infra-token.sh," >&2
  echo "store it in 1Password, then: cp infra/.env.example infra/.env" >&2
  exit 1
fi
# op run reads the whole file (M1-a F7), so exactly one line that is not a
# comment may mention CLOUDFLARE_API_TOKEN, and that line is the strict one
# the grep below reads, holding an op:// reference: a literal beside it (on
# disk, which is what this check is for), an exported or indented one, or a
# second reference is refused. Nothing from the file is printed.
mentions=$(LC_ALL=C grep -c '^[^#]*CLOUDFLARE_API_TOKEN' "$INFRA_ENV" || true)
if [ "$mentions" = 0 ]; then
  echo "error: $INFRA_ENV does not set CLOUDFLARE_API_TOKEN (see infra/.env.example)" >&2
  exit 1
fi
line=$(grep -E '^CLOUDFLARE_API_TOKEN=' "$INFRA_ENV" || true)
if [ "$mentions" != 1 ] || [ -z "$line" ] || ! pp_valid_ref "${line#CLOUDFLARE_API_TOKEN=}"; then
  echo "error: CLOUDFLARE_API_TOKEN in $INFRA_ENV must be an op:// reference, on exactly one line of its own that starts with the name, not a literal" >&2
  exit 1
fi

exec op run --env-file="$SHARED_ENV" --env-file="$INFRA_ENV" -- tofu -chdir="$ROOT/infra" "$@"
