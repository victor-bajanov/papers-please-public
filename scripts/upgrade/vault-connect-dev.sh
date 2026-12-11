#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# 2026-11-27 vault-backend phase A: vault-dev's real Connect, in a Cloudflare
# Container (the ConnectContainer Durable Object), replacing the dev fake —
# plan VB-08; C3, C4, C11, C12, C17, N7, N8; R4.
#
# Usage: CONNECT_CREDENTIALS_REF=op://… CONNECT_TOKEN_REF=op://… \
#        [APPROVER_REF=<pin>] [BROWSER_DEV_PRINCIPAL=<principal>] \
#        scripts/upgrade/vault-connect-dev.sh [options]
#
#   CONNECT_CREDENTIALS_REF  op:// reference to the dev Connect server's
#                            1password-credentials.json (U4: the dev-only
#                            vault's server); read with op read
#   CONNECT_TOKEN_REF        op:// reference to that server's Connect token
#                            for slot u1 (the owner); read with op read
#   APPROVER_REF             the owner's vault pin from approvals-dev's /admin
#                            page; the deploy step passes it on to the
#                            phase-4b script's vault step, which needs it
#   BROWSER_DEV_PRINCIPAL    optional, passed on the same way: the phase-4b
#                            vault step renames vault-dev's
#                            PASTE_BROWSER_DEV_PRINCIPAL SCOPES key to it, or
#                            leaves browser-dev's scope out while it is unset
#
#   --dry-run          print every command and run nothing remote; no
#                      confirmations are asked, nothing is read from
#                      1Password and no file is written
#   --step=<name>      run one step only: preflight, tests, image,
#                      paste-check, session, token, deploy, check
#   --rebuild-image    build and push a new image even when env.dev already
#                      references a digest (C10: a Connect or base bump)
#   --rotate-session   put OP_SESSION again even when vault-dev holds it (C12)
#   --rotate-token     put OP_TOKEN_U1 again even when vault-dev holds it (C12)
#   --yes              answer the preflight question yes (it is asked by
#                      preflight, and by --step=<name> for each step that
#                      changes something remote: image, session, token,
#                      deploy); it is passed on to the phase-4b vault step
#   --help             print this header
#
# Steps, in order, each safe to re-run:
#   1. preflight    tools present; no stray wrangler.json, wrangler.toml or
#                   .wrangler/deploy/config.json in or above apps/vault; both
#                   references start with op://; prints what is read from
#                   1Password and put where, and asks
#   2. tests        pnpm -r typecheck, pnpm -r test, and the Docker image
#                   check bash apps/vault/test/container-image.sh (local)
#   3. image        skipped when env.dev already references a digest in the
#                   account's vault-connect repository, unless
#                   --rebuild-image. Otherwise: refuses uncommitted changes
#                   in apps/vault/container; builds it locally with
#                   docker build --pull --no-cache --provenance=false
#                   --platform linux/amd64 -t vault-connect:<commit>-<UTC time>
#                   (no cached apt layer; one manifest, no attestation, so
#                   the digest printed is the manifest digest);
#                   pushes it with wrangler containers push (under op run);
#                   reads the registry tag the push added from the local
#                   image's RepoTags and its one digest from RepoDigests;
#                   fails (exit 1, nothing to paste) unless that is in the
#                   account's vault-connect repository;
#                   prints that digest reference; always ends with
#                   docker logout registry.cloudflare.com, also on failure
#   4. paste-check  reads env.dev's containers[0].images.connect.image from
#                   apps/vault/wrangler.jsonc (JSONC, comments left out);
#                   exits 3 with now/want while it is not a digest reference
#                   into registry.cloudflare.com/<account>/vault-connect
#                   (Q19), or differs from the one step 3 pushed in this run
#   5. session      refuses (exit 3) unless paste-check would pass on its own
#                   (env.dev on a vault-connect digest of the account, and no
#                   PASTE_ but PASTE_APPROVER_REF and
#                   PASTE_BROWSER_DEV_PRINCIPAL; so do token and deploy);
#                   lists vault-dev's secrets; when OP_SESSION is absent, or
#                   with --rotate-session, pipes
#                   op read "$CONNECT_CREDENTIALS_REF" | base64 | tr -d '\n'
#                   into vault-dev's OP_SESSION secret (C11)
#   6. token        the same for OP_TOKEN_U1 from CONNECT_TOKEN_REF, without
#                   base64 (or --rotate-token)
#   7. deploy       refuses (exit 3) while env.dev holds any PASTE_ but
#                   PASTE_APPROVER_REF and PASTE_BROWSER_DEV_PRINCIPAL (the
#                   phase-4b vault step's to fill), or an image outside the
#                   account's vault-connect repository; then runs
#                   scripts/upgrade/device-dev.sh
#                   --step=vault, which deploys vault-dev with SCOPES,
#                   DEVICE_RELEASE and DEVICE_SCOPES as before (4b D45), and
#                   exits with its exit code
#   8. check        vault-dev's secret list has OP_SESSION and OP_TOKEN_U1;
#                   wrangler containers list has exactly one application
#                   vault-dev-connectcontainer-dev; anonymous curl of the dev
#                   host: an unsigned POST /device/v1/release is 401
#                   invalid_signature, and GET /v1/vaults, /heartbeat and
#                   /health are not served openly (302, 401 or 403 from the
#                   approvals site's Access gate)
# Then: docs/runbooks/vault-connect-dev.md.
#
# The image pin (Q19): "the account" is the CF_ACCOUNT_ID that
# infra/create-infra-token.sh defines (the infra token's account, as the
# prod script reads it), and env.dev's image must be
# registry.cloudflare.com/<that account>/vault-connect@sha256:<64 hex>. A
# digest reference in another account or repository stops paste-check,
# session, token and deploy with exit 3, and is never "already referenced"
# by the image step. A missing, doubled or malformed CF_ACCOUNT_ID line
# there stops every run before its first step (exit 1), --dry-run included.
# Prod's image is not compared (R60).
#
# The secrets: op read runs on this machine with the operator's own
# 1Password session. Its output goes down a pipe to a node filter that holds
# it in memory and starts the put only when op read (and base64)
# succeeded and the whole value arrived: a failed or cut-off read starts no
# put at all. No value is ever in a shell variable, a file, an argv or the
# output.
#
# Every command that reaches Cloudflare runs as
#   op run --env-file=/path/to/codemode-mcp/infra/.env -- <command>
# Every wrangler command names apps/vault/wrangler.jsonc with -c, except the
# two secret puts, which the V1 static check confines to exactly
# --filter @apps/vault and --env dev; the stray-config check keeps those on
# apps/vault/wrangler.jsonc. No step deletes anything, and no step runs tofu.
#
# Refused before anything remote, on a full run and every step, also under
# --yes (the shared helper's guard): any name in PP_WRANGLER_ENV_NAMES
# (lib/common.sh: the variables that retarget wrangler, and a Cloudflare
# account id or credential) set in the environment, even empty; a .env or
# .env.* file (in any case) in apps/approvals or apps/vault. On a full run,
# --step=preflight and --step=image also DOCKER_HOST or DOCKER_CONFIG set in
# the environment, even empty (R11): the docker build, the push (whose
# docker login writes the registry credential) and the docker logout all use
# the docker context and the default config under HOME, so the logout cleans
# the config the login wrote. Use docker context use <name> instead.
#
# Refused before anything at all, --dry-run included (exit 1): tracing
# (the -x option, or xtrace or verbose in an exported SHELLOPTS); allexport
# or noglob; and a set BASH_ENV or ENV.
#
# Exit codes: 0 done, 1 a step failed or was declined, 2 bad usage, 3 values
# to paste into apps/vault/wrangler.jsonc (paste, commit, re-run; an image
# outside the account's vault-connect repository is one); any other
# code is the phase-4b vault step's own; 129/130/143 hangup, interrupt or
# terminate.
# Targets macOS /bin/bash 3.2.

set -euo pipefail
case "$0" in */*) ;; *) echo "error: run this script by its path (such as ./$0), not by a bare name" >&2; exit 1 ;; esac
# By path only: run by a bare name through PATH, $0 has no slash, dirname "$0"
# is ".", and the source line below would read a file in the current directory.
# The shared helper. Sourcing it refuses tracing (it would print the
# references), allexport and noglob, and a set BASH_ENV or ENV, before
# anything else; it un-exports SHELLOPTS (so the phase-4b script, a bash
# child, imports none of this script's options), unsets CDPATH, starts
# DRY_RUN and ASSUME_YES at 0 and sets OP_ENV_FILE and the whole-value gate
# (whole_value, VALUE_END).
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
. "$(dirname "$0")/lib/common.sh"

# V1's DEV_PUT_SHAPES pins the OP_SESSION and OP_TOKEN_U1 put lines byte for
# byte, and both end in "|| die …"; everything else calls pp_die.
die() {
  pp_die "$@"
}

PHASE4B="scripts/upgrade/device-dev.sh"
IMAGE_CHECK="apps/vault/test/container-image.sh"
IMAGE_DIR="apps/vault/container"
IMAGE_NAME="vault-connect"
REGISTRY="registry.cloudflare.com"
# The container application wrangler names for env.dev's ConnectContainer
# entry (<env name>-<class name>-<env>, lower case; wrangler 4.166.0).
APP_NAME="vault-dev-connectcontainer-dev"
HOST="approve-your-tenant-dev.example.com"
RUNBOOK="docs/runbooks/vault-connect-dev.md"
STEPS="preflight tests image paste-check session token deploy check"

DRY_RUN=0
ONLY_STEP=""
REBUILD_IMAGE=0
ROTATE_SESSION=0
ROTATE_TOKEN=0
ASSUME_YES=0

for arg in "$@"; do
  case "$arg" in
    --help | -h) pp_usage; exit 0 ;;
    --dry-run) DRY_RUN=1 ;;
    --rebuild-image) REBUILD_IMAGE=1 ;;
    --rotate-session) ROTATE_SESSION=1 ;;
    --rotate-token) ROTATE_TOKEN=1 ;;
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

# N7: the two references reach op read as its argument and nothing else.
# Plain (unexported) copies, and the environment names removed, so no child
# (op run, wrangler, docker, curl, the phase-4b script) inherits them. A name
# that arrived exported stays exported when assigned, so every name is unset
# before it is assigned: the inputs go through temporaries, then all four
# input and copy names are unset, then the copies are set, then the
# temporaries are unset.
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
pp_valid_ref "$CREDENTIALS_REF" || CREDENTIALS_REF=""
pp_valid_ref "$TOKEN_REF" || TOKEN_REF=""

cd "$(dirname "$0")/../.."
ROOT="$(pwd -P)"
VAULT_CONFIG="$ROOT/apps/vault/wrangler.jsonc"
VAULT_WRANGLER=(pnpm --filter @apps/vault exec wrangler)

# Set once the image step may have logged Docker in to the registry (wrangler
# containers push logs in itself); the EXIT trap then logs out.
LOGOUT_PENDING=0
registry_logout() {
  echo "+ docker logout $REGISTRY"
  LOGOUT_PENDING=0
  [ "$DRY_RUN" = 1 ] && return 0
  docker logout "$REGISTRY" >/dev/null || echo "warning: docker logout $REGISTRY failed; run it yourself" >&2
}
# shellcheck disable=SC2329 # reached from the EXIT trap, through pp_exit_trap
cleanup() {
  if [ "$LOGOUT_PENDING" = 1 ]; then registry_logout || true; fi
}
trap 'pp_exit_trap cleanup' EXIT
pp_traps

# --- questions, checks and readers -------------------------------------------

# The preflight question; --yes answers it.
confirm_q() {
  pp_confirm_yes_first "Are the dev 1Password vault and its Connect server made (U4), the two references above theirs, and the phase-4b release-key and approvals steps done?"
}

# A step that changes something remote, run alone with --step, still asks
# (preflight did not run).
gate_single_step() {
  [ -n "$ONLY_STEP" ] || return 0
  confirm_q || pp_die "--step=$ONLY_STEP declined (--yes answers it)"
}

# env.dev of the vault config, read as JSONC (comments outside strings are
# stripped), into DEV_IMAGE (containers[0].images.connect.image, empty when
# absent) and DEV_PASTES (every PASTE_ word in env.dev but PASTE_APPROVER_REF
# and PASTE_BROWSER_DEV_PRINCIPAL, which the phase-4b vault step fills,
# space separated). The comment stripper is the helper's PP_JSONC_JS.
DEV_IMAGE=""
DEV_PASTES=""
read_dev_config() {
  local out
  out="$(node -e "$PP_JSONC_JS"'const dev = JSON.parse(out).env.dev;
if (dev === null || typeof dev !== "object") process.exit(1);
const image = dev.containers?.[0]?.images?.connect?.image ?? "";
if (typeof image !== "string" || /[\n\r]/.test(image)) process.exit(1);
const pastes = [...new Set(JSON.stringify(dev).match(/PASTE_[A-Z0-9_]*/g) ?? [])].filter((p) => p !== "PASTE_APPROVER_REF" && p !== "PASTE_BROWSER_DEV_PRINCIPAL").sort();
// The final "." keeps a trailing empty value from being stripped by command substitution.
process.stdout.write([image, pastes.join(" "), "."].join("\n") + "\n");
' "$VAULT_CONFIG")" || pp_die "cannot read env.dev of apps/vault/wrangler.jsonc"
  DEV_IMAGE="$(printf '%s\n' "$out" | sed -n 1p)"
  DEV_PASTES="$(printf '%s\n' "$out" | sed -n 2p)"
}

# Succeeds when env.dev's image is a digest reference into the account's
# vault-connect repository (Q19; the account of infra/create-infra-token.sh,
# loaded before the first step): the helper's pp_is_account_image, as the
# prod script's is_prod_image. Another account's image, or another
# repository in ours, is not "pasted". Prod's image is not compared (R60).
dev_image_pinned() {
  pp_is_account_image "$DEV_IMAGE" "$IMAGE_NAME"
}

# Refuses (exit 3; dry run: says so and returns 1) while env.dev holds a
# placeholder other than PASTE_APPROVER_REF and PASTE_BROWSER_DEV_PRINCIPAL or
# no digest reference into the account's vault-connect repository: until
# then every wrangler command that reads env.dev fails (C4 run record), or
# would run another image.
require_pasted() {
  read_dev_config
  if [ -n "$DEV_PASTES" ]; then
    pp_stop3 "env.dev of apps/vault/wrangler.jsonc still holds $DEV_PASTES: paste the values (--step=paste-check names the image one), commit, re-run"
    return 1
  fi
  if ! dev_image_pinned; then
    pp_stop3 "env.dev of apps/vault/wrangler.jsonc has no digest reference for the image in $REGISTRY/$PP_ACCOUNT_ID/$IMAGE_NAME: run --step=paste-check"
    return 1
  fi
}

# R11: DOCKER_HOST or DOCKER_CONFIG set in the environment, even empty, is
# refused (dry run: said, and the run goes on), by name, never its value.
# The push's docker gets DOCKER_CONTEXT only (PP_PNPM_CF_DOCKER), so with
# either set the build or registry_logout would use another daemon or config
# than the push, and the logout would leave the push's registry login on
# disk.
refuse_docker_env() {
  local name
  for name in DOCKER_HOST DOCKER_CONFIG; do
    [ -n "${!name+x}" ] || continue
    pp_refuse "$name is set in the environment: the image step's docker build, wrangler containers push (which logs docker in to the registry) and docker logout must all use the docker context and the default config under HOME, so the logout cleans the registry login the push wrote; select the daemon with docker context use <name>, unset $name, then re-run" || true
  done
}

# vault-dev's secret names, one per line, into the helper's SECRET_NAMES
# (never values: wrangler lists names only). A failing or unparsable list
# stops the script. Under --dry-run it only prints the command and lists
# nothing, so each caller decides nothing from it there (its own dry-run
# branch).
list_vault_secrets() {
  pp_list_secret_names "${VAULT_WRANGLER[@]}" secret list --env dev --format json -c "$VAULT_CONFIG"
}

# --- steps ------------------------------------------------------------------

step_preflight() {
  local refs_ok=1
  pp_require_tools op pnpm node jq docker base64 git curl
  pp_check_configs vault
  echo "no stray wrangler config in or above apps/vault"
  pp_check_ref CONNECT_CREDENTIALS_REF "$CREDENTIALS_REF" "dev Connect server's credentials file" U4 || refs_ok=0
  pp_check_ref CONNECT_TOKEN_REF "$TOKEN_REF" "dev Connect server's Connect token for slot u1" U4 || refs_ok=0
  [ "$refs_ok" = 1 ] && echo "both references are op:// references"
  cat <<EOF

From 1Password (op read, on this machine, with your own session), each into
one vault-dev secret over stdin only (never printed, never in a variable, a
file or an argv):
  ${CREDENTIALS_REF:-<CONNECT_CREDENTIALS_REF>}
    -> base64 -> vault-dev secret OP_SESSION (the session step)
  ${TOKEN_REF:-<CONNECT_TOKEN_REF>}
    -> vault-dev secret OP_TOKEN_U1, the slot u1 token (the token step)
Each is put only when vault-dev lacks it (--rotate-session, --rotate-token).

The image step builds $IMAGE_DIR with docker build --pull --no-cache --provenance=false for
linux/amd64, pushes it to the account's registry with wrangler containers push
and logs Docker out of $REGISTRY afterwards. paste-check then stops (exit 3)
until its digest reference is pasted into env.dev of
apps/vault/wrangler.jsonc and committed.

The deploy step is the phase-4b script's vault step ($PHASE4B
--step=vault): it needs APPROVER_REF (and BROWSER_DEV_PRINCIPAL for
browser-dev's scope), PP_RELEASE_KEY_DEV on vault-dev and
apps/vault/.pp-release-key.public.dev (its release-key step), and asks its
own question unless --yes is given.

EOF
  confirm_q || pp_die "preflight declined"
}

step_tests() {
  pp_run_local pnpm -r typecheck
  pp_run_local pnpm -r test
  pp_run_local bash "$IMAGE_CHECK"
}

# The tag: the last commit of the image directory and the UTC time, so the
# tag names the source and every push gets a tag of its own (a --no-cache
# build is new bytes each time, and an earlier reference keeps its tag).
IMAGE_TAG=""
image_tag() {
  local commit dirty
  if [ "$DRY_RUN" = 1 ]; then
    IMAGE_TAG="<commit>-<utc time>"
    return 0
  fi
  dirty="$(git -C "$ROOT" status --porcelain -- "$IMAGE_DIR")" || pp_die "git status failed for $IMAGE_DIR"
  [ -z "$dirty" ] || pp_die "$IMAGE_DIR has uncommitted changes: commit them first, so the image tag names the source it was built from"
  commit="$(git -C "$ROOT" log -1 --format=%h --abbrev=12 -- "$IMAGE_DIR")" || pp_die "git log failed for $IMAGE_DIR"
  (
    LC_ALL=C
    case "$commit" in "" | *[!0-9a-f]*) exit 1 ;; esac
    [ "${#commit}" -ge 7 ] && [ "${#commit}" -le 40 ]
  ) || pp_die "cannot find the last commit of $IMAGE_DIR"
  IMAGE_TAG="$commit-$(date -u +%Y%m%d%H%M%S)"
}

# After the push: the registry tag wrangler containers push added to the
# local image (it runs docker tag <name>:<tag>
# registry.cloudflare.com/<account id>/<name>:<tag>, then docker push), from
# the image's RepoTags; then that image's one digest from RepoDigests (docker
# push records it there). Zero or several candidates at either stage stop the
# script: it never guesses. Sets PUSHED_REF.
PUSHED_REF=""
derive_pushed_ref() {
  local local_ref="$1" tags pushed account digests ref
  echo "+ docker image inspect --format '{{json .RepoTags}}' $local_ref"
  [ "$DRY_RUN" = 1 ] || {
    tags="$(docker image inspect --format '{{json .RepoTags}}' "$local_ref")" || pp_die "docker image inspect $local_ref failed"
    pushed="$(printf '%s\n' "$tags" | jq -r --arg re "^registry\\.cloudflare\\.com/[0-9a-f]{32}/${local_ref}\$" \
      'if type == "array" then [.[] | strings | select(test($re))] else error("not a list") end | if length == 1 then .[0] else error("not exactly one") end')" \
      || pp_die "the local image's RepoTags hold no single $REGISTRY/<account id>/$local_ref tag: the push did not tag it as expected; nothing to paste"
  }
  [ "$DRY_RUN" = 0 ] || pushed="$REGISTRY/<account id>/$local_ref"
  echo "+ docker image inspect --format '{{json .RepoDigests}}' $pushed"
  [ "$DRY_RUN" = 0 ] || return 0
  account="${pushed#"$REGISTRY"/}"
  account="${account%%/*}"
  digests="$(docker image inspect --format '{{json .RepoDigests}}' "$pushed")" || pp_die "docker image inspect $pushed failed"
  ref="$(printf '%s\n' "$digests" | jq -r \
    'if type == "array" then [.[] | strings | select(test("^registry\\.cloudflare\\.com/[0-9a-f]{32}/[^@]+@sha256:[0-9a-f]{64}$"))] else error("not a list") end | if length == 1 then .[0] else error("not exactly one") end')" \
    || pp_die "the pushed image's RepoDigests hold no single $REGISTRY digest reference; nothing to paste (check with docker image inspect $pushed)"
  if [ "$ref" != "$REGISTRY/$account/$IMAGE_NAME@${ref#*@}" ] || ! pp_is_digest_ref "$ref"; then
    pp_die "the digest in the pushed image's RepoDigests is not for $REGISTRY/$account/$IMAGE_NAME; nothing to paste"
  fi
  # Q19: the account read off the pushed tag must be infra/create-infra-token.sh's.
  if ! pp_is_account_image "$ref" "$IMAGE_NAME"; then
    pp_die "the pushed image is not in $REGISTRY/$PP_ACCOUNT_ID/$IMAGE_NAME (the account of infra/create-infra-token.sh) but in $REGISTRY/$account; nothing to paste"
  fi
  PUSHED_REF="$ref"
}

step_image() {
  local local_ref
  pp_check_configs vault
  read_dev_config
  if dev_image_pinned && [ "$REBUILD_IMAGE" = 0 ]; then
    echo "env.dev already references $DEV_IMAGE: skipped (--rebuild-image builds and pushes a new image)"
    return 0
  fi
  gate_single_step
  image_tag
  local_ref="$IMAGE_NAME:$IMAGE_TAG"
  LOGOUT_PENDING=1
  pp_run_local docker build --pull --no-cache --provenance=false --platform linux/amd64 -t "$local_ref" "$IMAGE_DIR" || pp_die "docker build failed; nothing was pushed"
  # The push runs docker (login, tag, push): its pnpm also gets DOCKER_CONTEXT
  # (PP_PNPM_CF_DOCKER), and DOCKER_HOST and DOCKER_CONFIG were refused before
  # the first step, so it uses the context and the default config under HOME,
  # as the docker build above and registry_logout do (R11).
  echo "+ op run --env-file=$OP_ENV_FILE -- ${VAULT_WRANGLER[*]} containers push $local_ref -c $VAULT_CONFIG"
  if [ "$DRY_RUN" = 0 ]; then
    op run --env-file="$OP_ENV_FILE" -- "${PP_PNPM_CF_DOCKER[@]}" "${VAULT_WRANGLER[@]:1}" containers push "$local_ref" -c "$VAULT_CONFIG" || pp_die "wrangler containers push failed; nothing to paste"
  fi
  derive_pushed_ref "$local_ref"
  registry_logout
  [ "$DRY_RUN" = 1 ] && return 0
  cat <<EOF

pushed: $PUSHED_REF
Paste it into env.dev.containers[0].images.connect.image of
apps/vault/wrangler.jsonc, commit, then re-run (paste-check compares).

EOF
}

step_paste_check() {
  local ok=1 want
  pp_check_configs vault
  read_dev_config
  want="${PUSHED_REF:-$REGISTRY/$PP_ACCOUNT_ID/$IMAGE_NAME@sha256:<64 hex> (the reference the image step prints: run --step=image)}"
  if ! dev_image_pinned; then ok=0; fi
  if [ -n "$PUSHED_REF" ] && [ "$DEV_IMAGE" != "$PUSHED_REF" ]; then ok=0; fi
  if [ "$ok" = 1 ]; then
    echo "env.dev of apps/vault/wrangler.jsonc references $DEV_IMAGE"
    return 0
  fi
  cat <<EOF

Paste this into env.dev of apps/vault/wrangler.jsonc, commit, then re-run this script:

  env.dev.containers[0].images.connect.image
    now:  ${DEV_IMAGE:-<missing>}
    want: $want

EOF
  pp_stop3 "paste-check: env.dev of apps/vault/wrangler.jsonc does not reference the image yet" || return 0
}

step_session() {
  pp_check_configs vault
  pp_check_ref CONNECT_CREDENTIALS_REF "$CREDENTIALS_REF" "dev Connect server's credentials file" U4 || true
  require_pasted || true
  gate_single_step
  if [ "$DRY_RUN" = 1 ]; then
    list_vault_secrets
    echo "(dry run: put only when vault-dev lacks OP_SESSION, unless --rotate-session)"
  else
    list_vault_secrets
    if pp_has_secret OP_SESSION && [ "$ROTATE_SESSION" = 0 ]; then
      echo "OP_SESSION already on vault-dev: kept (--rotate-session replaces it)"
      return 0
    fi
  fi
  printf '%s\n' "+ op read \"${CREDENTIALS_REF:-<CONNECT_CREDENTIALS_REF>}\" | base64 | tr -d '\\n' | <whole value or nothing> | op run --env-file=$OP_ENV_FILE -- pnpm --filter @apps/vault exec wrangler secret put OP_SESSION --env dev"
  [ "$DRY_RUN" = 1 ] && return 0
  { op read "$CREDENTIALS_REF" | base64 | tr -d '\n' && printf '\n%s\n' "$VALUE_END"; } \
    | whole_value session op run --env-file="$OP_ENV_FILE" -- "${PP_PNPM_CF[@]}" --filter @apps/vault exec wrangler secret put OP_SESSION --env dev >/dev/null \
    || die "the OP_SESSION put did not complete (see above); re-run --step=session --rotate-session"
  echo "put OP_SESSION on vault-dev"
}

step_token() {
  pp_check_configs vault
  pp_check_ref CONNECT_TOKEN_REF "$TOKEN_REF" "dev Connect server's Connect token for slot u1" U4 || true
  require_pasted || true
  gate_single_step
  if [ "$DRY_RUN" = 1 ]; then
    list_vault_secrets
    echo "(dry run: put only when vault-dev lacks OP_TOKEN_U1, unless --rotate-token)"
  else
    list_vault_secrets
    if pp_has_secret OP_TOKEN_U1 && [ "$ROTATE_TOKEN" = 0 ]; then
      echo "OP_TOKEN_U1 already on vault-dev: kept (--rotate-token replaces it)"
      return 0
    fi
  fi
  echo "+ op read \"${TOKEN_REF:-<CONNECT_TOKEN_REF>}\" | <whole value or nothing> | op run --env-file=$OP_ENV_FILE -- pnpm --filter @apps/vault exec wrangler secret put OP_TOKEN_U1 --env dev"
  [ "$DRY_RUN" = 1 ] && return 0
  { op read "$TOKEN_REF" && printf '\n%s\n' "$VALUE_END"; } \
    | whole_value token op run --env-file="$OP_ENV_FILE" -- "${PP_PNPM_CF[@]}" --filter @apps/vault exec wrangler secret put OP_TOKEN_U1 --env dev >/dev/null \
    || die "the OP_TOKEN_U1 put did not complete (see above); re-run --step=token --rotate-token"
  echo "put OP_TOKEN_U1 on vault-dev"
}

step_deploy() {
  local rc=0 args=(--step=vault)
  pp_check_configs vault
  require_pasted || true
  gate_single_step
  [ "$ASSUME_YES" = 1 ] && args+=(--yes)
  if [ "$DRY_RUN" = 1 ]; then
    echo "+ $PHASE4B ${args[*]} --dry-run"
    "$PHASE4B" "${args[@]}" --dry-run
    return 0
  fi
  echo "+ $PHASE4B ${args[*]}"
  "$PHASE4B" "${args[@]}" || rc=$?
  if [ "$rc" != 0 ]; then
    echo "error: the vault-dev deploy ($PHASE4B --step=vault) was refused or failed (exit $rc)" >&2
    exit "$rc"
  fi
}

# One anonymous request to the dev host: no ~/.curlrc (-q), no proxy, no
# credential. Prints "<status>" (and, for the release, " <reason>" when the
# body is the expected refusal) into CURL_RESULT; never the body.
CURL_RESULT=""
probe_release() {
  local out status body reason
  echo "+ curl -q --noproxy '*' -s --max-time 10 -X POST -H 'content-type: application/json' --data '{}' -w ' %{http_code}' https://$HOST/device/v1/release"
  [ "$DRY_RUN" = 1 ] && return 0
  out="$(curl -q --noproxy '*' -s --max-time 10 -X POST -H 'content-type: application/json' --data '{}' -w ' %{http_code}' "https://$HOST/device/v1/release" || true)"
  status="${out##* }"
  body="${out% *}"
  reason="$(printf '%s' "$body" | jq -r 'if type == "object" and .error == "unauthorized" and .reason == "invalid_signature" then "invalid_signature" else empty end' 2>/dev/null || true)"
  CURL_RESULT="$status${reason:+ $reason}"
}

probe_get() {
  local out
  echo "+ curl -q --noproxy '*' -s --max-time 10 -o /dev/null -w '%{http_code}' https://$HOST$1"
  [ "$DRY_RUN" = 1 ] && return 0
  out="$(curl -q --noproxy '*' -s --max-time 10 -o /dev/null -w '%{http_code}' "https://$HOST$1" || true)"
  CURL_RESULT="${out%% *}"
}

step_check() {
  local ok=1 raw n p
  pp_check_configs vault
  if [ "$DRY_RUN" = 1 ]; then
    list_vault_secrets
    pp_run_remote "${VAULT_WRANGLER[@]}" containers list --json -c "$VAULT_CONFIG"
    probe_release
    for p in /v1/vaults /heartbeat /health; do probe_get "$p"; done
    return 0
  fi
  list_vault_secrets
  for n in OP_SESSION OP_TOKEN_U1; do
    if pp_has_secret "$n"; then echo "$n is on vault-dev"; else echo "FAIL: $n is not on vault-dev"; ok=0; fi
  done
  echo "+ op run --env-file=$OP_ENV_FILE -- ${VAULT_WRANGLER[*]} containers list --json -c $VAULT_CONFIG"
  raw="$(pp_remote_capture "${VAULT_WRANGLER[@]}" containers list --json -c "$VAULT_CONFIG")" || pp_die "wrangler containers list failed"
  raw="$(printf '%s\n' "$raw" | sed -n '/^[[:space:]]*\[/,$p')"
  n="$(printf '%s\n' "$raw" | jq --arg n "$APP_NAME" 'if type == "array" then [.[] | select(type == "object" and .name == $n)] | length else error("not a list") end')" \
    || pp_die "cannot parse the containers list"
  if [ "$n" = 1 ]; then echo "one container application $APP_NAME"; else echo "FAIL: $n container applications named $APP_NAME (want 1)"; ok=0; fi
  probe_release
  if [ "$CURL_RESULT" = "401 invalid_signature" ]; then
    echo "POST /device/v1/release (unsigned): 401 invalid_signature"
  else
    echo "FAIL: POST /device/v1/release (unsigned): ${CURL_RESULT%% *}, want 401 invalid_signature"
    ok=0
  fi
  for p in /v1/vaults /heartbeat /health; do
    probe_get "$p"
    case "$CURL_RESULT" in
      302 | 401 | 403) echo "GET $p: $CURL_RESULT (not served by vault-dev: the approvals site's Access gate)" ;;
      *) echo "FAIL: GET $p: $CURL_RESULT, want 302, 401 or 403 (the Access gate)"; ok=0 ;;
    esac
  done
  [ "$ok" = 1 ] || pp_die "check failed (see FAIL lines above)"
}

# --- main -------------------------------------------------------------------

# Once, before the first step and its first command, also under --yes and for
# a step run alone: the environment that could point wrangler elsewhere. For
# approvals too: the deploy step's phase-4b child guards both apps, so an
# approvals .env stops the run here, before the image, session and token steps.
pp_guard_env vault approvals
# R11: the image step's docker (build, push, logout) shares one config. Once,
# before anything remote, on a full run and the two steps that lead to it.
case "$ONLY_STEP" in "" | preflight | image) refuse_docker_env ;; esac
# The account of the Connect image's registry (Q19), once, in this shell: a
# missing, doubled or malformed infra/create-infra-token.sh stops with exit 1
# before any step, --dry-run included.
pp_load_account_id

n=0
for step in $STEPS; do
  n=$((n + 1))
  if [ -n "$ONLY_STEP" ] && [ "$step" != "$ONLY_STEP" ]; then continue; fi
  echo "=== $n. $step …"
  case "$step" in
    preflight) step_preflight ;;
    tests) step_tests ;;
    image) step_image ;;
    paste-check) step_paste_check ;;
    session) step_session ;;
    token) step_token ;;
    deploy) step_deploy ;;
    check) step_check ;;
  esac
done

if [ -z "$ONLY_STEP" ]; then
  echo
  echo "Next: $RUNBOOK"
fi
exit 0
