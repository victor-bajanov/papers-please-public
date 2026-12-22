# SPDX-License-Identifier: BUSL-1.1
# shellcheck shell=bash
#
# The upgrade scripts' shared helper (docs/plans/2026-11-30-hardening.md §3):
# the guard against an operator environment that could retarget a script,
# and the operations every script repeated. Sourced, never run, right after
# set -euo pipefail and the caller's own by-path line:
#   case "$0" in */*) ;; *) echo "error: …" >&2; exit 1 ;; esac
#   . "$(dirname "$0")/lib/common.sh"
# The by-path line is the caller's because it must run before this file is
# read: run as `bash name.sh` through PATH, $0 has no slash, dirname "$0" is
# ".", and the source line would read a lib/common.sh in the current directory.
#
# Sourcing it refuses tracing and start-up files (below) before anything
# else, and sets DRY_RUN and ASSUME_YES to 0. Every other name only defines
# something. The caller sets DRY_RUN and ASSUME_YES to 1 for --dry-run and
# --yes while parsing its arguments, and sets ROOT (the checkout, for the
# config and account checks) and RUNBOOK (for pp_check_ref) before calling
# a function that reads them.
#
# Never spelled here: a Connect secret name, a wrangler command that writes
# a secret (V1 keeps those in each script's own lines), or an assignment or
# export of a name the guards refuse. Targets macOS /bin/bash 3.2.
#
# Stated limits (H1e): the guards read the environment and the app
# directories, not the operator's own files or tools. Not refused:
# ~/.tofurc and ~/.terraformrc in the operator's HOME (their own CLI config,
# as PATH is their own); ~/.docker (config.json's credential helper and
# plugin settings, cli-plugins, and the contexts DOCKER_CONTEXT or
# currentContext selects); a symlinked script (the by-path line checks for a
# slash, so a symlink in another directory sources the library beside the
# symlink, not the checkout's); WRANGLER_DOCKER_BIN (the docker binary
# wrangler containers push logs in with, no stronger than PATH); and the
# general proxy, CA and telemetry settings (HTTPS_PROXY, SSL_CERT_FILE,
# OTEL_*). A provider planted in ~/.terraform.d/plugins or tofu's default
# data directory is caught by the committed root lock file instead:
# infra/.terraform.lock.hcl is committed (Q20, hardening run), so tofu init
# refuses a provider binary whose hashes the lock does not list.

# Never traced: the -x option, or xtrace or verbose in an exported SHELLOPTS (bash
# turns those on at start-up), would print the release key's private JWK and
# the references. Refused here, before any of them is read. SHELLOPTS is then
# un-exported, so no bash child (infra/tofu.sh, op run's command) imports
# this script's options. BASH_ENV and ENV name a file bash sources at
# start-up, here and in every bash child; refused when set, even empty.
case "$-" in
  *x* | *v*)
    set +xv
    echo "error: tracing is on (the -x option, or xtrace or verbose in an exported SHELLOPTS): it would print the release key; run the script without it (unset SHELLOPTS)" >&2
    exit 1
    ;;
esac
# allexport exports every assignment, so unset no longer keeps key material
# (jwk, a value, a key) out of children's environments; noglob leaves the
# .env.* pattern below literal, so the app-directory check finds nothing.
case "$-" in
  *a* | *f*)
    set +af
    echo "error: allexport or noglob is on (the -a or -f option, or allexport or noglob in an exported SHELLOPTS): allexport would hand key material to every child and noglob would hide .env files from the checks; run the script without it (unset SHELLOPTS)" >&2
    exit 1
    ;;
esac
# keyword (M1-a F2) takes every name=value argument out of the argument list,
# so a function's local wrapper=0 or local name="$1" declares nothing and the
# function reads the inherited name instead, switching a check off.
case "$-" in
  *k*)
    set +k
    echo "error: keyword is on (the -k option, or keyword in an exported SHELLOPTS): it turns the scripts' local name=value declarations into reads of the environment, which would switch checks off; run the script without it (unset SHELLOPTS)" >&2
    exit 1
    ;;
esac
if [ -n "${BASH_ENV+x}" ] || [ -n "${ENV+x}" ]; then
  echo "error: BASH_ENV or ENV is set: bash sources that file at start-up, in this script and in every bash child; unset it, then re-run" >&2
  exit 1
fi
export -n SHELLOPTS
# A relative cd (the scripts' cd "$(dirname "$0")/../..") never searches an
# exported CDPATH, which could move ROOT onto another checkout.
unset CDPATH
# The caller's flags start off here, whatever the environment holds, and are
# never exported; the caller sets them while parsing its arguments.
unset DRY_RUN ASSUME_YES
DRY_RUN=0
ASSUME_YES=0
# The secret source (scripts/upgrade/vault-prod.sh's pp mode):
# PP_SECRETS is op (every remote command under op run --env-file, as always)
# or pp (the caller's --pp-env-file: the commands run as they are, inside the
# caller's one pp run). PP_ENV_INJECTED names the Cloudflare variables the
# caller's own pp run injected; the environment guards let exactly those
# through. Only the caller sets either, after checking that it is the child
# of its own pp run (its one-shot marker); both start here, whatever the
# environment holds, and are never exported.
unset PP_SECRETS PP_ENV_INJECTED
PP_SECRETS=op
PP_ENV_INJECTED=""

# The deploy token's env file: every wrangler command runs under
# op run --env-file="$OP_ENV_FILE" (V1 spells this name in the put lines).
OP_ENV_FILE="/path/to/codemode-mcp/infra/.env"
# The tofu wrapper (the infra token, never the deploy token), from the checkout root.
PP_TOFU="infra/tofu.sh"

# --- exits and questions ----------------------------------------------------

# Prints the caller's header: line 3 to the "# Targets" line, comment marks off.
pp_usage() {
  sed -n '3,/^# Targets/{s/^# \{0,1\}//;p;}' "$0"
}

pp_die() {
  echo "error: $*" >&2
  exit 1
}

# Refuses (dry run: says so and returns 1).
pp_refuse() {
  if [ "$DRY_RUN" = 1 ]; then
    echo "(dry run) would refuse: $*"
    return 1
  fi
  pp_die "$*"
}

# Stops with exit 3 (under --dry-run: says so and returns 1).
pp_stop3() {
  if [ "$DRY_RUN" = 1 ]; then
    echo "(dry run) would stop with exit 3: $*"
    return 1
  fi
  echo "error: $*" >&2
  exit 3
}

# Explicit, so each caller's EXIT trap runs on every exit path (bash 3.2 too).
# The EXIT trap stays the caller's own.
pp_traps() {
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
}

# bash 3.2 runs an EXIT trap with $? 0 after an expansion error (an unbound
# variable under set -u, ${x:?}), so a script with an EXIT trap that stopped
# on one exited 0 (M1-a). BASH_COMMAND, inside a trap, is the command that
# was running when the shell began to exit: when that was not an exit, a
# status of 0 can only be such an error, and becomes 1. Hence every caller
# ends with an explicit exit 0: falling off the end counts as a failure.
# pp_exit_status sets PP_EXIT_RC that way from the $? it is given; call it
# first in a trap that exits itself. pp_exit_trap runs the caller's cleanup,
# then exits with that status (or the cleanup's, when the cleanup fails):
#   trap 'pp_exit_trap cleanup' EXIT
# The cleanup runs on the left of ||, where errexit is off: its status is its
# last command's, so a cleanup of several steps keeps a failure itself
# (local rc=0; step || rc=1; …; return "$rc"). One case stays: an exit whose
# own argument fails to expand is not caught (exit "$x" with x unbound exits
# 0), so a caller sets that variable on every path first.
PP_EXIT_RC=0
pp_exit_status() {
  PP_EXIT_RC="$1"
  case "$BASH_COMMAND" in
    exit | "exit "*) ;;
    *) [ "$PP_EXIT_RC" != 0 ] || PP_EXIT_RC=1 ;;
  esac
}
pp_exit_trap() {
  pp_exit_status "$?"
  "$@" || PP_EXIT_RC=$?
  exit "$PP_EXIT_RC"
}

# Reads a line from stdin; succeeds only on y or yes. EOF declines. --yes answers yes.
pp_confirm() {
  local answer=""
  if [ "$DRY_RUN" = 1 ]; then
    echo "(dry run: would ask) $1 [y/N]"
    return 0
  fi
  if [ "$ASSUME_YES" = 1 ]; then
    echo "$1 yes (--yes)"
    return 0
  fi
  echo "$1 [y/N]"
  IFS= read -r answer || return 1
  case "$answer" in y | Y | yes | YES | Yes) return 0 ;; *) return 1 ;; esac
}

# The dev scripts' preflight question: --yes answers it first. Before
# pp_confirm, which would only say "would ask" under --dry-run: here --yes
# answers it in a dry run too, as it always has.
pp_confirm_yes_first() {
  if [ "$ASSUME_YES" = 1 ]; then
    echo "$1 yes (--yes)"
    return 0
  fi
  pp_confirm "$1"
}

# --- the environment guard (R53, R59) ----------------------------------------

# Variables wrangler 4.166.0 reads that can point a command at another
# environment (CLOUDFLARE_ENV: env.dev when no --env is given), another
# Worker (WRANGLER_CI_OVERRIDE_NAME), another API or account (the base URL,
# its deprecated name, the staging switch, the compliance region, the auth
# profile), another container registry (CLOUDFLARE_CONTAINER_REGISTRY: the
# host containers push logs in to and pushes the image to), add headers to
# every API request (CLOUDFLARE_API_HEADERS), or let a debug
# log carry a put's body (WRANGLER_LOG_SANITIZE).
# The account id and credentials come only from the op run env file: op run
# passes the shell's environment through, so a shell value could aim a put or
# a deploy at another account (PP_CF_ACCOUNT_NAMES, refused for tofu too,
# whose provider reads the same names).
PP_CF_ACCOUNT_NAMES="CLOUDFLARE_ACCOUNT_ID CF_ACCOUNT_ID CLOUDFLARE_API_TOKEN CF_API_TOKEN CLOUDFLARE_API_KEY CF_API_KEY CLOUDFLARE_EMAIL CF_EMAIL"
# Read on the way to wrangler (M1-a F1, F3, M1-d): pnpm runs --filter … exec
# in the workspace npm_config_workspace_dir names, another checkout's wrangler
# and config; it requires the pnpmfile npm_config_global_pnpmfile or
# npm_config_pnpmfile names, or one named in the config file
# npm_config_userconfig or npm_config_globalconfig names, before it runs
# wrangler (under op run: with the token and a put's stdin); NODE_OPTIONS
# preloads code into every node the scripts start (pnpm, wrangler, the N7
# gate, the key generators). Also (M1-d fix round 1): npm_config_node_options
# becomes NODE_OPTIONS in what pnpm starts, npm_config_script_shell
# replaces sh for pnpm run, and npm_config_prefix moves the global config file
# (<prefix>/etc/npmrc); with PREFIX unset, DESTDIR goes in front of node's
# own prefix for that file (fix round 2), so it is refused set or empty.
# R13 (sd-r12 finding 1): OPENSSL_CONF names an OpenSSL config whose provider
# or engine section loads a library into every node the scripts start
# themselves (whole_value, which holds the Connect credentials and token, the
# JSONC readers, the key generators, publish-contract.sh's two), before any
# line of the script's JavaScript; OPENSSL_MODULES and OPENSSL_ENGINES name
# the directories such a library is loaded from. Refused set or empty; a
# stopgap until the bare node calls start through the builder.
# pnpm reads the npm_config names in any case and with
# - for _: both usual spellings are listed, and pp_check_node_env matches any
# other.
PP_NODE_ENV_NAMES="NPM_CONFIG_WORKSPACE_DIR npm_config_workspace_dir NPM_CONFIG_GLOBAL_PNPMFILE npm_config_global_pnpmfile NPM_CONFIG_PNPMFILE npm_config_pnpmfile NPM_CONFIG_USERCONFIG npm_config_userconfig NPM_CONFIG_GLOBALCONFIG npm_config_globalconfig NPM_CONFIG_NODE_OPTIONS npm_config_node_options NPM_CONFIG_SCRIPT_SHELL npm_config_script_shell NPM_CONFIG_PREFIX npm_config_prefix DESTDIR NODE_OPTIONS OPENSSL_CONF OPENSSL_MODULES OPENSSL_ENGINES"
PP_WRANGLER_ENV_NAMES="CLOUDFLARE_ENV WRANGLER_CI_OVERRIDE_NAME CLOUDFLARE_API_BASE_URL CF_API_BASE_URL WRANGLER_API_ENVIRONMENT CLOUDFLARE_COMPLIANCE_REGION CLOUDFLARE_AUTH_PROFILE CLOUDFLARE_CONTAINER_REGISTRY CLOUDFLARE_API_HEADERS WRANGLER_LOG_SANITIZE $PP_NODE_ENV_NAMES $PP_CF_ACCOUNT_NAMES"
# Variables the pinned Cloudflare provider (4.52.10) reads beside the account
# names: the API host and base path (the infra token would go there), a
# second credential (the user service key) and a request log. Its other
# CLOUDFLARE_* settings (rate, retries, backoff, the user-agent suffix)
# neither retarget it nor carry a credential.
PP_CF_PROVIDER_NAMES="CLOUDFLARE_API_HOSTNAME CLOUDFLARE_API_BASE_PATH CLOUDFLARE_API_USER_SERVICE_KEY CLOUDFLARE_API_CLIENT_LOGGING"

# Refuses (dry run: says so and returns 1) when pnpm or node could be made to
# run other code from outside the script: one of PP_NODE_ENV_NAMES is set
# (even empty); an exported name spells one of its npm_config names in
# another case or with - for _ (env can hand bash such a name, and bash
# passes it on); or PREFIX or XDG_CONFIG_HOME is relative or holds the config
# file pnpm reads there (etc/npmrc, pnpm/rc), which can name a pnpmfile.
# Names the variable as spelled, never its value. Run by
# pp_check_wrangler_env; called alone by a script that runs node, pnpm or npm
# but not wrangler (scripts/release/publish-contract.sh).
pp_check_node_env() {
  local name norm file nocase=0 found=""
  local why="is set in the environment: pnpm or node would read it, and it could run wrangler in another checkout or load other code into every node this script starts; unset it, then re-run"
  for name in $PP_NODE_ENV_NAMES; do
    [ -n "${!name+x}" ] || continue
    pp_refuse "$name $why"
    return 1
  done
  # Compared with nocasematch (bash 3.2 has no ${name,,}; no outside tool
  # that could fail and let a name through), restored as the caller had it.
  if shopt -q nocasematch; then nocase=1; fi
  shopt -s nocasematch
  for name in $(compgen -e); do
    case "$name" in
      npm_config_*) ;;
      *) continue ;;
    esac
    norm="${name//-/_}"
    case " $PP_NODE_ENV_NAMES " in
      *" $norm "*)
        found="$name"
        break
        ;;
    esac
  done
  if [ "$nocase" = 0 ]; then shopt -u nocasematch; fi
  if [ -n "$found" ]; then
    pp_refuse "$found $why"
    return 1
  fi
  for name in PREFIX XDG_CONFIG_HOME; do
    case "${!name:-/}" in
      /*) ;;
      *)
        pp_refuse "$name is set in the environment to a relative path: pnpm would resolve it from another directory than this check; unset it or make it absolute, then re-run"
        return 1
        ;;
    esac
    [ -n "${!name:-}" ] || continue
    if [ "$name" = PREFIX ]; then file=etc/npmrc; else file=pnpm/rc; fi
    if [ -e "${!name}/$file" ]; then
      pp_refuse "$name is set in the environment and holds a config file pnpm reads ($file): it can name code pnpm loads before it runs wrangler; unset $name or move the file away, then re-run"
      return 1
    fi
  done
}

# Succeeds when name is one the caller's own pp run injected (PP_ENV_INJECTED,
# empty unless the caller is the child of its own pp run).
pp_injected() {
  case " $PP_ENV_INJECTED " in
    "  ") return 1 ;;
    *" $1 "*) return 0 ;;
  esac
  return 1
}

# Refuses (dry run: says so and returns 1) when wrangler could be pointed
# elsewhere from outside the script: pp_check_node_env refuses, one of
# PP_WRANGLER_ENV_NAMES is set (even empty), or apps/<app> holds a .env or .env.* file for one of the
# named apps (wrangler loads .env and .env.local from its working directory,
# the package's under pnpm --filter exec, and .env.<env>[.local] once an env
# is named, into its own environment). Names a variable, never its value.
pp_check_wrangler_env() {
  local name app f
  pp_check_node_env || return 1
  for name in $PP_WRANGLER_ENV_NAMES; do
    case " $PP_NODE_ENV_NAMES " in
      *" $name "*) continue ;;
    esac
    if [ -n "${!name+x}" ] && ! pp_injected "$name"; then
      pp_refuse "$name is set in the environment: wrangler would read it and could reach an environment, Worker, API or account other than the one this script targets; unset it, then re-run"
      return 1
    fi
  done
  for app in "$@"; do
    # Matched in any case: on a case-insensitive volume wrangler opens
    # .ENV.local as .env.local.
    for f in "$ROOT/apps/$app"/.[eE][nN][vV] "$ROOT/apps/$app"/.[eE][nN][vV].*; do
      [ -e "$f" ] || continue
      pp_refuse "apps/$app/${f##*/} exists: wrangler loads it into its environment (CLOUDFLARE_ENV there would pick env.dev); move it away, then re-run"
      return 1
    done
  done
}

# Refuses (dry run: says so and returns 1) when tofu could be steered from
# outside the script: any TF_* or TOFU_* variable (extra arguments and
# targets, workspace, data directory, CLI configuration, variables, logs; the
# TF_VAR_* values come from the op run env file inside infra/tofu.sh) and
# TERRAFORM_CONFIG (tofu's legacy name for the CLI configuration, which can
# swap the provider binary), or the two env-file overrides infra/tofu.sh
# reads (unless --wrapper: infra/tofu.sh itself reads them by design), or a
# Cloudflare account id or credential (PP_CF_ACCOUNT_NAMES) or a provider
# setting that retargets it or adds a credential (PP_CF_PROVIDER_NAMES),
# even empty; or an XDG_CONFIG_HOME whose opentofu/ holds a CLI config tofu
# 1.12 reads (tofurc, *.tfrc, *.tfrc.json, dot-named ones too: Go's glob
# matches a leading dot), or an XDG_DATA_HOME whose opentofu/plugins exists
# (tofu init installs a provider from it when no lock file pins the hashes),
# or either one set to a relative path (tofu resolves it after -chdir, from
# another directory than this check), named without its value. The variables
# alone are not refused: other tools (op) read them too.
pp_check_tofu_env() {
  local name f wrapper=0
  if [ "${1:-}" = --wrapper ]; then wrapper=1; fi
  for name in $PP_CF_ACCOUNT_NAMES; do
    if [ -n "${!name+x}" ] && ! pp_injected "$name"; then
      pp_refuse "$name is set in the environment: tofu's Cloudflare provider would read it and could plan against another account; it comes only from the op run env files; unset it, then re-run"
      return 1
    fi
  done
  for name in $PP_CF_PROVIDER_NAMES; do
    if [ -n "${!name+x}" ]; then
      pp_refuse "$name is set in the environment: tofu's Cloudflare provider would read it and could send the infra token to another API host, add another credential or log its requests; unset it, then re-run"
      return 1
    fi
  done
  for name in XDG_CONFIG_HOME XDG_DATA_HOME; do
    case "${!name:-/}" in
      /*) ;;
      *)
        pp_refuse "$name is set in the environment to a relative path: tofu would resolve it from another directory than this check (after -chdir); unset it or make it absolute, then re-run"
        return 1
        ;;
    esac
  done
  if [ -n "${XDG_CONFIG_HOME:-}" ]; then
    for f in "$XDG_CONFIG_HOME/opentofu/tofurc" "$XDG_CONFIG_HOME"/opentofu/*.tfrc "$XDG_CONFIG_HOME"/opentofu/*.tfrc.json \
      "$XDG_CONFIG_HOME"/opentofu/.*tfrc "$XDG_CONFIG_HOME"/opentofu/.*tfrc.json; do
      [ -e "$f" ] || continue
      pp_refuse "XDG_CONFIG_HOME is set in the environment and holds a tofu CLI configuration (opentofu/${f##*/}): tofu would read it, and it can swap the provider binary; unset XDG_CONFIG_HOME or move the file away, then re-run"
      return 1
    done
  fi
  if [ -n "${XDG_DATA_HOME:-}" ] && [ -e "$XDG_DATA_HOME/opentofu/plugins" ]; then
    pp_refuse "XDG_DATA_HOME is set in the environment and holds a tofu plugin directory (opentofu/plugins): tofu init would install a provider from it, and that provider receives the infra token; unset XDG_DATA_HOME or move the directory away, then re-run"
    return 1
  fi
  for name in $(compgen -e); do
    case "$name" in
      PP_SHARED_ENV_FILE | PP_INFRA_ENV_FILE) [ "$wrapper" = 1 ] && continue ;;
      TF_* | TOFU_* | TERRAFORM_CONFIG) ;;
      *) continue ;;
    esac
    pp_refuse "$name is set in the environment: tofu (or infra/tofu.sh) would read it and could plan other targets or inputs; unset it, then re-run"
    return 1
  done
}

# For a script that checks once, before its first command: the wrangler
# check for the named apps and, with --tofu, the tofu check. A real run dies
# at the first problem; a dry run says what it would refuse and goes on.
pp_guard_env() {
  local tofu=0
  if [ "${1:-}" = --tofu ]; then
    tofu=1
    shift
  fi
  pp_check_wrangler_env "$@" || true
  if [ "$tofu" = 1 ]; then pp_check_tofu_env || true; fi
  return 0
}

# Refuses when wrangler could read another config than apps/<app>/wrangler.jsonc:
# wrangler 4 searches every directory upward, prefers wrangler.json to
# wrangler.jsonc, and follows a .wrangler/deploy/config.json redirect. The
# search goes past the checkout, up to /.
pp_check_configs() {
  local app d name
  for app in "$@"; do
    [ -f "$ROOT/apps/$app/wrangler.jsonc" ] || pp_die "apps/$app/wrangler.jsonc is missing"
    d="$ROOT/apps/$app"
    while :; do
      for name in wrangler.json wrangler.toml .wrangler/deploy/config.json; do
        if [ -e "$d/$name" ]; then
          pp_die "stray $d/$name: wrangler would read it instead of apps/$app/wrangler.jsonc; move it away, then re-run"
        fi
      done
      [ "$d" = / ] && break
      d="$(dirname "$d")"
    done
  done
}

# --- pnpm in an environment the script builds (R9) -----------------------------

# pnpm reads settings from its environment that load code: a pnpmfile, a
# config file naming one, node-options, script-shell, a prefix (PREFIX,
# DESTDIR) or XDG_CONFIG_HOME that moves its config file, NODE_OPTIONS, the
# workspace directory. pp_check_node_env refuses each route found, but a
# list of names cannot be shown complete, so every pnpm the scripts start
# runs under env -i with an allowlist: PATH and HOME always (pnpm finds node
# and itself on PATH, and keeps its store, its cache and the pinned pnpm its
# launcher switches to under HOME; PNPM_HOME is not passed), then only the
# names the step needs, each passed only when set:
#   PP_PNPM            local steps (typecheck, tests, build, pack): nothing more
#   PP_PNPM_CF         wrangler under op run: CLOUDFLARE_API_TOKEN and
#                      CLOUDFLARE_ACCOUNT_ID, the deploy token and account op
#                      run resolves from OP_ENV_FILE
#   PP_PNPM_CF_DOCKER  wrangler containers push: those, and DOCKER_CONTEXT, so
#                      the docker it runs reaches the daemon of the script's
#                      own docker build through the same context. Not
#                      DOCKER_HOST or DOCKER_CONFIG (R11, the owner): the docker
#                      it runs uses the context and the default config under
#                      HOME, and the CD script refuses both names, so its
#                      docker logout cleans the config the push's login wrote
# op run's values exist only in op's child, so env -i sits inside op run:
#   op run --env-file="$OP_ENV_FILE" -- "${PP_PNPM_CF[@]}" --filter @apps/x exec wrangler deploy
# op keeps the environment it has always had; pnpm, and so wrangler, gets
# only the list, and a put's value still arrives on stdin only. Each is an argv,
# not a function, because op run and whole_value start a program: bash -p (no
# BASH_ENV or ENV file, no imported functions, SHELLOPTS ignored) runs
# PP_PNPM_SH, which copies each listed name it was given (and refuses any
# other name), then execs /usr/bin/env -i with PATH and HOME only (PATH must
# come from the environment: bash would make up a default ending in .) and
# a second bash -p (stage two). The copied name=value pairs go to stage two
# on fd 3, written by printf (a builtin), never in an argv, where ps or an
# exec logger would see the deploy token; stage two exports them, closes
# fd 3 and execs pnpm. pp_pnpm is PP_PNPM for a direct
# call. pp_run_local, pp_run_remote and pp_remote_capture (so pp_deploy and
# pp_list_secret_names) run a command line that starts with the word pnpm as
# PP_PNPM, or PP_PNPM_CF under op run, and print it as given: pnpm in a
# printed command line stands for this. V1 pins PP_PNPM_CF and PP_PNPM_SH.
# shellcheck disable=SC2016 # single-quoted: the builder's own text
# R12: the program comes from a fixed set, picked by the name the builder
# runs under ($0): pp_pnpm starts pnpm, pp_npm npm, pp_gh gh, pp_git git
# (publish-contract.sh); any other name is refused. Only pnpm may be given
# names to pass. The program is stage two's $0 and is looked up on the
# passed PATH, as pnpm always was.
# One line (op run and whole_value pass it as an argument; logs and ps show
# it whole): the program; names up to --, each copied when set; then env -i,
# stage two with the values on fd 3, and the program.
PP_PNPM_SH='case "$0" in pp_pnpm) prog=pnpm ;; pp_npm) prog=npm ;; pp_gh) prog=gh ;; pp_git) prog=git ;; *) echo "error: pp_pnpm: $0 is not a program the builder starts (pp_pnpm, pp_npm, pp_gh or pp_git)" >&2; exit 1 ;; esac; pass=(); while [ "$#" -gt 0 ] && [ "$1" != -- ]; do case "$prog:$1" in pnpm:CLOUDFLARE_API_TOKEN | pnpm:CLOUDFLARE_ACCOUNT_ID | pnpm:DOCKER_CONTEXT) ;; *) echo "error: $0: $1 is not a name a step may pass to $prog" >&2; exit 1 ;; esac; if [ -n "${!1+x}" ]; then pass[${#pass[@]}]="$1=${!1}"; fi; shift; done; [ "$#" -gt 0 ] || { echo "error: $0: no -- before the $prog arguments" >&2; exit 1; }; shift; case "$(declare -p PATH 2>/dev/null)" in "declare -x PATH="*) ;; *) echo "error: $0: PATH is not in the environment" >&2; exit 1 ;; esac; two="while IFS= read -r -d \"\" kv <&3; do export \"\$kv\"; done; exec 3<&-; exec \"\$0\" \"\$@\""; exec /usr/bin/env -i PATH="${PATH:?}" HOME="$HOME" /bin/bash -p -c "$two" "$prog" "$@" 3< <(for kv in ${pass[@]+"${pass[@]}"}; do printf "%s\0" "$kv"; done)'
PP_PNPM=(/bin/bash -p -c "$PP_PNPM_SH" pp_pnpm --)
PP_PNPM_CF=(/bin/bash -p -c "$PP_PNPM_SH" pp_pnpm CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID --)
# DOCKER_CONTEXT only. DOCKER_HOST and DOCKER_CONFIG are left out (R11,
# the owner): either can point the docker that runs beside the deploy token at
# another daemon or at a config whose credential helper or cli-plugins run
# code, and a DOCKER_CONFIG the push saw would hold the registry login after
# the script's docker logout; the CD script refuses both, so build, push and
# logout share the context and ~/.docker. The owner uses the colima context
# stored under ~/.docker and sets neither. DOCKER_CERT_PATH and
# DOCKER_TLS_VERIFY are left out too: with a TLS TCP daemon the push fails
# closed (the docker build succeeds, the push fails with a TLS error).
# Adding a name means changing the builder's name list and V1's
# PNPM_SH_BLOCK together.
# Read by the sourcing scripts (SC2034).
# shellcheck disable=SC2034
PP_PNPM_CF_DOCKER=(/bin/bash -p -c "$PP_PNPM_SH" pp_pnpm CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID DOCKER_CONTEXT --)

pp_pnpm() {
  "${PP_PNPM[@]}" "$@"
}

# R12 (the owner): npm, gh and git for publish-contract.sh, through the same
# builder, with PATH and HOME only (no name may be passed to them). The gh
# token reaches npm by --userconfig, a 0600 file, so npm needs no name, and a
# proxy, CA, strict-ssl or registry setting in the environment can no longer
# send the token elsewhere. gh holds the token; git runs before it exists, but
# a hook its environment names (core.fsmonitor) could start code that
# outlives it, and GIT_DIR/GIT_WORK_TREE would make it check another tree.
pp_npm() {
  /bin/bash -p -c "$PP_PNPM_SH" pp_npm -- "$@"
}

pp_gh() {
  /bin/bash -p -c "$PP_PNPM_SH" pp_gh -- "$@"
}

pp_git() {
  /bin/bash -p -c "$PP_PNPM_SH" pp_git -- "$@"
}

# --- command helpers --------------------------------------------------------

# The preflight's tool check: dies naming every missing tool (dry run: says
# so and goes on), or prints the list.
pp_require_tools() {
  local missing="" t
  for t in "$@"; do
    command -v "$t" >/dev/null 2>&1 || missing="$missing $t"
  done
  if [ -n "$missing" ] && [ "$DRY_RUN" = 0 ]; then
    pp_die "missing tools:$missing"
  elif [ -n "$missing" ]; then
    echo "(dry run) missing tools:$missing"
  else
    echo "tools present: $*"
  fi
}

# A local command: printed, then run (printed only under --dry-run); a
# pnpm command line runs as pp_pnpm.
pp_run_local() {
  echo "+ $*"
  [ "$DRY_RUN" = 1 ] && return 0
  if [ "$1" = pnpm ]; then
    shift
    set -- "${PP_PNPM[@]}" "$@"
  fi
  "$@"
}

# tofu in infra/, through the wrapper (infra token, never the deploy token).
pp_run_tofu() {
  echo "+ $PP_TOFU $*"
  [ "$DRY_RUN" = 1 ] && return 0
  infra/tofu.sh "$@"
}

# A command line as it is shown: under op run --env-file, or (pp mode) as it
# is, since the whole run is inside the caller's one pp run.
pp_shown_cf() {
  if [ "$PP_SECRETS" = pp ]; then
    printf '%s\n' "$*"
  else
    printf '%s\n' "op run --env-file=$OP_ENV_FILE -- $*"
  fi
}

# A command that reaches Cloudflare, always under op run (pp mode: inside the
# caller's pp run); a pnpm command line runs as PP_PNPM_CF.
pp_run_remote() {
  echo "+ $(pp_shown_cf "$@")"
  [ "$DRY_RUN" = 1 ] && return 0
  pp_remote_capture "$@"
}

# Same, but quiet (no "+" line) and capturing stdout; for values the script parses.
pp_remote_capture() {
  if [ "$1" = pnpm ]; then
    shift
    set -- "${PP_PNPM_CF[@]}" "$@"
  fi
  if [ "$PP_SECRETS" = pp ]; then
    # Only in the child of the caller's own pp run, where the values are.
    [ -n "$PP_ENV_INJECTED" ] || pp_die "a remote command in pp mode outside the script's own pp run; nothing was run"
    "$@"
  else
    op run --env-file="$OP_ENV_FILE" -- "$@"
  fi
}

# Deploys with the given wrangler argv; stops the script when it fails.
pp_deploy() {
  local out rc=0
  if [ "$DRY_RUN" = 1 ]; then
    pp_run_remote "$@"
    return 0
  fi
  out="$(pp_run_remote "$@" 2>&1)" || rc=$?
  printf '%s\n' "$out"
  [ "$rc" = 0 ] || pp_die "wrangler deploy failed (exit $rc); nothing after it ran"
}

# --- references, images and the account ---------------------------------------

# An op:// reference: printable, no whitespace at either end, something after op://.
pp_valid_ref() {
  (
    LC_ALL=C
    case "$1" in op://?*) ;; *) exit 1 ;; esac
    case "$1" in *[![:print:]]* | *" ") exit 1 ;; esac
  )
}

# Refuses (dry run: says so and returns 1) unless value is an op:// reference.
# argv: NAME value what scope; the message names NAME, what and scope (U4 dev,
# U6 prod), never the value.
pp_check_ref() {
  pp_valid_ref "$2" && return 0
  pp_refuse "$1 must be an op:// reference to the $3 ($4), as $RUNBOOK gives it"
}

# registry.cloudflare.com/<32 hex account id>/<repository>@sha256:<64 hex>, as the config accepts (C4 run record).
PP_DIGEST_REF_RE='^registry\.cloudflare\.com/[0-9a-f]{32}/[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*@sha256:[0-9a-f]{64}$'
pp_is_digest_ref() {
  (
    LC_ALL=C
    [[ "$1" =~ $PP_DIGEST_REF_RE ]]
  )
}

# The account of the Connect image's registry: the infra token's account, the
# 32 lower-case hex that infra/create-infra-token.sh assigns to CF_ACCOUNT_ID
# in double quotes on a line of its own (as the vault config test reads it).
# Read once; dies (exit 1, in a condition too) unless exactly one line
# assigns it and that line has this shape.
PP_ACCOUNT_ID=""
# Read, never run.
PP_ACCOUNT_SOURCE=infra/create-infra-token.sh
pp_load_account_id() {
  local f="$ROOT/$PP_ACCOUNT_SOURCE" n good
  [ -n "$PP_ACCOUNT_ID" ] && return 0
  [ -f "$f" ] || pp_die "$PP_ACCOUNT_SOURCE is missing: it names the account of the Connect image's registry"
  n="$(LC_ALL=C grep -c '^CF_ACCOUNT_ID[=]' "$f" || true)"
  good="$(LC_ALL=C grep -E '^CF_ACCOUNT_ID[=]"[0-9a-f]{32}"$' "$f" || true)"
  if [ "$n" != 1 ] || [ -z "$good" ]; then
    pp_die "$PP_ACCOUNT_SOURCE must define CF_ACCOUNT_ID once, as 32 lower-case hex in double quotes: the account of the Connect image's registry"
  fi
  good="${good#*\"}"
  PP_ACCOUNT_ID="${good%\"}"
}

# Prints that account id.
pp_account_id() {
  pp_load_account_id
  printf '%s\n' "$PP_ACCOUNT_ID"
}

# Succeeds when ref is a digest reference into that account's repository
# repo (H3): registry.cloudflare.com/<account>/<repo>@sha256:<64 hex>.
pp_is_account_image() {
  pp_load_account_id
  pp_is_digest_ref "$1" || return 1
  case "$1" in "registry.cloudflare.com/$PP_ACCOUNT_ID/$2@sha256:"*) return 0 ;; esac
  return 1
}

# --- readers ----------------------------------------------------------------

# The JSONC comment stripper: reads the file in process.argv[1] and leaves
# its text, comments outside strings stripped, in out. Each reader runs
#   node -e "$PP_JSONC_JS"'<its own extraction, reading out>' <file> …
# Read by the sourcing scripts only (SC2034), single-quoted JavaScript (SC2016).
# shellcheck disable=SC2016,SC2034
PP_JSONC_JS='
const fs = require("fs");
const src = fs.readFileSync(process.argv[1], "utf8");
let out = "", i = 0, inStr = false;
while (i < src.length) {
  const c = src[i];
  if (inStr) { out += c; if (c === "\\") { out += src[i + 1] ?? ""; i += 2; continue; } if (c === "\"") inStr = false; i++; continue; }
  if (c === "\"") { inStr = true; out += c; i++; continue; }
  if (c === "/" && src[i + 1] === "/") { while (i < src.length && src[i] !== "\n") i++; continue; }
  if (c === "/" && src[i + 1] === "*") { i = src.indexOf("*/", i + 2); if (i < 0) break; i += 2; continue; }
  out += c; i++;
}
'

pp_has_placeholder() {
  case "$1" in "" | *PASTE_*) return 0 ;; *) return 1 ;; esac
}

# A wrangler secret list's output (names only, never values), from its first
# "[" on, parsed into SECRET_NAMES, one name per line. Dies on no JSON or not
# a list.
SECRET_NAMES=""
pp_parse_secret_names() {
  local raw
  raw="$(printf '%s\n' "$1" | sed -n '/^[[:space:]]*\[/,$p')"
  [ -n "$raw" ] || pp_die "no JSON in the secret list"
  SECRET_NAMES="$(printf '%s\n' "$raw" | jq -r 'if type == "array" then .[].name else error("not a list") end')" \
    || pp_die "cannot parse the secret list"
}

# A whole line of SECRET_NAMES.
pp_has_secret() {
  case "
$SECRET_NAMES
" in *"
$1
"*) return 0 ;; esac
  return 1
}

# Lists a Worker's secret names into SECRET_NAMES with the given wrangler
# argv (the caller's, secret list included), printed as pp_run_remote prints
# it. Dies when the list fails or cannot be parsed. Under --dry-run it lists
# nothing and leaves SECRET_NAMES empty: a caller whose dry run decides
# anything from the list keeps its own dry-run branch.
pp_list_secret_names() {
  local raw
  echo "+ $(pp_shown_cf "$@")"
  if [ "$DRY_RUN" = 1 ]; then
    SECRET_NAMES=""
    return 0
  fi
  raw="$(pp_remote_capture "$@")" || pp_die "wrangler secret list failed"
  pp_parse_secret_names "$raw"
}

# --- the whole-value gate (N7) -------------------------------------------------

# The gate between op read and the put (N7). It reads its stdin to the
# end in memory; the producer appends the end mark only when op read (and
# base64) succeeded, so a failed or cut-off read never has it. Only with the
# mark, and a value of the expected shape (session: one line of base64 of a
# JSON object with object verifier, encCredentials and uniqueKey; token: a
# JWT starting eyJ with three non-empty parts), does it start the given command with the value
# on its stdin; otherwise it starts nothing and exits 1. It never prints the
# value. argv: <session|token> <command…>.
# Read by the sourcing scripts' put lines only.
# shellcheck disable=SC2034
VALUE_END="--pp-whole-value--"
# shellcheck disable=SC2016
WHOLE_VALUE_JS='
const kind = process.argv[1];
const cmd = process.argv.slice(2);
const END = "\n--pp-whole-value--\n";
const refuse = (why) => { process.stderr.write("error: " + why + ": nothing was put\n"); process.exit(1); };
const chunks = [];
process.stdin.on("data", (c) => chunks.push(c));
process.stdin.on("end", () => {
  const all = Buffer.concat(chunks).toString("utf8");
  chunks.length = 0;
  if (cmd.length === 0) refuse("no command");
  if (!all.endsWith(END) || all.indexOf(END) !== all.length - END.length) refuse("op read failed or stopped early");
  let v = all.slice(0, -END.length);
  if (kind === "session") {
    if (v.length === 0 || v.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(v)) refuse("the credentials value is not one line of base64");
    let doc = null;
    try { doc = JSON.parse(Buffer.from(v, "base64").toString("utf8")); } catch { doc = null; }
    if (doc === null || typeof doc !== "object" || Array.isArray(doc)) refuse("the credentials value is not a credentials file (a JSON object)");
    for (const k of ["verifier", "encCredentials", "uniqueKey"]) {
      if (!Object.hasOwn(doc, k) || doc[k] === null || typeof doc[k] !== "object") refuse("the credentials value is not a credentials file (no object verifier, encCredentials and uniqueKey)");
    }
  } else if (kind === "token") {
    if (v.endsWith("\n")) v = v.slice(0, -1);
    if (!/^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(v)) refuse("the token value is not a Connect token (a JWT: eyJ…, three non-empty dot-separated base64url parts)");
  } else {
    refuse("unknown value kind");
  }
  const r = require("child_process").spawnSync(cmd[0], cmd.slice(1), { input: v, stdio: ["pipe", "inherit", "inherit"] });
  v = "";
  process.exit(r.status === null ? 1 : r.status);
});
'
whole_value() {
  node -e "$WHOLE_VALUE_JS" "$@"
}
