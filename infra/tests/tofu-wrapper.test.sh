#!/usr/bin/env bash
# infra/tests/tofu-wrapper.test.sh: infra/tofu.sh against a stubbed `op`
# (nothing runs, no credentials). Run: bash infra/tests/tofu-wrapper.test.sh
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="$ROOT/infra/tofu.sh"
fail=0

new_sandbox() {
  SB="$(mktemp -d)"
  mkdir -p "$SB/bin"
  printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$@" > "%s/op.args"\n' "$SB" > "$SB/bin/op"
  chmod +x "$SB/bin/op"
  echo 'TF_VAR_x=1' > "$SB/shared.env"
}

# A minimal environment (env -i), so nothing from the caller's shell reaches
# the wrapper's guard; WRAPPER_ENV adds NAME=value words for one case.
WRAPPER_ENV=()
run_wrapper() {
  env -i PATH="$SB/bin:$PATH" HOME="$SB" LANG=C PP_SHARED_ENV_FILE="$SB/shared.env" PP_INFRA_ENV_FILE="$SB/infra.env" \
    ${WRAPPER_ENV[@]+"${WRAPPER_ENV[@]}"} bash "$SCRIPT" "$@" > "$SB/out.log" 2>&1
}

check() {
  if [ "$2" -eq 0 ]; then echo "ok   $1"; else echo "FAIL $1"; sed 's/^/     /' "$SB/out.log"; [ -f "$SB/op.args" ] && sed 's/^/     op: /' "$SB/op.args"; fail=1; fi
}

# 1. The infra env file comes last, so its CLOUDFLARE_API_TOKEN wins over the
#    shared (deploy) one; the arguments reach tofu -chdir=infra unchanged.
new_sandbox
echo 'CLOUDFLARE_API_TOKEN=op://YourVault/Cloudflare API Token - papers-please-infra/credential' > "$SB/infra.env"
run_wrapper plan -target=cloudflare_ruleset.device_ratelimit; rc=$?
expected=$(printf '%s\n' run "--env-file=$SB/shared.env" "--env-file=$SB/infra.env" -- tofu "-chdir=$ROOT/infra" plan -target=cloudflare_ruleset.device_ratelimit)
[ $rc -eq 0 ] && [ "$(cat "$SB/op.args")" = "$expected" ]
check "op runs tofu with the shared env first and the infra env last" $?

# 1b. With PP_SHARED_ENV_FILE unset, the shared env file is the helper's
#     OP_ENV_FILE (codemode-mcp/infra/.env), still first, the infra env last.
new_sandbox
echo 'CLOUDFLARE_API_TOKEN=op://YourVault/Cloudflare API Token - papers-please-infra/credential' > "$SB/infra.env"
env -i PATH="$SB/bin:$PATH" HOME="$SB" LANG=C PP_INFRA_ENV_FILE="$SB/infra.env" \
  bash "$SCRIPT" plan > "$SB/out.log" 2>&1; rc=$?
[ $rc -eq 0 ] && printf '%s\n' run "--env-file=/path/to/codemode-mcp/infra/.env" "--env-file=$SB/infra.env" -- tofu "-chdir=$ROOT/infra" plan | cmp -s - "$SB/op.args"
check "with PP_SHARED_ENV_FILE unset, the shared env is codemode-mcp/infra/.env, first" $?

# 2. No infra env file: refuse rather than fall back to the deploy token.
new_sandbox
run_wrapper plan; rc=$?
[ $rc -ne 0 ] && [ ! -f "$SB/op.args" ] && grep -q "create-infra-token.sh" "$SB/out.log"
check "a missing infra env file is refused with how to make it" $?

# 3. An infra env file that does not set CLOUDFLARE_API_TOKEN is refused too.
new_sandbox
echo '# nothing here' > "$SB/infra.env"
run_wrapper plan; rc=$?
[ $rc -ne 0 ] && [ ! -f "$SB/op.args" ]
check "an infra env file without CLOUDFLARE_API_TOKEN is refused" $?

# 4. A literal token in the infra env file is refused: only op:// references.
new_sandbox
echo 'CLOUDFLARE_API_TOKEN=abc123literal' > "$SB/infra.env"
run_wrapper plan; rc=$?
[ $rc -ne 0 ] && [ ! -f "$SB/op.args" ] && ! grep -q abc123literal "$SB/out.log"
check "a literal token in the infra env file is refused and not echoed" $?

# 4b. The reference is held to the helper's pp_valid_ref (Q14): a bare op://,
#     a trailing space, a control character (a tab inside, a trailing CR from a
#     CRLF-saved file) and, in any locale, a non-ASCII byte are refused before
#     op runs, and neither the line nor the value is printed.
for c in bare trailing-space tab cr non-ascii; do
  new_sandbox
  case "$c" in
    bare) printf 'CLOUDFLARE_API_TOKEN=op://\n' ;;
    trailing-space) printf 'CLOUDFLARE_API_TOKEN=op://YourVault/sentinel-ref-marker/credential \n' ;;
    tab) printf 'CLOUDFLARE_API_TOKEN=op://YourVault/sentinel-ref\tmarker/credential\n' ;;
    cr) printf 'CLOUDFLARE_API_TOKEN=op://YourVault/sentinel-ref-marker/credential\r\n' ;;
    non-ascii) printf 'CLOUDFLARE_API_TOKEN=op://Priv\303\251/sentinel-ref-marker/field\n'; WRAPPER_ENV=(LC_ALL=en_US.UTF-8) ;;
  esac > "$SB/infra.env"
  run_wrapper plan; rc=$?
  WRAPPER_ENV=()
  [ $rc -eq 1 ] && [ ! -f "$SB/op.args" ] && grep -q "must be an op:// reference" "$SB/out.log" \
    && ! grep -q "sentinel-ref" "$SB/out.log" && ! grep -qF "CLOUDFLARE_API_TOKEN=op://" "$SB/out.log"
  ok=$?
  check "an infra token reference ($c) that pp_valid_ref refuses is refused before op runs, not echoed" $ok
done

# 4c. op run reads the whole file, not one line (M1-a F7): exactly one line
#     that is not a comment may mention CLOUDFLARE_API_TOKEN, and it is the
#     strict CLOUDFLARE_API_TOKEN=<op:// reference> line. A literal before or
#     after the reference, an exported or indented one, or two references are
#     refused before op runs, and no value is printed.
REF='CLOUDFLARE_API_TOKEN=op://YourVault/Cloudflare API Token - papers-please-infra/credential'
for c in literal-then-ref ref-then-export ref-then-indented two-refs ref-then-spaced; do
  new_sandbox
  case "$c" in
    literal-then-ref) printf '%s\n%s\n' 'CLOUDFLARE_API_TOKEN=sentinel-literal-value' "$REF" ;;
    ref-then-export) printf '%s\n%s\n' "$REF" 'export CLOUDFLARE_API_TOKEN=sentinel-literal-value' ;;
    ref-then-indented) printf '%s\n%s\n' "$REF" '  CLOUDFLARE_API_TOKEN=sentinel-literal-value' ;;
    two-refs) printf '%s\n%s\n' "$REF" 'CLOUDFLARE_API_TOKEN=op://YourVault/sentinel-other-ref/credential' ;;
    ref-then-spaced) printf '%s\n%s\n' "$REF" 'CLOUDFLARE_API_TOKEN =sentinel-literal-value' ;;
  esac > "$SB/infra.env"
  run_wrapper plan; rc=$?
  [ $rc -eq 1 ] && [ ! -f "$SB/op.args" ] && grep -q "must be an op:// reference" "$SB/out.log" && ! grep -q sentinel "$SB/out.log"
  check "an infra env file with another line naming CLOUDFLARE_API_TOKEN ($c) is refused before op runs, not echoed" $?
done

# 4d. A comment that mentions the name (indented or not) is not a setting: the
#     reference alone still runs.
new_sandbox
printf '%s\n%s\n%s\n' '# CLOUDFLARE_API_TOKEN: the papers-please-infra token' "$REF" '  # CLOUDFLARE_API_TOKEN=never-a-literal' > "$SB/infra.env"
run_wrapper plan; rc=$?
[ $rc -eq 0 ] && [ -f "$SB/op.args" ]
check "comment lines that mention CLOUDFLARE_API_TOKEN beside the reference still run" $?

# 5. tofu and its Cloudflare provider read these from the environment (extra
#    arguments, workspace, the CLI config file, an account, the provider's API
#    host, path, extra credential and request log): each is refused before op runs, even
#    with a good infra env file, naming the variable but never its value. The
#    wrapper's own PP_SHARED_ENV_FILE and PP_INFRA_ENV_FILE are still read
#    (every case above sets them).
for kv in "TF_CLI_ARGS=-target=module.approvals_your_tenant_dev" "TF_CLI_ARGS_plan=-target=module.approvals_your_tenant_dev" \
  "TF_WORKSPACE=sentinel-workspace" "TOFU_CLI_CONFIG_FILE=/tmp/x" "CLOUDFLARE_ACCOUNT_ID=sentinel-account-value" "CLOUDFLARE_ACCOUNT_ID=" \
  "CLOUDFLARE_API_TOKEN=sentinel-token-value" "TERRAFORM_CONFIG=/tmp/sentinel-rc" \
  "CLOUDFLARE_API_HOSTNAME=sentinel-host.example" "CLOUDFLARE_API_BASE_PATH=/sentinel-path" \
  "CLOUDFLARE_API_USER_SERVICE_KEY=sentinel-service-key" "CLOUDFLARE_API_CLIENT_LOGGING=true" "CLOUDFLARE_API_HOSTNAME="; do
  new_sandbox
  echo 'CLOUDFLARE_API_TOKEN=op://YourVault/Cloudflare API Token - papers-please-infra/credential' > "$SB/infra.env"
  WRAPPER_ENV=("$kv")
  run_wrapper plan; rc=$?
  WRAPPER_ENV=()
  name="${kv%%=*}"
  value="${kv#*=}"
  [ $rc -eq 1 ] && [ ! -f "$SB/op.args" ] && grep -q "$name is set in the environment" "$SB/out.log" \
    && { [ -z "$value" ] || ! grep -qF -- "$value" "$SB/out.log"; }
  # The result, kept before the if below resets $? (H1e: check read the if's status, so this case always passed).
  ok=$?
  if [ -n "$value" ]; then how="set"; else how="set empty"; fi
  check "$name ($how) is refused before op runs, its value never printed" $ok
done

# 6. Tracing and start-up files are refused before anything (the helper's
#    source-time guard): -x, xtrace or verbose in an exported SHELLOPTS, and a
#    set BASH_ENV or ENV.
for kv in "SHELLOPTS=xtrace" "SHELLOPTS=braceexpand:hashall:verbose" "BASH_ENV=/dev/null" "ENV=/dev/null"; do
  new_sandbox
  echo 'CLOUDFLARE_API_TOKEN=op://YourVault/Cloudflare API Token - papers-please-infra/credential' > "$SB/infra.env"
  WRAPPER_ENV=("$kv")
  run_wrapper plan; rc=$?
  WRAPPER_ENV=()
  [ $rc -eq 1 ] && [ ! -f "$SB/op.args" ] && grep -Eq "tracing is on|BASH_ENV or ENV is set" "$SB/out.log"
  check "$kv is refused before op runs" $?
done
new_sandbox
echo 'CLOUDFLARE_API_TOKEN=op://YourVault/Cloudflare API Token - papers-please-infra/credential' > "$SB/infra.env"
env -i PATH="$SB/bin:$PATH" HOME="$SB" PP_SHARED_ENV_FILE="$SB/shared.env" PP_INFRA_ENV_FILE="$SB/infra.env" \
  bash -x "$SCRIPT" plan > "$SB/out.log" 2>&1; rc=$?
[ $rc -eq 1 ] && [ ! -f "$SB/op.args" ] && grep -q "tracing is on" "$SB/out.log"
check "bash -x is refused before op runs" $?

# 7. Near-miss names are not refused.
new_sandbox
echo 'CLOUDFLARE_API_TOKEN=op://YourVault/Cloudflare API Token - papers-please-infra/credential' > "$SB/infra.env"
WRAPPER_ENV=(TFX=1 CLOUDFLARE_ACCOUNT_ID_NOTE=1 PP_SHARED_ENV_FILEX=1 CLOUDFLARE_API_HOSTNAMEX=1 TERRAFORM_CONFIGX=1)
run_wrapper plan; rc=$?
WRAPPER_ENV=()
[ $rc -eq 0 ] && [ -f "$SB/op.args" ]
check "near-miss names (TFX, CLOUDFLARE_ACCOUNT_ID_NOTE) are not refused" $?

# 9. XDG_CONFIG_HOME naming a directory that holds opentofu/tofurc (or a
#    *.tfrc there) is refused before op runs: tofu reads it as its CLI config,
#    which can swap the provider binary (H1e fix round 2). Its value is not printed.
for f in tofurc x.tfrc; do
  new_sandbox
  echo 'CLOUDFLARE_API_TOKEN=op://YourVault/Cloudflare API Token - papers-please-infra/credential' > "$SB/infra.env"
  mkdir -p "$SB/sentinel-xdg/opentofu"
  echo 'provider_installation {}' > "$SB/sentinel-xdg/opentofu/$f"
  WRAPPER_ENV=("XDG_CONFIG_HOME=$SB/sentinel-xdg")
  run_wrapper plan; rc=$?
  WRAPPER_ENV=()
  [ $rc -eq 1 ] && [ ! -f "$SB/op.args" ] && grep -q "XDG_CONFIG_HOME is set in the environment and holds a tofu CLI configuration (opentofu/$f)" "$SB/out.log" \
    && ! grep -q sentinel-xdg "$SB/out.log"
  ok=$?
  check "XDG_CONFIG_HOME holding opentofu/$f is refused before op runs" $ok
done

# 10. A relative XDG_CONFIG_HOME or XDG_DATA_HOME (tofu resolves it after
#     -chdir), and an XDG_DATA_HOME holding opentofu/plugins (tofu init would
#     install a provider from it), are refused before op runs (fix round 3).
for kv in "XDG_CONFIG_HOME=sentinel-rel" "XDG_DATA_HOME=sentinel-rel" "XDG_DATA_HOME=@PLUGINS@"; do
  new_sandbox
  echo 'CLOUDFLARE_API_TOKEN=op://YourVault/Cloudflare API Token - papers-please-infra/credential' > "$SB/infra.env"
  mkdir -p "$SB/sentinel-data/opentofu/plugins"
  WRAPPER_ENV=("${kv/@PLUGINS@/$SB/sentinel-data}")
  run_wrapper plan; rc=$?
  WRAPPER_ENV=()
  [ $rc -eq 1 ] && [ ! -f "$SB/op.args" ] && grep -q "${kv%%=*} is set in the environment" "$SB/out.log" \
    && ! grep -q sentinel- "$SB/out.log"
  ok=$?
  check "$kv is refused before op runs, its value never printed" $ok
done

# 8. Run by a bare name through PATH (bash tofu.sh), $0 has no slash and
#    dirname "$0" is ".": the script refuses before its source line could read
#    a library planted in the current directory (H1e, hr-h1d L2).
new_sandbox
mkdir -p "$SB/work/a/b" "$SB/work/a/scripts/upgrade/lib"
printf 'echo SENTINEL-DECOY-SOURCED\n: > "%s/decoy-ran"\n' "$SB" > "$SB/work/a/scripts/upgrade/lib/common.sh"
echo 'CLOUDFLARE_API_TOKEN=op://YourVault/Cloudflare API Token - papers-please-infra/credential' > "$SB/infra.env"
# (cd in a child: a ( cd …; … ) subshell here trips shellcheck's SC2319 on the earlier cases)
/bin/bash -c 'cd "$1" && shift && exec "$@"' cd-then "$SB/work/a/b" \
  env -i PATH="$ROOT/infra:$SB/bin:$PATH" HOME="$SB" LANG=C PP_SHARED_ENV_FILE="$SB/shared.env" PP_INFRA_ENV_FILE="$SB/infra.env" \
  bash tofu.sh plan > "$SB/out.log" 2>&1; rc=$?
[ $rc -eq 1 ] && [ ! -f "$SB/decoy-ran" ] && [ ! -f "$SB/op.args" ] && ! grep -q SENTINEL-DECOY-SOURCED "$SB/out.log" \
  && grep -q "error: run this script by its path (such as ./tofu.sh)" "$SB/out.log"
check "run as bash tofu.sh through PATH, it refuses before sourcing a planted library" $?

exit $fail
