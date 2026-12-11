#!/usr/bin/env bash
# infra/tests/create-infra-token.test.sh: infra/create-infra-token.sh against a
# stubbed `curl` (no network). Run: bash infra/tests/create-infra-token.test.sh
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="$ROOT/infra/create-infra-token.sh"
# The real jq, for the recording jq shim of case 8.
REAL_JQ="$(command -v jq)"
fail=0

# Synthetic zones: every case but 1d passes CF_WAF_ZONE_IDS explicitly, so the
# suite also runs where the script's default zone is a placeholder (the public
# mirror). 1d checks the script's own default, read from the script, when it is hex.
Z_ZONE=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
Z_SCRIPT_DEFAULT="$(sed -n 's/^CF_WAF_ZONE_IDS="[$][{]CF_WAF_ZONE_IDS:-\([^}]*\)[}]"$/\1/p' "$SCRIPT")"
Z_OTHER=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb

# A sandbox with a fake `curl` on PATH. It answers the calls the script makes
# and records each mutating call's body in $SB/put.json or $SB/post.json, and
# every call in $SB/curl.calls.
# $SB/groups.json is the permission-group list; $SB/existing.json the token list.
new_sandbox() {
  SB="$(mktemp -d)"
  mkdir -p "$SB/bin"
  cat > "$SB/bin/curl" <<'STUB'
#!/usr/bin/env bash
echo called >> "$SB/curl.calls"
method=GET; data=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -X) method="$2"; shift 2 ;;
    -d) data="$2"; shift 2 ;;
    -H) shift 2 ;;
    https://*) url="$1"; shift ;;
    *) shift ;;
  esac
done
case "$method $url" in
  "GET "*/user/tokens/permission_groups) cat "$SB/groups.json" ;;
  "GET "*/user/tokens) cat "$SB/existing.json" ;;
  "PUT "*) printf '%s' "$data" > "$SB/put.json"; echo '{"success":true}' ;;
  "POST "*) printf '%s' "$data" > "$SB/post.json"; echo '{"success":true,"result":{"id":"t1","value":"secret-value"}}' ;;
  *) echo "unexpected curl: $method $url" >&2; exit 22 ;;
esac
STUB
  chmod +x "$SB/bin/curl"
  sed -i.bak "s#\\\$SB#$SB#g" "$SB/bin/curl" && rm -f "$SB/bin/curl.bak"
  cat > "$SB/groups.json" <<'JSON'
{"result":[
 {"id":"acc-ws-write","name":"Workers Scripts Write","scopes":["com.cloudflare.api.account"]},
 {"id":"acc-ap-read","name":"Access: Apps and Policies Read","scopes":["com.cloudflare.api.account"]},
 {"id":"acc-ap-write","name":"Access: Apps and Policies Write","scopes":["com.cloudflare.api.account"]},
 {"id":"acc-org-read","name":"Access: Organizations, Identity Providers, and Groups Read","scopes":["com.cloudflare.api.account"]},
 {"id":"acc-waf-write","name":"Account WAF Write","scopes":["com.cloudflare.api.account"]},
 {"id":"zone-waf-read","name":"Zone WAF Read","scopes":["com.cloudflare.api.account.zone"]},
 {"id":"zone-waf-write","name":"Zone WAF Write","scopes":["com.cloudflare.api.account.zone"]}
]}
JSON
  echo '{"result":[]}' > "$SB/existing.json"
}

run_script() { # env assignments as args
  env PATH="$SB/bin:$PATH" CF_CREATE_TOKEN=fake CF_WAF_ZONE_IDS="$Z_ZONE" "$@" bash "$SCRIPT" > "$SB/out.log" 2>&1
}

check() { # name, condition result (0 = pass)
  if [ "$2" -eq 0 ]; then echo "ok   $1"; else echo "FAIL $1"; sed 's/^/     /' "$SB/out.log"; fail=1; fi
}

# 1. A new token: Access on the account, WAF on the listed zone, nothing else.
new_sandbox
run_script; rc=$?
ok=1
if [ $rc -eq 0 ] && [ -f "$SB/post.json" ] && [ ! -f "$SB/put.json" ]; then
  jq -e --arg z "$Z_ZONE" '
    .name == "papers-please-infra" and
    (.policies | length) == 2 and
    (.policies[0].resources | keys) == ["com.cloudflare.api.account.REPLACE_WITH_YOUR_CLOUDFLARE_ACCOUNT_ID"] and
    ([.policies[0].permission_groups[].id] | sort) == ["acc-ap-read","acc-ap-write","acc-org-read"] and
    (.policies[1].resources | keys) == ["com.cloudflare.api.account.zone." + $z] and
    ([.policies[1].permission_groups[].id] | sort) == ["zone-waf-read","zone-waf-write"]
  ' "$SB/post.json" >/dev/null && ok=0
fi
check "a new token gets Access on the account and WAF on the listed zone only" $ok

# 1b. The new value is printed once, with where to store it.
grep -q "secret-value" "$SB/out.log" && grep -q "Cloudflare API Token - papers-please-infra" "$SB/out.log"
check "a new token's value is shown once with the 1Password item to store it in" $?

# 1d. With CF_WAF_ZONE_IDS unset, WAF goes on the script's default zone. The
#     public mirror's default is R4's placeholder, which the script refuses:
#     there the case checks that refusal instead. Any other default fails.
new_sandbox
env -u CF_WAF_ZONE_IDS PATH="$SB/bin:$PATH" CF_CREATE_TOKEN=fake bash "$SCRIPT" > "$SB/out.log" 2>&1; rc=$?
if [[ "$Z_SCRIPT_DEFAULT" =~ ^[0-9a-f]{32}$ ]]; then
  [ $rc -eq 0 ] && jq -e --arg z "$Z_SCRIPT_DEFAULT" '(.policies[1].resources | keys) == ["com.cloudflare.api.account.zone." + $z]' "$SB/post.json" >/dev/null
  check "with CF_WAF_ZONE_IDS unset, WAF goes on the script's default zone" $?
elif [ "$Z_SCRIPT_DEFAULT" = REPLACE_WITH_YOUR_ZONE_ID ]; then
  [ $rc -ne 0 ] && [ ! -f "$SB/post.json" ] && grep -q "32-char hex zone ids" "$SB/out.log"
  check "with CF_WAF_ZONE_IDS unset, a placeholder default zone is refused" $?
else
  echo "script default zone: $Z_SCRIPT_DEFAULT" > "$SB/out.log"
  check "the script's default zone is a hex zone id or R4's placeholder" 1
fi

# 2. CF_WAF_ZONE_IDS replaces the default zone list.
new_sandbox
run_script CF_WAF_ZONE_IDS="$Z_ZONE $Z_OTHER"; rc=$?
ok=1
if [ $rc -eq 0 ]; then
  jq -e --arg a "$Z_ZONE" --arg b "$Z_OTHER" '
    (.policies[1].resources | keys | sort) == (["com.cloudflare.api.account.zone." + $a, "com.cloudflare.api.account.zone." + $b] | sort)
  ' "$SB/post.json" >/dev/null && ok=0
fi
check "CF_WAF_ZONE_IDS lists the zones that get WAF" $ok

# 3. An existing token is updated in place and its value is never printed.
new_sandbox
echo '{"result":[{"id":"tok9","name":"papers-please-infra"},{"id":"x","name":"codemode-mcp-deploy"}]}' > "$SB/existing.json"
run_script; rc=$?
ok=1
if [ $rc -eq 0 ] && [ -f "$SB/put.json" ] && [ ! -f "$SB/post.json" ]; then
  jq -e '.name == "papers-please-infra" and .status == "active"' "$SB/put.json" >/dev/null && ok=0
fi
check "an existing papers-please-infra token is updated, not duplicated" $ok

# 4. A permission name Cloudflare does not know stops before any write.
new_sandbox
jq '.result |= map(select(.name != "Zone WAF Write"))' "$SB/groups.json" > "$SB/g2" && mv "$SB/g2" "$SB/groups.json"
run_script; rc=$?
[ $rc -ne 0 ] && [ ! -f "$SB/post.json" ] && [ ! -f "$SB/put.json" ] && grep -q "Zone WAF Write" "$SB/out.log"
check "a missing permission group is named and nothing is written" $?

# 5. A malformed zone id is refused.
new_sandbox
run_script CF_WAF_ZONE_IDS="not-a-zone"; rc=$?
[ $rc -ne 0 ] && [ ! -f "$SB/post.json" ]
check "a malformed zone id is refused" $?

# 6. No creation token, no run.
new_sandbox
env PATH="$SB/bin:$PATH" bash "$SCRIPT" > "$SB/out.log" 2>&1; rc=$?
[ $rc -ne 0 ] && [ ! -f "$SB/post.json" ]
check "CF_CREATE_TOKEN is required" $?

# 7. Tracing and start-up files are refused before any curl (the shared
#    helper's source-time guard): the script holds the creation token and
#    prints the minted one, which -x or xtrace would also print.
for kv in "SHELLOPTS=xtrace" "SHELLOPTS=braceexpand:hashall:verbose" "SHELLOPTS=allexport" "SHELLOPTS=noglob" "BASH_ENV=/dev/null" "BASH_ENV=" "ENV=/dev/null"; do
  new_sandbox
  run_script "$kv"; rc=$?
  [ $rc -eq 1 ] && [ ! -f "$SB/curl.calls" ] && grep -Eq "tracing is on|allexport or noglob is on|BASH_ENV or ENV is set" "$SB/out.log" && ! grep -q fake "$SB/out.log"
  check "$kv is refused before any curl" $?
done
new_sandbox
env PATH="$SB/bin:$PATH" CF_CREATE_TOKEN=fake bash -x "$SCRIPT" > "$SB/out.log" 2>&1; rc=$?
[ $rc -eq 1 ] && [ ! -f "$SB/curl.calls" ] && grep -q "tracing is on" "$SB/out.log" && ! grep -q fake "$SB/out.log"
check "bash -x is refused before any curl, and the creation token is not printed" $?

# 8. Names the script assigns a token to (RESPONSE holds the minted one; the
#    others the lists and payloads around it), exported by the operator's
#    shell, never carry the minted token into a child: a jq shim records each
#    environment it runs with, then runs the real jq.
for mode in new existing; do
  new_sandbox
  if [ "$mode" = existing ]; then echo '{"result":[{"id":"tok9","name":"papers-please-infra"}]}' > "$SB/existing.json"; fi
  printf '#!/usr/bin/env bash\nenv > "%s/jq.env.$$"\nexec "%s" "$@"\n' "$SB" "$REAL_JQ" > "$SB/bin/jq"
  chmod +x "$SB/bin/jq"
  run_script RESPONSE=operator-exported RAW=operator-exported PAYLOAD=operator-exported EXISTING=operator-exported \
    IDS=operator-exported POLICIES=operator-exported AUTH=operator-exported; rc=$?
  ok=1
  if [ $rc -eq 0 ] && ls "$SB"/jq.env.* >/dev/null 2>&1; then
    if grep -lE "secret-value|^(RESPONSE|RAW|PAYLOAD|EXISTING|IDS|POLICIES|AUTH)=" "$SB"/jq.env.* >/dev/null; then ok=1; else ok=0; fi
  fi
  check "exported RESPONSE, RAW, PAYLOAD, EXISTING, IDS, POLICIES and AUTH never reach a child ($mode token)" $ok
done

# 9. Run by a bare name through PATH (bash create-infra-token.sh), $0 has no slash and
#    dirname "$0" is ".": the script refuses before its source line could read
#    a library planted in the current directory (H1e, hr-h1d L2).
new_sandbox
mkdir -p "$SB/work/a/b" "$SB/work/a/scripts/upgrade/lib"
printf 'echo SENTINEL-DECOY-SOURCED\n: > "%s/decoy-ran"\n' "$SB" > "$SB/work/a/scripts/upgrade/lib/common.sh"
# (cd in a child: a ( cd …; … ) subshell here trips shellcheck's SC2319 on the earlier cases)
/bin/bash -c 'cd "$1" && shift && exec "$@"' cd-then "$SB/work/a/b" \
  env PATH="$ROOT/infra:$SB/bin:$PATH" CF_CREATE_TOKEN=fake bash create-infra-token.sh > "$SB/out.log" 2>&1; rc=$?
[ $rc -eq 1 ] && [ ! -f "$SB/decoy-ran" ] && [ ! -f "$SB/curl.calls" ] && ! grep -q SENTINEL-DECOY-SOURCED "$SB/out.log" \
  && grep -q "error: run this script by its path (such as ./create-infra-token.sh)" "$SB/out.log"
check "run as bash create-infra-token.sh through PATH, it refuses before sourcing a planted library" $?

exit $fail
