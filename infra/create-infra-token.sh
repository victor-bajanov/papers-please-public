#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -euo pipefail
case "$0" in */*) ;; *) echo "error: run this script by its path (such as ./$0), not by a bare name" >&2; exit 1 ;; esac
# By path only: run by a bare name through PATH, $0 has no slash, dirname "$0"
# is ".", and the source line below would read a file in the current directory.
# The upgrade scripts' shared helper, for its source-time guard only (this
# script drives curl, not wrangler or tofu): it refuses tracing (the -x
# option, or xtrace or verbose in an exported SHELLOPTS: it would print the
# creation token and the minted one), allexport and noglob, and a set
# BASH_ENV or ENV, before anything else, and un-exports SHELLOPTS.
# shellcheck source-path=SCRIPTDIR source=../scripts/upgrade/lib/common.sh
. "$(dirname "$0")/../scripts/upgrade/lib/common.sh"

# RESPONSE holds the minted token, AUTH the creation token's header, and the
# others the API answers and payloads around them. A name the operator's
# shell exported stays exported when assigned, handing its value to every
# child (curl, jq); unset here, none is ever exported.
unset RESPONSE AUTH RAW PAYLOAD EXISTING IDS POLICIES

# Creates (or updates in place) the `papers-please-infra` Cloudflare API token,
# used ONLY by `tofu` in infra/ (through infra/tofu.sh). It is kept apart from
# the deploy token (codemode-mcp-deploy, which runs wrangler): this token can
# change the identity gateway in front of the approval site and the zone's WAF,
# so it lives in its own 1Password item and is never handed to a deploy.
#
# Grants:
#   account: Access: Apps and Policies Read/Write (the Access apps and
#            policies that modules/approvals/access manages), and Access:
#            Organizations, Identity Providers, and Groups Read (held for tofu
#            to read Access objects back on refresh; the module has no data
#            source). Groups is Read only: before the first apply that
#            sets admin_group_ids (modules/approvals/access creates an Access
#            group then), add "Access: Organizations, Identity Providers, and
#            Groups Write" to ACCOUNT_WANTED below and re-run this script;
#            until then the grant stays Read (Q16);
#   zone:    Zone WAF Read/Write on each zone in CF_WAF_ZONE_IDS (default:
#            example.com), for the D55 device rate-limit ruleset.
#
# Auth: a single-use creation token you mint by hand with only
#   User > API Tokens > Edit
# (delete it once this script succeeds).
#
# Usage:
#   export CF_CREATE_TOKEN='<single-use token with User API Tokens: Edit>'
#   infra/create-infra-token.sh
#   CF_WAF_ZONE_IDS='<zone id> <zone id>' infra/create-infra-token.sh
#
# The update PUTs the token's full policy set: every run must list every zone.
CF_ACCOUNT_ID="REPLACE_WITH_YOUR_CLOUDFLARE_ACCOUNT_ID"
TOKEN_NAME="papers-please-infra"
OP_ITEM="Cloudflare API Token - papers-please-infra"
CF_WAF_ZONE_IDS="${CF_WAF_ZONE_IDS:-REPLACE_WITH_YOUR_ZONE_ID}"

: "${CF_CREATE_TOKEN:?Set CF_CREATE_TOKEN to a single-use token with 'User > API Tokens > Edit'}"

read -r -a WAF_ZONES <<< "$CF_WAF_ZONE_IDS"
[ ${#WAF_ZONES[@]} -gt 0 ] || { echo "CF_WAF_ZONE_IDS must list at least one zone id" >&2; exit 1; }
for z in "${WAF_ZONES[@]}"; do
  [[ "$z" =~ ^[0-9a-f]{32}$ ]] || { echo "CF_WAF_ZONE_IDS must be space-separated 32-char hex zone ids (got '${z}')" >&2; exit 1; }
done

API="https://api.cloudflare.com/client/v4"
AUTH=(-H "Authorization: Bearer ${CF_CREATE_TOKEN}")

# Groups Read only; add the Groups Write group here before admin_group_ids is first set (Q16).
ACCOUNT_WANTED=(
  "Access: Apps and Policies Read"
  "Access: Apps and Policies Write"
  "Access: Organizations, Identity Providers, and Groups Read"
)
ZONE_WANTED=(
  "Zone WAF Read"
  "Zone WAF Write"
)

echo "Fetching permission groups..."
RAW=$(curl -sf "${AUTH[@]}" "${API}/user/tokens/permission_groups")

# ids_for <scope> <names...>: sets IDS to a JSON array of {id} objects and
# appends names it cannot find to MISSING. (Not run in $(...): a subshell
# would lose MISSING.)
MISSING=()
IDS=""
ids_for() {
  local scope="$1"; shift
  local out="[" name id
  for name in "$@"; do
    id=$(jq -r --arg n "$name" --arg s "$scope" '.result[] | select(.name == $n and ((.scopes // [])[0] == $s)) | .id' <<< "$RAW")
    if [ -z "$id" ]; then MISSING+=("$name"); continue; fi
    [ "$out" = "[" ] || out+=","
    out+="{\"id\":\"${id}\"}"
    printf "  %-60s [%s]\n" "$name" "${scope##*.}" >&2
  done
  IDS="${out}]"
}

ids_for com.cloudflare.api.account "${ACCOUNT_WANTED[@]}"; ACCOUNT_PG="$IDS"
ids_for com.cloudflare.api.account.zone "${ZONE_WANTED[@]}"; ZONE_PG="$IDS"

if [ ${#MISSING[@]} -gt 0 ]; then
  echo "" >&2
  echo "Missing permission groups:" >&2
  for m in "${MISSING[@]}"; do echo "  - $m" >&2; done
  echo "" >&2
  echo "Groups matching Access/WAF/Ruleset:" >&2
  jq -r '.result[] | select(.name | test("Access|WAF|Ruleset"; "i")) | "  \(.name)  \((.scopes // []) | join(", "))"' <<< "$RAW" >&2
  echo "Fix the names in this script, then rerun. Nothing was written." >&2
  exit 1
fi

ZONE_RES=$(printf '%s\n' "${WAF_ZONES[@]}" | jq -R . | jq -sc 'map({key: ("com.cloudflare.api.account.zone." + .), value: "*"}) | from_entries')
POLICIES=$(jq -nc \
  --arg acct "com.cloudflare.api.account.${CF_ACCOUNT_ID}" \
  --argjson apg "$ACCOUNT_PG" --argjson zres "$ZONE_RES" --argjson zpg "$ZONE_PG" \
  '[{effect: "allow", resources: {($acct): "*"}, permission_groups: $apg},
    {effect: "allow", resources: $zres, permission_groups: $zpg}]')

echo ""
echo "Checking for an existing '${TOKEN_NAME}' token..."
EXISTING=$(curl -sf "${AUTH[@]}" "${API}/user/tokens" | jq -r --arg n "$TOKEN_NAME" '.result[] | select(.name == $n) | .id')

if [ -n "$EXISTING" ]; then
  PAYLOAD=$(jq -nc --arg n "$TOKEN_NAME" --argjson p "$POLICIES" '{name: $n, policies: $p, status: "active"}')
  RESPONSE=$(curl -sf "${AUTH[@]}" -H "Content-Type: application/json" -X PUT "${API}/user/tokens/${EXISTING}" -d "$PAYLOAD")
  [ "$(jq -r .success <<< "$RESPONSE")" = "true" ] || { echo "Failed to update the token:" >&2; jq '.errors' <<< "$RESPONSE" >&2; exit 1; }
  echo "Updated ${TOKEN_NAME} (${EXISTING}) in place; its value is unchanged."
else
  PAYLOAD=$(jq -nc --arg n "$TOKEN_NAME" --argjson p "$POLICIES" '{name: $n, policies: $p}')
  RESPONSE=$(curl -sf "${AUTH[@]}" -H "Content-Type: application/json" -X POST "${API}/user/tokens" -d "$PAYLOAD")
  [ "$(jq -r .success <<< "$RESPONSE")" = "true" ] || { echo "Failed to create the token:" >&2; jq '.errors' <<< "$RESPONSE" >&2; exit 1; }
  echo "Created ${TOKEN_NAME} ($(jq -r .result.id <<< "$RESPONSE"))."
  echo ""
  echo "  Value: $(jq -r .result.value <<< "$RESPONSE")"
  echo ""
  echo "Shown once. Store it in 1Password as item '${OP_ITEM}', field 'credential',"
  echo "then copy infra/.env.example to infra/.env (gitignored)."
fi
