#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Developer ID release of pp-agent and pp for macOS (runbook
# docs/runbooks/pp-agent.md §11, PROTOCOL §16 macOS item, pp-agent plan U2).
#
# Usage: scripts/release/pp-macos.sh --identity=<SHA-1> --profile=<path> [options]
#
#   --identity=<SHA-1>  the Developer ID Application identity (on the YubiKey);
#                       `security find-identity -v -p codesigning` must list it
#                       as "Developer ID Application: … (U8Q784665S)"
#   --profile=<path>    the Developer ID provisioning profile for
#                       U8Q784665S.dev.papers-please.pp-agent; it must be a
#                       Developer ID profile (ProvisionsAllDevices) naming the
#                       identity's certificate
#   --no-notarise       sign and check only; reads no 1Password item and talks
#                       to no Apple service (the result is NOT notarised)
#   --yes               skip the YubiKey question
#   --help              print this header
#
# YubiKey prompts: exactly 2 PIN + touch (the app, then pp). One more means
# something else asked to sign: stop.
#
# Steps:
#   1. refuse unless the tree is clean, the identity and profile pass, and
#      dist-release/pp-macos/<short sha>/ does not exist (a release is never
#      overwritten)
#   2. xcodegen; xcodebuild -scheme PPAgent -configuration Release
#      (PPAGENT_DEVELOPER_ID) unsigned; the profile is embedded and the app is
#      signed with the entitlements resolved to the team prefix plus
#      application-identifier and team-identifier, --timestamp -o runtime
#   3. cargo build --release pp, signed -i dev.papers-please.pp --timestamp
#      -o runtime
#   4. PROTOCOL §16 checks on both: codesign --verify --strict, the runtime
#      flag and a Developer ID authority in codesign -dvv, and none of
#      get-task-allow, cs.debugger, cs.allow-dyld-environment-variables or
#      cs.disable-library-validation in the entitlements
#   5. notarise both with notarytool (key from 1Password, written mode 0600 to
#      a temporary directory removed on exit), staple the app (a bare CLI
#      cannot be stapled), Gatekeeper-assess the app
#   6. FINDING: whether the agent's Release caller requirement (the
#      `notarized` clause) accepts the notarised bare pp; informational
#   7. PPAgent.zip (stapled app), pp and SHA256SUMS in the release directory
#
# Exit codes: 0 released, 1 refused or a step failed, 2 bad usage.
# Targets macOS /bin/bash 3.2.

set -euo pipefail
unset SDKROOT CARGO_TARGET_DIR CARGO_BUILD_TARGET

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TEAM="U8Q784665S"
AGENT_ID="dev.papers-please.pp-agent"
PP_ID="dev.papers-please.pp"
NOTARY_ITEM="op://YourVault/Apple Store Connect - Notarisation upload key"
NOTARY_KEY_FILE="add more/AuthKey_YOURKEYID.p8"
REFUSED_ENTITLEMENTS="com.apple.security.get-task-allow com.apple.security.cs.debugger com.apple.security.cs.allow-dyld-environment-variables com.apple.security.cs.disable-library-validation"
# The agent's caller requirement in the Release configuration (plan §2.2; the
# test pins it to clients/pp-agent/Tests/PPAgentCoreTests/RequirementsTests.swift).
CALLER_RELEASE_REQ='anchor apple generic and identifier "dev.papers-please.pp" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "U8Q784665S" and notarized and ! entitlement["com.apple.security.get-task-allow"] exists and ! entitlement["com.apple.security.cs.allow-dyld-environment-variables"] exists and ! entitlement["com.apple.security.cs.disable-library-validation"] exists'

usage() { sed -n '3,/^# Targets/p' "$0" | sed 's/^# \{0,1\}//'; }
die() { echo "pp-macos: $*" >&2; exit 1; }
usage_error() { echo "pp-macos: $*" >&2; echo "run with --help for usage" >&2; exit 2; }
banner() { echo "== $1"; }

IDENTITY=""
PROFILE=""
NOTARISE=1
YES=0
for arg in "$@"; do
  case "$arg" in
    --identity=*) IDENTITY="${arg#--identity=}" ;;
    --profile=*) PROFILE="${arg#--profile=}" ;;
    --no-notarise) NOTARISE=0 ;;
    --yes) YES=1 ;;
    --help) usage; exit 0 ;;
    *) usage_error "unknown option: $arg" ;;
  esac
done
[ -n "$IDENTITY" ] || usage_error "--identity=<SHA-1> is required"
[ -n "$PROFILE" ] || usage_error "--profile=<path> is required"
IDENTITY="$(printf '%s' "$IDENTITY" | tr '[:lower:]' '[:upper:]')"
case "$IDENTITY" in
  *[!0-9A-F]*) usage_error "--identity must be a 40-hex SHA-1" ;;
esac
[ "${#IDENTITY}" -eq 40 ] || usage_error "--identity must be a 40-hex SHA-1"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/pp-macos.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# ---- 1. preflight
banner "preflight"
cd "$ROOT"
[ -z "$(git status --porcelain)" ] || die "the tree is not clean: a release comes from a commit"
SHORT="$(git rev-parse --short HEAD)"
OUT="$ROOT/dist-release/pp-macos/$SHORT"
[ ! -e "$OUT" ] || die "$OUT exists: a release is never overwritten"

# The keychain's identities, then each smart card's certificates: find-identity
# does not list a PIV token's identity, though codesign signs with it.
line="$(security find-identity -v -p codesigning | grep -F "$IDENTITY" || true)"
if [ -z "$line" ]; then
  want="$(printf '%s' "$IDENTITY" | tr '[:upper:]' '[:lower:]' | sed 's/../& /g; s/ $//')"
  for token in $(security list-smartcards 2>/dev/null || true); do
    line="$(security export-smartcard -i "$token" -t certs 2>/dev/null | awk -v want="<$want>" '
      /^====/ { labl = "" }
      /^[[:space:]]*labl : / { labl = $0; sub(/^[[:space:]]*labl : /, "", labl) }
      /^[[:space:]]*sha1 : / { s = $0; sub(/^[[:space:]]*sha1 : /, "", s); if (s == want) { print labl; exit } }
    ' || true)"
    if [ -n "$line" ]; then break; fi
  done
fi
[ -n "$line" ] || die "identity $IDENTITY is neither a codesigning identity nor on a smart card (is the YubiKey in?)"
case "$line" in
  *"Developer ID Application: "*"($TEAM)"*) ;;
  *) die "identity $IDENTITY is not a Developer ID Application identity of team $TEAM" ;;
esac

[ -f "$PROFILE" ] || die "no profile at $PROFILE"
security cms -D -i "$PROFILE" > "$WORK/profile.plist" 2>/dev/null || die "cannot decode $PROFILE"
pb() { /usr/libexec/PlistBuddy -c "Print :$1" "$2" 2>/dev/null || true; }
[ "$(pb Entitlements:com.apple.application-identifier "$WORK/profile.plist")" = "$TEAM.$AGENT_ID" ] \
  || die "profile is not for $TEAM.$AGENT_ID"
[ "$(pb Entitlements:com.apple.developer.team-identifier "$WORK/profile.plist")" = "$TEAM" ] \
  || die "profile is not for team $TEAM"
[ "$(pb ProvisionsAllDevices "$WORK/profile.plist")" = "true" ] \
  || die "profile is not a Developer ID profile (no ProvisionsAllDevices)"
found=0
i=0
while cert="$(plutil -extract "DeveloperCertificates.$i" raw "$WORK/profile.plist" 2>/dev/null)"; do
  sum="$(printf '%s' "$cert" | base64 -D | shasum -a 1 | cut -d' ' -f1 | tr '[:lower:]' '[:upper:]')"
  if [ "$sum" = "$IDENTITY" ]; then found=1; fi
  i=$((i + 1))
done
[ "$found" -eq 1 ] || die "profile does not name the certificate of identity $IDENTITY"

if [ "$YES" -ne 1 ]; then
  printf 'YubiKey in? Expect exactly 2 PIN + touch prompts. Continue? [y/N] '
  read -r answer < /dev/tty
  [ "$answer" = "y" ] || die "declined"
fi

# ---- 2. agent
banner "build PPAgent (Release)"
DERIVED="$ROOT/clients/pp-agent/build/release"
( cd "$ROOT/clients/pp-agent" && xcodegen generate )
xcodebuild -project "$ROOT/clients/pp-agent/PPAgent.xcodeproj" -scheme PPAgent -configuration Release \
  -derivedDataPath "$DERIVED" CODE_SIGNING_ALLOWED=NO build
mkdir -p "$OUT"
APP="$OUT/PPAgent.app"
ditto "$DERIVED/Build/Products/Release/PPAgent.app" "$APP"
cp "$PROFILE" "$APP/Contents/embedded.provisionprofile"

ENT="$WORK/PPAgent.entitlements"
sed "s/\$(AppIdentifierPrefix)/$TEAM./" "$ROOT/clients/pp-agent/Agent/PPAgent.entitlements" > "$ENT"
/usr/libexec/PlistBuddy -c "Add :com.apple.application-identifier string $TEAM.$AGENT_ID" "$ENT" >/dev/null
/usr/libexec/PlistBuddy -c "Add :com.apple.developer.team-identifier string $TEAM" "$ENT" >/dev/null
for e in $REFUSED_ENTITLEMENTS; do
  ! grep -qF "$e" "$ENT" || die "agent entitlements carry $e"
done
# shellcheck disable=SC2016 # a literal "$(" is what is searched for
! grep -qF '$(' "$ENT" || die "unresolved variable in the agent entitlements"

banner "sign PPAgent.app (YubiKey prompt 1 of 2)"
codesign -f -s "$IDENTITY" --timestamp -o runtime --entitlements "$ENT" "$APP"

# ---- 3. pp
banner "build pp"
( cd "$ROOT/clients/pp" && cargo build --release -p pp-cli --bin pp )
PP="$OUT/pp"
rm -f "$PP"
cp "$ROOT/clients/pp/target/release/pp" "$PP"
banner "sign pp (YubiKey prompt 2 of 2)"
codesign -f -s "$IDENTITY" -i "$PP_ID" --timestamp -o runtime "$PP"

# ---- 4. PROTOCOL §16 checks
verify_signed() {
  local target="$1" info ents e
  codesign --verify --strict --verbose=2 "$target" || die "$target does not verify"
  info="$(codesign -dvv "$target" 2>&1)"
  printf '%s\n' "$info" | grep -q '^CodeDirectory .*flags=0x[0-9a-f]*(.*runtime.*)' \
    || die "$target lacks the hardened runtime flag"
  printf '%s\n' "$info" | grep -qF "Authority=Developer ID Application: " \
    || die "$target is not signed by a Developer ID Application certificate"
  ents="$(codesign -d --entitlements - --xml "$target" 2>/dev/null || true)"
  for e in $REFUSED_ENTITLEMENTS; do
    ! printf '%s' "$ents" | grep -qF "$e" || die "$target carries $e"
  done
  echo "ok   $(basename "$target"): verifies, hardened runtime, Developer ID, no refused entitlement"
}
banner "checks"
verify_signed "$APP"
verify_signed "$PP"

# ---- 5. notarise
if [ "$NOTARISE" -eq 1 ]; then
  banner "notarise"
  umask 077
  KEY="$WORK/AuthKey.p8"
  op read --out-file "$KEY" "$NOTARY_ITEM/$NOTARY_KEY_FILE" >/dev/null
  chmod 600 "$KEY"
  KEY_ID="$(op read "$NOTARY_ITEM/key id")"
  ISSUER="$(op read "$NOTARY_ITEM/issuer id")"

  notarise() {
    local zip="$1" out rc=0 status id
    out="$(xcrun notarytool submit "$zip" --key "$KEY" --key-id "$KEY_ID" --issuer "$ISSUER" \
      --output-format json --wait)" || rc=$?
    status="$(printf '%s' "$out" | sed -n 's/.*"status" *: *"\([^"]*\)".*/\1/p')"
    id="$(printf '%s' "$out" | sed -n 's/.*"id" *: *"\([^"]*\)".*/\1/p')"
    if [ "$rc" -ne 0 ] || [ "$status" != "Accepted" ]; then
      if [ -n "$id" ]; then
        xcrun notarytool log "$id" --key "$KEY" --key-id "$KEY_ID" --issuer "$ISSUER" || true
      fi
      die "notarisation of $(basename "$zip") was not accepted (status: ${status:-none})"
    fi
    echo "ok   $(basename "$zip") notarised ($id)"
  }
  ditto -c -k --keepParent "$APP" "$WORK/PPAgent-submit.zip"
  notarise "$WORK/PPAgent-submit.zip"
  ditto -c -k "$PP" "$WORK/pp-submit.zip"
  notarise "$WORK/pp-submit.zip"

  xcrun stapler staple "$APP"
  xcrun stapler validate "$APP"
  assess="$(spctl -a -vv -t exec "$APP" 2>&1)" || die "Gatekeeper refused the app: $assess"
  printf '%s\n' "$assess" | grep -q 'source=Notarized Developer ID' \
    || die "Gatekeeper does not see the app as notarised: $assess"
  echo "ok   PPAgent.app stapled and accepted by Gatekeeper"

  # ---- 6. the notarized clause against a bare CLI
  if codesign --verify --check-notarization "-R=$CALLER_RELEASE_REQ" "$PP" >/dev/null 2>&1; then
    echo "FINDING notarized: accepted (the Release agent accepts this notarised bare pp)"
  else
    echo "FINDING notarized: refused (the Release agent would refuse this pp; decide whether to drop the clause)"
  fi
else
  echo "NOT notarised (--no-notarise): do not distribute this build"
fi

# ---- 7. artefacts
ditto -c -k --keepParent "$APP" "$OUT/PPAgent.zip"
( cd "$OUT" && shasum -a 256 pp PPAgent.zip > SHA256SUMS )
banner "released to $OUT"
cat "$OUT/SHA256SUMS"
