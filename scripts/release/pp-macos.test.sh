#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# scripts/release/pp-macos.test.sh: pp-macos.sh against recording shims.
# Nothing builds, signs, reads 1Password or talks to Apple: every external
# command the script runs (git, security, xcodegen, xcodebuild, cargo, codesign,
# ditto, op, xcrun, spctl) is a shim on PATH that records its argv. The script
# is copied into a sandbox repository, so its ROOT (derived from its own path)
# is the sandbox and nothing is written to the real tree.
#
# Run: bash scripts/release/pp-macos.test.sh
# Targets macOS /bin/bash 3.2.
#
# shellcheck disable=SC2319
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
REAL_ROOT="$(cd "$HERE/../.." && pwd)"
SCRIPT_SRC="$HERE/pp-macos.sh"
fail=0

TEAM="U8Q784665S"
APP_ID="dev.papers-please.pp-agent"
# The fake Developer ID certificate's bytes; the identity is their SHA-1.
CERT_BYTES="fake developer id certificate"
SHA1="$(printf '%s' "$CERT_BYTES" | shasum -a 1 | cut -d' ' -f1 | tr '[:lower:]' '[:upper:]')"
OTHER_SHA1="0000000000000000000000000000000000000001"

shim() {
  local path="$1"
  {
    # shellcheck disable=SC2016 # the shim's own $0 and $@, expanded when it runs
    printf '#!/bin/bash\n. "%s/lib.sh"\nrecord "$(basename "$0")" "$@"\n' "$SB"
    cat
  } > "$path"
  chmod +x "$path"
}

# Writes a provisioning profile plist (the decoded CMS content) to $1.
# $2 application identifier, $3 "all" for ProvisionsAllDevices, $4 cert bytes.
profile_plist() {
  local cert_b64
  cert_b64="$(printf '%s' "$4" | base64)"
  {
    cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Name</key><string>pp-agent Developer ID</string>
  <key>TeamIdentifier</key><array><string>$TEAM</string></array>
  <key>Platform</key><array><string>OSX</string></array>
  <key>ExpirationDate</key><date>2030-01-01T00:00:00Z</date>
  <key>DeveloperCertificates</key><array><data>$cert_b64</data></array>
EOF
    if [ "$3" = "all" ]; then echo '  <key>ProvisionsAllDevices</key><true/>'; fi
    cat <<EOF
  <key>Entitlements</key>
  <dict>
    <key>com.apple.application-identifier</key><string>$2</string>
    <key>com.apple.developer.team-identifier</key><string>$TEAM</string>
    <key>keychain-access-groups</key><array><string>$TEAM.*</string></array>
  </dict>
</dict>
</plist>
EOF
  } > "$1"
}

new_sandbox() {
  SB="$(mktemp -d "${TMPDIR:-/tmp}/pp-release-test.XXXXXX")"
  SB="$(cd "$SB" && pwd -P)"
  OUTLOG="$SB.out"
  REPO="$SB/repo"
  STATE="$SB/state"
  LOG="$SB/calls.log"
  mkdir -p "$SB/bin" "$STATE" "$REPO/scripts/release" "$REPO/clients/pp-agent/Agent" \
    "$REPO/clients/pp-agent/Tests/PPAgentCoreTests" "$REPO/clients/pp"
  cp "$SCRIPT_SRC" "$REPO/scripts/release/pp-macos.sh"
  cp "$REAL_ROOT/clients/pp-agent/Agent/PPAgent.entitlements" "$REPO/clients/pp-agent/Agent/"
  cp "$REAL_ROOT/clients/pp-agent/Tests/PPAgentCoreTests/RequirementsTests.swift" \
    "$REPO/clients/pp-agent/Tests/PPAgentCoreTests/"
  : > "$LOG"
  PROFILE="$SB/pp-agent.provisionprofile"
  printf 'cms blob' > "$PROFILE"
  profile_plist "$STATE/profile.plist" "$TEAM.$APP_ID" all "$CERT_BYTES"

  cat > "$SB/lib.sh" <<EOF
STATE="$STATE"
LOG="$LOG"
REPO="$REPO"
SHA1="$SHA1"
TEAM="$TEAM"
EOF
  cat >> "$SB/lib.sh" <<'EOF'
record() {
  local name="$1"; shift
  local line="$name"
  local a
  for a in "$@"; do line="$line|$a"; done
  printf '%s\n' "$line" >> "$LOG"
}
flag() { [ -e "$STATE/$1" ]; }
EOF

  shim "$SB/bin/git" <<'EOF'
case "$1" in
  status) if flag dirty; then echo " M x"; fi ;;
  rev-parse) echo "abc1234" ;;
esac
exit 0
EOF

  shim "$SB/bin/security" <<'EOF'
case "$1" in
  list-smartcards)
    if flag on-card; then echo "com.apple.pivtoken:TOKEN1"; fi ;;
  export-smartcard)
    # The YubiKey's PIV token as `security export-smartcard -i <token> -t certs` shows it.
    if flag on-card; then
      bytes="$(printf '%s' "$SHA1" | tr '[:upper:]' '[:lower:]' | sed 's/../& /g; s/ $//')"
      if flag card-other-team; then team="OTHERTEAM1"; else team="$TEAM"; fi
      # A decoy certificate first: its label must not be taken for the next block's sha1.
      printf '==== certificate #1\n\tlabl : "Certificate For Key Management (Developer ID Application: Decoy (%s))"\n' "$TEAM"
      printf '\tsha1 : <00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01>\n'
      printf '==== certificate #2\n\tclass : "cert"\n\tpkhh : <31 77>\n'
      printf '\tlabl : "Certificate For Digital Signature (Developer ID Application: Bajanov Advisory Pty Ltd (%s))"\n' "$team"
      printf '\tpdmn : "dk"\n\tsha1 : <%s>\n\ttkid : "com.apple.pivtoken:TOKEN1"\n====\n' "$bytes"
    fi ;;
  find-identity)
    if flag on-card; then
      echo "  1) 1A2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D \"Apple Development: Example Developer (ABCDE12345)\""
    elif flag apple-development; then
      echo "  1) $SHA1 \"Apple Development: Example Developer (ABCDE12345)\""
    else
      echo "  1) $SHA1 \"Developer ID Application: Bajanov Advisory Pty Ltd ($TEAM)\""
    fi
    echo "     1 valid identities found" ;;
  cms) cat "$STATE/profile.plist" ;;
esac
exit 0
EOF

  shim "$SB/bin/xcodegen" <<'EOF'
exit 0
EOF

  shim "$SB/bin/xcodebuild" <<'EOF'
derived=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-derivedDataPath" ]; then derived="$a"; fi
  prev="$a"
done
app="$derived/Build/Products/Release/PPAgent.app"
mkdir -p "$app/Contents/MacOS"
echo "agent" > "$app/Contents/MacOS/pp-agent"
echo "plist" > "$app/Contents/Info.plist"
exit 0
EOF

  shim "$SB/bin/cargo" <<'EOF'
mkdir -p "$REPO/clients/pp/target/release"
echo "pp binary" > "$REPO/clients/pp/target/release/pp"
exit 0
EOF

  # codesign: signing records the entitlements file's content; -d answers from flags.
  shim "$SB/bin/codesign" <<'EOF'
args=" $* "
case "$args" in
  *" -f "*)
    prev=""
    for a in "$@"; do
      if [ "$prev" = "--entitlements" ]; then cp "$a" "$STATE/signed-entitlements.plist"; fi
      prev="$a"
    done
    exit 0 ;;
  *" --entitlements - "*)
    target="${!#}"
    if flag gta && [ "$(basename "$target")" = "pp" ]; then
      printf '<plist><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>\n'
    fi
    exit 0 ;;
  *" -dv "*|*" -dvv "*)
    # As the real codesign: Authority lines need the second v.
    if flag no-runtime; then f="flags=0x0(none)"; else f="flags=0x10000(runtime)"; fi
    echo "CodeDirectory v=20500 size=1 $f hashes=1+1 location=embedded" >&2
    case "$args" in
      *" -dvv "*)
        if flag apple-dev-authority; then
          echo "Authority=Apple Development: Example Developer (ABCDE12345)" >&2
        else
          echo "Authority=Developer ID Application: Bajanov Advisory Pty Ltd ($TEAM)" >&2
        fi ;;
    esac
    exit 0 ;;
  *" -R="*)
    if flag notarized-refused; then exit 3; fi
    exit 0 ;;
  *" --verify "*) exit 0 ;;
esac
exit 0
EOF

  shim "$SB/bin/ditto" <<'EOF'
dst="${!#}"
mkdir -p "$(dirname "$dst")"
if [ "$1" = "-c" ]; then echo zip > "$dst"; else cp -R "${@: -2:1}" "$dst"; fi
exit 0
EOF

  shim "$SB/bin/op" <<'EOF'
# op read [--out-file F] REF
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--out-file" ]; then out="$a"; fi
  prev="$a"
done
if [ -n "$out" ]; then
  echo "-----BEGIN PRIVATE KEY-----" > "$out"
  stat -f '%Lp' "$out" > "$STATE/key-mode"
  echo "$out" > "$STATE/key-path"
else
  case "${!#}" in
    *"key id") echo "KEYID123" ;;
    *"issuer id") echo "issuer-uuid" ;;
  esac
fi
exit 0
EOF

  shim "$SB/bin/xcrun" <<'EOF'
case "$1 $2" in
  "notarytool submit")
    if [ -f "$(cat "$STATE/key-path" 2>/dev/null)" ]; then touch "$STATE/key-present-at-submit"; fi
    if flag notary-invalid; then echo '{"id":"sub-1","status":"Invalid"}'; exit 1; fi
    echo '{"id":"sub-1","status":"Accepted"}' ;;
  "notarytool log") echo '{"issues":[]}' ;;
  "stapler staple") ;;
  "stapler validate") echo "The validate action worked!" ;;
esac
exit 0
EOF

  shim "$SB/bin/spctl" <<'EOF'
echo "${!#}: accepted" >&2
echo "source=Notarized Developer ID" >&2
exit 0
EOF
}

run_script() {
  ( cd "$REPO" && PATH="$SB/bin:/usr/bin:/bin:/usr/sbin" bash "$REPO/scripts/release/pp-macos.sh" "$@" ) > "$OUTLOG" 2>&1
  RC=$?
}

check() {
  if [ "$1" -eq 0 ]; then
    echo "ok   $2"
  else
    echo "FAIL $2"
    echo "---- output"; sed 's/^/    /' "$OUTLOG"; echo "---- calls"; sed 's/^/    /' "$LOG"
    fail=1
  fi
}

called() { grep -q "^$1" "$LOG"; }
OUT_DIR() { echo "$REPO/dist-release/pp-macos/abc1234"; }

# 1. Happy path.
new_sandbox
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 0 ]; check $? "happy path exits 0"
grep -q '^xcodebuild|.*-scheme|PPAgent|.*-configuration|Release|.*CODE_SIGNING_ALLOWED=NO' "$LOG"; check $? "agent built as Release, unsigned"
cmp -s "$PROFILE" "$(OUT_DIR)/PPAgent.app/Contents/embedded.provisionprofile"; check $? "profile embedded byte for byte"
grep -q "^codesign|-f|-s|$SHA1|--timestamp|-o|runtime|--entitlements|.*|$(OUT_DIR)/PPAgent.app\$" "$LOG"; check $? "app signed with the identity, timestamp, runtime, entitlements"
[ "$(plutil -extract keychain-access-groups.0 raw "$STATE/signed-entitlements.plist")" = "$TEAM.$APP_ID" ]; check $? "keychain group resolved to the team prefix"
[ "$(/usr/libexec/PlistBuddy -c "Print :com.apple.application-identifier" "$STATE/signed-entitlements.plist")" = "$TEAM.$APP_ID" ]; check $? "application-identifier entitlement"
[ "$(/usr/libexec/PlistBuddy -c "Print :com.apple.developer.team-identifier" "$STATE/signed-entitlements.plist")" = "$TEAM" ]; check $? "team-identifier entitlement"
! grep -q 'AppIdentifierPrefix\|get-task-allow' "$STATE/signed-entitlements.plist"; check $? "no unresolved variable or get-task-allow in the entitlements"
grep -q '^cargo|build|--release|-p|pp-cli|--bin|pp' "$LOG"; check $? "pp built in release"
grep -q "^codesign|-f|-s|$SHA1|-i|dev.papers-please.pp|--timestamp|-o|runtime|$(OUT_DIR)/pp\$" "$LOG"; check $? "pp signed as dev.papers-please.pp, timestamp, runtime"
[ "$(grep -c '^xcrun|notarytool|submit' "$LOG")" -eq 2 ]; check $? "two notarisation submissions"
grep -q '^xcrun|notarytool|submit|.*|--key-id|KEYID123|--issuer|issuer-uuid|.*--wait' "$LOG"; check $? "notarytool uses the 1Password key id and issuer and waits"
[ -e "$STATE/key-present-at-submit" ]; check $? "key file present at submit"
[ "$(cat "$STATE/key-mode")" = "600" ]; check $? "key file mode 600"
[ ! -e "$(cat "$STATE/key-path")" ]; check $? "key file removed on exit"
grep -q "^xcrun|stapler|staple|$(OUT_DIR)/PPAgent.app\$" "$LOG"; check $? "app stapled"
! grep -q "^xcrun|stapler|staple|$(OUT_DIR)/pp\$" "$LOG"; check $? "bare pp not stapled"
grep -q '^spctl|' "$LOG"; check $? "Gatekeeper assessment of the app"
grep -q 'notarized' "$LOG" && grep -q 'identifier "dev.papers-please.pp" and certificate 1\[field.1.2.840.113635.100.6.2.6\] exists' "$LOG"; check $? "pp checked against the agent's Release caller requirement"
grep -q '^FINDING notarized: accepted' "$OUTLOG"; check $? "notarized clause finding printed (accepted)"
grep -q ' pp$' "$(OUT_DIR)/SHA256SUMS" && grep -q ' PPAgent.zip$' "$(OUT_DIR)/SHA256SUMS"; check $? "SHA256SUMS lists pp and the stapled app zip"

# 2. Dirty tree.
new_sandbox; touch "$STATE/dirty"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! called xcodebuild; check $? "dirty tree refused before building"

# 3. Not a Developer ID identity.
new_sandbox; touch "$STATE/apple-development"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! called xcodebuild && grep -q 'Developer ID Application' "$OUTLOG"; check $? "Apple Development identity refused"

# 4. Identity not on the keychain.
new_sandbox
run_script --identity="$OTHER_SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! called xcodebuild; check $? "unknown identity refused"

# 4b. The identity is on the YubiKey only (find-identity does not list smart cards).
new_sandbox; touch "$STATE/on-card"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 0 ] && called xcodebuild; check $? "Developer ID identity on the smart card accepted"
new_sandbox; touch "$STATE/on-card" "$STATE/card-other-team"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! called xcodebuild; check $? "smart-card certificate of another team refused"
new_sandbox; touch "$STATE/on-card"
run_script --identity="$OTHER_SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! called xcodebuild; check $? "identity on neither keychain nor card refused"

# 5. Profile for another app.
new_sandbox; profile_plist "$STATE/profile.plist" "$TEAM.*" all "$CERT_BYTES"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! called xcodebuild; check $? "wildcard or other app profile refused"

# 6. Not a Developer ID profile (no ProvisionsAllDevices).
new_sandbox; profile_plist "$STATE/profile.plist" "$TEAM.$APP_ID" none "$CERT_BYTES"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! called xcodebuild; check $? "development profile refused"

# 7. Profile without the signing certificate.
new_sandbox; profile_plist "$STATE/profile.plist" "$TEAM.$APP_ID" all "another cert"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! called xcodebuild; check $? "profile not naming the identity's certificate refused"

# 8. pp carries get-task-allow.
new_sandbox; touch "$STATE/gta"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! grep -q '^xcrun|notarytool' "$LOG"; check $? "get-task-allow refused before notarising"

# 9. No hardened runtime.
new_sandbox; touch "$STATE/no-runtime"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! grep -q '^xcrun|notarytool' "$LOG"; check $? "missing runtime flag refused before notarising"

# 9b. Signed by something other than Developer ID.
new_sandbox; touch "$STATE/apple-dev-authority"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! grep -q '^xcrun|notarytool' "$LOG"; check $? "non-Developer ID authority refused before notarising"

# 10. Notarisation rejected.
new_sandbox; touch "$STATE/notary-invalid"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! grep -q '^xcrun|stapler' "$LOG" && [ ! -e "$(cat "$STATE/key-path")" ]; check $? "rejected notarisation fails, no staple, key removed"
grep -q '^xcrun|notarytool|log|sub-1' "$LOG"; check $? "notary log fetched on rejection"

# 11. --no-notarise.
new_sandbox
run_script --identity="$SHA1" --profile="$PROFILE" --no-notarise --yes
[ "$RC" -eq 0 ] && ! called op && ! grep -q '^xcrun|notarytool' "$LOG" && grep -q 'NOT notarised' "$OUTLOG"; check $? "--no-notarise reads no key and says so"

# 12. The notarized clause refusing pp is a finding, not a failure.
new_sandbox; touch "$STATE/notarized-refused"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 0 ] && grep -q '^FINDING notarized: refused' "$OUTLOG"; check $? "notarized refusal reported as a finding"

# 13. An existing release directory is never overwritten.
new_sandbox; mkdir -p "$(OUT_DIR)"
run_script --identity="$SHA1" --profile="$PROFILE" --yes
[ "$RC" -eq 1 ] && ! called xcodebuild; check $? "existing release directory refused"

# 14. Usage.
new_sandbox
run_script --profile="$PROFILE" --yes
[ "$RC" -eq 2 ]; check $? "missing --identity is a usage error"
run_script --identity="$SHA1" --yes
[ "$RC" -eq 2 ]; check $? "missing --profile is a usage error"
run_script --identity="$SHA1" --profile="$PROFILE" --bogus
[ "$RC" -eq 2 ]; check $? "unknown option is a usage error"

# 15. The Release requirement in the script is the one the agent's tests pin.
want="$(sed -n 's/^    static let callerDeveloperID = #"\(.*\)"#$/\1/p' "$REAL_ROOT/clients/pp-agent/Tests/PPAgentCoreTests/RequirementsTests.swift")"
[ -n "$want" ] && grep -qF "$want" "$SCRIPT_SRC"; check $? "script's Release requirement matches RequirementsTests.swift"

if [ "$fail" -eq 0 ]; then echo "all passed"; else echo "FAILED"; fi
exit "$fail"
