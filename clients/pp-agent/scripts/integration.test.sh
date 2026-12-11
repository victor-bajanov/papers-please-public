#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# clients/pp-agent/scripts/integration.test.sh: integration.sh (plan card I1)
# against recording shims. Nothing signs, builds or talks to launchd: every
# external command the script runs (xcodegen, xcodebuild, codesign, security,
# cargo, swiftc, node, pnpm, launchctl) is a shim on PATH that records its argv,
# and the test agent and the probe are shell fakes that keep their state in the
# sandbox. The script under test is copied into a sandbox repository, so its
# ROOT (derived from its own path) is the sandbox and nothing is written to the
# real tree.
#
# Run: bash clients/pp-agent/scripts/integration.test.sh
# Targets macOS /bin/bash 3.2.
#
# Each check passes the status of the condition just above it ($?) to check:
# shellcheck disable=SC2319
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
AGENT_SRC="$(cd "$HERE/.." && pwd)"
SCRIPT_SRC="$HERE/integration.sh"
fail=0

# The fake agent's key: test-key-1 of clients/pp/testdata/device-id.json.
ID="ppd_76qBQ2XleSQ6hSoFpM8SJjTFUgWt4_zeO0BEtaT1r0w"
FP="EFAA-8143-65E5-7924-3A85"
# test-key-2, for an agent that reports another key.
ID2="ppd_iALQrboSgVbhVDwXPGk6ETpeXP4q2uGd_nb5re5rs5A"

# Writes an executable shim that records its call, then runs the body on stdin.
shim() {
  local path="$1"
  {
    # shellcheck disable=SC2016 # the shim's own $0 and $@, expanded when it runs
    printf '#!/bin/bash\n. "%s/lib.sh"\nrecord "$(basename "$0")" "$@"\n' "$SB"
    cat
  } > "$path"
  chmod +x "$path"
}

new_sandbox() {
  SB="$(mktemp -d "${TMPDIR:-/tmp}/pp-agent-it.XXXXXX")"
  SB="$(cd "$SB" && pwd -P)"
  OUTLOG="$SB.out"
  REPO="$SB/repo"
  STATE="$SB/state"
  LOG="$SB/calls.log"
  FAKE_HOME="$SB/home"
  APP_BIN="$REPO/clients/pp-agent/build/Build/Products/Debug/PPAgentTest.app/Contents/MacOS"
  mkdir -p "$SB/bin" "$STATE" "$FAKE_HOME/Library/LaunchAgents" "$REPO/clients/pp-agent/scripts" \
    "$REPO/clients/pp/target/debug" "$REPO/node_modules" "$APP_BIN"
  cp "$SCRIPT_SRC" "$REPO/clients/pp-agent/scripts/integration.sh"

  # Shared by every shim and fake: one line per call, "name|SDKROOT|argv".
  cat > "$SB/lib.sh" <<EOF
STATE="$STATE"
LOG="$LOG"
FAKE_HOME="$FAKE_HOME"
ID="$ID"
FP="$FP"
ID2="$ID2"
record() {
  local name="\$1"; shift
  printf '%s|%s|%s\n' "\$name" "\${SDKROOT-<unset>}" "\$*" >> "\$LOG"
}
EOF

  shim "$SB/bin/xcodegen" <<'EOF'
[ "${1:-}" = "--version" ] && echo "Version: 2.49.0"
exit 0
EOF
  shim "$SB/bin/xcodebuild" <<'EOF'
[ -f "$STATE/xcodebuild-fails" ] && exit 65
exit 0
EOF
  shim "$SB/bin/security" <<'EOF'
if [ -f "$STATE/no-identity" ]; then echo "     0 valid identities found"; exit 0; fi
echo '  1) 0123456789ABCDEF0123456789ABCDEF01234567 "Apple Development: Test Person (TESTTEST00)"'
echo "     1 valid identities found"
EOF
  shim "$SB/bin/codesign" <<'EOF'
case " $* " in
  *" -d "*"--entitlements - "*) cat "$STATE/entitlements.xml" ;;
  *" -dv "*) cat "$STATE/codesign-dv" >&2 ;;
esac
exit 0
EOF
  shim "$SB/bin/cargo" <<'EOF'
[ -f "$STATE/cargo-fails" ] && exit 101
exit 0
EOF
  shim "$SB/bin/pnpm" <<'EOF'
exit 0
EOF
  # verify-device-request.mjs: "ok <id>" on success (or silence, on a flag).
  shim "$SB/bin/node" <<'EOF'
if [ -f "$STATE/node-refuses" ]; then echo "bad_signature 8"; exit 1; fi
[ -f "$STATE/node-silent" ] && exit 0
echo "ok $ID"
EOF
  # Bootstrapping the impostor stands for launchd spawning it: the fake writes
  # <marker>.started once it listens (unless it "crashes" on a flag).
  shim "$SB/bin/launchctl" <<'EOF'
case "$1 ${3:-}" in
  "bootstrap "*dev.papers-please.pp-agent.test.fake.plist)
    # Which impostor: fake-agent (ad hoc) or fake-agent-team (team-signed).
    kind="$(basename "$(plutil -extract ProgramArguments.0 raw -o - "$3")")"
    echo "$kind" >> "$STATE/impostor-bootstraps"
    # launchd still holding the name or label just released: fails always, or once.
    [ -f "$STATE/impostor-bootstrap-fails-$kind" ] && exit 5
    if [ -f "$STATE/impostor-bootstrap-fails-once-$kind" ] && [ ! -f "$STATE/impostor-bootstrap-failed-$kind" ]; then
      touch "$STATE/impostor-bootstrap-failed-$kind"; exit 5
    fi
    cp "$3" "$STATE/impostor-$kind.plist"; echo "$kind" > "$STATE/impostor"
    marker="$(plutil -extract ProgramArguments.1 raw -o - "$3")"
    [ -f "$STATE/fake-does-not-start-$kind" ] || touch "$marker.started" ;;
esac
case "$1 ${2:-}" in
  "bootout "*/dev.papers-please.pp-agent.test.fake) rm -f "$STATE/impostor"; touch "$STATE/fake-booted-out" ;;
esac
exit 0
EOF
  # swiftc "builds" the prepared fake of whatever it is asked to build.
  shim "$SB/bin/swiftc" <<'EOF'
out=""
while [ $# -gt 0 ]; do [ "$1" = "-o" ] && out="$2"; shift; done
case "$out" in
  */keychain-probe) cp "$STATE/keychain-probe.fake" "$out" ;;
  *) cp "$STATE/fake-agent.fake" "$out" ;;
esac
chmod +x "$out"
EOF
  shim "$STATE/keychain-probe.fake" <<'EOF'
t=-25300; w=-34018
[ -f "$STATE/kc-tag-only-0" ] && t=0
[ -f "$STATE/kc-with-group-0" ] && w=0
echo "tag-only $t"
echo "with-group $w"
EOF
  shim "$STATE/fake-agent.fake" <<'EOF'
exit 0
EOF
  for t in lldb debugserver dtrace; do
    shim "$SB/bin/$t" <<'EOF'
exit 0
EOF
  done

  # The test agent: status, install, uninstall, self-test and delete-key as in
  # Sources/PPAgentCore (Status, Installer, SelfTest) and Agent/main.swift.
  shim "$APP_BIN/pp-agent" <<'EOF'
plist="$FAKE_HOME/Library/LaunchAgents/dev.papers-please.pp-agent.test.plist"
case "$*" in
  status)
    if [ -n "${CFProcessPath-}" ] && [ -f "$STATE/redirectable" ]; then
      echo "pp-agent: unknown bundle identifier" >&2; exit 1
    fi
    echo "pp-agent ${FAKE_BUNDLE_ID:-dev.papers-please.pp-agent.test}"
    echo "mach service U8Q784665S.dev.papers-please.pp-agent.test.xpc"
    shown_plist="$plist"; [ -f "$STATE/status-other-home" ] && shown_plist="/home/someone-else/Library/LaunchAgents/dev.papers-please.pp-agent.test.plist"
    if [ -f "$STATE/installed" ]; then echo "launch agent installed $shown_plist"; else echo "launch agent not installed $shown_plist"; fi
    shown="$ID"; [ -f "$STATE/status-other-id" ] && shown="$ID2"
    if [ -f "$STATE/key" ]; then echo "device key present $shown $FP"; else echo "device key absent"; fi ;;
  "delete-key --yes")
    # A second Ctrl-C while cleanup runs (the first one was sent during check 10).
    if [ -f "$STATE/aborted" ] && [ -f "$STATE/term-twice" ]; then rm -f "$STATE/term-twice"; kill -TERM "$PPID"; fi
    if [ -f "$STATE/key" ]; then rm -f "$STATE/key"; echo "pp-agent: device key deleted"; else echo "pp-agent: no device key"; fi ;;
  install)
    if [ -f "$STATE/bootstrap-fails" ]; then echo "pp-agent: launchctl bootstrap failed" >&2; exit 1; fi
    # launchd has not yet released the Mach name the impostor held: fails once.
    if [ -f "$STATE/slow-release" ] && [ -f "$STATE/fake-booted-out" ] && [ ! -f "$STATE/slow-done" ]; then
      touch "$STATE/slow-done"; echo "pp-agent: launchctl bootstrap failed" >&2; exit 1
    fi
    mkdir -p "$(dirname "$plist")"; echo "<plist/>" > "$plist"
    touch "$STATE/installed"
    echo "pp-agent: installed dev.papers-please.pp-agent.test ($plist)" ;;
  uninstall)
    rm -f "$STATE/installed" "$plist"
    echo "pp-agent: uninstalled dev.papers-please.pp-agent.test; the device key was kept (pp-agent delete-key --yes removes it)" ;;
  self-test)
    # It no longer creates a key (CR 1); the old behaviour is a flag.
    if [ ! -f "$STATE/key" ] && [ -f "$STATE/selftest-ok-without-key" ]; then
      echo "pp-agent: self-test ok $ID"; exit 0
    fi
    if [ ! -f "$STATE/key" ] && [ ! -f "$STATE/selftest-creates" ]; then
      echo "pp-agent: self-test failed (noKey)" >&2; exit 1
    fi
    shown="$ID"; [ -f "$STATE/selftest-other-id" ] && shown="$ID2"
    touch "$STATE/key"; echo "pp-agent: self-test ok $shown" ;;
  *) exit 2 ;;
esac
EOF

  # The probe (cargo's output; the script copies it to probe-{team,wrong-id,gta,adhoc}).
  shim "$REPO/clients/pp/target/debug/pp-agent-probe" <<'EOF'
me="$(basename "$0")"
UNAVAILABLE="pp: pp-agent is not reachable: it is not installed or not running, or it and this pp do not accept each other's code signature"
if [ "$me" != probe-team ]; then
  if [ -f "$STATE/accept-$me" ]; then echo "deviceId=$ID"; exit 0; fi
  # The agent refused the caller but made a key anyway (check 4's second leg).
  [ -f "$STATE/key-after-refusal" ] && touch "$STATE/key"
  echo "$UNAVAILABLE" >&2; exit 71
fi
if [ -f "$STATE/impostor" ]; then
  if [ -f "$STATE/abort-in-impostor" ]; then
    # Ctrl-C while the impostor is loaded: TERM to the script (the parent of
    # the capture subshell that runs this probe).
    touch "$STATE/aborted"
    kill -TERM "$(ps -o ppid= -p "$PPID" | tr -d ' ')"
  fi
  if [ -f "$STATE/accept-impostor-$(cat "$STATE/impostor")" ]; then echo "deviceId=$ID"; exit 0; fi
  echo "$UNAVAILABLE" >&2; exit 71
fi
if [ ! -f "$STATE/installed" ]; then echo "$UNAVAILABLE" >&2; exit 71; fi
case "${1:-}" in
  public-key)
    if [ -f "$STATE/key" ]; then echo "deviceId=$ID"; else echo "pp: pp-agent holds no device key; run pp enrol" >&2; exit 66; fi ;;
  create)
    if [ -f "$STATE/create-fails" ]; then echo "pp: pp-agent could not use the Secure Enclave key" >&2; exit 71; fi
    touch "$STATE/key"; echo "deviceId=$ID" ;;
  create-key)
    if [ -f "$STATE/key" ] && [ ! -f "$STATE/create-key-succeeds" ]; then echo "pp: pp-agent already holds a device key" >&2; exit 71; fi
    touch "$STATE/key"; echo "deviceId=$ID" ;;
  sign)
    [ -f "$STATE/key" ] || exit 66
    [ -f "$STATE/sign-fails" ] && exit 1
    echo '{"authority":"approve-test.invalid","path":"/device/v1/approvals","deviceId":"'"$ID"'"}' ;;
  sign-raw)
    base="$(cat "$2"; printf x)"; base="${base%x}"
    created="$(printf '%s' "$base" | sed -n 's/.*;created=\([0-9]*\);.*/\1/p')"
    now="$(date +%s)"
    expect="$(printf '"@method": POST\n"@authority": approve-test.invalid\n"@path": /device/v1/approvals\n"content-digest": sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:\n"@signature-params": ("@method" "@authority" "@path" "content-digest");created=%s;nonce="AAAAAAAAAAAAAAAAAAAAAA";keyid="%s";alg="ecdsa-p256-sha256";tag="papers-please-device-v1"' "$created" "$ID")"
    if [ -f "$STATE/refuse-all-raw" ]; then echo "pp: pp-agent refused to sign this request" >&2; exit 71; fi
    if [ -f "$STATE/signs-anything" ] || { [ -n "$created" ] && [ "$base" = "$expect" ] && [ $((now - created)) -le 60 ] && [ $((created - now)) -le 60 ]; }; then
      echo signed
    else
      echo "pp: pp-agent refused to sign this request" >&2; exit 71
    fi ;;
  *) exit 64 ;;
esac
EOF

  # What codesign -d reports for the signed test app (plan D21).
  cat > "$STATE/entitlements.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.application-identifier</key><string>U8Q784665S.dev.papers-please.pp-agent.test</string><key>com.apple.developer.team-identifier</key><string>U8Q784665S</string><key>keychain-access-groups</key><array><string>U8Q784665S.dev.papers-please.pp-agent.test</string></array></dict></plist>
EOF
  cat > "$STATE/codesign-dv" <<EOF
Executable=$APP_BIN/pp-agent
Identifier=dev.papers-please.pp-agent.test
Format=app bundle with Mach-O thin (arm64)
CodeDirectory v=20500 size=1234 flags=0x10000(runtime) hashes=27+7 location=embedded
Signature size=4801
Authority=Apple Development: Test Person (TESTTEST00)
TeamIdentifier=U8Q784665S
EOF
  # The profile Xcode embeds: CMS (binary) around an XML plist; the team's
  # wildcard development profile, as the branch review found on this Mac.
  {
    printf '\060\200\006\011\052\206\110\206\367\015\001\007\002\240\200\377\376'
    cat <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AppIDName</key>
	<string>Xcode: Wildcard AppID</string>
	<key>Entitlements</key>
	<dict>
		<key>com.apple.application-identifier</key>
		<string>U8Q784665S.*</string>
		<key>keychain-access-groups</key>
		<array>
			<string>U8Q784665S.*</string>
		</array>
	</dict>
	<key>Name</key>
	<string>Mac Team Provisioning Profile: *</string>
</dict>
</plist>
EOF
    printf '\000\000\240\200\061\377\001'
  } > "$APP_BIN/../embedded.provisionprofile"
}

# Runs the sandboxed script with the shims first on PATH and SDKROOT set (the
# script must unset it). Extra env assignments come first, then the arguments.
run_script() {
  local envs=()
  while [ $# -gt 0 ]; do
    case "$1" in [A-Z_]*=*) envs+=("$1"); shift ;; *) break ;; esac
  done
  env PATH="$SB/bin:/usr/bin:/bin:/usr/sbin:/sbin" HOME="$FAKE_HOME" SDKROOT=/nonexistent/MacOSX.sdk \
    ${envs[@]+"${envs[@]}"} bash "$REPO/clients/pp-agent/scripts/integration.sh" "$@" > "$OUTLOG" 2>&1
}

check() {
  if [ "$2" -eq 0 ]; then
    echo "ok   $1"
  else
    echo "FAIL $1"
    sed 's/^/     out: /' "$OUTLOG" 2>/dev/null | tail -n 40
    [ -f "$LOG" ] && sed 's/^/     call: /' "$LOG" | tail -n 30
    fail=1
  fi
}

calls() { [ -f "$LOG" ] && cut -d'|' -f1 "$LOG"; }
# The test agent's last three calls: cleanup's delete-key, uninstall and read-only status.
CLEANUP_TAIL="delete-key --yes uninstall status "
agent_tail() { grep '^pp-agent|' "$LOG" | tail -n 3 | cut -d'|' -f3 | tr '\n' ' '; }
count_calls() { calls | grep -c -x "$1"; }

# --- usage ------------------------------------------------------------------

new_sandbox
run_script --help; rc=$?
[ $rc -eq 0 ] && grep -q -- "--dry-run" "$OUTLOG" && grep -q -- "--step=" "$OUTLOG" && [ ! -f "$LOG" ]
check "--help prints the header and exits 0" $?

new_sandbox
run_script --frobnicate; rc1=$?
run_script --step=deploy; rc2=$?
[ $rc1 -eq 2 ] && [ $rc2 -eq 2 ] && [ ! -f "$LOG" ]
check "an unknown argument exits 2" $?

# --- dry run ----------------------------------------------------------------

new_sandbox
before="$(cd "$SB" && find . | sort)"
run_script --dry-run; rc=$?
after="$(cd "$SB" && find . | sort)"
[ $rc -eq 0 ] && [ ! -f "$LOG" ] && [ "$before" = "$after" ] \
  && grep -q -- "-scheme PPAgentTest" "$OUTLOG" && grep -q "^+ .*codesign -f -s - " "$OUTLOG" \
  && [ "$(grep -c '^CHECK (dry run)' "$OUTLOG")" -eq 13 ]
check "--dry-run runs no shim and writes no file, and prints every step and all 13 checks" $?

# --- confirmation -----------------------------------------------------------

new_sandbox
printf 'no\n' | run_script; rc=$?
others="$(calls | grep -v -x -e xcodegen -e security -e pnpm)"
[ $rc -eq 1 ] && [ -z "$others" ] \
  && grep -q "exactly 5 times (xcodebuild once, codesign four times). Click Allow, not Always Allow." "$OUTLOG" \
  && grep -q "A 6th dialog means stop: something else asked to sign. Treat the development identity as compromised (revoke the certificate, delete and rotate the device key, revoke the device)." "$OUTLOG"
check "without --yes and without a typed yes nothing after preflight runs; the question names exactly 5 dialogs and what a 6th means" $?

new_sandbox
run_script --help; rc=$?
[ $rc -eq 0 ] && grep -q "exactly 5 password dialogs" "$OUTLOG" && grep -q "one more than that means stop" "$OUTLOG" \
  && grep -q "evaluated live" "$OUTLOG" && grep -q "compiled but not evaluated" "$OUTLOG"
check "--help names the 5 dialogs, what one more means, and which requirement clauses are evaluated live" $?

new_sandbox
run_script --step=probes --yes; rc=$?
[ $rc -eq 0 ] && grep -q "exactly 4 times (codesign four times)" "$OUTLOG" && grep -q "A 5th dialog means stop" "$OUTLOG"
check "--step=probes names exactly 4 dialogs" $?

new_sandbox
run_script --yes; rc=$?
[ $rc -eq 0 ] && grep -q -F "A signing dialog reads 'codesign wants to sign using key …'; a differently worded keychain prompt from xcodebuild is not counted." "$OUTLOG"
check "the question says which dialog wording counts" $?

# P2-1: the impostor's bootstrap right after the agent released the name is retried once.
for kind in fake-agent fake-agent-team; do
  new_sandbox
  : > "$STATE/impostor-bootstrap-fails-once-$kind"
  run_script --yes; rc=$?
  [ $rc -eq 0 ] && [ "$(grep -c '^CHECK ok' "$OUTLOG")" -eq 13 ] \
    && [ "$(grep -c -x "$kind" "$STATE/impostor-bootstraps")" -eq 2 ] \
    && [ "$(wc -l < "$STATE/impostor-bootstraps" | tr -d ' ')" -eq 3 ]
  check "an impostor bootstrap ($kind) that fails once is retried once and its check passes" $?
done

new_sandbox
run_script < /dev/null; rc=$?
[ $rc -eq 1 ] && ! calls | grep -q -v -x -e xcodegen -e security -e pnpm
check "end of input at the question declines too" $?

new_sandbox
printf 'yes\n' | run_script; rc=$?
[ $rc -eq 0 ] && [ "$(grep -c '^CHECK ok' "$OUTLOG")" -eq 13 ]
check "a typed yes runs the integration" $?

new_sandbox
: > "$STATE/no-identity"
run_script --yes; rc=$?
[ $rc -eq 1 ] && [ "$(count_calls xcodebuild)" -eq 0 ] && grep -q "Apple Development" "$OUTLOG"
check "preflight refuses a Mac without an Apple Development identity" $?

# --- the full run -----------------------------------------------------------

new_sandbox
run_script --yes; rc=$?
FULL_OUT="$(cat "$OUTLOG")"
FULL_LOG="$(cat "$LOG")"
steps="$(grep '^== ' "$OUTLOG" | tr '\n' ' ')"
[ $rc -eq 0 ] && [ "$steps" = "== preflight == build == probes == identity == install == checks == cleanup " ] \
  && [ "$(grep -c '^CHECK ok' "$OUTLOG")" -eq 13 ] && ! grep -q '^CHECK FAIL' "$OUTLOG" \
  && [ "$(grep '^CHECK ok' "$OUTLOG" | cut -d: -f1 | tr '\n' ' ')" = "CHECK ok 1 CHECK ok 2 CHECK ok 3 CHECK ok 4 CHECK ok 5 CHECK ok 6 CHECK ok 7 CHECK ok 8 CHECK ok 9 CHECK ok 10a CHECK ok 10b CHECK ok 11 CHECK ok 12 " ] \
  && grep -q '^13 checks passed, 0 failed$' "$OUTLOG"
check "steps run in order preflight, build, probes, install, checks, cleanup, and all 13 checks (10a and 10b) pass" $?

# Check 1 records the embedded profile (S1) and the app's entitlement keys (N4).
grep -q -x 'FINDING provisioning profile: Mac Team Provisioning Profile: \*' "$OUTLOG" \
  && grep -q -x 'FINDING profile keychain-access-groups: U8Q784665S\.\*' "$OUTLOG" \
  && grep -q -x 'FINDING app entitlement keys: com.apple.application-identifier com.apple.developer.team-identifier keychain-access-groups' "$OUTLOG"
check "check 1 prints the embedded profile's name and keychain groups, and the app's entitlement keys, as FINDING lines" $?

# CR 1: before any key exists, self-test fails noKey and creates none (inside check 4).
st="$(grep -n '^pp-agent|.*|self-test$' "$LOG" | head -n 1 | cut -d: -f1)"
cr="$(grep -n '^probe-team|.*|create$' "$LOG" | head -n 1 | cut -d: -f1)"
[ "$(grep -c '^pp-agent|.*|self-test$' "$LOG")" -eq 2 ] && [ -n "$st" ] && [ -n "$cr" ] && [ "$st" -lt "$cr" ] \
  && grep -q '^  | pp-agent: self-test failed (noKey)$' "$OUTLOG"
check "self-test runs once before the probe creates the key (and fails noKey) and once after" $?

xb="$(grep '^xcodebuild|' "$LOG")"
[ "$(count_calls xcodebuild)" -eq 1 ] && case "$xb" in *" -scheme PPAgentTest "*) true ;; *) false ;; esac \
  && case "$xb" in *-allowProvisioningUpdates*-allowProvisioningDeviceRegistration*) true ;; *) false ;; esac
check "xcodebuild runs exactly once, with -scheme PPAgentTest" $?

cs="$(grep '^codesign|' "$LOG" | cut -d'|' -f3-)"
signs_dev="$(printf '%s\n' "$cs" | grep -c -- '^-f -s Apple Development ')"
signs_adhoc="$(printf '%s\n' "$cs" | grep -c -- '^-f -s - ')"
others="$(printf '%s\n' "$cs" | grep -v -e '^-f -s Apple Development ' -e '^-f -s - ' | grep -v -e '^-d ' -e '^-dv ')"
[ "$signs_dev" -eq 4 ] && [ "$signs_adhoc" -eq 1 ] && [ -z "$others" ] \
  && printf '%s\n' "$cs" | grep -q -- '^-f -s Apple Development -i dev.papers-please.pp.test -o runtime .*/probe-team$' \
  && printf '%s\n' "$cs" | grep -q -- '^-f -s Apple Development -i dev.papers-please.not-pp -o runtime .*/probe-wrong-id$' \
  && printf '%s\n' "$cs" | grep -q -- '^-f -s Apple Development -i dev.papers-please.pp.test -o runtime --entitlements .*/get-task-allow.entitlements .*/probe-gta$' \
  && printf '%s\n' "$cs" | grep -q -- '^-f -s Apple Development -i dev.papers-please.pp-agent.test.fake -o runtime .*/fake-agent-team$' \
  && printf '%s\n' "$cs" | grep -q -- '^-f -s - -i dev.papers-please.pp.test .*/probe-adhoc$' \
  && ! printf '%s\n' "$cs" | grep -q -e '/fake-agent$' -e keychain-probe
check "codesign signs exactly four times with the Apple Development identity (three probes, the team impostor) and once ad hoc; every other codesign call is -d or -dv" $?

sw="$(grep '^swiftc|' "$LOG" | cut -d'|' -f3-)"
[ "$(count_calls swiftc)" -eq 2 ] && printf '%s\n' "$sw" | grep -q -- '-o .*/fake-agent .*scripts/fake-agent.swift$' \
  && printf '%s\n' "$sw" | grep -q -- '-o .*/keychain-probe .*scripts/keychain-probe.swift$'
check "the ad hoc fake agent and the keychain probe are built by swiftc only (linker-signed)" $?

real="$(printf '%s\n' "$FULL_LOG" | grep -o 'dev\.papers-please\.pp-agent.\{0,5\}' | grep -v '^dev\.papers-please\.pp-agent\.test')"
bare="$(printf '%s\n' "$FULL_LOG" | grep -E 'dev\.papers-please\.pp([^.a-z-]|$)')"
[ -z "$real" ] && [ -z "$bare" ] && ! printf '%s\n' "$FULL_LOG" | grep -q -e 'PPAgent\.app' -e '-scheme PPAgent ' \
  && [ "$(calls | grep -c -x -e lldb -e debugserver -e dtrace)" -eq 0 ]
check "no argv names dev.papers-please.pp-agent without .test, the real Mach service, or the bare caller identifier dev.papers-please.pp, and no debugger runs" $?

[ "$(printf '%s\n' "$FULL_LOG" | grep -c -v '^[^|]*|<unset>|')" -eq 0 ] && [ -n "$FULL_LOG" ]
check "SDKROOT is unset for every shim call" $?

pre="$(calls | sed -n '1,/^xcodebuild$/p')"
printf '%s\n' "$FULL_LOG" | grep -q '^pnpm|.*|--filter @papers-please/contract build$' \
  && printf '%s\n' "$FULL_LOG" | grep -q '^security|.*|find-identity -v -p codesigning$' \
  && printf '%s\n' "$FULL_LOG" | grep -q '^xcodegen|.*|--version$' \
  && printf '%s\n' "$pre" | grep -q -x pnpm
check "preflight checks xcodegen and the identity and builds the contract before xcodebuild" $?

printf '%s\n' "$FULL_LOG" | grep -q '^cargo|.*|build -p pp-cli --features test-agent --bin pp-agent-probe$'
check "the probe is built with the test-agent feature" $?

printf '%s\n' "$FULL_LOG" | grep -q "^node|.*|.*/scripts/verify-device-request.mjs .*/build/integration/signed.json $ID\$"
check "check 8 hands the probe's request and the agent's device id to the TypeScript verifier" $?

inst="$(grep -n '^pp-agent|.*|install$' "$LOG" | head -n 1 | cut -d: -f1)"
setup_del="$(grep -n '^pp-agent|.*|delete-key --yes$' "$LOG" | head -n 1 | cut -d: -f1)"
guard_dv="$(grep -n '^codesign|.*|-dv ' "$LOG" | head -n 1 | cut -d: -f1)"
OUTDIR="$REPO/clients/pp-agent/build/integration"
[ -n "$inst" ] && [ -n "$setup_del" ] && [ -n "$guard_dv" ] && [ "$guard_dv" -lt "$inst" ] && [ "$inst" -lt "$setup_del" ] \
  && [ "$(agent_tail)" = "$CLEANUP_TAIL" ] \
  && [ ! -e "$FAKE_HOME/Library/LaunchAgents/dev.papers-please.pp-agent.test.fake.plist" ] \
  && [ ! -e "$FAKE_HOME/Library/LaunchAgents/dev.papers-please.pp-agent.test.plist" ] \
  && printf '%s\n' "$FULL_LOG" | grep -q '^launchctl|.*|bootout gui/[0-9]*/dev.papers-please.pp-agent.test.fake$' \
  && [ "$(printf '%s\n' "$FULL_LOG" | grep -c '^launchctl|.*|bootout gui/[0-9]*/dev.papers-please.pp-agent.test$')" -ge 1 ] \
  && [ -z "$(cd "$OUTDIR" && ls -d probe-* fake-agent fake-agent-team keychain-probe ./*-called ./*.started signed.json 2>/dev/null)" ] \
  && [ ! -e "$STATE/key" ] && [ ! -e "$STATE/installed" ] \
  && grep -q '^  | launch agent not installed ' "$OUTLOG" && [ "$(grep '^  | device key ' "$OUTLOG" | tail -n 1)" = "  | device key absent" ]
check "the identity guard comes before install, install before the checks, and cleanup leaves no key, plist, probe, fake agent, keychain probe, marker or signed request, then shows status" $?

ok=0
for kind in fake-agent fake-agent-team; do
  ip="$STATE/impostor-$kind.plist"
  { [ -f "$ip" ] && plutil -lint -s "$ip" \
    && [ "$(plutil -extract Label raw -o - "$ip")" = "dev.papers-please.pp-agent.test.fake" ] \
    && [ "$(plutil -extract ProgramArguments.0 raw -o - "$ip")" = "$OUTDIR/$kind" ] \
    && [ "$(plutil -extract ProgramArguments.1 raw -o - "$ip")" = "$OUTDIR/$kind-called" ] \
    && ! plutil -extract ProgramArguments.2 raw -o - "$ip" > /dev/null 2>&1 \
    && plutil -convert json -o - "$ip" | grep -q '"MachServices":{"U8Q784665S.dev.papers-please.pp-agent.test.xpc":true}'; } || ok=1
done
[ "$(printf '%s\n' "$FULL_LOG" | grep -c "^launchctl|.*|bootstrap gui/[0-9]* $FAKE_HOME/Library/LaunchAgents/dev.papers-please.pp-agent.test.fake.plist$")" -eq 2 ] || ok=1
[ "$(printf '%s\n' "$FULL_OUT" | grep -c '^FINDING the impostor was listening')" -eq 2 ] || ok=1
check "checks 10a and 10b bootstrap the ad hoc and the team-signed impostor on the test Mach service, each with its own marker" $ok

printf '%s\n' "$FULL_LOG" | grep -q '^pp-agent|.*|status$' \
  && [ "$(grep -c '^pp-agent|.*|status$' "$LOG")" -ge 2 ] \
  && grep -q '^CHECK ok 12: ' "$OUTLOG"
check "check 12 runs status with and without the redirecting environment" $?

# --- failures ---------------------------------------------------------------

new_sandbox
: > "$STATE/accept-probe-adhoc"
run_script --yes; rc=$?
[ $rc -eq 1 ] && grep -q '^CHECK FAIL 2: ' "$OUTLOG" && [ "$(agent_tail)" = "$CLEANUP_TAIL" ] \
  && grep -q '^12 checks passed, 1 failed$' "$OUTLOG"
check "a failing check still runs delete-key --yes and uninstall from the trap, and the exit is 1" $?

new_sandbox
: > "$STATE/bootstrap-fails"
run_script --yes; rc=$?
[ $rc -eq 1 ] && ! grep -q '^CHECK ' "$OUTLOG" && grep -q '^error: .*install' "$OUTLOG" \
  && grep -q 'pp-agent: launchctl bootstrap failed' "$OUTLOG" && [ "$(agent_tail)" = "$CLEANUP_TAIL" ]
check "a failed launchctl bootstrap in install exits 1 with a clear line, runs no check, and still cleans up" $?

# One failing case per check: <state flag> <the one check that must fail>.
while read -r flag n; do
  new_sandbox
  : > "$STATE/$flag"
  run_script --yes; rc=$?
  [ $rc -eq 1 ] && [ "$(grep '^CHECK FAIL' "$OUTLOG" | cut -d: -f1)" = "CHECK FAIL $n" ] \
    && [ "$(grep -c '^CHECK ok' "$OUTLOG")" -eq 12 ] && [ "$(agent_tail)" = "$CLEANUP_TAIL" ]
  check "check $n fails, and only check $n, when $flag" $?
done <<'EOF'
accept-probe-wrong-id 3
accept-probe-gta 4
key-after-refusal 4
status-other-id 5
create-key-succeeds 6
selftest-other-id 7
sign-fails 8
node-refuses 8
node-silent 8
kc-tag-only-0 9
kc-with-group-0 9
accept-impostor-fake-agent 10a
accept-impostor-fake-agent-team 10b
fake-does-not-start-fake-agent 10a
fake-does-not-start-fake-agent-team 10b
selftest-creates 4
selftest-ok-without-key 4
impostor-bootstrap-fails-fake-agent 10a
impostor-bootstrap-fails-fake-agent-team 10b
refuse-all-raw 11
signs-anything 11
redirectable 12
EOF

new_sandbox
: > "$STATE/status-other-id"
run_script --yes
grep -q '^NOTE checks 2-4 are not proven: check 5 (the genuine caller) failed' "$OUTLOG"
check "a failed check 5 marks checks 2-4 as not proven in the summary" $?

new_sandbox
: > "$STATE/create-fails"
run_script --yes; rc=$?
[ $rc -eq 1 ] && grep -q '^CHECK FAIL 5: ' "$OUTLOG" && grep -q '^CHECK FAIL 9: ' "$OUTLOG" \
  && grep -q '^NOTE checks 2-4 are not proven' "$OUTLOG"
check "without a key from check 5, check 9's -25300 proves nothing and fails" $?

new_sandbox
: > "$STATE/slow-release"
run_script --yes; rc=$?
[ $rc -eq 0 ] && [ "$(grep -c '^pp-agent|.*|install$' "$LOG")" -eq 4 ] && grep -q '^CHECK ok 10a: ' "$OUTLOG"
check "check 10 retries the reinstall once when launchd has not yet released the Mach name" $?

new_sandbox
: > "$STATE/abort-in-impostor"
: > "$STATE/term-twice"
run_script --yes; rc=$?
[ $rc -eq 143 ] && [ -f "$STATE/aborted" ] && [ ! -f "$STATE/term-twice" ] && [ ! -e "$STATE/impostor" ] \
  && [ ! -e "$FAKE_HOME/Library/LaunchAgents/dev.papers-please.pp-agent.test.fake.plist" ] \
  && [ ! -e "$FAKE_HOME/Library/LaunchAgents/dev.papers-please.pp-agent.test.plist" ] \
  && [ ! -e "$REPO/clients/pp-agent/build/integration/fake-agent-called.started" ] \
  && [ "$(agent_tail)" = "$CLEANUP_TAIL" ] && [ ! -e "$STATE/key" ] && grep -q ' checks passed, ' "$OUTLOG"
check "a TERM while the impostor is loaded, and a second one during cleanup, still clean up everything (exit 143)" $?

# The identity guard (K1): a binary of another identity never gets install, delete-key or uninstall.
for variant in status codesign; do
  for step in preflight install checks; do
    new_sandbox
    guard_env=""
    if [ "$variant" = status ]; then
      guard_env="FAKE_BUNDLE_ID=dev.papers-please.pp-agent.test.other"
    else
      sed 's/^Identifier=.*/Identifier=dev.papers-please.pp-agent.test.other/' "$STATE/codesign-dv" > "$STATE/d" && mv "$STATE/d" "$STATE/codesign-dv"
    fi
    run_script ${guard_env:+"$guard_env"} --step=$step --yes; rc=$?
    [ $rc -eq 1 ] && ! grep -q -e '^pp-agent|.*|install$' -e '^pp-agent|.*|delete-key' -e '^pp-agent|.*|uninstall$' "$LOG" \
      && grep -q '^error: .*identity' "$OUTLOG" && ! grep -q '^CHECK ' "$OUTLOG"
    check "the identity guard stops --step=$step before any install, delete-key or uninstall when $variant names another identity" $?
  done
done

new_sandbox
: > "$STATE/xcodebuild-fails"
run_script --yes; rc1=$?
grep -q '^error: build' "$OUTLOG"; e1=$?
new_sandbox
: > "$STATE/cargo-fails"
run_script --yes; rc2=$?
[ $rc1 -eq 1 ] && [ $e1 -eq 0 ] && [ $rc2 -eq 1 ] && grep -q '^error: probes' "$OUTLOG"
check "a failed build or probe step exits 1 with an error line, not the tool's status" $?

new_sandbox
sed 's#<dict>#<dict><key>com.apple.security.get-task-allow</key><true/>#' "$STATE/entitlements.xml" > "$STATE/e" && mv "$STATE/e" "$STATE/entitlements.xml"
run_script --yes; rc=$?
[ $rc -eq 1 ] && grep -q '^CHECK FAIL 1: ' "$OUTLOG" && [ "$(grep -c '^CHECK ok' "$OUTLOG")" -eq 12 ]
check "check 1 fails when the signed app carries get-task-allow" $?

new_sandbox
sed 's#<string>U8Q784665S.dev.papers-please.pp-agent.test</string></array>#<string>U8Q784665S.dev.papers-please.pp-agent.test</string><string>U8Q784665S.other</string></array>#' "$STATE/entitlements.xml" > "$STATE/e" && mv "$STATE/e" "$STATE/entitlements.xml"
run_script --yes; rc=$?
[ $rc -eq 1 ] && grep -q '^CHECK FAIL 1: ' "$OUTLOG"
check "check 1 fails when the access groups are not exactly the test group" $?

new_sandbox
sed 's/flags=0x10000(runtime)/flags=0x0(none)/' "$STATE/codesign-dv" > "$STATE/d" && mv "$STATE/d" "$STATE/codesign-dv"
run_script --yes; rc=$?
[ $rc -eq 1 ] && grep -q '^CHECK FAIL 1: ' "$OUTLOG"
check "check 1 fails without the hardened runtime flag" $?

new_sandbox
: > "$STATE/node-refuses"
run_script --yes; rc=$?
[ $rc -eq 1 ] && grep -q '^CHECK FAIL 8: ' "$OUTLOG" && [ "$(grep -c '^CHECK ok' "$OUTLOG")" -eq 12 ]
check "check 8 fails when the TypeScript verifier refuses the probe's request" $?

new_sandbox
: > "$STATE/signs-anything"
run_script --yes; rc=$?
[ $rc -eq 1 ] && grep -q '^CHECK FAIL 11: ' "$OUTLOG" && [ "$(grep -c '^CHECK ok' "$OUTLOG")" -eq 12 ]
check "check 11 fails when the agent signs a future-dated or GET base" $?

new_sandbox
: > "$STATE/redirectable"
run_script --yes; rc=$?
[ $rc -eq 1 ] && grep -q '^CHECK FAIL 12: ' "$OUTLOG" && [ "$(grep -c '^CHECK ok' "$OUTLOG")" -eq 12 ]
check "check 12 fails when the environment changes what status prints" $?

# --- --step -----------------------------------------------------------------

# Cleanup deletes the signed probes (S2), so a re-run without rebuilding the app starts at probes.
new_sandbox
run_script --yes
: > "$LOG"
run_script --step=probes --yes; rc=$?
[ $rc -eq 0 ] && [ "$(count_calls xcodebuild)" -eq 0 ] && [ "$(count_calls xcodegen)" -eq 0 ] \
  && [ "$(grep -c '^codesign|.*|-f -s Apple Development ' "$LOG")" -eq 4 ] \
  && [ "$(grep '^== ' "$OUTLOG" | tr '\n' ' ')" = "== probes == identity == install == checks == cleanup " ] \
  && [ "$(agent_tail)" = "$CLEANUP_TAIL" ] && [ "$(grep -c '^CHECK ok' "$OUTLOG")" -eq 13 ]
check "--step=probes after a full run rebuilds no app, signs 4 times, reruns the checks and still cleans up" $?

new_sandbox
run_script --yes
: > "$LOG"
run_script --step=install --yes; rc=$?
[ $rc -eq 1 ] && [ "$(grep -c '^codesign|.*|-f -s ' "$LOG")" -eq 0 ] && grep -q '^CHECK FAIL 2: ' "$OUTLOG"
check "--step=install after a full run signs nothing and fails, because cleanup deleted the probes" $?

# N4: an allow-list, not a deny-list, of the app's entitlement keys.
new_sandbox
sed 's#<dict>#<dict><key>com.apple.security.network.client</key><true/>#' "$STATE/entitlements.xml" > "$STATE/e" && mv "$STATE/e" "$STATE/entitlements.xml"
run_script --yes; rc=$?
[ $rc -eq 1 ] && [ "$(grep '^CHECK FAIL' "$OUTLOG" | cut -d: -f1)" = "CHECK FAIL 1" ] \
  && grep -q '^FINDING app entitlement keys: com.apple.application-identifier com.apple.developer.team-identifier com.apple.security.network.client keychain-access-groups$' "$OUTLOG"
check "check 1 fails on any entitlement key outside the allow-list, and names the keys" $?

new_sandbox
rm -f "$APP_BIN/../embedded.provisionprofile"
run_script --yes; rc=$?
[ $rc -eq 0 ] && grep -q '^FINDING provisioning profile: none embedded' "$OUTLOG"
check "check 1 reports a missing embedded profile as a FINDING" $?

# N7: the script's LaunchAgents directory must be the agent's.
for step in preflight checks; do
  new_sandbox
  : > "$STATE/status-other-home"
  run_script --step=$step --yes; rc=$?
  [ $rc -eq 1 ] && ! grep -q -e '^pp-agent|.*|install$' -e '^pp-agent|.*|delete-key' -e '^pp-agent|.*|uninstall$' "$LOG" \
    && grep -q '^error: identity: .*LaunchAgents' "$OUTLOG"
  check "the identity guard stops --step=$step when the agent's plist path is not under this script's LaunchAgents" $?
done

# --- static -----------------------------------------------------------------

text="$(cat "$SCRIPT_SRC")"
real="$(printf '%s\n' "$text" | grep -o 'dev\.papers-please\.pp-agent.\{0,5\}' | grep -v '^dev\.papers-please\.pp-agent\.test')"
bare="$(printf '%s\n' "$text" | grep -E 'dev\.papers-please\.pp([^.a-z-]|$)')"
[ -z "$real" ] && [ -z "$bare" ] && ! printf '%s\n' "$text" | grep -q -e 'PPAgent\.app' -e lldb -e debugserver -e dtrace \
  && printf '%s\n' "$text" | grep -q '^unset SDKROOT' && printf '%s\n' "$text" | grep -q '^set -euo pipefail' \
  && ! printf '%s\n' "$text" | grep -q -e 'security cms' -e 'macOS 13'
check "the script names dev.papers-please.pp-agent only with .test, never the bare caller dev.papers-please.pp or the real app, no debugger, no security cms" $?

ok=0
for sel in '@objc(PPAgentXPC)' '@objc(publicKeyWithReply:)' '@objc(createKeyWithReply:)' '@objc(signBase:withReply:)'; do
  grep -q -F "$sel" "$AGENT_SRC/Sources/PPAgentCore/XPCProtocol.swift" || ok=1
  grep -q -F "$sel" "$HERE/fake-agent.swift" || ok=1
done
grep -q -F 'NSXPCListener(machServiceName: "U8Q784665S.dev.papers-please.pp-agent.test.xpc")' "$HERE/fake-agent.swift" || ok=1
grep -q 'setCodeSigningRequirement' "$HERE/fake-agent.swift" && ok=1
# It announces that it listens: <marker>.started, written after listener.resume().
awk '/listener\.resume\(\)/ { r = NR } /\.started/ && r && NR > r { s = 1 } END { exit !s }' "$HERE/fake-agent.swift" || ok=1
check "the fake agent declares XPCProtocol.swift's protocol and three selectors, on the test service, with no requirement" $ok

ok=0
grep -q -F '"dev.papers-please.pp-agent.test.device-key.v1"' "$HERE/keychain-probe.swift" || ok=1
grep -q -F '"U8Q784665S.dev.papers-please.pp-agent.test"' "$HERE/keychain-probe.swift" || ok=1
grep -q 'tag-only' "$HERE/keychain-probe.swift" && grep -q 'with-group' "$HERE/keychain-probe.swift" || ok=1
check "the keychain probe queries the test tag, then the test tag and group" $ok

ent="$HERE/get-task-allow.entitlements"
[ -f "$ent" ] && plutil -lint -s "$ent" && [ "$(plutil -convert json -o - "$ent")" = '{"com.apple.security.get-task-allow":true}' ]
check "get-task-allow.entitlements holds com.apple.security.get-task-allow = true only" $?

exit $fail
