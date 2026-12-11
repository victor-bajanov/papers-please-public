#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# The one signed proof of pp-agent (docs/plans/2026-11-27-pp-agent.md, card I1,
# D11, D34). Run once, in wave W5, with the owner at the keyboard. It uses only the
# TEST identity: PPAgentTest.app, launchd label dev.papers-please.pp-agent.test,
# its Mach service, and the pp-agent-probe built with the test-agent feature.
#
# Usage: clients/pp-agent/scripts/integration.sh [options]
#
#   --dry-run        print every command and run none; writes nothing and asks
#                    nothing
#   --step=<name>    start at this step and run the ones after it:
#                    preflight, build, probes, install, checks
#                    (cleanup always runs once install or checks has started;
#                    it uninstalls the agent and deletes the signed probes, so
#                    a re-run of the checks without rebuilding the app starts
#                    at probes: exactly 4 dialogs)
#   --yes            skip the password-dialog question
#   --help           print this header
#
# Password dialogs: a full run shows
#   exactly 5 password dialogs (xcodebuild once, codesign four times);
# --step=probes shows exactly 4. Seeing one more than that means stop:
# something else asked to sign. Treat the development identity as
# compromised: revoke the certificate, delete and rotate the device key,
# revoke the device.
#
# Steps, in order:
#   1. preflight  tools (xcodegen 2.49.x, xcodebuild, codesign, security,
#                 cargo, swiftc, node, pnpm, launchctl, plutil), an "Apple
#                 Development" identity, pnpm install if node_modules is
#                 absent, the contract build; then the password question
#   2. build      xcodegen, then xcodebuild -scheme PPAgentTest (dialog 1)
#   3. probes     cargo builds pp-agent-probe; four copies are signed: team as
#                 dev.papers-please.pp.test (dialog 2), wrong identifier
#                 dev.papers-please.not-pp (dialog 3), get-task-allow (dialog
#                 4), ad hoc (no dialog); swiftc builds the fake agent
#                 (linker-signed) and the keychain probe; a copy of the fake
#                 agent is team-signed as dev.papers-please.pp-agent.test.fake,
#                 hardened, no entitlements (dialog 5)
#   identity      always, read-only, before anything installs or deletes:
#                 codesign -dv shows Identifier=dev.papers-please.pp-agent.test,
#                 pp-agent status names it and its Mach service, and its plist
#                 path is under this script's LaunchAgents; else exit 1 with
#                 nothing installed, deleted or cleaned up (K1)
#   4. install    the cleanup trap is armed, then pp-agent install
#   5. checks     setup (delete-key --yes, status shows no key), then checks
#                 1-9, 10a, 10b, 11, 12, each printing "CHECK ok <n>: ..." or
#                 "CHECK FAIL <n>: ..."
#   cleanup       INT, TERM and HUP are ignored from its first line, so a second
#                 Ctrl-C cannot stop it half-way; pp-agent delete-key --yes and
#                 uninstall, both test labels booted out, both plists, the
#                 probes, the fake agents, the keychain probe, the markers and
#                 signed.json removed, a read-only status, then "<n> checks
#                 passed, <m> failed"; never fails. If build/ is gone (the
#                 agent binary missing), it can only boot the test label out:
#                 the test key stays until a rebuilt agent runs delete-key --yes
#
# Requirement clauses evaluated live by this run:
#   the agent's caller requirement: the Apple anchor and the team (ad hoc probe,
#     check 2), the identifier (wrong-id probe, check 3), get-task-allow (gta
#     probe, check 4), and acceptance of the genuine probe (checks 5-11);
#   pp's pin on the agent: the Apple anchor (ad hoc impostor, check 10a) and the
#     identifier (team-signed impostor, check 10b).
# Clauses compiled but not evaluated in this run: the dyld-environment and
#   library-validation refusals in both directions, and get-task-allow on pp's
#   pin on the agent.
#
# FINDING lines are informational. Output goes to stdout; save it with
#   clients/pp-agent/scripts/integration.sh --yes 2>&1 | tee reports/SP-integration.log
#
# Exit codes: 0 every check passed, 1 a step or a check failed or the run was
# declined, 2 bad usage; 129/130/143 hangup, interrupt or terminate.
# Targets macOS /bin/bash 3.2.

set -euo pipefail
unset SDKROOT
# The probe is copied from clients/pp/target, so cargo must not build elsewhere.
unset CARGO_TARGET_DIR CARGO_BUILD_TARGET

ROOT="$(cd "$(dirname "$0")/../../.." && pwd -P)"
AGENT_DIR="$ROOT/clients/pp-agent"
BUILD="$AGENT_DIR/build"
APP="$BUILD/Build/Products/Debug/PPAgentTest.app"
AGENT="$APP/Contents/MacOS/pp-agent"
OUT="$BUILD/integration"
PROBE_BUILT="$ROOT/clients/pp/target/debug/pp-agent-probe"
LABEL=dev.papers-please.pp-agent.test
SERVICE=U8Q784665S.dev.papers-please.pp-agent.test.xpc
FAKE_LABEL=dev.papers-please.pp-agent.test.fake
ACCESS_GROUP=U8Q784665S.dev.papers-please.pp-agent.test
# The TEST agent's own caller identifier: no test probe ever satisfies the real agent.
CALLER_ID=dev.papers-please.pp.test
# The only entitlement keys the signed test app may carry (N4).
ALLOWED_ENTITLEMENTS="com.apple.application-identifier com.apple.developer.team-identifier keychain-access-groups"
LAUNCH_AGENTS="${HOME:?}/Library/LaunchAgents"
PLIST="$LAUNCH_AGENTS/$LABEL.plist"
FAKE_PLIST="$LAUNCH_AGENTS/$FAKE_LABEL.plist"
IDENTITY="Apple Development"
USER_ID="$(id -u)"
STEPS="preflight build probes install checks"

# pp's fixed lines (plan §2.5), matched as substrings of the probe's output.
UNAVAILABLE="pp-agent is not reachable: it is not installed or not running, or it and this pp do not accept each other's code signature"
KEY_EXISTS="pp-agent already holds a device key"
REFUSED="pp-agent refused to sign this request"
# Check 11's base: the content digest of the empty body and a fixed nonce.
EMPTY_DIGEST="sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
NONCE=AAAAAAAAAAAAAAAAAAAAAA
AUTHORITY=approve-test.invalid

DRY_RUN=0
ASSUME_YES=0
START=preflight
PASSED=0
FAILED=0
DEVICE_ID=""
CHECK5=""

usage() {
  sed -n '3,/^# Targets/{s/^# \{0,1\}//;p;}' "$0"
}

die() {
  echo "error: $*" >&2
  exit 1
}

for arg in "$@"; do
  case "$arg" in
    --help | -h) usage; exit 0 ;;
    --dry-run) DRY_RUN=1 ;;
    --yes) ASSUME_YES=1 ;;
    --step=*)
      START="${arg#--step=}"
      case " $STEPS " in
        *" $START "*) ;;
        *) echo "unknown argument: $arg (steps: $STEPS)" >&2; exit 2 ;;
      esac
      ;;
    *) echo "unknown argument: $arg (see --help)" >&2; exit 2 ;;
  esac
done

cd "$ROOT"
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# --- helpers ----------------------------------------------------------------

banner() { echo "== $1"; }

# Whether step $1 runs: it is START or comes after it.
selected() {
  local s seen=0
  for s in $STEPS; do
    [ "$s" = "$START" ] && seen=1
    if [ "$s" = "$1" ]; then [ "$seen" = 1 ]; return; fi
  done
  return 1
}

# A command: printed, then run (printed only under --dry-run).
run() {
  echo "+ $*"
  [ "$DRY_RUN" = 1 ] && return 0
  "$@"
}

# Same, inside directory $1.
run_in() {
  local dir="$1"
  shift
  echo "+ (cd $dir && $*)"
  [ "$DRY_RUN" = 1 ] && return 0
  (cd "$dir" && "$@")
}

# Shows what a captured command printed and how it exited.
show() {
  [ "$DRY_RUN" = 1 ] && return 0
  if [ -n "$R_OUT" ]; then printf '%s\n' "$R_OUT" | sed 's/^/  | /'; fi
  echo "  (exit $R_RC)"
}

# Runs a command that may fail: stdout and stderr in R_OUT, the status in R_RC.
capture() {
  echo "+ $*"
  R_OUT=""
  R_RC=0
  [ "$DRY_RUN" = 1 ] && return 0
  R_OUT="$("$@" 2>&1)" || R_RC=$?
  show
}

# Same, with stdout into file $1 (only stderr in R_OUT).
capture_to() {
  local file="$1"
  shift
  echo "+ $* > $file"
  R_OUT=""
  R_RC=0
  [ "$DRY_RUN" = 1 ] && return 0
  R_OUT="$("$@" 2>&1 > "$file")" || R_RC=$?
  show
}

# Writes stdin to file $1 (printed only under --dry-run).
write_file() {
  echo "+ write $1"
  if [ "$DRY_RUN" = 1 ]; then cat > /dev/null; return 0; fi
  cat > "$1"
}

has_line() {
  local nl=$'\n'
  case "$nl$1$nl" in *"$nl$2$nl"*) return 0 ;; esac
  return 1
}

contains() {
  case "$1" in *"$2"*) return 0 ;; esac
  return 1
}

line_n() {
  printf '%s\n' "$1" | sed -n "${2}p"
}

xml_escape() {
  printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}

# result <n> <description> <0 ok | non-zero failed>
result() {
  if [ "$DRY_RUN" = 1 ]; then
    echo "CHECK (dry run) $1: $2"
  elif [ "$3" -eq 0 ]; then
    echo "CHECK ok $1: $2"
    PASSED=$((PASSED + 1))
  else
    echo "CHECK FAIL $1: $2"
    FAILED=$((FAILED + 1))
  fi
}

# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  local rc=$?
  # A second Ctrl-C must not stop cleanup half-way; ignored signals are inherited by its commands too.
  trap '' INT TERM HUP
  set +e
  banner cleanup
  if [ "$DRY_RUN" = 1 ] || [ -x "$AGENT" ]; then
    run "$AGENT" delete-key --yes
    run "$AGENT" uninstall
  else
    echo "(no agent at $AGENT: its key, if any, stays until it is rebuilt and runs delete-key --yes)"
  fi
  # Both test labels directly too, in case the agent binary is gone.
  run launchctl bootout "gui/$USER_ID/$LABEL"
  run launchctl bootout "gui/$USER_ID/$FAKE_LABEL"
  run rm -f "$PLIST" "$FAKE_PLIST" "$OUT/signed.json" \
    "$OUT/fake-agent-called" "$OUT/fake-agent-called.started" \
    "$OUT/fake-agent-team-called" "$OUT/fake-agent-team-called.started"
  # The signed probes (a team-signed caller with a raw-sign interface), the fake agents and the keychain probe.
  run rm -f "$OUT/probe-team" "$OUT/probe-wrong-id" "$OUT/probe-gta" "$OUT/probe-adhoc" \
    "$OUT/fake-agent" "$OUT/fake-agent-team" "$OUT/keychain-probe"
  if [ "$DRY_RUN" = 1 ] || [ -x "$AGENT" ]; then capture "$AGENT" status; fi
  if [ "$DRY_RUN" = 1 ]; then
    echo "(dry run) no checks ran"
  else
    [ "$CHECK5" = failed ] && echo "NOTE checks 2-4 are not proven: check 5 (the genuine caller) failed"
    echo "$PASSED checks passed, $FAILED failed"
  fi
  exit "$rc"
}

# --- steps ------------------------------------------------------------------

step_preflight() {
  local missing="" t version identities
  banner preflight
  for t in xcodegen xcodebuild codesign security cargo swiftc node pnpm launchctl plutil; do
    command -v "$t" > /dev/null 2>&1 || missing="$missing $t"
  done
  if [ -n "$missing" ] && [ "$DRY_RUN" = 0 ]; then die "missing tools:$missing"; fi
  [ -n "$missing" ] && echo "(dry run) missing tools:$missing"

  echo "+ xcodegen --version"
  if [ "$DRY_RUN" = 0 ]; then
    version="$(xcodegen --version 2>&1)" || die "xcodegen --version failed"
    case "$version" in *" 2.49."*) ;; *) die "xcodegen 2.49.x is required (found: $version)" ;; esac
  fi

  echo "+ security find-identity -v -p codesigning"
  if [ "$DRY_RUN" = 0 ]; then
    identities="$(security find-identity -v -p codesigning 2>&1)" || die "security find-identity failed"
    case "$identities" in
      *"\"$IDENTITY: "*) ;;
      *) die "no \"$IDENTITY\" code-signing identity (security find-identity -v -p codesigning)" ;;
    esac
  fi

  if [ ! -d "$ROOT/node_modules" ]; then run pnpm install --frozen-lockfile || die "preflight: pnpm install failed"; fi
  run pnpm --filter @papers-please/contract build || die "preflight: the contract build failed"
}

# The password question (D34). Asked once, before anything that signs or touches a key.
confirm_run() {
  local dialogs=0 answer="" stop
  selected build && dialogs=$((dialogs + 1))
  selected probes && dialogs=$((dialogs + 4))
  stop="something else asked to sign. Treat the development identity as compromised (revoke the certificate, delete and rotate the device key, revoke the device)."
  case "$dialogs" in
    5)
      echo "This run asks for your login keychain password exactly 5 times (xcodebuild once, codesign four times). Click Allow, not Always Allow."
      echo "A 6th dialog means stop: $stop" ;;
    4)
      echo "This run asks for your login keychain password exactly 4 times (codesign four times). Click Allow, not Always Allow."
      echo "A 5th dialog means stop: $stop" ;;
    *)
      echo "This run asks for no password."
      echo "Any password dialog means stop: $stop" ;;
  esac
  echo "A signing dialog reads 'codesign wants to sign using key …'; a differently worded keychain prompt from xcodebuild is not counted."
  echo "It creates and deletes a Secure Enclave key of the test identity $LABEL only, and loads its launch agent."
  if [ "$DRY_RUN" = 1 ]; then
    echo "(dry run: would ask) Type yes to continue:"
    return 0
  fi
  if [ "$ASSUME_YES" = 1 ]; then
    echo "Type yes to continue: yes (--yes)"
    return 0
  fi
  echo "Type yes to continue:"
  IFS= read -r answer || answer=""
  [ "$answer" = yes ] || die "declined; nothing was built, signed or installed"
}

step_build() {
  banner build
  run_in "$AGENT_DIR" xcodegen generate --spec project.yml || die "build: xcodegen failed"
  run_in "$AGENT_DIR" xcodebuild -project PPAgent.xcodeproj -scheme PPAgentTest -configuration Debug \
    -derivedDataPath build -allowProvisioningUpdates -allowProvisioningDeviceRegistration -quiet build \
    || die "build: xcodebuild failed"
  if [ "$DRY_RUN" = 0 ] && [ ! -x "$AGENT" ]; then die "build: it did not produce $AGENT"; fi
}

step_probes() {
  local c
  banner probes
  run_in "$ROOT/clients/pp" cargo build -p pp-cli --features test-agent --bin pp-agent-probe \
    || die "probes: cargo build failed"
  run mkdir -p "$OUT" || die "probes: mkdir failed"
  # A fresh file for each copy: re-signing a binary in place can leave the kernel's cached signature stale.
  for c in team wrong-id gta adhoc; do
    run rm -f "$OUT/probe-$c" || die "probes: rm failed"
    run cp "$PROBE_BUILT" "$OUT/probe-$c" || die "probes: copying $PROBE_BUILT failed"
  done
  run codesign -f -s "$IDENTITY" -i "$CALLER_ID" -o runtime "$OUT/probe-team" \
    || die "probes: signing probe-team failed"
  run codesign -f -s "$IDENTITY" -i dev.papers-please.not-pp -o runtime "$OUT/probe-wrong-id" \
    || die "probes: signing probe-wrong-id failed"
  run codesign -f -s "$IDENTITY" -i "$CALLER_ID" -o runtime \
    --entitlements "$AGENT_DIR/scripts/get-task-allow.entitlements" "$OUT/probe-gta" \
    || die "probes: signing probe-gta failed"
  run codesign -f -s - -i "$CALLER_ID" "$OUT/probe-adhoc" || die "probes: signing probe-adhoc failed"
  run rm -f "$OUT/fake-agent" "$OUT/fake-agent-team" "$OUT/keychain-probe" || die "probes: rm failed"
  run swiftc -O -o "$OUT/fake-agent" "$AGENT_DIR/scripts/fake-agent.swift" || die "probes: swiftc fake-agent failed"
  run swiftc -O -o "$OUT/keychain-probe" "$AGENT_DIR/scripts/keychain-probe.swift" \
    || die "probes: swiftc keychain-probe failed"
  # The team-signed impostor of check 10b: right team, wrong identifier, hardened, no entitlements.
  run cp "$OUT/fake-agent" "$OUT/fake-agent-team" || die "probes: copying the fake agent failed"
  run codesign -f -s "$IDENTITY" -i "$FAKE_LABEL" -o runtime "$OUT/fake-agent-team" \
    || die "probes: signing fake-agent-team failed"
}

# K1: before anything that installs, deletes or uninstalls, the binary at $AGENT must BE the test agent.
# The agent takes every name from its own signature, so a PPAgentTest.app signed with another identifier
# would act on that identity. Read-only; dies before the cleanup trap is armed.
identity_guard() {
  banner identity
  capture codesign -dv "$APP"
  if [ "$DRY_RUN" = 0 ] && { [ "$R_RC" -ne 0 ] || ! has_line "$R_OUT" "Identifier=$LABEL"; }; then
    die "identity: $APP is not signed as $LABEL; nothing was installed or deleted"
  fi
  capture "$AGENT" status
  if [ "$DRY_RUN" = 0 ] && { [ "$R_RC" -ne 0 ] || [ "$(line_n "$R_OUT" 1)" != "pp-agent $LABEL" ] \
    || [ "$(line_n "$R_OUT" 2)" != "mach service $SERVICE" ]; }; then
    die "identity: $AGENT status does not name $LABEL and $SERVICE; nothing was installed or deleted"
  fi
  # N7: the agent's plist (from getpwuid) must be the one this script removes (from HOME).
  case "$(line_n "$R_OUT" 3)" in
    "launch agent installed $PLIST" | "launch agent not installed $PLIST") ;;
    *)
      if [ "$DRY_RUN" = 0 ]; then
        die "identity: the agent's launch agent plist is not under $LAUNCH_AGENTS (HOME differs from the account's home); nothing was installed or deleted"
      fi ;;
  esac
}

step_install() {
  banner install
  # pp-agent runs launchctl with an empty environment; a failed bootstrap is its exit 1.
  if ! run "$AGENT" install; then
    die "install: $AGENT install failed (see its pp-agent: line above); launchd has no $LABEL"
  fi
}

# --- checks -----------------------------------------------------------------

check_setup() {
  capture "$AGENT" delete-key --yes
  if [ "$DRY_RUN" = 0 ] && [ "$R_RC" -ne 0 ]; then die "setup: $AGENT delete-key --yes failed"; fi
  capture "$AGENT" status
  if [ "$DRY_RUN" = 0 ] && { [ "$R_RC" -ne 0 ] || ! has_line "$R_OUT" "device key absent"; }; then
    die "setup: $AGENT status does not show device key absent"
  fi
}

# 1. The signed app: test access group only, no get-task-allow, the test identifier, hardened (D21, amendment 4).
check_1() {
  local ok=0 entries keys key
  capture_to "$OUT/app-entitlements.plist" codesign -d --entitlements - --xml "$APP"
  [ "$R_RC" -eq 0 ] || ok=1
  # N4: an allow-list. Top-level entries of `plutil -p` are the lines indented by exactly two spaces;
  # every one of them must be a plain "key" => line whose key is allowed.
  capture plutil -p "$OUT/app-entitlements.plist"
  [ "$R_RC" -eq 0 ] || ok=1
  # (A nested array or dictionary's closing "  ]" or "  }" is not an entry.)
  entries="$(printf '%s\n' "$R_OUT" | grep -c '^  [^] }]')" || true
  keys="$(printf '%s\n' "$R_OUT" | sed -n 's/^  "\([^"]*\)" => .*/\1/p' | sort | tr '\n' ' ')"
  keys="${keys% }"
  [ "$DRY_RUN" = 1 ] || echo "FINDING app entitlement keys: ${keys:-(none)}"
  [ "$(printf '%s\n' "$keys" | wc -w | tr -d ' ')" -eq "$entries" ] || ok=1
  for key in $keys; do
    case " $ALLOWED_ENTITLEMENTS " in *" $key "*) ;; *) ok=1 ;; esac
  done
  check_1_profile
  capture plutil -extract keychain-access-groups json -o - "$OUT/app-entitlements.plist"
  { [ "$R_RC" -eq 0 ] && [ "$R_OUT" = "[\"$ACCESS_GROUP\"]" ]; } || ok=1
  capture codesign -dv "$APP"
  { [ "$R_RC" -eq 0 ] && has_line "$R_OUT" "Identifier=$LABEL"; } || ok=1
  printf '%s\n' "$R_OUT" | grep -E '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime[^)]*\)' > /dev/null || ok=1
  capture "$AGENT" status
  { [ "$R_RC" -eq 0 ] && [ "$(line_n "$R_OUT" 1)" = "pp-agent $LABEL" ] \
    && [ "$(line_n "$R_OUT" 2)" = "mach service $SERVICE" ]; } || ok=1
  result 1 "the signed app's entitlement keys are within $ALLOWED_ENTITLEMENTS, its access group is exactly the test group, identifier $LABEL, the runtime flag, and status names $LABEL" $ok
}

# S1: record which provisioning profile the app embeds and the keychain groups it grants. The team's
# development profile is a wildcard (U8Q784665S.*): whoever can get one signature from the identity can
# build an app that uses the key directly. Plain-text read of the plist inside the CMS envelope; no
# `security` call. Informational only.
check_1_profile() {
  local profile="$APP/Contents/embedded.provisionprofile" xml name groups
  if [ "$DRY_RUN" = 0 ] && [ ! -f "$profile" ]; then
    echo "FINDING provisioning profile: none embedded"
    return 0
  fi
  # Not shown in the log: the profile also lists certificates and device ids.
  echo "+ LC_ALL=C sed -n '/<?xml/,/<\/plist>/p' $profile (output not shown)"
  [ "$DRY_RUN" = 1 ] && return 0
  xml="$(LC_ALL=C sed -n '/<?xml/,/<\/plist>/p' "$profile" 2> /dev/null)" || xml=""
  # LC_ALL=C: the envelope's binary bytes share the first line with <?xml. Never fatal (informational).
  name="$(printf '%s\n' "$xml" | LC_ALL=C awk '
    /<key>Name<\/key>/ { want = 1; next }
    want && /<string>/ { s = $0; sub(/.*<string>/, "", s); sub(/<\/string>.*/, "", s); print s; exit }')" || name=""
  groups="$(printf '%s\n' "$xml" | LC_ALL=C awk '
    /<key>keychain-access-groups<\/key>/ { inside = 1; next }
    inside && /<\/array>/ { exit }
    inside && /<string>/ { s = $0; sub(/.*<string>/, "", s); sub(/<\/string>.*/, "", s); out = out (out == "" ? "" : " ") s }
    END { print out }')" || groups=""
  # Printable ASCII only in the log.
  name="$(printf '%s' "$name" | LC_ALL=C tr -cd ' -~')"
  groups="$(printf '%s' "$groups" | LC_ALL=C tr -cd ' -~')"
  echo "FINDING provisioning profile: ${name:-(no Name)}"
  echo "FINDING profile keychain-access-groups: ${groups:-(none)}"
}

# 2-4. Callers that fail the agent's requirement are refused before any call (D4).
check_refused() {
  local n="$1" copy="$2" what="$3" ok=0
  capture "$OUT/$copy" public-key
  { [ "$R_RC" -eq 71 ] && contains "$R_OUT" "$UNAVAILABLE"; } || ok=1
  if [ "$n" = 4 ]; then
    capture "$AGENT" status
    { [ "$R_RC" -eq 0 ] && has_line "$R_OUT" "device key absent"; } || ok=1
    # CR 1: self-test does not create a key; with none it fails noKey and leaves none.
    capture "$AGENT" self-test
    { [ "$R_RC" -eq 1 ] && [ "$R_OUT" = "pp-agent: self-test failed (noKey)" ]; } || ok=1
    capture "$AGENT" status
    { [ "$R_RC" -eq 0 ] && has_line "$R_OUT" "device key absent"; } || ok=1
    what="$what; still no device key after checks 2-4, and a key-less self-test fails noKey and creates none"
  fi
  result "$n" "$what" $ok
}

# 5. The key is created over XPC by the genuine probe, and it is the key status reports.
check_5() {
  local ok=0 id key_line
  capture "$OUT/probe-team" create
  id="${R_OUT#deviceId=}"
  if [ "$R_RC" -eq 0 ] && [ "$R_OUT" = "deviceId=$id" ] && [ ${#id} -eq 47 ] && contains "$id" ppd_; then
    # The probe's id, so the later checks still test the key pp reached even if status disagrees.
    DEVICE_ID="$id"
  else
    ok=1
  fi
  capture "$AGENT" status
  key_line="$(line_n "$R_OUT" 4)"
  case "$key_line" in "device key present $id "*) ;; *) ok=1 ;; esac
  [ "$ok" -eq 0 ] || CHECK5=failed
  result 5 "probe-team create makes the key over XPC, and its deviceId is the one pp-agent status shows" $ok
}

# 6. A second create is refused.
check_6() {
  local ok=0
  capture "$OUT/probe-team" create-key
  { [ "$R_RC" -eq 71 ] && contains "$R_OUT" "$KEY_EXISTS"; } || ok=1
  result 6 "probe-team create-key exits 71 with the AgentKeyExists line" $ok
}

# 7. The agent's own self-test with the same key (D25).
check_7() {
  local ok=0
  capture "$AGENT" self-test
  { [ "$R_RC" -eq 0 ] && [ -n "$DEVICE_ID" ] && [ "$R_OUT" = "pp-agent: self-test ok $DEVICE_ID" ]; } || ok=1
  result 7 "pp-agent self-test exits 0 with self-test ok and the same deviceId" $ok
}

# 8. A request signed through the agent verifies under pp-sign (inside the probe) and the server's verifier (D28).
check_8() {
  local ok=0
  capture_to "$OUT/signed.json" "$OUT/probe-team" sign
  [ "$R_RC" -eq 0 ] || ok=1
  capture node "$AGENT_DIR/scripts/verify-device-request.mjs" "$OUT/signed.json" "${DEVICE_ID:-<deviceId>}"
  # The CLI's exact success line: a silent exit 0 is not a verification.
  { [ "$R_RC" -eq 0 ] && [ -n "$DEVICE_ID" ] && [ "$R_OUT" = "ok $DEVICE_ID" ]; } || ok=1
  result 8 "probe-team sign verifies under pp-sign, and under verifyDeviceRequest for the same deviceId" $ok
}

# 9. An unentitled binary cannot see the key (review §2.2).
check_9() {
  local ok=0 with_group
  capture "$OUT/keychain-probe"
  { [ "$R_RC" -eq 0 ] && has_line "$R_OUT" "tag-only -25300"; } || ok=1
  with_group="$(printf '%s\n' "$R_OUT" | sed -n 's/^with-group \(-\{0,1\}[0-9][0-9]*\)$/\1/p')"
  { [ -n "$with_group" ] && [ "$with_group" != 0 ]; } || ok=1
  # Without the key of check 5, -25300 proves nothing.
  [ -n "$DEVICE_ID" ] || [ "$DRY_RUN" = 1 ] || ok=1
  result 9 "the unentitled keychain probe gets -25300 by tag and a non-zero status with the test group" $ok
}

# 10a, 10b. An impostor on the agent's Mach service is refused by pp (D3, D15): 10a ad hoc (fails the
# Apple anchor), 10b team-signed with the wrong identifier dev.papers-please.pp-agent.test.fake (fails the
# identifier clause). check_impostor <n> <fake binary in $OUT> <description>.
check_impostor() {
  local n="$1" fake="$2" what="$3" ok=0 waited marker
  marker="$OUT/$fake-called"
  capture "$AGENT" uninstall
  [ "$R_RC" -eq 0 ] || ok=1
  run rm -f "$marker" "$marker.started"
  run mkdir -p "$LAUNCH_AGENTS"
  write_file "$FAKE_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>$FAKE_LABEL</string>
	<key>ProgramArguments</key>
	<array>
		<string>$(xml_escape "$OUT/$fake")</string>
		<string>$(xml_escape "$marker")</string>
	</array>
	<key>MachServices</key>
	<dict>
		<key>$SERVICE</key>
		<true/>
	</dict>
</dict>
</plist>
EOF
  capture launchctl bootstrap "gui/$USER_ID" "$FAKE_PLIST"
  if [ "$R_RC" -ne 0 ]; then
    run sleep 1
    capture launchctl bootstrap "gui/$USER_ID" "$FAKE_PLIST"
  fi
  [ "$R_RC" -eq 0 ] || ok=1
  capture "$OUT/probe-team" public-key
  { [ "$R_RC" -eq 71 ] && contains "$R_OUT" "$UNAVAILABLE"; } || ok=1
  if [ "$DRY_RUN" = 0 ]; then
    # launchd spawns the impostor on the probe's connect; it writes .started once it listens (it keeps
    # running, so a short wait covers the gap between spawn and listener.resume()). Without it the 71
    # above only says that nothing answered.
    waited=0
    while [ ! -e "$marker.started" ] && [ "$waited" -lt 10 ]; do
      sleep 0.5
      waited=$((waited + 1))
    done
    if [ -e "$marker.started" ]; then
      echo "FINDING the impostor was listening on $SERVICE (check $n, $fake)"
    else
      echo "FINDING the impostor never started, so check $n proves nothing"
      ok=1
    fi
    if [ -e "$marker" ]; then
      echo "FINDING the impostor recorded a call before pp refused its answer (check $n)"
    else
      echo "FINDING the impostor recorded no call (check $n)"
    fi
  fi
  capture launchctl bootout "gui/$USER_ID/$FAKE_LABEL"
  run rm -f "$FAKE_PLIST"
  capture "$AGENT" install
  if [ "$R_RC" -ne 0 ]; then
    # launchd may not have released the Mach name yet: one retry here, on top of the agent's own
    # single bootstrap retry inside install.
    run sleep 1
    capture "$AGENT" install
  fi
  [ "$R_RC" -eq 0 ] || ok=1
  result "$n" "$what" $ok
}

# The signature base of check 11 (plan §2.4): method, created.
write_base() {
  local file="$1" method="$2" created="$3"
  printf '"@method": %s\n"@authority": %s\n"@path": %s\n"content-digest": %s\n"@signature-params": ("@method" "@authority" "@path" "content-digest");created=%s;nonce="%s";keyid="%s";alg="ecdsa-p256-sha256";tag="papers-please-device-v1"' \
    "$method" "$AUTHORITY" /device/v1/approvals "$EMPTY_DIGEST" "$created" "$NONCE" "${DEVICE_ID:-<deviceId>}" \
    | write_file "$file"
}

# 11. The agent signs a profile-valid base and refuses a future-dated or GET one (D6, D16).
check_11() {
  local ok=0 now
  now="$(date +%s)"
  write_base "$OUT/base-now" POST "$now"
  write_base "$OUT/base-future" POST $((now + 3600))
  write_base "$OUT/base-get" GET "$now"
  [ -n "$DEVICE_ID" ] || [ "$DRY_RUN" = 1 ] || ok=1
  capture "$OUT/probe-team" sign-raw "$OUT/base-now"
  { [ "$R_RC" -eq 0 ] && has_line "$R_OUT" signed; } || ok=1
  capture "$OUT/probe-team" sign-raw "$OUT/base-future"
  { [ "$R_RC" -eq 71 ] && contains "$R_OUT" "$REFUSED"; } || ok=1
  capture "$OUT/probe-team" sign-raw "$OUT/base-get"
  { [ "$R_RC" -eq 71 ] && contains "$R_OUT" "$REFUSED"; } || ok=1
  result 11 "sign-raw signs a base with created = now and refuses created = now + 3600 and @method GET" $ok
}

# 12. The environment cannot redirect the agent's identity (K9, amendment 4).
check_12() {
  local ok=0 plain plain_rc bundle="$OUT/redirect/Redirect.app"
  run mkdir -p "$bundle/Contents/MacOS"
  write_file "$bundle/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>$FAKE_LABEL</string>
	<key>CFBundleExecutable</key>
	<string>pp-agent</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
</dict>
</plist>
EOF
  run touch "$bundle/Contents/MacOS/pp-agent"
  capture "$AGENT" status
  plain="$R_OUT"
  plain_rc="$R_RC"
  capture env CFProcessPath="$bundle/Contents/MacOS/pp-agent" HOME=/nonexistent CFFIXED_USER_HOME=/nonexistent \
    "$AGENT" status
  { [ "$plain_rc" -eq 0 ] && [ "$R_RC" -eq 0 ] && [ "$R_OUT" = "$plain" ] \
    && [ "$(line_n "$plain" 1)" = "pp-agent $LABEL" ]; } || ok=1
  result 12 "CFProcessPath, HOME and CFFIXED_USER_HOME do not change what pp-agent status prints" $ok
}

step_checks() {
  banner checks
  run mkdir -p "$OUT"
  check_setup
  check_1
  check_refused 2 probe-adhoc "an ad hoc caller is refused (exit 71, AgentUnavailable)"
  check_refused 3 probe-wrong-id "a team caller with identifier dev.papers-please.not-pp is refused (exit 71, AgentUnavailable)"
  check_refused 4 probe-gta "a team caller with get-task-allow is refused (exit 71, AgentUnavailable)"
  check_5
  check_6
  check_7
  check_8
  check_9
  check_impostor 10a fake-agent \
    "probe-team refuses a listening ad hoc impostor on $SERVICE (exit 71, AgentUnavailable), and the agent is reinstalled"
  check_impostor 10b fake-agent-team \
    "probe-team refuses a listening team-signed impostor with identifier $FAKE_LABEL on $SERVICE (exit 71, AgentUnavailable), and the agent is reinstalled"
  check_11
  check_12
}

# --- main -------------------------------------------------------------------

if selected preflight; then step_preflight; fi
confirm_run
if selected build; then step_build; fi
if selected probes; then step_probes; fi
identity_guard
# The cleanup trap, armed once, before the first step that installs or creates a key.
trap cleanup EXIT
if selected install; then step_install; fi
step_checks
[ "$FAILED" -eq 0 ] || exit 1
exit 0
