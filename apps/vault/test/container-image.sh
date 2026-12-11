#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Docker checks for the vault's Connect image (apps/vault/container), adapted
# from the A7 spike's test/image.sh. Run locally with Docker or Colima; it is
# not part of `pnpm -r test` (C4, C10).
#   CHECK   lines fail the run.
#   FINDING lines print what was observed.
#
# Without credentials it checks the image, the supervisor and the layout only.
# With PP_IMAGE_ENV_FILE (a docker env file in a mktemp dir holding
# OP_SESSION=<base64 of the credentials file>) and PP_IMAGE_AUTH_FILE (a curl
# header file, same dir, holding "Authorization: Bearer <token>"), and
# optionally PP_IMAGE_EXPECTED_SHA256 and PP_IMAGE_ITEM_TITLE, it also runs
# Connect for real and reads the vault. Both or neither must be set. Before any
# Docker call it exits 2 unless: both files are readable by their owner only;
# the env file is exactly one line OP_SESSION=<unwrapped base64>; the auth file
# is exactly one line "Authorization: Bearer <token>" (no CR in either); jq and
# nc are on PATH; and nothing listens on 127.0.0.1:18080 (checked again just
# before the live container starts). Secrets go through files only, never argv
# or a shell variable. Every request goes through http_get (`curl -q --noproxy
# '*'`: no ~/.curlrc, no proxy) with a time limit.
# Nothing secret is printed: only statuses, counts, times and hash matches.
# Do not run it with `bash -x` or SHELLOPTS=xtrace: that would trace vault ids.
# The live path asks what starts Connect's sync and how long it takes, in steps.
# "Ready" is /health answering 200 with sqlite, sync and account_data ACTIVE,
# ACTIVE, AVAILABLE (C6). Every wait is whole seconds, 1-600.
#   1. With no token, poll /heartbeat, then /health every second for
#      PP_IMAGE_PRETOKEN_WAIT_S (default 10). A FINDING says whether it got ready.
#   2. Step A, if not ready: one token-bearing GET /health (status code only),
#      then /health without the token for PP_IMAGE_STEP_WAIT_S (default 20).
#   3. Step B, if still not ready: the /v1/vaults token loop, then /health again,
#      then the reads. PP_IMAGE_READY_WAIT_S (default 60) bounds /heartbeat,
#      the token loop and that poll.
# A token is sent only if /heartbeat answered, Docker publishes the container on
# exactly 127.0.0.1:18080, and the container is running right before that very
# request. Once it is seen stopped, no further request carries the token.
# Each poll ends as soon as the container stops. A FINDING then gives its exit
# code, its OOM flag and its log line count, never a line. With
# PP_IMAGE_LOG_DIR (an existing mode-700 directory you own), its full logs are
# saved there as pp-vault-live.log (mode 600) on every exit path. Of /health
# only the three status words and the HTTP status are printed (health_status);
# of the token requests, only their HTTP status codes.
# The image has no procps, so processes are listed with `docker top`.
# Set PP_IMAGE_KEEP=1 to keep the built image afterwards.
# check() evaluates its second argument, so the single quotes are deliberate
# (SC2016) and the variables they read look unused to shellcheck (SC2034).
# shellcheck disable=SC2016,SC2034
set -euo pipefail

# Log matching. The text to search comes on stdin and the grep -F patterns on fd 3,
# always through a pipe: a secret pattern never reaches argv, a shell variable,
# stdout or a file. Prints the number of matching lines; a grep error prints
# nothing, which no check accepts as 0. (fd 3, not `-f <(…)` as an argument:
# macOS bash 3.2 closes that descriptor before grep inside the pipeline opens it.)
count_matches() { grep -cF -f /dev/fd/3 || true; }
# The live inputs' secret values, one per line, CR dropped: "credential" is the
# OP_SESSION value, "token" the bearer token.
secret_patterns() {
  case "$1" in
    credential) sed -n 's/^OP_SESSION=//p' "$PP_IMAGE_ENV_FILE" ;;
    token) sed -n 's/^Authorization: Bearer //p' "$PP_IMAGE_AUTH_FILE" ;;
    *) return 2 ;;
  esac | tr -d '\r'
}
# Lines of stdin that carry the given live secret.
secret_hits() { count_matches 3< <(secret_patterns "$1"); }

# /health reading (C6). The body comes on stdin; one line goes out:
#   sqlite=<w> sync=<w> account_data=<w>
# where <w> is the status word as Connect sent it if it is only A-Z and _, else
# "other"; "missing" if the service is absent, "conflict" if it is listed twice
# with different states, and all three "unreadable" for anything but exactly one
# JSON object (non-JSON, empty, several documents, an array). No other service,
# no message and no other field is ever printed. Exit 0 when the line is exactly
# sqlite=ACTIVE sync=ACTIVE account_data=AVAILABLE, 1 otherwise.
# (A word is tested by its code points, not a regex: jq's ^ and $ match at newlines.)
health_jq='
def word: if type == "string" and length > 0 and (explode | all(. == 95 or (. >= 65 and . <= 90))) then . else "other" end;
def state($s): [.dependencies | if type == "array" then .[] else empty end
    | select(type == "object" and .service == $s) | .status]
  | unique | if length == 0 then "missing" elif length > 1 then "conflict" else (.[0] | word) end;
if length == 1 and (.[0] | type) == "object"
then .[0] | "sqlite=\(state("sqlite")) sync=\(state("sync")) account_data=\(state("account_data"))"
else "sqlite=unreadable sync=unreadable account_data=unreadable" end'
health_status() {
  local line
  line="$(jq -rs "$health_jq" 2>/dev/null)" || line=""
  case "$line" in
    *[!A-Za-z_=\ ]*) line="" ;;
  esac
  if ! printf '%s\n' "$line" | grep -qxE 'sqlite=[A-Za-z_]+ sync=[A-Za-z_]+ account_data=[A-Za-z_]+'; then
    line="sqlite=unreadable sync=unreadable account_data=unreadable"
  fi
  printf '%s\n' "$line"
  [ "$line" = "sqlite=ACTIVE sync=ACTIVE account_data=AVAILABLE" ]
}

# Every HTTP request goes through here: -q first, so no ~/.curlrc is read, and no
# proxy for any host, so the token reaches 127.0.0.1 and nothing else (F2).
http_get() { curl -q --noproxy '*' -s "$@"; }
# True when a host process already accepts connections on 127.0.0.1:18080 (F1).
port_busy() { nc -z -w 1 127.0.0.1 18080 >/dev/null 2>&1; }

# Sourced (as the node test does, to drive the helpers above): stop here.
if (return 0 2>/dev/null); then return 0; fi

here="$(cd "$(dirname "$0")/.." && pwd)"
tag="pp-vault-connect:check"
fails=0

refuse() { echo "container-image.sh: $*" >&2; exit 2; }
# The live path runs only with both inputs, each private to its owner and of the right shape.
live=""
if [ -n "${PP_IMAGE_ENV_FILE:-}" ] || [ -n "${PP_IMAGE_AUTH_FILE:-}" ]; then
  if [ -z "${PP_IMAGE_ENV_FILE:-}" ] || [ -z "${PP_IMAGE_AUTH_FILE:-}" ]; then
    refuse "set both PP_IMAGE_ENV_FILE and PP_IMAGE_AUTH_FILE, or neither"
  fi
  for f in "$PP_IMAGE_ENV_FILE" "$PP_IMAGE_AUTH_FILE"; do
    [ -f "$f" ] || refuse "$f is not a file"
    if [ -n "$(find "$f" -prune \( -perm -040 -o -perm -004 \) -print)" ]; then
      refuse "$f is group- or world-readable (chmod 600 it, in a mktemp -d directory)"
    fi
  done
  # Exactly one line each, of one shape: quotes, wrapping, a CR or an extra line would hand
  # Connect a wrong value that looks like "not synced" (F3). Only counts are read, never a line.
  if [ "$(grep -c '' "$PP_IMAGE_ENV_FILE")" != 1 ] ||
    [ "$(LC_ALL=C grep -cxE 'OP_SESSION=[A-Za-z0-9+/]+={0,2}' "$PP_IMAGE_ENV_FILE")" != 1 ]; then
    refuse "PP_IMAGE_ENV_FILE must be exactly one line OP_SESSION=<base64, unwrapped>, with no quotes, spaces, CR or other line"
  fi
  if [ "$(grep -c '' "$PP_IMAGE_AUTH_FILE")" != 1 ] ||
    [ "$(LC_ALL=C grep -cxE 'Authorization: Bearer [!-~]+' "$PP_IMAGE_AUTH_FILE")" != 1 ]; then
    refuse "PP_IMAGE_AUTH_FILE must be exactly one line 'Authorization: Bearer <token>', the token printable ASCII with no space, and no CR or other line"
  fi
  command -v jq >/dev/null 2>&1 || refuse "the live path needs jq on PATH"
  command -v nc >/dev/null 2>&1 || refuse "the live path needs nc on PATH, to see that 127.0.0.1:18080 is free"
  if port_busy; then refuse "127.0.0.1:18080 is already in use: whatever listens there would receive the token"; fi
  live=1
fi
# The live path's waits, each a whole number of seconds from 1 to 600: echoes the value of the
# variable named $1 (default $2), or refuses. ($1 is always a literal name from this script.)
wait_seconds() {
  local v
  eval "v=\"\${$1-$2}\""
  case "$v" in
    "" | *[!0-9]* | 0*) return 1 ;;
  esac
  [ "${#v}" -le 3 ] && [ "$v" -le 600 ] || return 1
  printf '%s\n' "$v"
}
# The no-token /health poll; the poll after the token-bearing /health; and everything else
# (/heartbeat, the /v1/vaults loop and the /health poll after it).
pretoken_wait="$(wait_seconds PP_IMAGE_PRETOKEN_WAIT_S 10)" ||
  refuse "PP_IMAGE_PRETOKEN_WAIT_S must be a whole number of seconds from 1 to 600"
step_wait="$(wait_seconds PP_IMAGE_STEP_WAIT_S 20)" ||
  refuse "PP_IMAGE_STEP_WAIT_S must be a whole number of seconds from 1 to 600"
ready_wait="$(wait_seconds PP_IMAGE_READY_WAIT_S 60)" ||
  refuse "PP_IMAGE_READY_WAIT_S must be a whole number of seconds from 1 to 600"
# Where the live container's full logs are saved (optional): a directory only its owner can enter.
if [ -n "${PP_IMAGE_LOG_DIR+set}" ]; then
  if [ -L "$PP_IMAGE_LOG_DIR" ] || [ ! -d "$PP_IMAGE_LOG_DIR" ] || [ ! -O "$PP_IMAGE_LOG_DIR" ] ||
    [ -z "$(find "$PP_IMAGE_LOG_DIR" -prune -perm 700 -print)" ]; then
    refuse "PP_IMAGE_LOG_DIR must be an existing directory of mode 700 owned by you (mkdir -m 700)"
  fi
fi

# A dummy credential: JSON carrying a random marker, base64-encoded as OP_SESSION
# is. Connect decodes and rejects it; neither form may show up in its output.
marker="pp-canary-$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')"
dummy="$(printf '{"pp_canary":"%s"}' "$marker" | base64 | tr -d '\n')"
check() { if eval "$2"; then echo "CHECK ok   $1"; else echo "CHECK FAIL $1"; fails=$((fails + 1)); fi; }
finding() { echo "FINDING $*"; }
# Saves the live container's stdout and stderr to $PP_IMAGE_LOG_DIR (mode 600) once, before
# the container is removed, on every exit path; prints only where. Never prints a line.
live_started=""
logs_saved=""
save_logs() {
  local f
  if [ -z "${PP_IMAGE_LOG_DIR:-}" ] || [ -z "$live_started" ] || [ -n "$logs_saved" ]; then return 0; fi
  logs_saved=1
  f="$PP_IMAGE_LOG_DIR/pp-vault-live.log"
  rm -f "$f"
  if (umask 077 && docker logs pp-vault-live >"$f" 2>&1); then
    chmod 600 "$f"
    finding "container logs saved to $f"
  else
    finding "container logs not saved: docker logs failed"
  fi
}
cleanup() {
  save_logs || true
  docker rm -f pp-vault-sup pp-vault-api pp-vault-term pp-vault-live >/dev/null 2>&1 || true
  if [ -z "${PP_IMAGE_KEEP:-}" ]; then docker image rm "$tag" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

# Commands of the container's processes, from the Docker host (no ps in the image).
# `docker top` needs a PID column; the uid is numeric because the host's names differ.
top_rows() { docker top "$1" -o pid,uid,comm 2>/dev/null | tail -n +2; }
commands() { top_rows "$1" | awk '{print $3}' | sort | tr '\n' ' '; }
running() { top_rows "$1" | awk '{print $3}' | grep -qx "$2"; }
all_uid() { [ -n "$(top_rows "$1")" ] && ! top_rows "$1" | awk -v u="$2" '$2 != u' | grep -q .; }
# Kill a process by name from inside the container, reading /proc (no pkill in the image).
kill_in() {
  docker exec "$1" /bin/bash -c 'for d in /proc/[0-9]*; do [ "$(cat "$d/comm" 2>/dev/null)" = "$1" ] && kill -9 "${d#/proc/}"; done; true' _ "$2"
}
# Listening TCP sockets as addr:port, read from /proc/net/tcp{,6} inside the container.
listening() {
  docker exec "$1" /bin/bash -c '
    for f in /proc/net/tcp /proc/net/tcp6; do
      [ -r "$f" ] || continue
      while read -r _ local _ st _; do
        [ "$st" = 0A ] || continue
        addr="${local%:*}"; port=$((16#${local##*:}))
        case "$addr" in
          0100007F) a=127.0.0.1 ;; 00000000) a=0.0.0.0 ;;
          00000000000000000000000001000000) a="[::1]" ;; 00000000000000000000000000000000) a="[::]" ;;
          *) a="$addr" ;;
        esac
        printf "%s:%s " "$a" "$port"
      done < <(tail -n +2 "$f")
    done'
}
# A container's output goes to the matchers through `docker logs … |`: a failing
# `docker logs` fails the pipeline (pipefail), so the assignment around it aborts the run.

docker build -q --platform linux/amd64 -t "$tag" "$here/container" >/dev/null
check "image is linux/amd64" '[ "$(docker image inspect "$tag" --format "{{.Architecture}}")" = amd64 ]'
check "image runs as opuser, not root" '[ "$(docker image inspect "$tag" --format "{{.Config.User}}")" = opuser ]'
check "opuser is uid 999, gid 999" '[ "$(docker run --rm --platform linux/amd64 --entrypoint /usr/bin/id "$tag" -u):$(docker run --rm --platform linux/amd64 --entrypoint /usr/bin/id "$tag" -g)" = 999:999 ]'
check "the image exposes only 8080/tcp" '[ "$(docker image inspect "$tag" --format "{{json .Config.ExposedPorts}}")" = "{\"8080/tcp\":{}}" ]'
check "the data dir is mode 700, owned by opuser" '[ "$(docker run --rm --platform linux/amd64 --entrypoint /usr/bin/stat "$tag" -c "%a %U" /home/opuser/.op /home/opuser/.op/data | tr "\n" " ")" = "700 opuser 700 opuser " ]'
check "the supervisor is root-owned, mode 755" '[ "$(docker run --rm --platform linux/amd64 --entrypoint /usr/bin/stat "$tag" -c "%a %U" /usr/local/bin/supervise)" = "755 root" ]'
# Captured first: a failing `docker run` aborts the run instead of passing the check.
tools="$(docker run --rm --platform linux/amd64 --entrypoint /bin/sh "$tag" -c 'command -v ps; command -v pgrep; command -v pkill; true')"
check "procps is not installed" '[ -z "$tools" ]'
check "both Connect binaries are in the image" 'docker run --rm --platform linux/amd64 --entrypoint /bin/sh "$tag" -c "connect-api --version && connect-sync --version" >/dev/null'
finding "versions: $(docker run --rm --platform linux/amd64 --entrypoint /bin/sh "$tag" -c 'echo api $(connect-api --version) sync $(connect-sync --version)')"
finding "image size: $(docker image inspect "$tag" --format '{{.Size}}') bytes"
finding "image id: $(docker image inspect "$tag" --format '{{.Id}}')"

# The supervisor starts both, and the container dies when either one does,
# so the Durable Object sees an exit instead of a half-running Connect.
docker run -d --name pp-vault-sup --platform linux/amd64 -e OP_SESSION="$dummy" "$tag" >/dev/null
docker run -d --name pp-vault-api --platform linux/amd64 -e OP_SESSION="$dummy" "$tag" >/dev/null
sleep 4
finding "processes (docker top): $(commands pp-vault-sup)"
check "supervisor runs connect-api and connect-sync" 'running pp-vault-sup connect-api && running pp-vault-sup connect-sync'
check "every process in the container runs as uid 999" 'all_uid pp-vault-sup 999'
check "both listen on their HTTP ports (8080 api, 8081 sync)" 'docker exec pp-vault-sup /bin/bash -c "(exec 3<>/dev/tcp/127.0.0.1/8080) && (exec 3<>/dev/tcp/127.0.0.1/8081)" 2>/dev/null'
sockets="$(listening pp-vault-sup)"
ports="$(tr ' ' '\n' <<<"$sockets" | sed -n 's/.*:\([0-9][0-9]*\)$/\1/p' | sort -un | tr '\n' ' ')"
check "the listening ports are exactly 8080 8081 11220 11221" '[ "$ports" = "8080 8081 11220 11221 " ]'
finding "listening sockets: $sockets"
check "OP_LOG_LEVEL defaults to warn" 'docker exec pp-vault-sup /bin/bash -c "for d in /proc/[0-9]*; do [ \"\$(cat \$d/comm 2>/dev/null)\" = connect-api ] && tr \"\\0\" \"\\n\" < \$d/environ | grep -qx OP_LOG_LEVEL=warn && exit 0; done; exit 1"'
kill_in pp-vault-sup connect-sync || true
kill_in pp-vault-api connect-api || true
sleep 2
check "killing connect-sync stops the container" '[ "$(docker inspect pp-vault-sup --format "{{.State.Running}}")" = false ]'
finding "exit code after connect-sync died: $(docker inspect pp-vault-sup --format '{{.State.ExitCode}}')"
check "killing connect-api stops the container" '[ "$(docker inspect pp-vault-api --format "{{.State.Running}}")" = false ]'
finding "exit code after connect-api died: $(docker inspect pp-vault-api --format '{{.State.ExitCode}}')"

docker run -d --name pp-vault-term --platform linux/amd64 -e OP_SESSION="$dummy" "$tag" >/dev/null
sleep 3
t0=$(date +%s)
docker stop -t 10 pp-vault-term >/dev/null
t1=$(date +%s)
check "SIGTERM stops both within 5 s" '[ $((t1 - t0)) -le 5 ]'
check "SIGTERM exits 143" '[ "$(docker inspect pp-vault-term --format "{{.State.ExitCode}}")" = 143 ]'
finding "SIGTERM to exit: $((t1 - t0)) s, exit code $(docker inspect pp-vault-term --format '{{.State.ExitCode}}')"

for c in pp-vault-sup pp-vault-api pp-vault-term; do
  hits="$(docker logs "$c" 2>&1 | count_matches 3< <(printf '%s\n' "$dummy" "$marker"))"
  check "$c's output carries neither the dummy OP_SESSION nor its decoded marker" '[ "$hits" = 0 ]'
done
finding "log lines in the first 6 s at the default level: $(docker logs pp-vault-sup 2>&1 | wc -l | tr -d " ")"

if [ -n "$live" ]; then
  now() { python3 -c 'import time; print(time.time())'; }
  since() { python3 -c "print(round($2 - $1, 2))"; }
  # Checked again here: a host process that took the port since the preflight would receive the token (F1).
  if port_busy; then refuse "127.0.0.1:18080 is already in use: whatever listens there would receive the token"; fi
  # Same delivery as in Cloudflare: OP_SESSION holds the base64 credentials, no file is mounted.
  t0=$(now)
  docker run -d --name pp-vault-live --platform linux/amd64 -p 127.0.0.1:18080:8080 --env-file "$PP_IMAGE_ENV_FILE" "$tag" >/dev/null
  live_started=1

  # Whether the live container still runs. The first time it does not, this prints why and when
  # (exit code and OOM flag only) and how many lines it logged, never a line; from then on it
  # stays false whatever Docker says (`stopped` is sticky). Not in a subshell: it sets `stopped`.
  stopped=""
  alive() {
    local state ec oom lines
    [ -z "$stopped" ] || return 1
    if [ "$(docker inspect -f '{{.State.Running}}' pp-vault-live 2>/dev/null || true)" = true ]; then return 0; fi
    stopped=1
    state="$(docker inspect -f '{{.State.ExitCode}} {{.State.OOMKilled}}' pp-vault-live 2>/dev/null || true)"
    ec="${state%% *}"
    oom="${state#* }"
    case "$ec" in "" | *[!0-9]*) ec=other ;; esac
    case "$oom" in true | false) ;; *) oom=other ;; esac
    finding "the container exited: code $ec, oom $oom, $(since "$t0" "$(now)") s after start"
    lines="$(docker logs pp-vault-live 2>&1 | wc -l | tr -d ' ' || true)"
    case "$lines" in "" | *[!0-9]*) lines=other ;; esac
    finding "container log lines: $lines"
    return 1
  }
  # Right before every request that carries the token (R2).
  token_sent=""
  told=""
  token_ok() {
    if alive; then token_sent=1; return 0; fi
    [ -n "$told" ] || finding "no further token request made: the container is not running"
    told=1
    return 1
  }

  # The Durable Object's ready() (C6) sees only /heartbeat and /health, before any
  # request carries the token. So this part sends none either.
  beat=""
  start=$SECONDS
  while :; do
    code=$(http_get --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/heartbeat || true)
    if [ "$code" = 200 ]; then beat=1; break; fi
    alive || break
    [ $((SECONDS - start)) -lt "$ready_wait" ] || break
    sleep 0.5
  done
  t_beat=$(now)
  check "/heartbeat answers 200 with no token" '[ -n "$beat" ]'
  if [ -n "$beat" ]; then
    finding "seconds from start to /heartbeat 200: $(since "$t0" "$t_beat")"
  else
    finding "seconds from start to /heartbeat 200: none within ${ready_wait} s"
  fi
  # The port was free before `docker run`, and Docker maps it to this container alone.
  mapped="$(docker port pp-vault-live 8080/tcp 2>/dev/null || true)"
  check "the container publishes 8080 on 127.0.0.1:18080 only" '[ "$mapped" = 127.0.0.1:18080 ]'

  # One /health poll, no token: prints the three words and the HTTP status; true only
  # for HTTP 200 with the three ready words, as C6 requires (F5).
  health_poll() {
    local resp code body line rc=1
    resp="$(http_get --max-time 2 -w '\n%{http_code}' http://127.0.0.1:18080/health || true)"
    code="$(printf '%s\n' "$resp" | tail -n 1)"
    body="$(printf '%s\n' "$resp" | sed '$d')"
    case "$code" in [0-9][0-9][0-9]) ;; *) code=other ;; esac
    if line="$(printf '%s' "$body" | health_status)" && [ "$code" = 200 ]; then rc=0; fi
    printf '%s http=%s\n' "$line" "$code"
    return "$rc"
  }
  # Polls /health with no token every second for up to $1 s, ending at once if the container
  # stops. Sets poll_first and last_health (the first and last lines) and t_poll (when it ended).
  poll_health() {
    local start=$SECONDS rc=1
    poll_first=""
    while :; do
      if last_health="$(health_poll)"; then rc=0; fi
      [ -n "$poll_first" ] || poll_first="$last_health"
      [ "$rc" = 1 ] || break
      alive || break
      [ $((SECONDS - start)) -lt "$1" ] || break
      sleep 1
    done
    t_poll=$(now)
    return "$rc"
  }

  # 1. No token at all: does Connect sync on its own? (A FINDING: the answer is known to be no.)
  ready=""
  last_health=""
  if poll_health "$pretoken_wait"; then
    ready=1
    finding "/health ready with no token request: yes after $(since "$t0" "$t_poll") s"
  else
    finding "/health ready with no token request: no, within ${pretoken_wait} s"
  fi
  finding "/health at the first poll: $poll_first"
  finding "/health at the last poll: $last_health"

  # The token goes only to a listener that is this container: it answered /heartbeat,
  # Docker publishes it on exactly the port that was free, and it is still running (F1).
  no_token=""
  if [ -z "$beat" ]; then
    no_token="/heartbeat never answered"
  elif [ "$mapped" != 127.0.0.1:18080 ]; then
    no_token="the container does not publish exactly 127.0.0.1:18080"
  elif ! alive; then
    no_token="the container is not running"
  fi
  t_first_token=""
  t_sync=""
  if [ -n "$no_token" ]; then
    finding "no token request made: $no_token"
  elif [ -z "$ready" ] && token_ok; then
    # 2. Step A: one token-bearing /health (status only), then /health without the token.
    t_first_token=$(now)
    code=$(http_get --max-time 10 -o /dev/null -w '%{http_code}' -H @"$PP_IMAGE_AUTH_FILE" http://127.0.0.1:18080/health || true)
    case "$code" in [0-9][0-9][0-9]) ;; *) code=other ;; esac
    finding "token-bearing /health request: HTTP $code"
    if poll_health "$step_wait"; then
      ready=1
      t_sync="$t_poll"
      finding "/health after a token-bearing /health request: ready after $(since "$t_first_token" "$t_poll") s"
    else
      finding "/health after a token-bearing /health request: not ready within ${step_wait} s (last: $last_health)"
    fi
  fi
  if [ -z "$no_token" ] && [ -n "$ready" ]; then
    finding "/v1/vaults not requested: /health was ready before it"
  elif [ -z "$no_token" ] && token_ok; then
    # 3. Step B: the first vault request (and the reads). Only status codes are kept (F4).
    t_token=$(now)
    [ -n "$t_first_token" ] || t_first_token="$t_token"
    ok=""
    tries=0
    first_code=""
    code=none
    start=$SECONDS
    while :; do
      token_ok || break
      code=$(http_get --max-time 10 -o /dev/null -w '%{http_code}' -H @"$PP_IMAGE_AUTH_FILE" http://127.0.0.1:18080/v1/vaults || true)
      case "$code" in [0-9][0-9][0-9]) ;; *) code=other ;; esac
      tries=$((tries + 1))
      [ -n "$first_code" ] || first_code="$code"
      if [ "$code" = 200 ]; then ok=1; break; fi
      [ $((SECONDS - start)) -lt "$ready_wait" ] || break
      sleep 0.5
    done
    t1=$(now)
    check "GET /v1/vaults answers 200 with OP_SESSION (no file)" '[ -n "$ok" ]'
    finding "first token request: HTTP ${first_code:-none}; last: HTTP $code after $tries tries"
    if [ -n "$ok" ]; then
      finding "local start to first 200 on /v1/vaults: $(since "$t0" "$t1") s"
    else
      finding "local start to first 200 on /v1/vaults: none"
    fi
    if poll_health "$ready_wait"; then
      t_sync="$t_poll"
      finding "/health after the first /v1/vaults request: ready $(since "$t_token" "$t_poll") s after it"
    else
      finding "/health after the first /v1/vaults request: still not ready ${ready_wait} s after polling began (last: $last_health)"
    fi
    vaults=""
    count=none
    if [ -n "$ok" ] && token_ok; then
      vaults=$(http_get --max-time 10 -H @"$PP_IMAGE_AUTH_FILE" http://127.0.0.1:18080/v1/vaults || true)
      count=$(printf '%s' "$vaults" | jq -r 'if type == "array" then length else "none" end' 2>/dev/null || true)
      case "$count" in "" | *[!0-9]*) count=none ;; esac
    fi
    finding "vaults visible to the token: $count"
    if [ -n "${PP_IMAGE_EXPECTED_SHA256:-}" ]; then
      got=""
      if [ -n "$ok" ] && [ -n "$vaults" ] && token_ok; then
        vid=$(printf '%s' "$vaults" | jq -r '.[0].id' 2>/dev/null || true)
        iid=$(http_get --max-time 10 -H @"$PP_IMAGE_AUTH_FILE" "http://127.0.0.1:18080/v1/vaults/$vid/items" | jq -r '[.[] | select(($ENV.PP_IMAGE_ITEM_TITLE // "") == "" or .title == $ENV.PP_IMAGE_ITEM_TITLE)][0].id' 2>/dev/null || true)
        token_ok &&
          got=$(http_get --max-time 10 -H @"$PP_IMAGE_AUTH_FILE" "http://127.0.0.1:18080/v1/vaults/$vid/items/$iid" | jq -j '[.fields[] | select(.type == "CONCEALED" and (.value // "") != "")][0].value' 2>/dev/null | shasum -a 256 | cut -d' ' -f1 || true)
      fi
      check "the item's concealed value matches the expected hash" '[ "$got" = "$PP_IMAGE_EXPECTED_SHA256" ]'
    fi
    finding "/health after the reads: $(health_poll || true)"
  fi
  if [ -n "$t_first_token" ]; then
    if [ -n "$t_sync" ]; then
      finding "seconds from the first token-bearing request to ready /health: $(since "$t_first_token" "$t_sync")"
    else
      finding "seconds from the first token-bearing request to ready /health: none"
    fi
  fi
  if alive; then
    finding "data dir after sync: $(docker exec pp-vault-live /bin/sh -c 'printf "%s entries, %s" "$(ls -A /home/opuser/.op/data | wc -l | tr -d " ")" "$(du -sh /home/opuser/.op/data | cut -f1)"' 2>/dev/null || true)"
  else
    finding "data dir after sync: none: the container is not running"
  fi
  # The patterns come from the input files through a pipe (secret_hits): never argv, never a variable.
  hits="$(docker logs pp-vault-live 2>&1 | secret_hits credential)"
  check "the live container's output never carries the credential" '[ "$hits" = 0 ]'
  if [ -z "$token_sent" ]; then
    finding "token log check skipped: no token request made"
  else
    hits="$(docker logs pp-vault-live 2>&1 | secret_hits token)"
    check "the live container's output never carries the token" '[ "$hits" = 0 ]'
  fi
  save_logs
else
  finding "no PP_IMAGE_ENV_FILE / PP_IMAGE_AUTH_FILE: live Connect checks skipped"
fi

echo "fails: $fails"
[ "$fails" -eq 0 ]
