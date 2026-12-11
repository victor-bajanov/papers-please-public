#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Access acceptance check for one tenant's approval site (plan P1-14, design
# §5.6; ported from spikes/device-kit/infra/check.sh).
#
#   infra/modules/approvals/access/check.sh [--expect-team-domain <origin>] <host>
#   infra/modules/approvals/access/check.sh --is-team-domain <origin>
#
# Pass: the bypass paths (/sw.js, /manifest.webmanifest, /icons/icon-192.png)
# answer 200 without a session, and every gated path (/, /grants, an approval
# page) answers 302/303/307 to the Access login for this host on
# https://<team>.<ACCESS_LOGIN_DOMAIN>. No cookie or credential is sent and
# ~/.curlrc is ignored. Prints the team domain seen in the redirect (the
# teamDomain value for apps/approvals/wrangler.jsonc); with
# --expect-team-domain, any other team domain is a failure.
#
# --is-team-domain only checks the shape of <origin> (exactly
# https://<one label>.<ACCESS_LOGIN_DOMAIN>, nothing after it) and makes no
# request; the upgrade script's paste-check uses it.
#
# Exit 0 when every check passes, 1 when any fails, 2 on bad usage.
# Local only: no op, no Cloudflare API, just anonymous HTTPS requests.
# Targets macOS /bin/bash 3.2.

set -euo pipefail
# The [!a-z0-9-] charset checks below are collation ranges: in a UTF-8 locale
# they let upper-case and accented letters through (F1).
LC_ALL=C

# Only this module may name the Access login domain and path (static test P9).
ACCESS_LOGIN_DOMAIN="cloudflareaccess.com"
ACCESS_LOGIN_PATH="/cdn-cgi/access/login/"

BYPASS_PATHS="/sw.js /manifest.webmanifest /icons/icon-192.png"
GATED_PATHS="/ /grants /r/AAAAAAAAAAAAAAAAAAAAAA"

usage() {
  {
    echo "usage: $0 [--expect-team-domain <origin>] <host>   (a bare hostname, no scheme or path)"
    echo "       $0 --is-team-domain <origin>"
  } >&2
  exit 2
}

# Succeeds when $1 is exactly https://<one [a-z0-9-] label>.$ACCESS_LOGIN_DOMAIN.
is_team_domain() {
  local origin="$1" label
  case "$origin" in https://*) ;; *) return 1 ;; esac
  label="${origin#https://}"
  label="${label%".$ACCESS_LOGIN_DOMAIN"}"
  [ "https://$label.$ACCESS_LOGIN_DOMAIN" = "$origin" ] || return 1
  case "$label" in "" | *[!a-z0-9-]*) return 1 ;; esac
  return 0
}

EXPECT_TEAM=""
case "${1:-}" in
  --is-team-domain)
    [ "$#" -eq 2 ] || usage
    is_team_domain "$2" && exit 0
    exit 1
    ;;
  --expect-team-domain)
    [ "$#" -eq 3 ] || usage
    is_team_domain "$2" || usage
    EXPECT_TEAM="$2"
    shift 2
    ;;
esac

[ "$#" -eq 1 ] || usage
HOST="$1"
case "$HOST" in
  "" | *[!a-z0-9.-]* | .* | *. | *..*) usage ;;
esac

# Prints "<status> <redirect url>" (the url may be empty). Never follows redirects.
probe() {
  curl -q -s -o /dev/null --proto '=https' --proto-redir '=https' --max-time 15 -w '%{http_code} %{redirect_url}' "https://$HOST$1" || true
}

# Succeeds when $1 is https://<one label>.$ACCESS_LOGIN_DOMAIN$ACCESS_LOGIN_PATH$HOST
# followed by nothing, "?" or "/". Sets TEAM_ORIGIN.
is_login_redirect() {
  local loc="$1" rest authority tail
  case "$loc" in https://*) ;; *) return 1 ;; esac
  rest="${loc#https://}"
  authority="${rest%%/*}"
  [ "$authority" != "$rest" ] || return 1
  is_team_domain "https://$authority" || return 1
  tail="/${rest#*/}"
  case "$tail" in "$ACCESS_LOGIN_PATH$HOST" | "$ACCESS_LOGIN_PATH$HOST?"* | "$ACCESS_LOGIN_PATH$HOST/"*) ;; *) return 1 ;; esac
  TEAM_ORIGIN="https://$authority"
}

fail=0
TEAM_ORIGIN=""
teams=""

for p in $BYPASS_PATHS; do
  out="$(probe "$p")"
  code="${out%% *}"
  if [ "$code" = "200" ]; then
    echo "ok   $p -> 200 (bypass)"
  else
    echo "FAIL $p -> ${code:-none} (want 200 without a session)"
    fail=1
  fi
done

for p in $GATED_PATHS; do
  out="$(probe "$p")"
  code="${out%% *}"
  loc=""
  case "$out" in *" "*) loc="${out#* }" ;; esac
  case "$code" in
    302 | 303 | 307)
      if is_login_redirect "$loc"; then
        echo "ok   $p -> $code Access login"
        case " $teams " in *" $TEAM_ORIGIN "*) ;; *) teams="${teams:+$teams }$TEAM_ORIGIN" ;; esac
        continue
      fi
      ;;
  esac
  echo "FAIL $p -> ${code:-none} not gated (redirect: '${loc:-none}')"
  fail=1
done

for t in $teams; do
  echo "team domain: $t"
  if [ -n "$EXPECT_TEAM" ] && [ "$t" != "$EXPECT_TEAM" ]; then
    echo "FAIL team domain $t is not the configured $EXPECT_TEAM"
    fail=1
  fi
done

exit "$fail"
