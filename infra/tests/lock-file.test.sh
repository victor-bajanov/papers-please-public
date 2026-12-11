#!/usr/bin/env bash
# infra/tests/lock-file.test.sh: infra/.terraform.lock.hcl is committed (not
# git-ignored) and pins the Cloudflare provider, so a fresh checkout's
# `tofu init` refuses a provider binary whose hashes are not listed (Q20,
# H1e residual). Reads files and git's ignore rules only: no tofu, no network.
# Run: bash infra/tests/lock-file.test.sh
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LOCK="infra/.terraform.lock.hcl"
PROVIDER="registry.opentofu.org/cloudflare/cloudflare"
PINNED="4.52.10"
CONSTRAINT="~> 4.40"
fail=0

check() {
  if [ "$2" -eq 0 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi
}

# git check-ignore: 0 = ignored, 1 = not ignored, 128 = error.
ignored_status() {
  git -C "$ROOT" check-ignore -q --no-index "$1"
  echo $?
}
is_ignored() { test "$(ignored_status "$1")" -eq 0; }
is_not_ignored() { test "$(ignored_status "$1")" -eq 1; }
is_file() { test -f "$1"; }

# 1. The lock file exists.
is_file "$ROOT/$LOCK"
check "$LOCK exists" $?

# 2. It is not git-ignored, so it can be committed.
is_not_ignored "$LOCK"
check "$LOCK is not git-ignored" $?

# 3. It pins $PROVIDER at exactly $PINNED, with hashes. The provider block is
#    read alone, so a version line of another provider cannot satisfy it.
block="$(awk -v p="provider \"$PROVIDER\" {" '$0 == p { on = 1 } on { print } on && $0 == "}" { exit }' "$ROOT/$LOCK" 2>/dev/null)"
[ -n "$block" ] && [ "$(printf '%s\n' "$block" | grep -c '^  version  *= ')" -eq 1 ] \
  && printf '%s\n' "$block" | grep -qx "  version     = \"$PINNED\"" \
  && printf '%s\n' "$block" | grep -q '"h1:'
check "$LOCK pins $PROVIDER at exactly $PINNED, with h1 hashes" $?

# 3b. Its constraint is the one main.tf declares, so the lock was made for
#     this configuration.
[ -n "$block" ] && printf '%s\n' "$block" | grep -qxF "  constraints = \"$CONSTRAINT\""
check "$LOCK records the constraint $CONSTRAINT" $?

# 4. The module's own lock (made by pnpm test:infra's `tofu init` in
#    infra/modules/approvals, where only mock providers run) stays ignored:
#    the module is never applied alone, so only the root lock guards a real
#    provider download.
is_ignored infra/modules/approvals/.terraform.lock.hcl
check "infra/modules/approvals/.terraform.lock.hcl stays git-ignored" $?

exit $fail
