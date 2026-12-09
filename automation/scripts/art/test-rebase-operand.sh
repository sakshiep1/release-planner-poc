#!/usr/bin/env bash
#
# test-rebase-operand.sh — offline tests for rebase-operand.sh using
# synthetic git repos (no network, nothing pushed anywhere real).
#
# Usage: ./scripts/art/test-rebase-operand.sh
# Exit 0 = all tests passed.
#
# CM-1543

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REBASE="${SCRIPT_DIR}/rebase-operand.sh"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
PASS=0
FAIL=0

g() { git -c user.email=t@t -c user.name=tester -c init.defaultBranch=main -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }

ok()   { echo "PASS  $1"; PASS=$((PASS + 1)); }
bad()  { echo "FAIL  $1"; FAIL=$((FAIL + 1)); [[ -n "${2:-}" ]] && sed 's/^/      /' <<<"$2"; }
expect_rc() { # name want_rc got_rc output
  if [[ "$3" -eq "$2" ]]; then ok "$1"; else bad "$1 (rc=$3, want $2)" "$4"; fi
}
expect_in() { # name needle haystack
  if grep -qF -- "$2" <<<"$3"; then ok "$1"; else bad "$1 (missing: $2)" "$3"; fi
}

# upstream: v1.20.4 -> v1.20.5 on release-1.20, v1.21.0 on main
setup() {
  rm -rf "$W"/*
  g init -q "$W/upstream"
  (
    cd "$W/upstream"
    echo "base" >file.txt; echo "module x" >go.mod
    g add -A; g commit -qm "init"; g tag v1.20.4
    g checkout -qb release-1.20
    echo "fix1" >>file.txt; g commit -qam "upstream fix 1"
    echo "fix2" >>go.mod;   g commit -qam "upstream fix 2"
    g tag v1.20.5
    g checkout -q main
    echo "minor" >>file.txt; g commit -qam "next minor"; g tag v1.21.0
  )
  # fork release-1.20 = v1.20.4 + ART carry
  g clone -q "$W/upstream" "$W/forkseed"
  (
    cd "$W/forkseed"
    g checkout -qb release-1.20 v1.20.4
    echo "FROM ubi9" >Containerfile.art; g add -A
    g commit -qm "ART-1: UPSTREAM: <carry>: Add ART Containerfile"
  )
  g init -q --bare "$W/origin.git"
  g -C "$W/forkseed" push -q "$W/origin.git" release-1.20
  g init -q --bare "$W/fork.git"
  g clone -q -b release-1.20 "$W/origin.git" "$W/work"
  g -C "$W/work" remote add upstream "$W/upstream"
  g -C "$W/work" remote add fork "$W/fork.git"
  g -C "$W/work" config user.email t@t
  g -C "$W/work" config user.name tester
  g -C "$W/work" config commit.gpgsign false
}

run() { # args... -> sets OUT, RC
  OUT="$(GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=commit.gpgsign GIT_CONFIG_VALUE_0=false \
    PATH="/nonexistent-gh:$PATH" bash "$REBASE" --component jetstack \
    --repo-dir "$W/work" --base-branch release-1.20 "$@" 2>&1)"
  RC=$?
}

# 1. dry run: merge previewed, then discarded
setup
run --to v1.20.5 --jira CM-1541 --operator-version 1.20.2 --dry-run
expect_rc "dry-run exits 0" 0 "$RC" "$OUT"
expect_in "dry-run title matches #53" \
  "CM-1541: Rebase release-1.20 to upstream v1.20.5 for cert-manager-operator v1.20.2 z-stream" "$OUT"
expect_in "dry-run lists carried ART commit" "UPSTREAM: <carry>: Add ART Containerfile" "$OUT"
expect_in "dry-run counts upstream commits" "(2 upstream commits)" "$OUT"
expect_in "dry-run artifact" '"status": "dry_run"' "$OUT"
if [[ "$(git -C "$W/work" branch --show-current)" == "release-1.20" ]] \
  && ! git -C "$W/work" rev-parse -q --verify refs/heads/rebase-v1.20.5-cm1541 >/dev/null; then
  ok "dry-run restored checkout and deleted branch"
else bad "dry-run left state behind"; fi

# 2. real run: merge commit, push only the rebase branch
run --to v1.20.5 --jira CM-1541 --operator-version 1.20.2 --push-remote fork
expect_rc "real run exits 0" 0 "$RC" "$OUT"
expect_in "real run prints compare URL (no gh)" \
  "github.com/openshift/jetstack-cert-manager/compare/release-1.20..." "$OUT"
expect_in "compare URL targets the rebase branch" ":rebase-v1.20.5-cm1541?expand=1" "$OUT"
expect_in "pushed artifact" '"status": "pushed"' "$OUT"
BR="rebase-v1.20.5-cm1541"
parents="$(git -C "$W/work" rev-list --parents -n1 "$BR" | wc -w)"
[[ "$parents" -eq 3 ]] && ok "result is a 2-parent merge commit" || bad "not a merge commit ($parents)"
git -C "$W/work" merge-base --is-ancestor v1.20.5 "$BR" && ok "branch contains v1.20.5" || bad "tag not merged"
[[ -f "$W/work/Containerfile.art" ]] && ok "carry (Containerfile.art) preserved" || bad "carry lost"
pushed="$(git -C "$W/fork.git" for-each-ref --format='%(refname:short)' refs/heads)"
[[ "$pushed" == "$BR" ]] && ok "pushed only the rebase branch" || bad "pushed: $pushed"
origin_head="$(git -C "$W/origin.git" rev-parse release-1.20)"
seed_head="$(git -C "$W/forkseed" rev-parse release-1.20)"
[[ "$origin_head" == "$seed_head" ]] && ok "release branch untouched" || bad "release branch moved"
msg="$(git -C "$W/work" log -1 --format=%B "$BR")"
expect_in "message has changelog link" "releases/tag/v1.20.5" "$msg"
expect_in "message has Jira link" "/browse/CM-1541" "$msg"

# 3. rerun with existing branch -> refused
git -C "$W/work" checkout -q release-1.20
run --to v1.20.5 --jira CM-1541 --no-push
expect_rc "existing branch refused" 1 "$RC" "$OUT"
expect_in "existing branch message" "already exists" "$OUT"

# 4. other minor refused
setup
run --to v1.21.0 --dry-run
expect_rc "different minor refused" 1 "$RC" "$OUT"
expect_in "different minor message" "z-stream never changes the minor" "$OUT"

# 5. same / older version refused
run --to v1.20.4 --dry-run
expect_rc "already-contained version is a no-op" 0 "$RC" "$OUT"
expect_in "no-op message" "already contains v1.20.4" "$OUT"
run --to v1.20.5 --from v1.20.6 --dry-run
expect_rc "older target refused" 1 "$RC" "$OUT"
expect_in "older target message" "is not newer than" "$OUT"

# 6. missing tag
run --to v1.20.9 --dry-run
expect_rc "missing tag refused" 1 "$RC" "$OUT"
expect_in "missing tag message" "upstream tag v1.20.9 not found" "$OUT"

# 7. dirty tree
echo dirty >>"$W/work/file.txt"
run --to v1.20.5 --dry-run
expect_rc "dirty tree refused" 1 "$RC" "$OUT"
git -C "$W/work" checkout -q -- file.txt

# 8. conflict: carry edits the same line upstream changed
(
  cd "$W/work"
  echo "downstream change" >go.mod
  g commit -qam "UPSTREAM: <carry>: local go.mod tweak"
  g push -q origin release-1.20
)
run --to v1.20.5 --jira CM-1 --dry-run
expect_rc "conflict exits 1" 1 "$RC" "$OUT"
expect_in "conflict lists file" "go.mod" "$OUT"
expect_in "conflict artifact" '"status": "conflict"' "$OUT"
if [[ "$(git -C "$W/work" branch --show-current)" == "release-1.20" ]] \
  && [[ -z "$(git -C "$W/work" status --porcelain)" ]] \
  && ! git -C "$W/work" rev-parse -q --verify refs/heads/rebase-v1.20.5-cm1 >/dev/null; then
  ok "conflict aborted cleanly"
else bad "conflict left state behind" "$(git -C "$W/work" status)"; fi

# 9. bad args
run --to 1.20 --dry-run
expect_rc "bad --to rejected" 1 "$RC" "$OUT"
OUT="$(bash "$REBASE" --component foo --to v1.0.0 --repo-dir "$W/work" --base-branch x 2>&1)"; RC=$?
expect_rc "unknown component rejected" 1 "$RC" "$OUT"

echo
echo "passed: $PASS  failed: $FAIL"
[[ "$FAIL" -eq 0 ]]
