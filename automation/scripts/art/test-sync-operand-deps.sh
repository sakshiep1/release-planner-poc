#!/usr/bin/env bash
#
# test-sync-operand-deps.sh — offline tests for sync-operand-deps.sh.
#
# A fake `go` is put first on PATH (same technique the existing test suite
# uses to stub `gh`): it edits go.mod/vendor/modules.txt the way a real
# `go get`/`mod tidy`/`mod vendor`/`list -m`/`build` would for a successful
# dependency bump, so every branch of the script's OWN logic (already-pinned
# detection, new branch, commit, push, PR, dry-run restore, refusals,
# build-check failure) is exercised deterministically — without depending on
# real Go module/network resolution, which is Go's own concern, not this
# script's.
#
# Usage: ./scripts/art/test-sync-operand-deps.sh
# Exit 0 = all tests passed.
#
# CM-1543

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SYNC="${SCRIPT_DIR}/sync-operand-deps.sh"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
PASS=0
FAIL=0

g() { git -c user.email=t@t -c user.name=tester -c init.defaultBranch=main -c commit.gpgsign=false "$@"; }

ok()  { echo "PASS  $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL  $1"; FAIL=$((FAIL + 1)); [[ -n "${2:-}" ]] && sed 's/^/      /' <<<"$2"; }
expect_rc() { if [[ "$3" -eq "$2" ]]; then ok "$1"; else bad "$1 (rc=$3, want $2)" "$4"; fi; }
expect_in() { if grep -qF -- "$2" <<<"$3"; then ok "$1"; else bad "$1 (missing: $2)" "$3"; fi; }

# Must match sync-operand-deps.sh's own --component cert-manager mapping.
MODULE="github.com/cert-manager/cert-manager"

# --- fake `go` ---------------------------------------------------------------
mkdir -p "$W/bin"
cat >"$W/bin/go" <<FAKEGO
#!/usr/bin/env bash
set -euo pipefail
MOD="${MODULE}"
case "\$1" in
  get)
    spec="\$2"
    mod="\${spec%@*}"
    tag="\${spec##*@}"
    tmp="\$(mktemp)"
    awk -v m="\$mod" -v t="\$tag" '\$1==m{print m" "t; next}{print}' go.mod >"\$tmp"
    grep -q "^\${mod} " "\$tmp" || echo "require \${mod} \${tag}" >>"\$tmp"
    mv "\$tmp" go.mod
    ;;
  mod)
    case "\$2" in
      vendor)
        ver="\$(awk -v m="\$MOD" '\$1==m{print \$2}' go.mod)"
        mkdir -p "vendor/\${MOD}"
        echo "// fake vendored content for \${ver}" >"vendor/\${MOD}/fake.go"
        { echo "# \${MOD} \${ver}"; echo "## explicit; go 1.21"; echo "\${MOD}"; } >vendor/modules.txt
        ;;
      *) : ;;
    esac
    ;;
  list)
    # real call: go list -m MODULE  ->  \$1=list \$2=-m \$3=MODULE
    mod="\$3"
    ver="\$(awk -v m="\$mod" '\$1==m{print \$2}' go.mod)"
    echo "\${mod} \${ver}"
    ;;
  build)
    if [[ "\${FAKE_GO_BUILD_FAILS:-0}" -eq 1 ]]; then
      echo "fake build error" >&2
      exit 1
    fi
    ;;
  *) ;;
esac
FAKEGO
chmod +x "$W/bin/go"

PATH_NO_GH="/nonexistent-gh:$W/bin:$PATH"

# --- fake operator repo (no real Go module resolution needed) ----------------
build_operator() {
  rm -rf "$W"/operator-seed "$W"/origin.git "$W"/fork.git "$W"/work
  mkdir -p "$W/operator-seed"
  (
    cd "$W/operator-seed"
    g init -q
    # Block-form require (what `go mod tidy` writes for real multi-dependency
    # go.mod files) — sync-operand-deps.sh's awk '$1==m' parsing expects the
    # module path as the first whitespace-separated field of its own line.
    printf 'module github.com/openshift/cert-manager-operator\n\ngo 1.21\n\nrequire (\n\t%s v1.0.0\n)\n' \
      "$MODULE" >go.mod
    mkdir -p "vendor/${MODULE}"
    echo '// fake vendored content for v1.0.0' >"vendor/${MODULE}/fake.go"
    { echo "# ${MODULE} v1.0.0"; echo "## explicit; go 1.21"; echo "${MODULE}"; } >vendor/modules.txt
    g add -A && g commit -qm "init pinned at v1.0.0"
  )
  g init -q --bare "$W/origin.git"
  g -C "$W/operator-seed" push -q "$W/origin.git" main:cert-manager-1.19
  g init -q --bare "$W/fork.git"
  g clone -q -b cert-manager-1.19 "$W/origin.git" "$W/work"
  g -C "$W/work" remote add fork "$W/fork.git"
  g -C "$W/work" config user.email t@t
  g -C "$W/work" config user.name tester
}

run() { # args... -> sets OUT, RC
  OUT="$(PATH="$PATH_NO_GH" bash "$SYNC" --component cert-manager \
    --repo-dir "$W/work" --operator-branch cert-manager-1.19 "$@" 2>&1)"
  RC=$?
}

# 1. already pinned at target -> no-op
build_operator
run --to v1.0.0
expect_rc "already-pinned is a no-op" 0 "$RC" "$OUT"
expect_in "no-op message" "already pinned on cert-manager-1.19" "$OUT"

# 2. dry run: bump, verify, then fully discarded
build_operator
run --to v1.0.1 --jira CM-1541 --dry-run
expect_rc "dry-run exits 0" 0 "$RC" "$OUT"
expect_in "dry-run title" "CM-1541: Sync cert-manager dependency to v1.0.1" "$OUT"
expect_in "dry-run artifact" '"status": "dry_run"' "$OUT"
if [[ "$(git -C "$W/work" branch --show-current)" == "cert-manager-1.19" ]] \
  && [[ -z "$(git -C "$W/work" status --porcelain)" ]] \
  && ! git -C "$W/work" rev-parse -q --verify "refs/heads/zstream/cert-manager-deps-v1.0.1-cm1541" >/dev/null; then
  ok "dry-run restored checkout and deleted branch"
else
  bad "dry-run left state behind" "$(git -C "$W/work" status)"
fi

# 3. real run: commit, push only the sync branch, no PR (gh hidden)
build_operator
run --to v1.0.1 --jira CM-1541 --push-remote fork
expect_rc "real run exits 0" 0 "$RC" "$OUT"
BR="zstream/cert-manager-deps-v1.0.1-cm1541"
expect_in "prints compare URL (no gh)" "github.com/openshift/cert-manager-operator/compare/cert-manager-1.19..." "$OUT"
expect_in "compare URL targets the sync branch" ":${BR}?expand=1" "$OUT"
expect_in "pushed artifact" '"status": "pushed"' "$OUT"
[[ "$(git -C "$W/work" show "$BR:go.mod" | awk -v m="$MODULE" '$1==m{print $2}')" == "v1.0.1" ]] \
  && ok "go.mod on branch pinned to v1.0.1" || bad "go.mod not updated"
[[ "$(git -C "$W/work" show "$BR:vendor/modules.txt" | grep -c 'v1.0.1')" -gt 0 ]] \
  && ok "vendor/modules.txt reflects v1.0.1" || bad "vendor/modules.txt not updated"
pushed="$(git -C "$W/fork.git" for-each-ref --format='%(refname:short)' refs/heads)"
[[ "$pushed" == "$BR" ]] && ok "pushed only the sync branch" || bad "pushed: $pushed"
origin_head="$(git -C "$W/origin.git" rev-parse cert-manager-1.19)"
seed_head="$(git -C "$W/operator-seed" rev-parse main)"
[[ "$origin_head" == "$seed_head" ]] && ok "release branch untouched" || bad "release branch moved"
msg="$(git -C "$W/work" log -1 --format=%B "$BR")"
expect_in "message explains it is deps-only" "Does not change the Makefile" "$msg"
expect_in "message has Jira link" "/browse/CM-1541" "$msg"

# 4. rerun with existing branch -> refused
git -C "$W/work" checkout -q cert-manager-1.19
run --to v1.0.1 --jira CM-1541 --no-push
expect_rc "existing branch refused" 1 "$RC" "$OUT"
expect_in "existing branch message" "already exists" "$OUT"

# 5. build check failure aborts cleanly, nothing committed
build_operator
FAKE_GO_BUILD_FAILS=1 run --to v1.0.1
# shellcheck disable=SC2034
unset FAKE_GO_BUILD_FAILS
expect_rc "build failure exits 1" 1 "$RC" "$OUT"
expect_in "build failure message" "go build failed after vendoring" "$OUT"
if [[ "$(git -C "$W/work" branch --show-current)" == "cert-manager-1.19" ]] \
  && [[ -z "$(git -C "$W/work" status --porcelain)" ]]; then
  ok "build failure restored checkout"
else
  bad "build failure left state behind" "$(git -C "$W/work" status)"
fi

# 6. dirty tree refused
build_operator
echo dirty >>"$W/work/go.mod"
run --to v1.0.1 --dry-run
expect_rc "dirty tree refused" 1 "$RC" "$OUT"
git -C "$W/work" checkout -q -- go.mod

# 7. unknown module / bad args
PATH="$PATH_NO_GH" bash "$SYNC" --component foo --to v1.0.1 --repo-dir "$W/work" --operator-branch x >/tmp/zz 2>&1
badrc=$?
expect_rc "unknown component rejected" 1 "$badrc" "$(cat /tmp/zz)"
PATH="$PATH_NO_GH" bash "$SYNC" --component cert-manager --to 1.0 --repo-dir "$W/work" --operator-branch x >/tmp/zz 2>&1
badrc=$?
expect_rc "bad --to rejected" 1 "$badrc" "$(cat /tmp/zz)"
rm -f /tmp/zz

echo
echo "passed: $PASS  failed: $FAIL"
[[ "$FAIL" -eq 0 ]]
