#!/usr/bin/env bash
#
# sync-operand-deps.sh — refresh the cert-manager-operator's Go dependency on
# one operand (jetstack-cert-manager / cert-manager-istio-csr) after Step 0
# ("Raise rebase PR") has merged a new upstream patch into that operand's
# fork. This is the ONLY gap between the operand rebase and the operator's
# own version-string bump (bump-operator-version.sh): it does not touch
# go.mod/go.sum/vendor, and the operand rebase does not touch the operator
# repo at all.
#
# On a NEW branch off the operator's release branch it runs:
#   go get <module>@<tag>
#   go mod tidy
#   go mod vendor
# then verifies `go list -m` reports the new version and that
# `vendor/modules.txt` was updated, commits, and (optionally) pushes + opens
# a PR. It never edits the Makefile/CSV/package files — that remains
# bump-operator-version.sh's job.
#
# Usage:
#   ./sync-operand-deps.sh --component cert-manager --to v1.19.7 \
#     --repo-dir ~/src/cert-manager-operator --operator-branch cert-manager-1.19 \
#     [--push-remote fork] [--base-remote origin] [--base-repo openshift/cert-manager-operator] \
#     [--jira CM-1541] [--state releases/cm-1.19.7/release-state.yaml] \
#     [--dry-run] [--no-push] [--no-fetch] [--no-build-check]
#
# Components (Go module path):
#   cert-manager  github.com/cert-manager/cert-manager
#   istio-csr     github.com/cert-manager/istio-csr
#
# --state (optional) supplies --operator-branch (operator_branch) and --to
# (versions.<component-image>.new) and --jira (jira_ticket) as defaults.
#
# If the module is already pinned at --to, prints "already <to>" and exits 0.
# By default (no --no-build-check) runs `go build ./...` after vendoring and
# fails the whole step if the build breaks — a vendor refresh that does not
# compile must not be silently committed.
#
# Exit 0 = branch committed / already at target / dry-run ok.
# Exit 1 = refused, go command failed, build failed, or error.
#
# Prints:  ::artifact:: {"pr_url": ..., "branch": ..., ...}  for the dashboard.
#
# Requires: git, go; gh optional (otherwise the compare URL is printed).
#
# CM-1543

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

COMPONENT=""
TO=""
REPO_DIR=""
OPERATOR_BRANCH=""
JIRA=""
STATE=""
BASE_REMOTE="origin"
PUSH_REMOTE="origin"
BASE_REPO="openshift/cert-manager-operator"
DRY_RUN=0
NO_PUSH=0
NO_FETCH=0
NO_BUILD_CHECK=0
JIRA_BASE_URL="${JIRA_BASE_URL:-https://redhat.atlassian.net}"

usage() {
  sed -n '2,36p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

artifact() { echo "::artifact:: $1"; }
json_str() { local s="$1"; s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="${s//$'\n'/\\n}"; printf '"%s"' "$s"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --component) COMPONENT="$2"; shift 2 ;;
    --to) TO="$2"; shift 2 ;;
    --repo-dir) REPO_DIR="$2"; shift 2 ;;
    --operator-branch) OPERATOR_BRANCH="$2"; shift 2 ;;
    --jira) JIRA="$2"; shift 2 ;;
    --state) STATE="$2"; shift 2 ;;
    --base-remote) BASE_REMOTE="$2"; shift 2 ;;
    --push-remote) PUSH_REMOTE="$2"; shift 2 ;;
    --base-repo) BASE_REPO="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --no-push) NO_PUSH=1; shift ;;
    --no-fetch) NO_FETCH=1; shift ;;
    --no-build-check) NO_BUILD_CHECK=1; shift ;;
    -h|--help) usage 0 ;;
    *) die "unknown arg: $1" ;;
  esac
done

case "$COMPONENT" in
  cert-manager) MODULE="github.com/cert-manager/cert-manager"; STATE_KEY="jetstack-cert-manager" ;;
  istio-csr)    MODULE="github.com/cert-manager/istio-csr";     STATE_KEY="cert-manager-istio-csr" ;;
  "") usage 1 ;;
  *) die "unknown --component '$COMPONENT' (cert-manager | istio-csr)" ;;
esac

[[ -n "$REPO_DIR" ]] || usage 1
require_cmd git go

if [[ -n "$STATE" ]]; then
  require_live_state "$STATE"
  [[ -n "$OPERATOR_BRANCH" ]] || OPERATOR_BRANCH="$(state_get "$STATE" '.operator_branch')"
  [[ -n "$JIRA" ]] || JIRA="$(state_get "$STATE" '.jira_ticket')"
  [[ -n "$TO" ]] || TO="$(state_get "$STATE" ".versions[\"${STATE_KEY}\"].new")"
fi
[[ -n "$OPERATOR_BRANCH" ]] || die "--operator-branch is required (e.g. cert-manager-1.19), or pass --state"
[[ -n "$TO" ]] || die "--to is required (e.g. v1.19.7), or pass --state"
[[ "$TO" == v* ]] || TO="v${TO}"
[[ "$TO" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--to must be vX.Y.Z, got '$TO'"

[[ -d "$REPO_DIR" ]] || die "--repo-dir not found: $REPO_DIR"
REPO_DIR="$(cd "$REPO_DIR" && pwd)"
git -C "$REPO_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "not a git checkout: $REPO_DIR"
git_r() { git -C "$REPO_DIR" "$@"; }
go_r() { (cd "$REPO_DIR" && go "$@"); }

if [[ "$NO_FETCH" -eq 0 ]]; then
  info "fetching ${BASE_REMOTE}/${OPERATOR_BRANCH}"
  git_r fetch -q "$BASE_REMOTE" "$OPERATOR_BRANCH" || die "fetch ${BASE_REMOTE} ${OPERATOR_BRANCH} failed"
fi
BASE_REF="${BASE_REMOTE}/${OPERATOR_BRANCH}"
git_r rev-parse --verify -q "${BASE_REF}^{commit}" >/dev/null || die "base ref ${BASE_REF} not found"

# --- current pinned version -------------------------------------------------
current="$(git_r show "${BASE_REF}:go.mod" | awk -v m="$MODULE" '$1==m{print $2; exit}')"
[[ -n "$current" ]] || die "module ${MODULE} not found in ${BASE_REF}:go.mod (check --component)"
if [[ "$current" == "$TO" ]]; then
  echo "operand deps           ${MODULE}@${TO} already pinned on ${OPERATOR_BRANCH} — nothing to do"
  artifact "{\"status\": \"up_to_date\", \"module\": $(json_str "$MODULE"), \"to\": $(json_str "$TO")}"
  exit 0
fi
info "current ${MODULE}@${current} -> ${TO}"

# --- branch ------------------------------------------------------------------
JIRA_LC="$(tr '[:upper:]' '[:lower:]' <<<"$JIRA" | tr -d '-')"
BRANCH="zstream/${COMPONENT}-deps-${TO}${JIRA_LC:+-${JIRA_LC}}"
[[ "$BRANCH" != "$OPERATOR_BRANCH" ]] || die "refusing: sync branch equals release branch"

[[ -z "$(git_r status --porcelain --untracked-files=no)" ]] || die "$REPO_DIR has uncommitted changes; commit or stash first"
if git_r rev-parse --verify -q "refs/heads/${BRANCH}" >/dev/null; then
  die "local branch ${BRANCH} already exists; delete it or finish that PR"
fi
ORIG_REF="$(git_r symbolic-ref -q --short HEAD || git_r rev-parse HEAD)"

restore() {
  git_r checkout -q -- . 2>/dev/null || true
  git_r clean -q -fd vendor 2>/dev/null || true
  git_r checkout -q -f "$ORIG_REF" 2>/dev/null || true
  git_r branch -q -D "$BRANCH" 2>/dev/null || true
}
on_exit() {
  local rc=$?
  if [[ $rc -ne 0 ]]; then
    warn "failed — restoring ${ORIG_REF}"
    restore
  fi
}
trap on_exit EXIT

git_r checkout -q -b "$BRANCH" "$BASE_REF"

# --- the actual dependency refresh -------------------------------------------
info "go get ${MODULE}@${TO}"
go_r get "${MODULE}@${TO}" || die "go get ${MODULE}@${TO} failed"
info "go mod tidy"
go_r mod tidy || die "go mod tidy failed"
if [[ -d "${REPO_DIR}/vendor" ]]; then
  info "go mod vendor"
  go_r mod vendor || die "go mod vendor failed"
fi

# --- verify -------------------------------------------------------------------
got="$(go_r list -m "$MODULE" 2>/dev/null | awk '{print $2}')"
[[ "$got" == "$TO" ]] || die "go list -m ${MODULE} reports '${got}', expected ${TO}"
if [[ -d "${REPO_DIR}/vendor" ]]; then
  # Go's vendor/modules.txt marks each module with a "# module version"
  # header line (not a bare "module version" line), e.g.:
  #   # github.com/cert-manager/cert-manager v1.0.1
  #   ## explicit; go 1.21
  #   github.com/cert-manager/cert-manager
  grep -qF "# ${MODULE} ${TO}" "${REPO_DIR}/vendor/modules.txt" \
    || die "vendor/modules.txt was not updated to ${MODULE} ${TO}"
fi

if [[ "$NO_BUILD_CHECK" -eq 0 ]]; then
  info "build check: go build ./..."
  go_r build ./... || die "go build failed after vendoring ${MODULE}@${TO} — fix before committing"
fi

CHANGED="$(git_r diff --name-only)"
[[ -n "$CHANGED" ]] || die "no files changed after go get/mod tidy/vendor — nothing to commit"

TITLE="${JIRA:+${JIRA}: }Sync ${COMPONENT} dependency to ${TO}"
BODY="Refresh the operator's vendored ${MODULE} dependency to ${TO} after the
operand rebase PR merged. go.mod/go.sum$( [[ -d "${REPO_DIR}/vendor" ]] && echo "/vendor" ) updated via:

  go get ${MODULE}@${TO}
  go mod tidy
$( [[ -d "${REPO_DIR}/vendor" ]] && echo "  go mod vendor" )

Does not change the Makefile, CSV, or any version string — see the
companion version-bump PR for that."
[[ -n "$JIRA" ]] && BODY="${BODY}

Jira: ${JIRA_BASE_URL}/browse/${JIRA}"

echo "${TITLE}"
echo "  branch ${BRANCH}: $(git_r diff --shortstat | sed 's/^ //')"

if [[ "$DRY_RUN" -eq 1 ]]; then
  git_r --no-pager diff --stat
  trap - EXIT
  restore
  echo "DRY RUN: changes discarded; back on ${ORIG_REF}"
  artifact "{\"status\": \"dry_run\", \"module\": $(json_str "$MODULE"), \"to\": $(json_str "$TO"), \"branch\": $(json_str "$BRANCH")}"
  exit 0
fi

# Only add paths that actually exist/changed — `git add` fails outright on a
# pathspec with zero matches (e.g. a go.sum-less module, or no vendor dir).
ADD_PATHS=(go.mod)
[[ -f "${REPO_DIR}/go.sum" ]] && ADD_PATHS+=(go.sum)
[[ -d "${REPO_DIR}/vendor" ]] && ADD_PATHS+=(vendor)
git_r add -A -- "${ADD_PATHS[@]}"
git_r commit -q -s -m "$TITLE" -m "$BODY"
trap - EXIT
info "committed on ${BRANCH}"

if [[ "$NO_PUSH" -eq 1 ]]; then
  echo "operand deps PR        committed locally on ${BRANCH} (--no-push); push it and open a PR against ${OPERATOR_BRANCH}"
  artifact "{\"status\": \"committed\", \"branch\": $(json_str "$BRANCH")}"
  exit 0
fi

git_r push -q "$PUSH_REMOTE" "HEAD:refs/heads/${BRANCH}" \
  || die "push to ${PUSH_REMOTE} failed; the commit is kept on local branch ${BRANCH} — push it by hand"

push_url="$(git_r remote get-url "$PUSH_REMOTE")"
owner="$(sed -E 's#(\.git)?$##; s#.*[:/]([^/]+)/[^/]+$#\1#' <<<"$push_url")"
if command -v gh >/dev/null 2>&1; then
  pr_url="$(cd "$REPO_DIR" && gh pr create --repo "$BASE_REPO" --base "$OPERATOR_BRANCH" \
    --head "${owner}:${BRANCH}" --title "$TITLE" --body "$BODY")" \
    || die "gh pr create failed; branch ${BRANCH} is pushed — open the PR by hand"
  echo "operand deps PR        opened, waiting for merge: ${pr_url}"
  artifact "{\"status\": \"pushed\", \"pr_url\": $(json_str "$pr_url"), \"branch\": $(json_str "$BRANCH")}"
else
  pr_url="https://github.com/${BASE_REPO}/compare/${OPERATOR_BRANCH}...${owner}:${BRANCH}?expand=1"
  echo "gh not installed — open the PR here:"
  echo "  ${pr_url}"
  artifact "{\"status\": \"pushed\", \"pr_url\": $(json_str "$pr_url"), \"branch\": $(json_str "$BRANCH")}"
fi
echo "STOP: wait for this PR to merge before running Open version PR."
