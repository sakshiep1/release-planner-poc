#!/usr/bin/env bash
#
# rebase-operand.sh — z-stream rebase of an operand fork onto a newer upstream
# PATCH release, the way openshift/jetstack-cert-manager#53 was done:
#
#   * new branch  rebase-<tag>[-<jira>]  from <base-remote>/<base-branch>
#   * one --no-ff merge commit of the upstream tag (keeps <carry> commits)
#   * message/PR body: upstream changelog, summary, carried commits, compare, Jira
#   * pushes ONLY the new branch and opens a PR against <base-branch>
#
# It never pushes the release branch, never resolves conflicts, and refuses
# anything that is not a newer patch on the SAME X.Y line (z-stream only).
#
# Usage:
#   ./rebase-operand.sh --component jetstack --to v1.20.5 \
#     --repo-dir ~/src/jetstack-cert-manager --base-branch release-1.20 \
#     [--jira CM-1541] [--operator-version 1.20.2] \
#     [--push-remote fork] [--base-remote origin] [--upstream-remote upstream] \
#     [--from v1.20.4] [--state releases/cm-1.20.2/release-state.yaml] \
#     [--dry-run] [--no-push] [--no-fetch] [--build-check]
#
# Components (fork repo  <-  upstream repo):
#   jetstack      openshift/jetstack-cert-manager   <-  cert-manager/cert-manager
#   istio-csr     openshift/cert-manager-istio-csr  <-  cert-manager/istio-csr
#
# --state (optional) supplies defaults: --base-branch from `branch`, --jira
# from `jira_ticket`, --operator-version from versions.cert-manager-operator.new.
# --from overrides the auto-detected current upstream version of the base
# (default: nearest vX.Y.Z tag reachable from the base branch).
# If <upstream-remote> does not exist it is added with the upstream GitHub URL.
#
# Exit 0 = PR opened / branch committed / dry-run ok / already at target.
# Exit 1 = refused, merge conflict, or error.
#
# Prints:  ::artifact:: {"pr_url": ..., "branch": ..., ...}  for the dashboard.
#
# Requires: git; gh optional (otherwise the compare URL is printed);
#           yq only with --state; go only with --build-check.
#
# CM-1543

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"

COMPONENT=""
TO=""
FROM=""
REPO_DIR=""
BASE_BRANCH=""
JIRA=""
OPERATOR_VERSION=""
STATE=""
BASE_REMOTE="origin"
UPSTREAM_REMOTE="upstream"
PUSH_REMOTE="origin"
DRY_RUN=0
NO_PUSH=0
NO_FETCH=0
BUILD_CHECK=0
JIRA_BASE_URL="${JIRA_BASE_URL:-https://redhat.atlassian.net}"

usage() {
  sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

artifact() { echo "::artifact:: $1"; }

json_str() { # minimal JSON string escaping
  local s="$1"
  s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="${s//$'\n'/\\n}"
  printf '"%s"' "$s"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --component) COMPONENT="$2"; shift 2 ;;
    --to) TO="$2"; shift 2 ;;
    --from) FROM="$2"; shift 2 ;;
    --repo-dir) REPO_DIR="$2"; shift 2 ;;
    --base-branch) BASE_BRANCH="$2"; shift 2 ;;
    --jira) JIRA="$2"; shift 2 ;;
    --operator-version) OPERATOR_VERSION="$2"; shift 2 ;;
    --state) STATE="$2"; shift 2 ;;
    --base-remote) BASE_REMOTE="$2"; shift 2 ;;
    --upstream-remote) UPSTREAM_REMOTE="$2"; shift 2 ;;
    --push-remote) PUSH_REMOTE="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --no-push) NO_PUSH=1; shift ;;
    --no-fetch) NO_FETCH=1; shift ;;
    --build-check) BUILD_CHECK=1; shift ;;
    -h|--help) usage 0 ;;
    *) die "unknown arg: $1" ;;
  esac
done

case "$COMPONENT" in
  jetstack)
    FORK_REPO="openshift/jetstack-cert-manager"; UPSTREAM_REPO="cert-manager/cert-manager" ;;
  istio-csr)
    FORK_REPO="openshift/cert-manager-istio-csr"; UPSTREAM_REPO="cert-manager/istio-csr" ;;
  "") usage 1 ;;
  *) die "unknown --component '$COMPONENT' (jetstack | istio-csr)" ;;
esac
UPSTREAM_URL="https://github.com/${UPSTREAM_REPO}.git"

[[ -n "$TO" && -n "$REPO_DIR" ]] || usage 1
require_cmd git

if [[ -n "$STATE" ]]; then
  require_live_state "$STATE"
  [[ -n "$BASE_BRANCH" ]] || BASE_BRANCH="$(state_get "$STATE" '.branch')"
  [[ -n "$JIRA" ]] || JIRA="$(state_get "$STATE" '.jira_ticket')"
  [[ -n "$OPERATOR_VERSION" ]] || OPERATOR_VERSION="$(state_get "$STATE" '.versions["cert-manager-operator"].new')"
fi
OPERATOR_VERSION="${OPERATOR_VERSION#v}"
[[ -n "$BASE_BRANCH" ]] || die "--base-branch is required (e.g. release-1.20), or pass --state"

semver_re='^v[0-9]+\.[0-9]+\.[0-9]+$'
[[ "$TO" == v* ]] || TO="v${TO}"
[[ "$TO" =~ $semver_re ]] || die "--to must be vX.Y.Z, got '$TO'"
if [[ -n "$FROM" ]]; then
  [[ "$FROM" == v* ]] || FROM="v${FROM}"
  [[ "$FROM" =~ $semver_re ]] || die "--from must be vX.Y.Z, got '$FROM'"
fi
line_of() { local v="${1#v}"; echo "${v%.*}"; }
TO_LINE="$(line_of "$TO")"

[[ -d "$REPO_DIR" ]] || die "--repo-dir not found: $REPO_DIR"
REPO_DIR="$(cd "$REPO_DIR" && pwd)"
git -C "$REPO_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "not a git checkout: $REPO_DIR"
git_r() { git -C "$REPO_DIR" "$@"; }

# --- remotes / refs ---------------------------------------------------------
if ! git_r remote get-url "$UPSTREAM_REMOTE" >/dev/null 2>&1; then
  info "adding remote ${UPSTREAM_REMOTE} -> ${UPSTREAM_URL}"
  git_r remote add "$UPSTREAM_REMOTE" "$UPSTREAM_URL"
fi
if [[ "$NO_FETCH" -eq 0 ]]; then
  info "fetching ${BASE_REMOTE}/${BASE_BRANCH}"
  git_r fetch -q "$BASE_REMOTE" "$BASE_BRANCH" || die "fetch ${BASE_REMOTE} ${BASE_BRANCH} failed"
  info "fetching tags from ${UPSTREAM_REMOTE}"
  git_r fetch -q --tags "$UPSTREAM_REMOTE" || die "fetch tags from ${UPSTREAM_REMOTE} failed"
fi
BASE_REF="${BASE_REMOTE}/${BASE_BRANCH}"
git_r rev-parse --verify -q "${BASE_REF}^{commit}" >/dev/null || die "base ref ${BASE_REF} not found"
git_r rev-parse --verify -q "refs/tags/${TO}^{commit}" >/dev/null \
  || die "upstream tag ${TO} not found (fetched from ${UPSTREAM_REMOTE}); is it released?"

# --- current upstream version of the base branch ----------------------------
if [[ -z "$FROM" ]]; then
  FROM="$(git_r describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*' "$BASE_REF" 2>/dev/null || true)"
  [[ "$FROM" =~ $semver_re ]] || die "could not detect the upstream version of ${BASE_REF}; pass --from vX.Y.Z"
fi
FROM_LINE="$(line_of "$FROM")"

if git_r merge-base --is-ancestor "refs/tags/${TO}" "$BASE_REF"; then
  echo "rebase                ${BASE_BRANCH} already contains ${TO} — nothing to do"
  artifact "{\"status\": \"up_to_date\", \"from\": $(json_str "$FROM"), \"to\": $(json_str "$TO")}"
  exit 0
fi

[[ "$FROM_LINE" == "$TO_LINE" ]] \
  || die "refusing: ${TO} is not on the ${FROM_LINE}.x line of ${BASE_BRANCH} (${FROM}) — a z-stream never changes the minor"
newest="$(printf '%s\n%s\n' "${FROM#v}" "${TO#v}" | sort -V | tail -1)"
[[ "$newest" == "${TO#v}" && "$FROM" != "$TO" ]] || die "refusing: ${TO} is not newer than ${FROM}"

# --- branch -----------------------------------------------------------------
JIRA_LC="$(tr '[:upper:]' '[:lower:]' <<<"$JIRA" | tr -d '-')"
BRANCH="rebase-${TO}${JIRA_LC:+-${JIRA_LC}}"
[[ "$BRANCH" != "$BASE_BRANCH" ]] || die "refusing: rebase branch equals base branch"

[[ -z "$(git_r status --porcelain --untracked-files=no)" ]] || die "$REPO_DIR has uncommitted changes; commit or stash first"
if git_r rev-parse --verify -q "refs/heads/${BRANCH}" >/dev/null; then
  die "local branch ${BRANCH} already exists; delete it or finish that PR"
fi
ORIG_REF="$(git_r symbolic-ref -q --short HEAD || git_r rev-parse HEAD)"

restore() {
  git_r merge --abort >/dev/null 2>&1 || true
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

# --- message (same layout as jetstack-cert-manager#53) ----------------------
UPSTREAM_COUNT="$(git_r rev-list --count "${BASE_REF}..refs/tags/${TO}")"
# Downstream carries = non-merge commits on the base not contained in the tag.
CARRIED="$(git_r log --no-merges --format='- %h %s' "refs/tags/${TO}..${BASE_REF}")"
CARRIED_N="$(grep -c '^- ' <<<"$CARRIED" || true)"
[[ -n "$CARRIED" ]] || CARRIED="None — pure upstream sync to ${TO}."

TITLE="${JIRA:+${JIRA}: }Rebase ${BASE_BRANCH} to upstream ${TO}"
[[ -n "$OPERATOR_VERSION" ]] && TITLE="${TITLE} for cert-manager-operator v${OPERATOR_VERSION} z-stream"

PUSH_OWNER=""
if git_r remote get-url "$PUSH_REMOTE" >/dev/null 2>&1; then
  PUSH_OWNER="$(sed -E 's#(\.git)?$##; s#.*[:/]([^/]+)/[^/]+$#\1#' <<<"$(git_r remote get-url "$PUSH_REMOTE")")"
fi
COMPARE_URL="https://github.com/${UPSTREAM_REPO}/compare/${TO}...${PUSH_OWNER:-<YOUR_FORK>}:${FORK_REPO#*/}:${BRANCH}"

BODY="Upstream changelog:
https://github.com/${UPSTREAM_REPO}/releases/tag/${TO}

Summary:
- Rebase ${BASE_BRANCH} from ${FROM} to upstream ${TO} (${UPSTREAM_COUNT} upstream commits).
- Merge of the upstream tag; downstream carries are preserved.

Carried commits:
${CARRIED}

Compare:
${COMPARE_URL}"
[[ -n "$JIRA" ]] && BODY="${BODY}

Jira: ${JIRA_BASE_URL}/browse/${JIRA}"

# --- merge ------------------------------------------------------------------
info "merging ${TO} into ${BRANCH} (base ${BASE_REF} at ${FROM})"
if ! git_r merge --no-ff --no-edit -q -m "$TITLE" -m "$BODY" "refs/tags/${TO}" >/dev/null 2>&1; then
  CONFLICTS="$(git_r diff --name-only --diff-filter=U)"
  echo "CONFLICT merging ${TO} into ${BASE_BRANCH}. Conflicting files:" >&2
  sed 's/^/  /' <<<"${CONFLICTS:-(unknown)}" >&2
  echo "Resolve by hand: git checkout -b ${BRANCH} ${BASE_REF} && git merge ${TO}" >&2
  artifact "{\"status\": \"conflict\", \"to\": $(json_str "$TO"), \"files\": $(json_str "$CONFLICTS")}"
  exit 1
fi

if [[ "$BUILD_CHECK" -eq 1 ]]; then
  require_cmd go
  info "build check: go build ./..."
  (cd "$REPO_DIR" && go build ./... >/dev/null) || die "go build failed after merge"
fi

echo "${TITLE}"
echo "  branch ${BRANCH}: ${UPSTREAM_COUNT} upstream commits; $(git_r diff --shortstat "${BASE_REF}" HEAD | sed 's/^ //')"
echo "  carried downstream commits: ${CARRIED_N}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  git_r --no-pager log -1 --format='%n--- commit message / PR description ---%n%B'
  trap - EXIT
  restore
  echo "DRY RUN: merge discarded; back on ${ORIG_REF}"
  artifact "{\"status\": \"dry_run\", \"from\": $(json_str "$FROM"), \"to\": $(json_str "$TO"), \"branch\": $(json_str "$BRANCH"), \"commits\": ${UPSTREAM_COUNT}}"
  exit 0
fi
trap - EXIT

if [[ "$NO_PUSH" -eq 1 ]]; then
  echo "rebase PR             committed locally on ${BRANCH} (--no-push); push it and open a PR against ${BASE_BRANCH}"
  artifact "{\"status\": \"committed\", \"branch\": $(json_str "$BRANCH"), \"commits\": ${UPSTREAM_COUNT}}"
  exit 0
fi

# Push ONLY the rebase branch. Never the release branch.
git_r push -q "$PUSH_REMOTE" "HEAD:refs/heads/${BRANCH}" \
  || die "push to ${PUSH_REMOTE} failed; the merge is kept on local branch ${BRANCH} — push it by hand"

if command -v gh >/dev/null 2>&1; then
  PR_URL="$(cd "$REPO_DIR" && gh pr create --repo "$FORK_REPO" --base "$BASE_BRANCH" \
    --head "${PUSH_OWNER}:${BRANCH}" --title "$TITLE" --body "$BODY")" \
    || die "gh pr create failed; branch ${BRANCH} is pushed — open the PR by hand"
else
  PR_URL="https://github.com/${FORK_REPO}/compare/${BASE_BRANCH}...${PUSH_OWNER}:${BRANCH}?expand=1"
  echo "gh not installed — open the PR here (paste the commit message as the description):"
fi
echo "rebase PR             ${PR_URL}"
artifact "{\"status\": \"pushed\", \"pr_url\": $(json_str "$PR_URL"), \"branch\": $(json_str "$BRANCH"), \"commits\": ${UPSTREAM_COUNT}}"
echo "STOP: wait for the rebase PR to merge, then re-run the CVE analysis."
