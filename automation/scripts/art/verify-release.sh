#!/usr/bin/env bash
#
# verify-release.sh — state-driven wrapper around verify-staged-release.sh.
#
# Reads a filled release-state.yaml (via read-qe-state.py) and runs
# verify-staged-release.sh with the version, catalogs, staged bundle digest and
# target CVEs taken from the state file. This is the QE "verify" sub-step the
# dashboard runs; run-qe.sh builds the same command for the all-in-one CLI path.
#
# Writes the markdown report to releases/<release>/verify-report.md.
#
# Usage:
#   ./scripts/art/verify-release.sh --state releases/cm-1.18.2/release-state.yaml
#   ./scripts/art/verify-release.sh --state <file> --release-repo <path> [--dry-run]

set -uo pipefail

ART_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUTO_ROOT="$(cd "${ART_DIR}/../.." && pwd)"

STATE=""
RELEASE_REPO_ARG=""
DRY_RUN="false"
EXTRA_ARGS=()

usage() {
    cat <<EOF
Usage: $0 --state <release-state.yaml> [--release-repo <path>] [--dry-run]

Runs verify-staged-release.sh using values from the state file:
  --version       versions.cert-manager-operator.new
  --catalogs      catalog_versions
  --bundle-digest qe.bundle_digest (omitted -> verify auto-derives it)
  --target-cves   cves_to_fix (actionable types only)

RELEASE_REPO (the cert-manager-operator-release checkout with catalogs/) is
taken from --release-repo, then \$RELEASE_REPO, then qe.release_repo in the
state, then the sibling checkout next to automation/.
EOF
    exit 2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --state) STATE="$2"; shift 2 ;;
        --release-repo) RELEASE_REPO_ARG="$2"; shift 2 ;;
        --dry-run) DRY_RUN="true"; shift ;;
        -h|--help) usage ;;
        *) EXTRA_ARGS+=("$1"); shift ;;
    esac
done

if [[ -z "$STATE" ]]; then
    echo "Error: --state is required" >&2
    usage
fi
if [[ ! -f "$STATE" ]]; then
    echo "Error: state file not found: ${STATE}" >&2
    exit 2
fi

state_env="$(python3 "${ART_DIR}/read-qe-state.py" "$STATE")"
read_rc=$?
if [[ $read_rc -ne 0 ]]; then
    exit "$read_rc"
fi
eval "$state_env"

VERSION="${STATE_VERSION}"
CATALOGS="${STATE_CATALOGS}"
BUNDLE_DIGEST="${STATE_BUNDLE_DIGEST}"
TARGET_CVES="${STATE_TARGET_CVES}"

# Resolve the release repo (catalogs/, images_digest.conf).
RELEASE_REPO="${RELEASE_REPO_ARG:-${RELEASE_REPO:-${STATE_RELEASE_REPO}}}"
[[ -n "$RELEASE_REPO" ]] || RELEASE_REPO="${AUTO_ROOT}/../cert-manager-operator-release"

missing=()
[[ -n "$VERSION" ]] || missing+=("versions.cert-manager-operator.new")
[[ -n "$CATALOGS" ]] || missing+=("catalog_versions")
if [[ ${#missing[@]} -gt 0 ]]; then
    echo "Error: state file is not ready for verify:" >&2
    printf '  - %s\n' "${missing[@]}" >&2
    exit 2
fi

REPORT_DIR="${AUTO_ROOT}/releases/${STATE_RELEASE}"
REPORT_FILE="${REPORT_DIR}/verify-report.md"
mkdir -p "$REPORT_DIR"

verify_cmd=(
    "${ART_DIR}/verify-staged-release.sh"
    --version "$VERSION"
    --catalogs "$CATALOGS"
    --report-file "$REPORT_FILE"
)
[[ -n "$BUNDLE_DIGEST" ]] && verify_cmd+=(--bundle-digest "$BUNDLE_DIGEST")
[[ -n "$TARGET_CVES" ]] && verify_cmd+=(--target-cves "$TARGET_CVES")
if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
    verify_cmd+=("${EXTRA_ARGS[@]}")
fi

echo "Verify staged release ${STATE_RELEASE}"
echo "  version:       ${VERSION}"
echo "  catalogs:      ${CATALOGS}"
echo "  bundle digest: ${BUNDLE_DIGEST:-<auto-derive>}"
echo "  target CVEs:   ${TARGET_CVES:-<none>}"
echo "  release repo:  ${RELEASE_REPO}"
echo "  report:        ${REPORT_FILE}"

if [[ "$DRY_RUN" == "true" ]]; then
    printf 'DRY RUN: RELEASE_REPO=%q ' "$RELEASE_REPO"
    printf '%q ' "${verify_cmd[@]}"
    echo
    exit 0
fi

RELEASE_REPO="$RELEASE_REPO" "${verify_cmd[@]}"
