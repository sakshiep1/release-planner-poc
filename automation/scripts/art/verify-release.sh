#!/usr/bin/env bash
#
# verify-release.sh — state-driven wrapper around verify-staged-release.sh.
#
# Reads a filled release-state.yaml (via read-qe-state.py) and runs
# verify-staged-release.sh with the version, channel, catalogs, staged bundle
# digest and target CVEs taken from the state file. This is the QE "verify"
# sub-step the dashboard runs; run-qe.sh builds the same command for the
# all-in-one CLI path.
#
# On the ART path the release repo has no catalog for the new version pre-GA
# (the update-catalog PR lands at GA), so this script FIRST renders the temp
# qe-catalog worktree (releases/<release>/qe-catalog) via render-qe-catalog.sh
# — the same worktree the later upgrade-path tests reuse — and then runs the
# offline verification against that rendered catalog.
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
SKIP_RENDER="false"
EXTRA_ARGS=()

usage() {
    cat <<EOF
Usage: $0 --state <release-state.yaml> [--release-repo <path>] [--dry-run] [--skip-render]

Renders the temp qe-catalog worktree (needs qe.bundle_digest in the state),
then runs verify-staged-release.sh against it using values from the state:
  --version       versions.cert-manager-operator.new
  --channel       qe.channel (default: stable-v1.<major.minor>)
  --catalogs      catalog_versions
  --bundle-digest qe.bundle_digest (omitted -> verify auto-derives it)
  --target-cves   cves_to_fix (actionable types only)

RELEASE_REPO (the cert-manager-operator-release checkout the worktree is
rendered from) is taken from --release-repo, then \$RELEASE_REPO, then
qe.release_repo in the state, then the sibling checkout next to automation/.

--skip-render reuses an existing qe-catalog worktree without re-rendering.
EOF
    exit 2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --state) STATE="$2"; shift 2 ;;
        --release-repo) RELEASE_REPO_ARG="$2"; shift 2 ;;
        --dry-run) DRY_RUN="true"; shift ;;
        --skip-render) SKIP_RENDER="true"; shift ;;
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
CHANNEL="${STATE_CHANNEL}"
BUNDLE_DIGEST="${STATE_BUNDLE_DIGEST}"
TARGET_CVES="${STATE_TARGET_CVES}"
FBC_INDEX="${STATE_FBC_INDEX:-${STATE_STAGED_INDEX:-}}"
STAGE_REGISTRY="${STATE_STAGE_REGISTRY:-registry.stage.redhat.io}"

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

WORKTREE_DIR="${REPORT_DIR}/qe-catalog"

# --- Render the temp qe-catalog worktree (the ART-path "catalog" for the
# new version) and verify against it. Pre-GA the real release repo has no
# bundle/channel for the new version — the upgrade tests reuse this render.
if [[ -d "${WORKTREE_DIR}/catalogs" ]]; then
    echo "Reusing existing qe-catalog worktree: ${WORKTREE_DIR}"
    if [[ "$SKIP_RENDER" != "true" && -n "$BUNDLE_DIGEST" ]]; then
        render_args=(
            --release-repo "$RELEASE_REPO"
            --worktree-dir "$WORKTREE_DIR"
            --new-version "$VERSION"
            --channel "$CHANNEL"
            --bundle-image "${STAGE_REGISTRY}/cert-manager/cert-manager-operator-bundle@${BUNDLE_DIGEST}"
            --ocp-version "$(echo "$CATALOGS" | tr -d ' ')"
        )
        echo "Refreshing qe-catalog worktree (re-renders only if the digest moved)..."
        if [[ "$DRY_RUN" == "true" ]]; then
            printf 'DRY RUN: %q ' "${ART_DIR}/render-qe-catalog.sh"
            printf '%q ' "${render_args[@]}"
            echo
        else
            bash "${ART_DIR}/render-qe-catalog.sh" "${render_args[@]}" || {
                echo "Error: qe-catalog render failed" >&2
                exit 1
            }
        fi
    fi
    RELEASE_REPO="$WORKTREE_DIR"
elif [[ -n "$BUNDLE_DIGEST" && "$SKIP_RENDER" != "true" ]]; then
    render_args=(
        --release-repo "$RELEASE_REPO"
        --worktree-dir "$WORKTREE_DIR"
        --new-version "$VERSION"
        --channel "$CHANNEL"
        --bundle-image "${STAGE_REGISTRY}/cert-manager/cert-manager-operator-bundle@${BUNDLE_DIGEST}"
        --ocp-version "$(echo "$CATALOGS" | tr -d ' ')"
    )
    echo "No qe-catalog worktree yet; rendering one (pre-GA the release repo has no catalog for v${VERSION})..."
    if [[ "$DRY_RUN" == "true" ]]; then
        printf 'DRY RUN: %q ' "${ART_DIR}/render-qe-catalog.sh"
        printf '%q ' "${render_args[@]}"
        echo
    else
        bash "${ART_DIR}/render-qe-catalog.sh" "${render_args[@]}" || {
            echo "Error: qe-catalog render failed" >&2
            exit 1
        }
        RELEASE_REPO="$WORKTREE_DIR"
    fi
else
    echo "WARN: no qe.bundle_digest in the state and no existing worktree at ${WORKTREE_DIR}." >&2
    echo "      Falling back to the real release repo — bundle/channel checks for v${VERSION}" >&2
    echo "      will fail pre-GA. Fill qe.bundle_digest to render the temp catalog." >&2
fi

verify_cmd=(
    "${ART_DIR}/verify-staged-release.sh"
    --version "$VERSION"
    --channel "$CHANNEL"
    --catalogs "$CATALOGS"
    --report-file "$REPORT_FILE"
)
[[ -n "$BUNDLE_DIGEST" ]] && verify_cmd+=(--bundle-digest "$BUNDLE_DIGEST")
[[ -n "$FBC_INDEX" ]] && verify_cmd+=(--fbc-index-image "$FBC_INDEX")
[[ -n "$TARGET_CVES" ]] && verify_cmd+=(--target-cves "$TARGET_CVES")
verify_cmd+=(--stage-registry "$STAGE_REGISTRY")
if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
    verify_cmd+=("${EXTRA_ARGS[@]}")
fi

echo "Verify staged release ${STATE_RELEASE}"
echo "  version:       ${VERSION}"
echo "  channel:       ${CHANNEL}"
echo "  catalogs:      ${CATALOGS}"
echo "  bundle digest: ${BUNDLE_DIGEST:-<auto-derive>}"
echo "  FBC index:     ${FBC_INDEX:-<none>}"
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
