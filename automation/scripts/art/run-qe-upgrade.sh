#!/usr/bin/env bash
#
# run-qe-upgrade.sh - Run the upgrade-path test against the pre-rendered
# qe-catalog worktree.
#
# ART stage-releases the operator BEFORE the release-repo catalog (bundle +
# channel.yaml) exists anywhere - the update-catalog PR only lands at GA. The
# temp catalog (worktree at releases/<release>/qe-catalog, with the new
# channel head + rendered bundle) is created by the Verify step via
# render-qe-catalog.sh / verify-release.sh; this wrapper only consumes it.
#
# Run the Verify sub-step (or render-qe-catalog.sh directly) first.
#
# Usage:
#   ./run-qe-upgrade.sh \
#     --ocp-version 4.18 --channel stable-v1.19 \
#     --staged-index-image quay.io/redhat-user-workloads/ocp-art-tenant/art-fbc@sha256:... \
#     --kubeconfig /path/to/kubeconfig \
#     --worktree-dir /path/to/releases/cm-1.19.3/qe-catalog \
#     --new-version 1.19.3 [--from-version 1.19.2] [--no-cleanup]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UPGRADE_SCRIPT="${SCRIPT_DIR}/test-upgrade-paths.sh"

OCP_VERSION=""
CHANNEL=""
STAGED_INDEX_IMAGE=""
KUBECONFIG_ARG=""
WORKTREE_DIR=""
NEW_VERSION=""
NO_CLEANUP="false"
FROM_VERSION=""

usage() {
    cat <<EOF
Usage: $0 --ocp-version <V> --channel <C> --staged-index-image <IMG>
          --kubeconfig <PATH> --worktree-dir <DIR> --new-version <V>
          [--from-version <V>] [--no-cleanup]

Runs test-upgrade-paths.sh against the qe-catalog worktree rendered by the
Verify step (render-qe-catalog.sh). The worktree must already exist.
EOF
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ocp-version) OCP_VERSION="$2"; shift 2 ;;
        --channel) CHANNEL="$2"; shift 2 ;;
        --staged-index-image) STAGED_INDEX_IMAGE="$2"; shift 2 ;;
        --kubeconfig) KUBECONFIG_ARG="$2"; shift 2 ;;
        --worktree-dir) WORKTREE_DIR="$2"; shift 2 ;;
        --new-version) NEW_VERSION="$2"; shift 2 ;;
        --from-version) FROM_VERSION="$2"; shift 2 ;;
        --no-cleanup) NO_CLEANUP="true"; shift ;;
        -h|--help) usage ;;
        *) echo "Unknown option: $1"; usage ;;
    esac
done

[[ -z "$OCP_VERSION"    ]] && { echo "Error: --ocp-version is required"; usage; }
[[ -z "$CHANNEL"        ]] && { echo "Error: --channel is required"; usage; }
[[ -z "$STAGED_INDEX_IMAGE" ]] && { echo "Error: --staged-index-image is required"; usage; }
[[ -z "$KUBECONFIG_ARG" ]] && { echo "Error: --kubeconfig is required"; usage; }
[[ -z "$WORKTREE_DIR"   ]] && { echo "Error: --worktree-dir is required"; usage; }
[[ -z "$NEW_VERSION"    ]] && { echo "Error: --new-version is required"; usage; }

log() { echo "[INFO] $*"; }

OCP_VERSION="${OCP_VERSION#v}"
PKG_DIR="catalogs/v${OCP_VERSION}/catalog/openshift-cert-manager-operator"
CATALOG_DIR="${WORKTREE_DIR}/${PKG_DIR}"
BUNDLE_FILE="${CATALOG_DIR}/bundle-v${NEW_VERSION}.yaml"

# The worktree must already be rendered by the Verify step.
if [[ ! -f "${CATALOG_DIR}/channel.yaml" ]]; then
    echo "Error: ${CATALOG_DIR}/channel.yaml not found." >&2
    echo "       The qe-catalog worktree is rendered by the Verify step" >&2
    echo "       (verify-release.sh / render-qe-catalog.sh). Run that first." >&2
    exit 1
fi
if [[ ! -f "$BUNDLE_FILE" ]]; then
    echo "Error: ${BUNDLE_FILE} not found in the worktree." >&2
    echo "       Re-run the Verify step so the catalog is (re-)rendered for v${NEW_VERSION}." >&2
    exit 1
fi
log "Using pre-rendered qe-catalog worktree: ${WORKTREE_DIR}"

log "Running upgrade-path test for OCP ${OCP_VERSION} against ${CATALOG_DIR}"
args=(
    --ocp-version "$OCP_VERSION"
    --channel "$CHANNEL"
    --staged-index-image "$STAGED_INDEX_IMAGE"
    --kubeconfig "$KUBECONFIG_ARG"
    --catalog-dir "$CATALOG_DIR"
)
[[ -n "$FROM_VERSION" ]] && args+=(--from-version "$FROM_VERSION")
[[ "$NO_CLEANUP" == "true" ]] && args+=(--no-cleanup)
exec bash "$UPGRADE_SCRIPT" "${args[@]}"
