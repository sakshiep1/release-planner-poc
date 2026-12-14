#!/usr/bin/env bash
#
# run-qe-upgrade.sh - Prep a temp catalog for a pre-GA release, then run the
# upgrade-path test against it.
#
# ART stage-releases the operator BEFORE the release-repo catalog (bundle +
# channel.yaml) exists anywhere — the update-catalog PR only lands at GA. This
# wrapper renders the new catalog into a throwaway git worktree of
# cert-manager-operator-release (never pushed), so test-upgrade-paths.sh can
# discover the true upgrade edges (channel head = the new version, with its
# replaces/skips).
#
# The worktree is kept per release (default
# <automation>/releases/<release>/qe-catalog) so both cluster runs and the
# later Verify step reuse the same render; it is re-rendered whenever the
# staged bundle digest changes.
#
# Usage:
#   ./run-qe-upgrade.sh \
#     --ocp-version 4.18 --channel stable-v1.19 \
#     --staged-index-image quay.io/redhat-user-workloads/ocp-art-tenant/art-fbc@sha256:... \
#     --kubeconfig /path/to/kubeconfig \
#     --bundle-image registry.stage.redhat.io/cert-manager/cert-manager-operator-bundle@sha256:... \
#     --release-repo /path/to/cert-manager-operator-release \
#     --worktree-dir /path/to/releases/cm-1.19.3/qe-catalog \
#     --new-version 1.19.3 [--no-cleanup] [--base-ref origin/main]
#
# Environment:
#   UPDATE_CATALOG_EXTRA_ARGS  extra make variables for update-catalog
#     (e.g. "REPLICATE_BUNDLE_FILE_IN_CATALOGS=4.19-5.0 USE_MIGRATE_LEVEL_FLAG=yes")
#   Needs a stage registry login to pull the bundle image.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UPGRADE_SCRIPT="${SCRIPT_DIR}/test-upgrade-paths.sh"

OCP_VERSION=""
CHANNEL=""
STAGED_INDEX_IMAGE=""
KUBECONFIG_ARG=""
BUNDLE_IMAGE=""
RELEASE_REPO=""
WORKTREE_DIR=""
NEW_VERSION=""
NO_CLEANUP="false"
BASE_REF="origin/main"

usage() {
    cat <<EOF
Usage: $0 --ocp-version <V> --channel <C> --staged-index-image <IMG>
          --kubeconfig <PATH> --bundle-image <IMG> --release-repo <DIR>
          --worktree-dir <DIR> --new-version <V> [--no-cleanup] [--base-ref <REF>]

Renders the new release's catalog (make update-catalog) into a temp git
worktree, then runs test-upgrade-paths.sh against it.
EOF
    exit 1
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --ocp-version) OCP_VERSION="$2"; shift 2 ;;
        --channel) CHANNEL="$2"; shift 2 ;;
        --staged-index-image) STAGED_INDEX_IMAGE="$2"; shift 2 ;;
        --kubeconfig) KUBECONFIG_ARG="$2"; shift 2 ;;
        --bundle-image) BUNDLE_IMAGE="$2"; shift 2 ;;
        --release-repo) RELEASE_REPO="$2"; shift 2 ;;
        --worktree-dir) WORKTREE_DIR="$2"; shift 2 ;;
        --new-version) NEW_VERSION="$2"; shift 2 ;;
        --no-cleanup) NO_CLEANUP="true"; shift ;;
        --base-ref) BASE_REF="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "Unknown option: $1"; usage ;;
    esac
done

[[ -z "$OCP_VERSION"    ]] && { echo "Error: --ocp-version is required"; usage; }
[[ -z "$CHANNEL"        ]] && { echo "Error: --channel is required"; usage; }
[[ -z "$STAGED_INDEX_IMAGE" ]] && { echo "Error: --staged-index-image is required"; usage; }
[[ -z "$KUBECONFIG_ARG" ]] && { echo "Error: --kubeconfig is required"; usage; }
[[ -z "$BUNDLE_IMAGE"   ]] && { echo "Error: --bundle-image is required"; usage; }
[[ -z "$RELEASE_REPO"   ]] && { echo "Error: --release-repo is required"; usage; }
[[ -z "$WORKTREE_DIR"   ]] && { echo "Error: --worktree-dir is required"; usage; }
[[ -z "$NEW_VERSION"    ]] && { echo "Error: --new-version is required"; usage; }
[[ -d "$RELEASE_REPO"   ]] || { echo "Error: --release-repo does not exist: $RELEASE_REPO"; exit 1; }

BUNDLE_DIGEST="${BUNDLE_IMAGE##*@}"
[[ "$BUNDLE_DIGEST" == sha256:* ]] || { echo "Error: --bundle-image must be digest-pinned (…@sha256:…)"; exit 1; }

PKG_DIR="catalogs/v${OCP_VERSION}/catalog/openshift-cert-manager-operator"
BUNDLE_FILE="bundle-v${NEW_VERSION}.yaml"
CATALOG_DIR="${WORKTREE_DIR}/${PKG_DIR}"

log() { echo "[INFO] $*"; }

# --- 1. Temp worktree (never pushed) ---------------------------------------
if [[ ! -e "${WORKTREE_DIR}/.git" ]]; then
    log "Creating temp catalog worktree at ${WORKTREE_DIR} (base ${BASE_REF})"
    rm -rf "$WORKTREE_DIR"
    mkdir -p "$(dirname "$WORKTREE_DIR")"
    git -C "$RELEASE_REPO" fetch origin >/dev/null 2>&1 || log "WARN: git fetch failed; using local ${BASE_REF}"
    if ! git -C "$RELEASE_REPO" worktree add --detach "$WORKTREE_DIR" "$BASE_REF" 2>/dev/null; then
        log "WARN: git worktree failed; falling back to a plain copy of $RELEASE_REPO"
        cp -r "$RELEASE_REPO" "$WORKTREE_DIR"
    fi
else
    log "Reusing existing worktree ${WORKTREE_DIR}"
fi

# --- 2. Render the new bundle + channel entry (only when the digest moved) --
NEED_RENDER="false"
if [[ ! -f "${CATALOG_DIR}/${BUNDLE_FILE}" ]]; then
    NEED_RENDER="true"
elif ! grep -q "$BUNDLE_DIGEST" "${CATALOG_DIR}/${BUNDLE_FILE}" 2>/dev/null; then
    NEED_RENDER="true"   # staged bundle digest changed since the last render
fi

if [[ "$NEED_RENDER" == "true" ]]; then
    log "Rendering ${BUNDLE_FILE} into ${PKG_DIR} from ${BUNDLE_IMAGE}"
    log "make update-catalog extra args: ${UPDATE_CATALOG_EXTRA_ARGS:-<none>}"
    # shellcheck disable=SC2086
    make -C "$WORKTREE_DIR" update-catalog \
        OPERATOR_BUNDLE_IMAGE="$BUNDLE_IMAGE" \
        CATALOG_DIR="$PKG_DIR" \
        BUNDLE_FILE_NAME="$BUNDLE_FILE" \
        ${UPDATE_CATALOG_EXTRA_ARGS:-}
else
    log "${BUNDLE_FILE} already rendered for ${BUNDLE_DIGEST}; skipping update-catalog"
fi

[[ -f "${CATALOG_DIR}/channel.yaml" ]] || { echo "Error: ${CATALOG_DIR}/channel.yaml missing after render"; exit 1; }

# --- 3. Run the upgrade test against the temp catalog ----------------------
log "Running upgrade-path test for OCP ${OCP_VERSION} against ${CATALOG_DIR}"
args=(
    --ocp-version "$OCP_VERSION"
    --channel "$CHANNEL"
    --staged-index-image "$STAGED_INDEX_IMAGE"
    --kubeconfig "$KUBECONFIG_ARG"
    --catalog-dir "$CATALOG_DIR"
)
[[ "$NO_CLEANUP" == "true" ]] && args+=(--no-cleanup)
exec bash "$UPGRADE_SCRIPT" "${args[@]}"

