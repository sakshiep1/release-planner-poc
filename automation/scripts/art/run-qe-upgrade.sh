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
FROM_VERSION=""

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
        --from-version) FROM_VERSION="$2"; shift 2 ;;   # test only this upgrade path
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
MAKE_CATALOG_DIR="catalogs/v${OCP_VERSION}/catalog"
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

# --- 2. Patch channel.yaml FIRST (update_catalog.sh never touches it, but
#     its opm validate runs right after generating the bundle and requires
#     the new bundle to be referenced by a channel entry — chicken-and-egg,
#     so the channel entry must exist before the render).
# channel.yaml is multi-doc: one olm.channel doc per channel (stable-v1,
# stable-v1.15 …). Append the new version's entry to the doc named --channel,
# mirroring the repo's z-stream convention: take that channel's current head
# entry, keep its `replaces`, extend its skipRange upper bound to the new
# version, and add the head to its skips.
[[ -f "${CATALOG_DIR}/channel.yaml" ]] || { echo "Error: ${CATALOG_DIR}/channel.yaml not found in the worktree"; exit 1; }
log "Ensuring channel entry cert-manager-operator.v${NEW_VERSION} in channel '${CHANNEL}'"
python3 - "$CATALOG_DIR/channel.yaml" "$NEW_VERSION" "$CHANNEL" <<'PYEOF'
import re, sys, yaml

path, new_version, channel = sys.argv[1], sys.argv[2].lstrip("v"), sys.argv[3]
new_name = f"cert-manager-operator.v{new_version}"

with open(path) as f:
    docs = [d for d in yaml.safe_load_all(f) if isinstance(d, dict)]

target = next((d for d in docs if d.get("name") == channel), None)
if target is None:
    print(f"ERROR: channel '{channel}' not found in {path}")
    sys.exit(1)

entries = target.get("entries") or []
if any(e.get("name") == new_name for e in entries):
    print(f"[INFO] channel '{channel}' already has {new_name}")
    sys.exit(0)

head = entries[-1]
skip_range = str(head.get("skipRange") or "")
# '>=1.18.1 <1.19.2' -> '>=1.18.1 <1.19.3'
skip_range = re.sub(r"<\s*[0-9][0-9A-Za-z.\-+]*", f"<{new_version}", skip_range)
new_entry = {
    "name": new_name,
    "replaces": head.get("replaces") or head["name"],
    "skipRange": skip_range,
    "skips": sorted({*(head.get("skips") or []), head["name"]}),
}
entries.append(new_entry)
target["entries"] = entries

with open(path, "w") as f:
    f.write("---\n")
    yaml.safe_dump_all(docs, f, sort_keys=False, default_flow_style=False, explicit_start=False)
print(f"[INFO] appended {new_name} to '{channel}' (replaces {new_entry['replaces']}, "
      f"skipRange {skip_range}, skips {new_entry['skips']})")
PYEOF

# The target channel's head must now be the new version — the upgrade test
# takes the head as its target.
HEAD_NAME=$(python3 -c "
import yaml
docs = [d for d in yaml.safe_load_all(open('${CATALOG_DIR}/channel.yaml')) if isinstance(d, dict)]
print(next(d for d in docs if d.get('name') == '${CHANNEL}')['entries'][-1]['name'])
")
if [[ "$HEAD_NAME" != "cert-manager-operator.v${NEW_VERSION}" ]]; then
    echo "Error: channel '${CHANNEL}' head is ${HEAD_NAME}, expected cert-manager-operator.v${NEW_VERSION}"
    exit 1
fi
log "Channel '${CHANNEL}' head: ${HEAD_NAME}"

# --- 3. Render the new bundle (only when missing or the digest moved) -------
NEED_RENDER="false"
if [[ ! -f "${CATALOG_DIR}/${BUNDLE_FILE}" ]]; then
    NEED_RENDER="true"
elif ! grep -q "$BUNDLE_DIGEST" "${CATALOG_DIR}/${BUNDLE_FILE}" 2>/dev/null; then
    NEED_RENDER="true"   # staged bundle digest changed since the last render
fi

if [[ "$NEED_RENDER" == "true" ]]; then
    log "Rendering ${BUNDLE_FILE} into ${PKG_DIR} from ${BUNDLE_IMAGE}"
    # update_catalog.sh requires BOTH the replicate and migrate-level args; the
    # Makefile only defaults one of them (USE_MIGRATE_LEVEL_FLAG has no ?=),
    # so pass explicit defaults unless the caller mirrors their real
    # update-catalog PR via UPDATE_CATALOG_EXTRA_ARGS.
    EXTRA_ARGS=${UPDATE_CATALOG_EXTRA_ARGS:-"REPLICATE_BUNDLE_FILE_IN_CATALOGS=no USE_MIGRATE_LEVEL_FLAG=no"}
    log "make update-catalog extra args: ${EXTRA_ARGS}"
    # NOTE: make's CATALOG_DIR excludes the package dir — update_catalog.sh
    # appends openshift-cert-manager-operator itself.
    # shellcheck disable=SC2086
    make -C "$WORKTREE_DIR" update-catalog \
        OPERATOR_BUNDLE_IMAGE="$BUNDLE_IMAGE" \
        CATALOG_DIR="$MAKE_CATALOG_DIR" \
        BUNDLE_FILE_NAME="$BUNDLE_FILE" \
        ${EXTRA_ARGS}
else
    log "${BUNDLE_FILE} already rendered for ${BUNDLE_DIGEST}; skipping update-catalog"
fi

[[ -f "${CATALOG_DIR}/${BUNDLE_FILE}" ]] || { echo "Error: ${CATALOG_DIR}/${BUNDLE_FILE} missing after render"; exit 1; }

# --- 4. Run the upgrade test against the temp catalog ----------------------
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

