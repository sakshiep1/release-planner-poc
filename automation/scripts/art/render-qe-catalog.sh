#!/usr/bin/env bash
#
# render-qe-catalog.sh - Render the pre-GA temp catalog into a per-release
# git worktree of cert-manager-operator-release (never pushed).
#
# ART stage-releases the operator BEFORE the release-repo catalog (bundle +
# channel.yaml) exists anywhere — the update-catalog PR only lands at GA. This
# script renders the new catalog so the Verify step (offline bundle/channel
# checks) and the upgrade-path tests both have something to run against.
#
# For each --ocp-version (repeatable or comma-separated):
#   1. Creates (or reuses) a detached git worktree of the release repo at
#      --worktree-dir (default <automation>/releases/<release>/qe-catalog).
#   2. Patches channel.yaml FIRST: appends the new version's entry to the
#      --channel doc (keeps the head's `replaces`, extends its skipRange,
#      adds the head to skips). opm validate inside update_catalog.sh needs
#      the channel entry to reference the new bundle — chicken-and-egg.
#   3. Runs `make update-catalog` with the digest-pinned staged bundle image,
#      rendering bundle-v<NEW_VERSION>.yaml into the catalog dir.
#
# Idempotent: the worktree is reused across calls, and the bundle is
# re-rendered only when missing or when the staged bundle digest moved.
#
# Usage:
#   ./render-qe-catalog.sh \
#     --release-repo /path/to/cert-manager-operator-release \
#     --worktree-dir /path/to/releases/cm-1.19.3/qe-catalog \
#     --new-version 1.19.3 \
#     --channel stable-v1.19 \
#     --bundle-image registry.stage.redhat.io/cert-manager/cert-manager-operator-bundle@sha256:... \
#     --ocp-version 4.18 --ocp-version 4.22
#
# Environment:
#   UPDATE_CATALOG_EXTRA_ARGS  extra make variables for update-catalog
#     (e.g. "REPLICATE_BUNDLE_FILE_IN_CATALOGS=4.19-5.0 USE_MIGRATE_LEVEL_FLAG=yes")
#   Needs a stage registry login to pull the bundle image.

set -euo pipefail

RELEASE_REPO=""
WORKTREE_DIR=""
NEW_VERSION=""
CHANNEL=""
BUNDLE_IMAGE=""
OCP_VERSIONS=()
BASE_REF="origin/main"

usage() {
    cat <<EOF
Usage: $0 --release-repo <DIR> --worktree-dir <DIR> --new-version <V>
          --channel <C> --bundle-image <IMG> --ocp-version <V> [--ocp-version <V>...]
          [--base-ref <REF>]

Renders the new release's catalog (channel.yaml patch + make update-catalog)
into a temp git worktree, for the Verify and upgrade-path steps.
EOF
    exit 1
}

log() { echo "[INFO] $*"; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --release-repo) RELEASE_REPO="$2"; shift 2 ;;
        --worktree-dir) WORKTREE_DIR="$2"; shift 2 ;;
        --new-version) NEW_VERSION="$2"; shift 2 ;;
        --channel) CHANNEL="$2"; shift 2 ;;
        --bundle-image) BUNDLE_IMAGE="$2"; shift 2 ;;
        --ocp-version)
            # accept repeatable flags and comma-separated lists
            IFS=',' read -ra _ocps <<< "$2"
            OCP_VERSIONS+=("${_ocps[@]}")
            shift 2 ;;
        --base-ref) BASE_REF="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "Unknown option: $1"; usage ;;
    esac
done

[[ -n "$RELEASE_REPO" ]] || { echo "Error: --release-repo is required"; usage; }
[[ -n "$WORKTREE_DIR"  ]] || { echo "Error: --worktree-dir is required"; usage; }
[[ -n "$NEW_VERSION"   ]] || { echo "Error: --new-version is required"; usage; }
[[ -n "$CHANNEL"       ]] || { echo "Error: --channel is required"; usage; }
[[ -n "$BUNDLE_IMAGE"  ]] || { echo "Error: --bundle-image is required"; usage; }
[[ ${#OCP_VERSIONS[@]} -gt 0 ]] || { echo "Error: at least one --ocp-version is required"; usage; }
[[ -d "$RELEASE_REPO"  ]] || { echo "Error: --release-repo does not exist: $RELEASE_REPO"; exit 1; }

BUNDLE_DIGEST="${BUNDLE_IMAGE##*@}"
[[ "$BUNDLE_DIGEST" == sha256:* ]] || { echo "Error: --bundle-image must be digest-pinned (…@sha256:…)"; exit 1; }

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

# --- 2+3. Per OCP version: patch channel.yaml, render the bundle -----------
for ocp in "${OCP_VERSIONS[@]}"; do
    ocp="${ocp#v}"
    PKG_DIR="catalogs/v${ocp}/catalog/openshift-cert-manager-operator"
    MAKE_CATALOG_DIR="catalogs/v${ocp}/catalog"
    BUNDLE_FILE="bundle-v${NEW_VERSION}.yaml"
    CATALOG_DIR="${WORKTREE_DIR}/${PKG_DIR}"

    [[ -f "${CATALOG_DIR}/channel.yaml" ]] || {
        echo "Error: ${CATALOG_DIR}/channel.yaml not found in the worktree (OCP ${ocp})" >&2
        exit 1
    }

    # Patch channel.yaml FIRST (update_catalog.sh never touches it, but its
    # opm validate runs right after generating the bundle and requires the
    # new bundle to be referenced by a channel entry — chicken-and-egg, so
    # the channel entry must exist before the render).
    # channel.yaml is multi-doc: one olm.channel doc per channel (stable-v1,
    # stable-v1.15 …). Append the new version's entry to the doc named
    # --channel, mirroring the repo's z-stream convention: take that
    # channel's current head entry, keep its `replaces`, extend its skipRange
    # upper bound to the new version, and add the head to its skips.
    log "Ensuring channel entry cert-manager-operator.v${NEW_VERSION} in channel '${CHANNEL}' (OCP ${ocp})"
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

    # The target channel's head must now be the new version.
    HEAD_NAME=$(python3 -c "
import yaml
docs = [d for d in yaml.safe_load_all(open('${CATALOG_DIR}/channel.yaml')) if isinstance(d, dict)]
print(next(d for d in docs if d.get('name') == '${CHANNEL}')['entries'][-1]['name'])
")
    if [[ "$HEAD_NAME" != "cert-manager-operator.v${NEW_VERSION}" ]]; then
        echo "Error: channel '${CHANNEL}' head is ${HEAD_NAME}, expected cert-manager-operator.v${NEW_VERSION}" >&2
        exit 1
    fi
    log "Channel '${CHANNEL}' head (OCP ${ocp}): ${HEAD_NAME}"

    # Render the new bundle (only when missing or the digest moved)
    NEED_RENDER="false"
    if [[ ! -f "${CATALOG_DIR}/${BUNDLE_FILE}" ]]; then
        NEED_RENDER="true"
    elif ! grep -q "$BUNDLE_DIGEST" "${CATALOG_DIR}/${BUNDLE_FILE}" 2>/dev/null; then
        NEED_RENDER="true"   # staged bundle digest changed since the last render
    fi

    if [[ "$NEED_RENDER" == "true" ]]; then
        log "Rendering ${BUNDLE_FILE} into ${PKG_DIR} from ${BUNDLE_IMAGE}"
        # update_catalog.sh requires BOTH the replicate and migrate-level args;
        # the Makefile only defaults one of them (USE_MIGRATE_LEVEL_FLAG has
        # no ?=), so pass explicit defaults unless the caller mirrors their
        # real update-catalog PR via UPDATE_CATALOG_EXTRA_ARGS.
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
        log "${BUNDLE_FILE} already rendered for ${BUNDLE_DIGEST} (OCP ${ocp}); skipping update-catalog"
    fi

    [[ -f "${CATALOG_DIR}/${BUNDLE_FILE}" ]] || {
        echo "Error: ${CATALOG_DIR}/${BUNDLE_FILE} missing after render" >&2
        exit 1
    }
done

log "qe-catalog worktree ready: ${WORKTREE_DIR}"

