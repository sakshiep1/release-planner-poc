#!/usr/bin/env bash
#
# run-qe.sh — QE for one ART staged release.
#
# Reads a filled release-state.yaml and runs:
#   1. verify-release.sh once — renders the temp qe-catalog worktree from the
#      staged bundle digest, then runs verify-staged-release.sh against it
#   2. compare-release-cves.sh — prod vs staged per component (fixed CVEs only)
#   3. run-qe-upgrade.sh (test-upgrade-paths.sh) on every cluster, against the
#      same qe-catalog worktree (in parallel)
#   4. make test-e2e on clusters that passed upgrade (in parallel)
#
# Stops before step 3 if verify fails. CVE compare failure is recorded but
# does not block upgrade. Exit non-zero if verify or any upgrade/e2e fails.
#
# Does not launch clusters and does not approve or merge.
#
# Usage:
#   ./scripts/art/run-qe.sh --state releases/cm-1.19.3/release-state.yaml
#   ./scripts/art/run-qe.sh --state releases/cm-1.19.3/release-state.yaml --dry-run
#
# Optional overrides (single-cluster state only):
#   --bundle-digest --staged-index-image --channel --ocp-version --catalogs
#   --target-cves --release-repo --operator-repo --kubeconfig
#   --skip-cve-compare            skip prod vs staged Trivy compare

set -uo pipefail

ART_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUTO_ROOT="$(cd "${ART_DIR}/../.." && pwd)"

STATE=""
BUNDLE_DIGEST=""
STAGED_INDEX=""
CHANNEL=""
OCP_VERSION=""
CATALOGS=""
TARGET_CVES=""
RELEASE_REPO=""
OPERATOR_REPO=""
KUBECONFIG_ARG=""
DRY_RUN="false"
SKIP_CVE_COMPARE="false"
ONLY_CLUSTER=""

usage() {
    cat <<EOF
Usage: $0 --state <release-state.yaml> [--dry-run]

Order: verify → CVE compare → upgrade paths (parallel) → e2e (parallel).
Kubeconfigs and staged indexes come from the state file. This script does not launch a cluster.

Overrides for a state file with one cluster:
  --bundle-digest <sha256:...>
  --staged-index-image <image>
  --channel <name>
  --ocp-version <4.22>
  --catalogs <v4.18,v4.19,...>
  --target-cves <CVE-...>
  --release-repo <path>
  --operator-repo <path>
  --kubeconfig <path>

When the state lists multiple clusters, run one only:
  --only-cluster <id>   e.g. 4.17-aws, 4.21-gcp, or ocp_version only (4.17)
EOF
    exit 2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --state) STATE="$2"; shift 2 ;;
        --bundle-digest) BUNDLE_DIGEST="$2"; shift 2 ;;
        --staged-index-image) STAGED_INDEX="$2"; shift 2 ;;
        --channel) CHANNEL="$2"; shift 2 ;;
        --ocp-version) OCP_VERSION="$2"; shift 2 ;;
        --catalogs) CATALOGS="$2"; shift 2 ;;
        --target-cves) TARGET_CVES="$2"; shift 2 ;;
        --release-repo) RELEASE_REPO="$2"; shift 2 ;;
        --operator-repo) OPERATOR_REPO="$2"; shift 2 ;;
        --kubeconfig) KUBECONFIG_ARG="$2"; shift 2 ;;
        --dry-run) DRY_RUN="true"; shift ;;
        --skip-cve-compare) SKIP_CVE_COMPARE="true"; shift ;;
        --only-cluster) ONLY_CLUSTER="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "Unknown option: $1" >&2; usage ;;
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
[[ -n "$CATALOGS" ]] || CATALOGS="${STATE_CATALOGS}"
[[ -n "$CHANNEL" ]] || CHANNEL="${STATE_CHANNEL}"
[[ -n "$BUNDLE_DIGEST" ]] || BUNDLE_DIGEST="${STATE_BUNDLE_DIGEST}"
[[ -n "$TARGET_CVES" ]] || TARGET_CVES="${STATE_TARGET_CVES}"
[[ -n "$RELEASE_REPO" ]] || RELEASE_REPO="${STATE_RELEASE_REPO}"
[[ -n "$OPERATOR_REPO" ]] || OPERATOR_REPO="${STATE_OPERATOR_REPO}"
[[ -n "$RELEASE_REPO" ]] || RELEASE_REPO="${AUTO_ROOT}/../cert-manager-operator-release"
[[ -n "$OPERATOR_REPO" ]] || OPERATOR_REPO="${AUTO_ROOT}/../cert-manager-operator"

CLUSTER_COUNT="${STATE_CLUSTER_COUNT:-0}"
if [[ "$CLUSTER_COUNT" -lt 1 ]]; then
    echo "Error: no clusters in the state file" >&2
    exit 2
fi

if [[ "$CLUSTER_COUNT" -eq 1 ]]; then
    [[ -n "$OCP_VERSION" ]] && STATE_CLUSTER_0_OCP="$OCP_VERSION"
    [[ -n "$STAGED_INDEX" ]] && STATE_CLUSTER_0_INDEX="$STAGED_INDEX"
    if [[ -n "$KUBECONFIG_ARG" ]]; then
        STATE_CLUSTER_0_KUBECONFIG="$KUBECONFIG_ARG"
    elif [[ -z "${STATE_CLUSTER_0_KUBECONFIG}" && -n "${KUBECONFIG:-}" ]]; then
        STATE_CLUSTER_0_KUBECONFIG="$KUBECONFIG"
    fi
elif [[ -n "$KUBECONFIG_ARG" || -n "$STAGED_INDEX" || -n "$OCP_VERSION" ]]; then
    echo "Error: --kubeconfig, --ocp-version, and --staged-index-image apply to a single cluster." >&2
    echo "Put each cluster's ocp_version, staged_index_image, and kubeconfig under qe.clusters." >&2
    exit 2
fi

REPORT_DIR="${AUTO_ROOT}/releases/${STATE_RELEASE}"
LOG_DIR="${REPORT_DIR}/qe-logs"
REPORT_FILE="${REPORT_DIR}/qe-report.md"

cluster_id() {
    local ocp="$1" platform="$2"
    if [[ -n "$platform" ]]; then
        echo "${ocp}-${platform}"
    else
        echo "${ocp}"
    fi
}

catalog_dir_for_ocp() {
    echo "catalogs/v${1}/catalog/openshift-cert-manager-operator"
}

# Makefile default filter contains spaces; use the same quoting as manual 1.18.2 QE runs.
run_cluster_e2e() {
    local platform="${1,,}"
    local kc="$2"
    local log="$3"
    case "$platform" in
        aws)
            KUBECONFIG="$kc" run_step "$log" make -C "$OPERATOR_REPO" test-e2e \
                E2E_GINKGO_LABEL_FILTER='"Platform: isSubsetOf {AWS,Generic} && CredentialsMode: isSubsetOf {Mint} && !Feature:ServiceMesh && !TechPreview"'
            ;;
        gcp)
            KUBECONFIG="$kc" run_step "$log" make -C "$OPERATOR_REPO" test-e2e \
                E2E_GINKGO_LABEL_FILTER='"Platform: isSubsetOf {GCP,Generic} && CredentialsMode: isSubsetOf {Mint} && !TechPreview"'
            ;;
        *)
            KUBECONFIG="$kc" run_step "$log" make -C "$OPERATOR_REPO" test-e2e \
                E2E_GINKGO_LABEL_FILTER='"CredentialsMode: isSubsetOf {Mint}"'
            ;;
    esac
}

missing=()
[[ -n "$CATALOGS" ]] || missing+=("catalog_versions")
[[ -n "$BUNDLE_DIGEST" ]] || missing+=("staged bundle digest (qe.bundle_digest)")
[[ -d "$RELEASE_REPO" ]] || missing+=("release repo at ${RELEASE_REPO}")
[[ -d "$OPERATOR_REPO" ]] || missing+=("operator repo at ${OPERATOR_REPO}")

CLUSTER_IDS=()
for ((i = 0; i < CLUSTER_COUNT; i++)); do
    ocp_var="STATE_CLUSTER_${i}_OCP"
    platform_var="STATE_CLUSTER_${i}_PLATFORM"
    ocp="${!ocp_var}"
    platform="${!platform_var}"
    CLUSTER_IDS+=("$(cluster_id "$ocp" "$platform")")
done

if [[ -n "$ONLY_CLUSTER" && "$CLUSTER_COUNT" -gt 1 ]]; then
    sel=-1
    for ((i = 0; i < CLUSTER_COUNT; i++)); do
        ocp_var="STATE_CLUSTER_${i}_OCP"
        if [[ "${CLUSTER_IDS[$i]}" == "$ONLY_CLUSTER" || "${!ocp_var}" == "${ONLY_CLUSTER#v}" ]]; then
            sel="$i"
            break
        fi
    done
    if [[ "$sel" -lt 0 ]]; then
        echo "Error: --only-cluster ${ONLY_CLUSTER} not found. Choose from: ${CLUSTER_IDS[*]}" >&2
        exit 2
    fi
    echo "Using single cluster: ${CLUSTER_IDS[$sel]} (from --only-cluster)"
    for key in OCP PLATFORM INDEX KUBECONFIG; do
        from_var="STATE_CLUSTER_${sel}_${key}"
        to_var="STATE_CLUSTER_0_${key}"
        printf -v "$to_var" '%s' "${!from_var}"
    done
    CLUSTER_COUNT=1
    CLUSTER_IDS=("${CLUSTER_IDS[$sel]}")
fi

for ((i = 0; i < CLUSTER_COUNT; i++)); do
    ocp_var="STATE_CLUSTER_${i}_OCP"
    index_var="STATE_CLUSTER_${i}_INDEX"
    kc_var="STATE_CLUSTER_${i}_KUBECONFIG"
    id="${CLUSTER_IDS[$i]}"
    [[ -n "${!ocp_var}" ]] || missing+=("cluster ${id} ocp_version")
    [[ -n "${!index_var}" ]] || missing+=("cluster ${id} staged_index_image")
    if [[ -z "${!kc_var}" || ! -f "${!kc_var}" ]]; then
        missing+=("cluster ${id} kubeconfig file")
    fi
done

echo "QE plan for ${STATE_RELEASE}"
echo "  version:        ${VERSION}"
echo "  catalogs:       ${CATALOGS:-<missing>}"
echo "  bundle digest:  ${BUNDLE_DIGEST:-<missing>}"
echo "  target CVEs:    ${TARGET_CVES:-<none in state>}"
echo "  channel:        ${CHANNEL}"
echo "  release repo:   ${RELEASE_REPO}"
echo "  operator repo:  ${OPERATOR_REPO}"
echo "  report:         ${REPORT_FILE}"
for ((i = 0; i < CLUSTER_COUNT; i++)); do
    ocp_var="STATE_CLUSTER_${i}_OCP"
    platform_var="STATE_CLUSTER_${i}_PLATFORM"
    index_var="STATE_CLUSTER_${i}_INDEX"
    kc_var="STATE_CLUSTER_${i}_KUBECONFIG"
    echo "  cluster:        ${CLUSTER_IDS[$i]}  index=${!index_var:-<missing>}  kubeconfig=${!kc_var:-<missing>}"
done

if [[ ${#missing[@]} -gt 0 ]]; then
    echo "Error: state file is not ready for QE:" >&2
    printf '  - %s\n' "${missing[@]}" >&2
    exit 2
fi

verify_cmd=(
    "${ART_DIR}/verify-release.sh"
    --state "$STATE"
    --release-repo "$RELEASE_REPO"
)

WORKTREE_DIR="${REPORT_DIR}/qe-catalog"

if [[ "$DRY_RUN" == "true" ]]; then
    echo "Dry run order: verify (renders qe-catalog) → compare-release-cves → upgrade (parallel) → e2e (parallel)"
    printf '  %q' "${verify_cmd[@]}"
    echo
    echo "  ${ART_DIR}/compare-release-cves.sh --state $(printf '%q' "$STATE")"
    echo "  # upgrade phase (all clusters together, against the rendered qe-catalog)"
    for ((i = 0; i < CLUSTER_COUNT; i++)); do
        ocp_var="STATE_CLUSTER_${i}_OCP"
        index_var="STATE_CLUSTER_${i}_INDEX"
        kc_var="STATE_CLUSTER_${i}_KUBECONFIG"
        printf '  %q \\\n' "${ART_DIR}/run-qe-upgrade.sh"
        printf '    --ocp-version %q \\\n' "${!ocp_var}"
        printf '    --staged-index-image %q \\\n' "${!index_var}"
        printf '    --channel %q \\\n' "$CHANNEL"
        printf '    --kubeconfig %q \\\n' "${!kc_var}"
        printf '    --worktree-dir %q \\\n' "$WORKTREE_DIR"
        printf '    --new-version %q --no-cleanup\n' "$VERSION"
    done
    echo "  # e2e phase (after upgrades, all clusters that passed)"
    for ((i = 0; i < CLUSTER_COUNT; i++)); do
        platform_var="STATE_CLUSTER_${i}_PLATFORM"
        kc_var="STATE_CLUSTER_${i}_KUBECONFIG"
        case "${!platform_var,,}" in
            aws)
                filter='"Platform: isSubsetOf {AWS,Generic} && CredentialsMode: isSubsetOf {Mint} && !Feature:ServiceMesh && !TechPreview"'
                ;;
            gcp)
                filter='"Platform: isSubsetOf {GCP,Generic} && CredentialsMode: isSubsetOf {Mint} && !TechPreview"'
                ;;
            *)
                filter='"CredentialsMode: isSubsetOf {Mint}"'
                ;;
        esac
        printf '  KUBECONFIG=%q make -C %q test-e2e E2E_GINKGO_LABEL_FILTER=%s\n' \
            "${!kc_var}" "$OPERATOR_REPO" "$filter"
    done
    exit 0
fi

mkdir -p "$LOG_DIR"
export RELEASE_REPO

STEP_VERIFY="not run"
STEP_CVE_COMPARE="not run"
OVERALL="FAIL"
declare -a UPGRADE_RESULT E2E_RESULT

write_report() {
    {
        echo "# QE report — ${STATE_RELEASE}"
        echo
        echo "Operator version \`${VERSION}\`. Channel \`${CHANNEL}\`."
        echo
        echo "- Bundle digest: \`${BUNDLE_DIGEST}\`"
        echo "- Target CVEs: ${TARGET_CVES:-none listed}"
        echo "- Release repo: \`${RELEASE_REPO}\`"
        echo "- Operator repo: \`${OPERATOR_REPO}\`"
        echo
        echo "| Step | Result |"
        echo "|------|--------|"
        echo "| verify-release | ${STEP_VERIFY} |"
        echo "| compare-release-cves | ${STEP_CVE_COMPARE} |"
        echo
        echo "| Cluster | Upgrade | e2e |"
        echo "|---------|---------|-----|"
        for ((i = 0; i < CLUSTER_COUNT; i++)); do
            echo "| ${CLUSTER_IDS[$i]} | ${UPGRADE_RESULT[$i]:-not run} | ${E2E_RESULT[$i]:-not run} |"
        done
        echo
        echo "Overall: **${OVERALL}**"
        echo
        echo "Order: verify → CVE compare → all upgrade paths → all e2e (e2e only where upgrade passed)."
        echo "Fixed CVE list: \`cve-compare/fixed-cves-merged.txt\` (when compare ran)."
        echo "Logs: \`qe-logs/\`. This run does not approve or merge the shipment MR."
    } > "$REPORT_FILE"
}

run_step() {
    local log="$1"
    shift
    "$@" >"$log" 2>&1
    return $?
}

cluster_upgrade() {
    local id="$1"
    local ocp="$2"
    local index="$3"
    local kc="$4"
    local dir="${LOG_DIR}/${id}"
    mkdir -p "$dir"
    KUBECONFIG="$kc" run_step "${dir}/upgrade.log" \
        "${ART_DIR}/run-qe-upgrade.sh" \
        --ocp-version "$ocp" \
        --staged-index-image "$index" \
        --channel "$CHANNEL" \
        --kubeconfig "$kc" \
        --worktree-dir "$WORKTREE_DIR" \
        --new-version "$VERSION" \
        --no-cleanup
    local rc=$?
    if [[ $rc -ne 0 ]]; then
        echo "FAIL (exit ${rc})" > "${dir}/upgrade.rc"
        return 1
    fi
    echo "PASS" > "${dir}/upgrade.rc"
    return 0
}

cluster_e2e() {
    local id="$1"
    local platform="$2"
    local kc="$3"
    local dir="${LOG_DIR}/${id}"
    run_cluster_e2e "$platform" "$kc" "${dir}/e2e.log"
    local rc=$?
    if [[ $rc -ne 0 ]]; then
        echo "FAIL (exit ${rc})" > "${dir}/e2e.rc"
        return 1
    fi
    echo "PASS" > "${dir}/e2e.rc"
    return 0
}

echo
echo "=== verify-release (renders qe-catalog + verify) ==="
run_step "${LOG_DIR}/verify.log" "${verify_cmd[@]}"
verify_rc=$?
if [[ $verify_rc -ne 0 ]]; then
    STEP_VERIFY="FAIL (exit ${verify_rc})"
    for ((i = 0; i < CLUSTER_COUNT; i++)); do
        UPGRADE_RESULT[$i]="not run"
        E2E_RESULT[$i]="not run"
    done
    write_report
    echo "Stopped after verify-staged-release. Report: ${REPORT_FILE}" >&2
    echo "Verify log: ${LOG_DIR}/verify.log" >&2
    exit 1
fi
STEP_VERIFY="PASS"

if [[ "$SKIP_CVE_COMPARE" == "true" ]]; then
    STEP_CVE_COMPARE="skipped"
elif run_step "${LOG_DIR}/cve-compare.log" \
    "${ART_DIR}/compare-release-cves.sh" --state "$STATE"
then
    STEP_CVE_COMPARE="PASS"
else
    cve_rc=$?
    if [[ $cve_rc -eq 2 ]]; then
        STEP_CVE_COMPARE="skipped (no prod/stage image pairs in state)"
    else
        STEP_CVE_COMPARE="FAIL (exit ${cve_rc})"
    fi
    echo "CVE compare finished with status: ${STEP_CVE_COMPARE}" >&2
    echo "Log: ${LOG_DIR}/cve-compare.log" >&2
fi

echo
echo "=== test-upgrade-paths (${CLUSTER_COUNT} cluster(s) in parallel) ==="
UPGRADE_PIDS=()
for ((i = 0; i < CLUSTER_COUNT; i++)); do
    ocp_var="STATE_CLUSTER_${i}_OCP"
    index_var="STATE_CLUSTER_${i}_INDEX"
    kc_var="STATE_CLUSTER_${i}_KUBECONFIG"
    echo "  start upgrade ${CLUSTER_IDS[$i]}"
    cluster_upgrade "${CLUSTER_IDS[$i]}" "${!ocp_var}" "${!index_var}" "${!kc_var}" &
    UPGRADE_PIDS+=($!)
done

upgrade_any_fail=0
for pid in "${UPGRADE_PIDS[@]}"; do
    if ! wait "$pid"; then
        upgrade_any_fail=1
    fi
done

declare -a E2E_ELIGIBLE=()
for ((i = 0; i < CLUSTER_COUNT; i++)); do
    dir="${LOG_DIR}/${CLUSTER_IDS[$i]}"
    if [[ -f "${dir}/upgrade.rc" ]]; then
        UPGRADE_RESULT[$i]="$(cat "${dir}/upgrade.rc")"
    else
        UPGRADE_RESULT[$i]="FAIL"
    fi
    if [[ "${UPGRADE_RESULT[$i]}" == "PASS" ]]; then
        E2E_ELIGIBLE+=("$i")
    else
        echo "not run" > "${dir}/e2e.rc"
        E2E_RESULT[$i]="not run"
    fi
    echo "  upgrade done ${CLUSTER_IDS[$i]}  ${UPGRADE_RESULT[$i]}"
done

if [[ ${#E2E_ELIGIBLE[@]} -gt 0 ]]; then
    echo
    echo "=== make test-e2e (${#E2E_ELIGIBLE[@]} cluster(s) in parallel) ==="
    E2E_PIDS=()
    for i in "${E2E_ELIGIBLE[@]}"; do
        platform_var="STATE_CLUSTER_${i}_PLATFORM"
        kc_var="STATE_CLUSTER_${i}_KUBECONFIG"
        echo "  start e2e ${CLUSTER_IDS[$i]}"
        cluster_e2e "${CLUSTER_IDS[$i]}" "${!platform_var}" "${!kc_var}" &
        E2E_PIDS+=($!)
    done
    e2e_any_fail=0
    for pid in "${E2E_PIDS[@]}"; do
        if ! wait "$pid"; then
            e2e_any_fail=1
        fi
    done
else
    echo "No cluster passed upgrade; skipping e2e."
    e2e_any_fail=0
fi

for ((i = 0; i < CLUSTER_COUNT; i++)); do
    dir="${LOG_DIR}/${CLUSTER_IDS[$i]}"
    if [[ -f "${dir}/e2e.rc" ]]; then
        E2E_RESULT[$i]="$(cat "${dir}/e2e.rc")"
    else
        E2E_RESULT[$i]="not run"
    fi
done

any_fail=0
[[ $upgrade_any_fail -ne 0 ]] && any_fail=1
[[ ${e2e_any_fail:-0} -ne 0 ]] && any_fail=1

for ((i = 0; i < CLUSTER_COUNT; i++)); do
    echo "  final ${CLUSTER_IDS[$i]}  upgrade=${UPGRADE_RESULT[$i]}  e2e=${E2E_RESULT[$i]}"
done

if [[ "$any_fail" -ne 0 ]]; then
    write_report
    echo "One or more clusters failed. Report: ${REPORT_FILE}" >&2
    exit 1
fi

OVERALL="PASS"
write_report
echo
echo "QE passed. Report: ${REPORT_FILE}"
