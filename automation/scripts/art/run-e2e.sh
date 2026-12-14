#!/usr/bin/env bash
#
# run-e2e.sh - Run the cert-manager-operator e2e suite on one QE cluster.
#
# Wraps `make test-e2e` in the cert-manager-operator checkout with the
# platform-correct Ginkgo label filter, per the release QE flow:
#   - AWS (first OCP version):
#       Platform: isSubsetOf {AWS,Generic} && CredentialsMode: isSubsetOf {Mint}
#       && !Feature:ServiceMesh && !TechPreview
#   - GCP (last OCP version):
#       Platform: isSubsetOf {GCP,Generic} && CredentialsMode: isSubsetOf {Mint}
#       && !TechPreview
#
# Usage:
#   ./run-e2e.sh --platform aws|gcp --kubeconfig <path> [--repo-dir <cert-manager-operator checkout>]
#
# Environment:
#   KUBECONFIG      Used when --kubeconfig is not given
#   RELEASE_REPO    Not used; --repo-dir / config repo_dirs is the operator checkout

set -euo pipefail

PLATFORM=""
KUBECONFIG_ARG=""
REPO_DIR=""

usage() {
    cat <<EOF
Usage: $0 --platform <aws|gcp> --kubeconfig <path> [--repo-dir <dir>]

Required:
  --platform      aws | gcp (selects the Ginkgo label filter)
  --kubeconfig    Path to the cluster kubeconfig

Optional:
  --repo-dir      cert-manager-operator checkout (default: env CERT_MANAGER_OPERATOR_REPO)
EOF
    exit 1
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --platform) PLATFORM="$2"; shift 2 ;;
        --kubeconfig) KUBECONFIG_ARG="$2"; shift 2 ;;
        --repo-dir) REPO_DIR="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "Unknown option: $1"; usage ;;
    esac
done

[[ -z "$PLATFORM" ]] && { echo "Error: --platform is required (aws|gcp)"; usage; }
[[ -z "$KUBECONFIG_ARG" && -z "${KUBECONFIG:-}" ]] && {
    echo "Error: KUBECONFIG not set — pass --kubeconfig or export KUBECONFIG"
    exit 1
}
[[ -n "$KUBECONFIG_ARG" ]] && export KUBECONFIG="$KUBECONFIG_ARG"

REPO_DIR="${REPO_DIR:-${CERT_MANAGER_OPERATOR_REPO:-}}"
[[ -z "$REPO_DIR" ]] && {
    echo "Error: no cert-manager-operator checkout — pass --repo-dir or set CERT_MANAGER_OPERATOR_REPO"
    exit 1
}
[[ ! -d "$REPO_DIR" ]] && { echo "Error: --repo-dir does not exist: $REPO_DIR"; exit 1; }
[[ ! -f "$REPO_DIR/Makefile" ]] && { echo "Error: $REPO_DIR has no Makefile — is it the operator checkout?"; exit 1; }

case "$PLATFORM" in
    aws)
        FILTER='Platform: isSubsetOf {AWS,Generic} && CredentialsMode: isSubsetOf {Mint} && !Feature:ServiceMesh && !TechPreview'
        ;;
    gcp)
        FILTER='Platform: isSubsetOf {GCP,Generic} && CredentialsMode: isSubsetOf {Mint} && !TechPreview'
        ;;
    *)
        echo "Error: unsupported platform '$PLATFORM' (aws|gcp)"
        exit 1
        ;;
esac

echo "[INFO] e2e: platform=$PLATFORM KUBECONFIG=$KUBECONFIG repo=$REPO_DIR"
echo "[INFO] Connected to cluster as: $(oc whoami)"

cd "$REPO_DIR"
make test-e2e E2E_GINKGO_LABEL_FILTER="$FILTER"
