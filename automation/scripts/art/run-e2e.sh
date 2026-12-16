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

# Hard connectivity check — fail fast when the cluster is gone (expired
# cluster-bot cluster, wrong path) instead of streaming errors for minutes.
if ! oc whoami >/dev/null 2>&1; then
    echo "Error: cannot connect to cluster (KUBECONFIG=$KUBECONFIG) — check the path and that the cluster hasn't expired"
    exit 1
fi
echo "[INFO] Connected to cluster as: $(oc whoami)"

REPO_DIR="${REPO_DIR:-${CERT_MANAGER_OPERATOR_REPO:-}}"
[[ -z "$REPO_DIR" ]] && {
    echo "Error: no cert-manager-operator checkout — pass --repo-dir or set CERT_MANAGER_OPERATOR_REPO"
    exit 1
}
[[ ! -d "$REPO_DIR" ]] && { echo "Error: --repo-dir does not exist: $REPO_DIR"; exit 1; }
[[ ! -f "$REPO_DIR/Makefile" ]] && { echo "Error: $REPO_DIR has no Makefile — is it the operator checkout?"; exit 1; }

case "$PLATFORM" in
    aws)
        # Bare-token label matching (the original ginkgo label-filter grammar):
        # matches the label strings exactly as written in the test code, e.g.
        # Label("Platform:AWS", "CredentialsMode:Mint"). Works on every ginkgo
        # version — release branches pin old ginkgo (e.g. v2.27.5) that cannot
        # parse the newer attribute ("Platform: AWS") or set-operation
        # ("Platform: isSubsetOf {...}") dialects.
        FILTER='(Platform:AWS || Platform:Generic) && CredentialsMode:Mint'
        ;;
    gcp)
        FILTER='(Platform:GCP || Platform:Generic) && CredentialsMode:Mint'
        ;;
    *)
        echo "Error: unsupported platform '$PLATFORM' (aws|gcp)"
        exit 1
        ;;
esac

# Exclusions, added only when the branch's test suite carries the labels.
if grep -rq 'Feature:ServiceMesh' "${REPO_DIR}/test/e2e/" 2>/dev/null; then
    FILTER="$FILTER && !Feature:ServiceMesh"
fi
if grep -rq 'TechPreview' "${REPO_DIR}/test/e2e/" 2>/dev/null; then
    FILTER="$FILTER && !TechPreview"
fi

echo "[INFO] e2e: platform=$PLATFORM KUBECONFIG=$KUBECONFIG repo=$REPO_DIR"
echo "[INFO] label filter: $FILTER"

cd "$REPO_DIR"
# The Makefile expands $(E2E_GINKGO_LABEL_FILTER) UNQUOTED into its recipe
# (test-e2e: -ginkgo.label-filter=$(E2E_GINKGO_LABEL_FILTER)), so a filter
# containing parens/&&/|| would be split by the shell. Embed single quotes in
# the value itself: after make's expansion the shell sees '...' and passes the
# filter to go test as one argument.
make test-e2e E2E_GINKGO_LABEL_FILTER="'${FILTER}'"
