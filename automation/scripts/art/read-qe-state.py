#!/usr/bin/env python3
"""Print shell assignments for run-qe.sh from a release-state.yaml file."""

import shlex
import sys

import yaml


SKIP_CVE_TYPES = {"false_positive", "deferred", "rpm", "go_stdlib"}


def emit(key, value):
    print(f"{key}={shlex.quote('' if value is None else str(value))}")


def dig(data, *path):
    cur = data
    for part in path:
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def main():
    if len(sys.argv) != 2:
        print("usage: read-qe-state.py <release-state.yaml>", file=sys.stderr)
        return 2

    with open(sys.argv[1], encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}

    release = data.get("release") or ""
    if not release or "<" in str(release):
        print("state file is still a template (release is empty or a placeholder)", file=sys.stderr)
        return 2

    operator = dig(data, "versions", "cert-manager-operator", "new") or ""
    if not operator or "<" in str(operator):
        print("state file has no versions.cert-manager-operator.new", file=sys.stderr)
        return 2
    version = str(operator)
    if version.startswith("v"):
        version = version[1:]

    catalogs = data.get("catalog_versions") or []
    if isinstance(catalogs, str):
        catalog_csv = catalogs
    else:
        catalog_csv = ",".join(str(item) for item in catalogs if item)

    qe = data.get("qe") if isinstance(data.get("qe"), dict) else {}
    channels = data.get("channels") or []
    channel = qe.get("channel") or ""
    if not channel and isinstance(channels, list):
        for item in channels:
            if str(item) == "stable-v1.19" or str(item).startswith("stable-v1."):
                channel = str(item)
                break
        if not channel and channels:
            channel = str(channels[0])
    if not channel:
        channel = "stable-v1.19"

    ocp = str(qe.get("ocp_version") or "")
    if not ocp and isinstance(catalogs, list) and catalogs:
        def sort_key(item):
            text = str(item).lstrip("v")
            parts = []
            for piece in text.split("."):
                parts.append(int(piece) if piece.isdigit() else 0)
            return parts

        ocp = str(sorted(catalogs, key=sort_key)[-1]).lstrip("v")

    digest = (
        qe.get("bundle_digest")
        or dig(data, "phases", "stage_green", "staged_bundle_digest")
        or dig(data, "phases", "stage_green", "staged_digests", "bundle")
        or ""
    )
    if digest in ("null", "None"):
        digest = ""

    index = qe.get("staged_index_image") or dig(
        data, "phases", "stage_green", "staged_index_pullspec"
    ) or ""

    raw_clusters = qe.get("clusters") if isinstance(qe.get("clusters"), list) else []
    clusters = [item for item in raw_clusters if isinstance(item, dict)]
    if not clusters:
        clusters = [{
            "ocp_version": ocp,
            "platform": "",
            "staged_index_image": index,
            "kubeconfig": qe.get("kubeconfig") or "",
        }]
    # FBC anchor for the Verify step: explicit qe.staged_index_image wins,
    # else the first cluster's staged index (the ART FBC from the shipment MR).
    if not index:
        index = clusters[0].get("staged_index_image") or ""

    cve_ids = []
    for entry in data.get("cves_to_fix") or []:
        if not isinstance(entry, dict):
            continue
        cve_id = str(entry.get("id") or "")
        kind = str(entry.get("type") or "")
        if not cve_id.startswith("CVE-"):
            continue
        if kind in SKIP_CVE_TYPES:
            continue
        cve_ids.append(cve_id)

    emit("STATE_RELEASE", release)
    emit("STATE_VERSION", version)
    emit("STATE_CATALOGS", catalog_csv)
    emit("STATE_CHANNEL", channel)
    emit("STATE_OCP_VERSION", ocp)
    emit("STATE_BUNDLE_DIGEST", digest)
    emit("STATE_STAGED_INDEX", index)
    emit("STATE_FBC_INDEX", index)
    emit("STATE_TARGET_CVES", ",".join(cve_ids))
    emit("STATE_RELEASE_REPO", qe.get("release_repo") or "")
    emit("STATE_OPERATOR_REPO", qe.get("operator_repo") or "")
    emit("STATE_KUBECONFIG", qe.get("kubeconfig") or "")
    cve_compare = data.get("cve_compare") if isinstance(data.get("cve_compare"), dict) else {}
    emit("STATE_STAGE_REGISTRY", str(cve_compare.get("stage_registry") or "").strip() or "registry.stage.redhat.io")
    emit("STATE_CLUSTER_COUNT", len(clusters))
    for i, item in enumerate(clusters):
        ocp_ver = str(item.get("ocp_version") or "").lstrip("v")
        emit(f"STATE_CLUSTER_{i}_OCP", ocp_ver)
        emit(f"STATE_CLUSTER_{i}_PLATFORM", item.get("platform") or "")
        emit(f"STATE_CLUSTER_{i}_INDEX", item.get("staged_index_image") or "")
        emit(f"STATE_CLUSTER_{i}_KUBECONFIG", item.get("kubeconfig") or "")
    return 0


if __name__ == "__main__":
    sys.exit(main())
