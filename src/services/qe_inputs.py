"""QE Validation form inputs: derive from and persist into release-state.yaml.

The QE sub-steps (compare-release-cves.sh, verify-release.sh) are both driven by
`releases/<release>/release-state.yaml`. This module is the bridge between the
dashboard QE form and that file:

- `derive_qe_inputs` reads the state and prefills the form (component image
  pairs, catalogs, channel, and the post-ART-build fields).
- `save_qe_inputs` writes the user's values back into the state so the scripts
  pick them up with no extra argument plumbing.

Post-ART-build fields (only known once ART has staged the build): the staged
bundle digest, each component's staged `to` image, and the FBC / staged index
image per OCP version.
"""
from __future__ import annotations

import logging
import subprocess

import yaml

from src.services.release_state import read_state, state_exists, write_state

logger = logging.getLogger(__name__)

# (component name, registry repo, versions.<key>) — mirrors
# resolve-cve-image-pairs.py so the derived pairs match what the script uses.
COMPONENTS: tuple[tuple[str, str, str], ...] = (
    ("cert-manager-operator", "cert-manager-operator-rhel9", "cert-manager-operator"),
    ("jetstack-cert-manager", "jetstack-cert-manager-rhel9", "jetstack-cert-manager"),
    (
        "jetstack-cert-manager-acmesolver",
        "jetstack-cert-manager-acmesolver-rhel9",
        "jetstack-cert-manager",
    ),
    ("cert-manager-istio-csr", "cert-manager-istio-csr-rhel9", "cert-manager-istio-csr"),
)

PROD_REGISTRY_DEFAULT = "registry.redhat.io"
STAGE_REGISTRY_DEFAULT = "registry.stage.redhat.io"
BUNDLE_REPO = "cert-manager-operator-bundle"

def _clean(value) -> str:
    v = "" if value is None else str(value).strip()
    return "" if "<" in v else v  # drop <PLACEHOLDER>/<...> template markers


def _load(version: str) -> dict:
    text = read_state(version)
    if not text:
        return {}
    data = yaml.safe_load(text)
    return data if isinstance(data, dict) else {}


def _dig(data, *path):
    cur = data
    for part in path:
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def derive_qe_inputs(version: str) -> dict:
    """Prefill the QE form from the saved release-state.yaml."""
    data = _load(version)

    versions = data.get("versions") if isinstance(data.get("versions"), dict) else {}
    operator_new = _clean(_dig(versions, "cert-manager-operator", "new")) or f"v{version.lstrip('v')}"
    operator_cur = _clean(_dig(versions, "cert-manager-operator", "current"))

    cc = data.get("cve_compare") if isinstance(data.get("cve_compare"), dict) else {}
    prod_reg = _clean(cc.get("prod_registry")) or PROD_REGISTRY_DEFAULT
    stage_reg = _clean(cc.get("stage_registry")) or STAGE_REGISTRY_DEFAULT
    overrides = {}
    for item in cc.get("components") or []:
        if isinstance(item, dict) and item.get("name"):
            overrides[str(item["name"])] = (
                _clean(item.get("from")),
                _clean(item.get("to")),
            )

    components = []
    for name, repo, vkey in COMPONENTS:
        block = versions.get(vkey) if isinstance(versions.get(vkey), dict) else {}
        cur_t = _clean(block.get("current"))
        new_t = _clean(block.get("new"))
        o_from, o_to = overrides.get(name, ("", ""))
        from_img = o_from or (f"{prod_reg}/cert-manager/{repo}:{cur_t}" if cur_t else "")
        to_img = o_to or (f"{stage_reg}/cert-manager/{repo}:{new_t}" if new_t else "")
        components.append({"name": name, "from_image": from_img, "to_image": to_img})

    catalogs = data.get("catalog_versions") or []
    if isinstance(catalogs, str):
        catalogs = [c.strip() for c in catalogs.split(",") if c.strip()]
    catalog_versions = [str(c) for c in catalogs]

    qe = data.get("qe") if isinstance(data.get("qe"), dict) else {}
    channel = _clean(qe.get("channel"))
    if not channel:
        channels = data.get("channels") or []
        if isinstance(channels, list) and channels:
            channel = _clean(channels[0])

    bundle_digest = (
        _clean(qe.get("bundle_digest"))
        or _clean(_dig(data, "phases", "phase_3f_fbc_catalog", "staged_bundle_digest"))
    )
    staged_index_pullspec = _clean(
        _dig(data, "phases", "phase_3f_fbc_catalog", "staged_index_image")
    )

    # Per-OCP staged index images (FBC), keyed by ocp_version from qe.clusters.
    cluster_by_ocp = {}
    for item in qe.get("clusters") or []:
        if isinstance(item, dict) and item.get("ocp_version"):
            cluster_by_ocp[str(item["ocp_version"])] = _clean(item.get("staged_index_image"))
    index_images = []
    for cat in catalog_versions:
        ocp = cat.lstrip("v")
        index_images.append({"ocp": ocp, "image": cluster_by_ocp.get(ocp, "")})

    return {
        "version": operator_new.lstrip("v"),
        "previous_version": operator_cur.lstrip("v"),
        "channel": channel,
        "catalog_versions": catalog_versions,
        "components": components,
        "bundle_digest": bundle_digest,
        "staged_index_pullspec": staged_index_pullspec,
        "index_images": index_images,
        "state_exists": state_exists(version),
    }


def save_qe_inputs(version: str, inputs: dict) -> Path:
    """Write the QE form values back into release-state.yaml (round-trip)."""
    if not state_exists(version):
        raise FileNotFoundError(
            f"release-state.yaml for {version} does not exist yet — "
            "generate it in the release-state.yaml step first"
        )
    data = _load(version)

    channel = _clean(inputs.get("channel"))
    catalog_versions = [str(c).strip() for c in (inputs.get("catalog_versions") or []) if str(c).strip()]
    if catalog_versions:
        data["catalog_versions"] = catalog_versions

    # cve_compare.components — keep only fully specified pairs.
    components = []
    for item in inputs.get("components") or []:
        name = _clean(item.get("name"))
        frm = _clean(item.get("from_image"))
        to = _clean(item.get("to_image"))
        if name and frm and to:
            components.append({"name": name, "from": frm, "to": to})
    cc = data.get("cve_compare") if isinstance(data.get("cve_compare"), dict) else {}
    if components:
        cc["components"] = components
    data["cve_compare"] = cc

    qe = data.get("qe") if isinstance(data.get("qe"), dict) else {}
    if channel:
        qe["channel"] = channel
    bundle_digest = _clean(inputs.get("bundle_digest"))
    if bundle_digest:
        qe["bundle_digest"] = bundle_digest

    # Per-OCP staged index images feed the (later) upgrade step via qe.clusters.
    clusters = []
    for item in inputs.get("index_images") or []:
        ocp = _clean(item.get("ocp"))
        image = _clean(item.get("image"))
        if ocp and image:
            clusters.append(
                {
                    "ocp_version": ocp,
                    "platform": "",
                    "staged_index_image": image,
                    "kubeconfig": "",
                }
            )
    if clusters:
        qe["clusters"] = clusters
    data["qe"] = qe

    # PyYAML round-trip: preserves data and key order (not comments). The state
    # file is dashboard-generated and regenerable, so comment loss is acceptable.
    text = yaml.safe_dump(data, sort_keys=False, default_flow_style=False, width=4096)
    return write_state(version, text)


def resolve_bundle_digest(version: str) -> str:
    """Resolve the staged bundle digest via skopeo (needs skopeo login)."""
    v = version.lstrip("v")
    image = f"docker://{STAGE_REGISTRY_DEFAULT}/cert-manager/{BUNDLE_REPO}:v{v}"
    try:
        proc = subprocess.run(
            ["skopeo", "inspect", "--format", "{{.Digest}}", image],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("skopeo is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("skopeo inspect timed out") from exc
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()[:300]
        raise RuntimeError(
            f"skopeo inspect failed (run `skopeo login {STAGE_REGISTRY_DEFAULT}` first): {err}"
        )
    digest = proc.stdout.strip()
    if not digest.startswith("sha256:"):
        raise RuntimeError(f"unexpected skopeo output: {digest[:120]}")
    return digest


def read_qe_result(version: str, component: str) -> dict:
    """Read a component's compare log, the merged CVE list, or the verify report."""
    from src.services.release_state import state_path

    rel_dir = state_path(version).parent

    if component == "verify":
        report = rel_dir / "verify-report.md"
        return {
            "component": "verify",
            "log": report.read_text() if report.exists() else "",
            "exists": report.exists(),
        }

    cve_dir = rel_dir / "cve-compare"
    if component in ("", "__merged__"):
        merged = cve_dir / "fixed-cves-merged.txt"
        return {
            "component": "__merged__",
            "fixed_cves": merged.read_text().splitlines() if merged.exists() else [],
            "log": "",
            "exists": merged.exists(),
        }

    safe = component.replace("/", "_").replace(":", "_")
    dest = cve_dir / safe
    log_file = dest / "compare.log"
    fixed_file = dest / "fixed-cves.txt"
    return {
        "component": component,
        "log": log_file.read_text() if log_file.exists() else "",
        "fixed_cves": fixed_file.read_text().splitlines() if fixed_file.exists() else [],
        "exists": log_file.exists(),
    }
