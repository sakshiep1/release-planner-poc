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
from pathlib import Path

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
    ("cert-manager-trust-manager", "cert-manager-trust-manager-rhel9", "cert-manager-trust-manager"),
)

# Component name -> short key used in phases.stage_green.staged_digests, the
# per-component digest map ART/Konflux records once the release actually lands
# on registry.stage.redhat.io (same short names check-shipment-mr.sh compares
# against: operator, jetstack, acmesolver, istio-csr, bundle, trust-manager).
STAGE_GREEN_KEY: dict[str, str] = {
    "cert-manager-operator": "operator",
    "jetstack-cert-manager": "jetstack",
    "jetstack-cert-manager-acmesolver": "acmesolver",
    "cert-manager-istio-csr": "istio-csr",
    "cert-manager-trust-manager": "trust-manager",
}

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

    # Per-component digests ART/Konflux records once the release actually
    # lands on registry.stage.redhat.io (phases.stage_green.staged_digests).
    # Before that, "new_t" (the version pin) is the best guess at a tag; once
    # the real staged digest exists it is authoritative and takes priority.
    staged_digests_raw = _dig(data, "phases", "stage_green", "staged_digests")
    staged_digests = staged_digests_raw if isinstance(staged_digests_raw, dict) else {}

    components = []
    for name, repo, vkey in COMPONENTS:
        block = versions.get(vkey) if isinstance(versions.get(vkey), dict) else {}
        cur_t = _clean(block.get("current"))
        new_t = _clean(block.get("new"))
        o_from, o_to = overrides.get(name, ("", ""))
        staged_digest = _clean(staged_digests.get(STAGE_GREEN_KEY.get(name, "")))
        from_img = o_from or (f"{prod_reg}/cert-manager/{repo}:{cur_t}" if cur_t else "")
        to_img = (
            o_to
            or (f"{stage_reg}/cert-manager/{repo}@{staged_digest}" if staged_digest else "")
            or (f"{stage_reg}/cert-manager/{repo}:{new_t}" if new_t else "")
        )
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
        or _clean(_dig(data, "phases", "stage_green", "staged_bundle_digest"))
        or _clean(staged_digests.get("bundle"))
    )
    staged_index_pullspec = _clean(
        _dig(data, "phases", "stage_green", "staged_index_pullspec")
    )

    # Per-OCP staged index images (FBC), keyed by ocp_version from qe.clusters.
    # platform/kubeconfig come from the same rows — they are pasted into
    # release-state.yaml by the user and consumed by the upgrade/e2e steps.
    cluster_by_ocp: dict[str, dict] = {}
    for item in qe.get("clusters") or []:
        if isinstance(item, dict) and item.get("ocp_version"):
            cluster_by_ocp[str(item["ocp_version"])] = item
    index_images = []
    for cat in catalog_versions:
        ocp = cat.lstrip("v")
        cluster = cluster_by_ocp.get(ocp, {})
        index_images.append(
            {
                "ocp": ocp,
                "image": _clean(cluster.get("staged_index_image")),
                "platform": _clean(cluster.get("platform")),
                "kubeconfig": _clean(cluster.get("kubeconfig")),
            }
        )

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

    # Per-OCP staged index images feed the upgrade/e2e steps via qe.clusters.
    # platform/kubeconfig are pasted by the user straight into release-state.yaml;
    # the form does not edit them, so preserve any existing values (the form
    # sends them back unchanged — and empty rows must not wipe what is saved).
    existing_clusters: dict[str, dict] = {}
    for item in qe.get("clusters") or []:
        if isinstance(item, dict) and item.get("ocp_version"):
            existing_clusters[str(item["ocp_version"])] = item
    clusters = []
    for item in inputs.get("index_images") or []:
        ocp = _clean(item.get("ocp"))
        image = _clean(item.get("image"))
        if ocp and image:
            prev_c = existing_clusters.get(ocp, {})
            clusters.append(
                {
                    "ocp_version": ocp,
                    "platform": _clean(item.get("platform")) or _clean(prev_c.get("platform")),
                    "staged_index_image": image,
                    "kubeconfig": _clean(item.get("kubeconfig")) or _clean(prev_c.get("kubeconfig")),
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


# --- Resolve "from" (previous prod) images from the FBC catalog -------------
#
# For a real release, ART gives you the *new* staged/Konflux digests (the compare
# "to" side). The *previous* prod digests (the "from" side) are not on the ART
# dashboard — they live in the FBC catalog bundle of the previous version, inside
# the cert-manager-operator-release checkout. This reads them straight from there
# so the user never hand-types a prod digest (the MANIFEST_UNKNOWN class of bug).

OPERATOR_PKG = "openshift-cert-manager-operator"


def _release_repo_dir() -> str:
    """Configured cert-manager-operator-release checkout path (may be empty)."""
    from src.core.config import get_settings

    repo_dirs = get_settings().zstream.repo_dirs or {}
    return _clean(repo_dirs.get("cert-manager-operator-release"))


def _catalog_pkg_dir(repo: Path, catalog_ver: str) -> Path:
    return repo / "catalogs" / catalog_ver / "catalog" / OPERATOR_PKG


def _parse_repo_digest(image: str) -> tuple[str, str]:
    """`registry/ns/<repo>:tag@sha256:...` or `.../<repo>@sha256:...` -> (repo, digest)."""
    if not image or "@" not in image:
        return "", ""
    ref, digest = image.split("@", 1)
    last = ref.rsplit("/", 1)[-1]  # <repo>:tag or <repo>
    repo = last.split(":", 1)[0]
    return repo, digest  # digest keeps its "sha256:" prefix


def _ver_tuple(v: str) -> tuple[int, ...]:
    """'1.19.2' -> (1, 19, 2); leading numeric part of each dotted field."""
    out: list[int] = []
    for part in str(v).lstrip("v").split("."):
        num = ""
        for ch in part:
            if ch.isdigit():
                num += ch
            else:
                break
        out.append(int(num) if num else 0)
    return tuple(out)


def _previous_from_channel(
    repo: Path, catalog_versions: list[str], channel: str, new_version: str
) -> str:
    """Highest channel entry strictly below new_version (same X.Y minor preferred).

    Uses version ordering rather than entry.replaces: for z-streams the catalog
    may point replaces at the prior minor's last release (e.g. all 1.19.z
    replace 1.18.1) and chain the in-minor upgrade via skips, so replaces is not
    the immediately-preceding z-stream.
    """
    new_t = _ver_tuple(new_version)
    new_minor = new_t[:2]
    prefix = "cert-manager-operator.v"

    def collect(require_channel: bool) -> tuple[list, list]:
        same_minor: list[tuple] = []
        older: list[tuple] = []
        for cat in catalog_versions:
            cfile = _catalog_pkg_dir(repo, cat) / "channel.yaml"
            if not cfile.is_file():
                continue
            try:
                docs = list(yaml.safe_load_all(cfile.read_text()))
            except yaml.YAMLError:
                continue
            for doc in docs:
                if not isinstance(doc, dict):
                    continue
                if require_channel and channel and doc.get("name") != channel:
                    continue
                for entry in doc.get("entries") or []:
                    name = entry.get("name") if isinstance(entry, dict) else None
                    if not name or not name.startswith(prefix):
                        continue
                    ver = name[len(prefix):]
                    vt = _ver_tuple(ver)
                    if vt >= new_t:
                        continue
                    older.append((vt, ver))
                    if vt[:2] == new_minor:
                        same_minor.append((vt, ver))
        return same_minor, older

    same_minor, older = collect(require_channel=True)
    if not same_minor and not older:
        same_minor, older = collect(require_channel=False)
    pool = same_minor or older
    return max(pool)[1] if pool else ""


def _read_bundle(repo: Path, catalog_versions: list[str], ver: str) -> tuple[dict, str]:
    for cat in catalog_versions:
        bf = _catalog_pkg_dir(repo, cat) / f"bundle-v{ver}.yaml"
        if bf.is_file():
            try:
                doc = yaml.safe_load(bf.read_text())
            except yaml.YAMLError:
                continue
            if isinstance(doc, dict):
                return doc, cat
    return {}, ""


def _component_digests(bundle: dict) -> dict[str, str]:
    """{repo: digest} from relatedImages (matched by repo, names are unreliable)."""
    out: dict[str, str] = {}
    for ri in bundle.get("relatedImages") or []:
        if not isinstance(ri, dict):
            continue
        repo, digest = _parse_repo_digest(_clean(ri.get("image")))
        if repo and digest and repo not in out:
            out[repo] = digest
    return out


def resolve_from_catalog(version: str) -> dict:
    """Fill each component's compare "from" (previous prod) image from the catalog.

    Reads the previous version from channel.yaml and that version's bundle
    relatedImages from the configured cert-manager-operator-release checkout.
    Checkout the branch holding the catalogs (main for released versions; the
    catalog PR branch for an in-flight release).
    """
    data = _load(version)
    versions = data.get("versions") if isinstance(data.get("versions"), dict) else {}
    new_version = (
        _clean(_dig(versions, "cert-manager-operator", "new")).lstrip("v")
        or version.lstrip("v")
    )
    fallback_prev = _clean(_dig(versions, "cert-manager-operator", "current")).lstrip("v")

    qe = data.get("qe") if isinstance(data.get("qe"), dict) else {}
    channel = _clean(qe.get("channel"))
    if not channel:
        channels = data.get("channels") or []
        if isinstance(channels, list) and channels:
            channel = _clean(channels[0])

    catalogs = data.get("catalog_versions") or []
    if isinstance(catalogs, str):
        catalogs = [c.strip() for c in catalogs.split(",") if c.strip()]
    catalog_versions = [str(c) for c in catalogs]

    repo_str = _release_repo_dir()
    if not repo_str:
        raise RuntimeError(
            "cert-manager-operator-release path is not set in config.json "
            "(zstream.repo_dirs.cert-manager-operator-release)"
        )
    repo = Path(repo_str)
    if not repo.is_dir():
        raise RuntimeError(f"release repo path does not exist: {repo_str}")
    if not catalog_versions:
        raise RuntimeError("no catalog_versions in release-state.yaml to read from")

    warnings: list[str] = []
    # Prefer the previous z-stream the state already recorded (set during the
    # version bump); cross-check against the catalog's highest older entry.
    state_prev = fallback_prev
    channel_prev = _previous_from_channel(repo, catalog_versions, channel, new_version)

    # Use the first candidate that actually has a bundle file in the checkout.
    prev, bundle, source_cat = "", {}, ""
    seen: list[str] = []
    for cand in (state_prev, channel_prev):
        if not cand or cand in seen:
            continue
        seen.append(cand)
        doc, cat = _read_bundle(repo, catalog_versions, cand)
        if doc:
            prev, bundle, source_cat = cand, doc, cat
            break

    if not prev:
        hint = state_prev or channel_prev
        if hint:
            raise RuntimeError(
                f"bundle-v{hint}.yaml not found in {repo_str}/catalogs/<ver>/catalog/"
                f"{OPERATOR_PKG}/ — check out the branch that has the catalogs"
            )
        raise RuntimeError(
            "could not determine the previous version: no "
            "versions.cert-manager-operator.current and no older channel.yaml entry"
        )

    if channel_prev and state_prev and channel_prev != state_prev:
        warnings.append(
            f"state's previous (v{state_prev}) differs from the catalog's highest "
            f"older entry (v{channel_prev}); used v{prev}"
        )

    digests = _component_digests(bundle)
    components = []
    for name, repo_name, _vkey in COMPONENTS:
        digest = digests.get(repo_name)
        if digest:
            from_image = f"{PROD_REGISTRY_DEFAULT}/cert-manager/{repo_name}@{digest}"
        else:
            from_image = ""
            warnings.append(f"{name}: no {repo_name} image in bundle-v{prev}.yaml")
        components.append({"name": name, "from_image": from_image})

    return {
        "previous_version": prev,
        "components": components,
        "source_catalog": source_cat,
        "warnings": warnings,
    }


# --- Resolve stage images from an ART FBC index -------------------------
#
# The "Get stage images" button: given the ART FBC index image(s) pasted in the
# QE form (one per OCP version), extract catalog.yaml from the index, read the
# NEW version's bundle entry (staged `to` images + bundle digest) and the
# PREVIOUS version's entry (prod `from` images), and hand both back for the
# form to autofill. Requires `oc` on PATH and quay auth (podman login quay.io /
# oc registry login) on the backend host.

FBC_PACKAGE_DIR = "configs/openshift-cert-manager-operator"


def _extract_fbc_catalog(index_image: str) -> str:
    """`oc image extract` catalog.yaml out of an FBC index; return its text."""
    import tempfile

    if not index_image.strip():
        raise RuntimeError("no FBC index image given — paste one per OCP version first")
    with tempfile.TemporaryDirectory(prefix="fbc-extract-") as tmp:
        dest = Path(tmp)
        try:
            proc = subprocess.run(
                [
                    "oc", "image", "extract", index_image,
                    "--path", f"/{FBC_PACKAGE_DIR}/catalog.yaml:{dest}",
                ],
                capture_output=True,
                text=True,
                timeout=180,
            )
        except FileNotFoundError as exc:
            raise RuntimeError("oc CLI is not installed on the backend host") from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("oc image extract timed out (180s)") from exc
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()[:400]
            raise RuntimeError(
                f"oc image extract failed for {index_image} — check quay auth "
                f"(podman login quay.io / oc registry login) and the digest: {err}"
            )
        catalog = dest / "catalog.yaml"
        if not catalog.is_file():
            raise RuntimeError(
                f"catalog.yaml not found in {index_image} at /{FBC_PACKAGE_DIR}/ "
                "— is this a cert-manager ART FBC index?"
            )
        return catalog.read_text()


def _parse_fbc_entries(text: str) -> dict[str, dict]:
    """{version: {image, digests:{repo: digest}}} from a rendered FBC catalog."""
    entries: dict[str, dict] = {}
    for doc in yaml.safe_load_all(text):
        if not isinstance(doc, dict):
            continue
        name = _clean(doc.get("name"))
        if not name.startswith("cert-manager-operator.v"):
            continue
        ver = name[len("cert-manager-operator.v"):]
        entries[ver] = {
            "image": _clean(doc.get("image")),
            "digests": _component_digests(doc),
        }
    return entries


def _stage_sanity_check(images: list[str]) -> list[str]:
    """skopeo-inspect each staged image; return MISS warnings (non-fatal)."""
    warnings: list[str] = []
    for image in images:
        try:
            proc = subprocess.run(
                ["skopeo", "inspect", f"docker://{image}"],
                capture_output=True,
                text=True,
                timeout=60,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return warnings  # skopeo missing/slow — sanity check is optional
        if proc.returncode != 0:
            warnings.append(f"{image.rsplit('/', 1)[-1]}: not found on stage (or no login)")
    return warnings


def resolve_stage_images(version: str, index_images: list[dict] | None = None) -> dict:
    """Fill the compare to/from pairs + bundle digest from the ART FBC index.

    `index_images` is the form's per-OCP FBC list ([{ocp, image}, ...]); when
    omitted, the staged index images saved in release-state.yaml are used.
    The first non-empty index is extracted (every per-OCP index references the
    same bundle for a z-stream).
    """
    data = _load(version)
    versions = data.get("versions") if isinstance(data.get("versions"), dict) else {}
    new_version = (
        _clean(_dig(versions, "cert-manager-operator", "new")).lstrip("v")
        or version.lstrip("v")
    )
    state_prev = _clean(_dig(versions, "cert-manager-operator", "current")).lstrip("v")

    cc = data.get("cve_compare") if isinstance(data.get("cve_compare"), dict) else {}
    prod_reg = _clean(cc.get("prod_registry")) or PROD_REGISTRY_DEFAULT
    stage_reg = _clean(cc.get("stage_registry")) or STAGE_REGISTRY_DEFAULT

    candidates = []
    for item in index_images or []:
        if isinstance(item, dict):
            img = _clean(item.get("image"))
            if img:
                candidates.append(img)
    if not candidates:
        qe = data.get("qe") if isinstance(data.get("qe"), dict) else {}
        for item in qe.get("clusters") or []:
            if isinstance(item, dict):
                img = _clean(item.get("staged_index_image"))
                if img:
                    candidates.append(img)
    if not candidates:
        raise RuntimeError(
            "no FBC index images — paste the per-OCP art-fbc pullspecs "
            "(from the shipment MR components field) and save first"
        )

    source_index = candidates[0]
    entries = _parse_fbc_entries(_extract_fbc_catalog(source_index))
    if not entries:
        raise RuntimeError(f"no cert-manager-operator bundle entries in {source_index}")
    if new_version not in entries:
        avail = ", ".join(sorted(entries, key=_ver_tuple)[-5:])
        raise RuntimeError(
            f"v{new_version} not found in the FBC ({source_index}). "
            f"Versions present include: {avail}"
        )

    # Previous version: the state's recorded current, else the highest entry
    # strictly below the new version (z-stream ordering).
    prev = state_prev if state_prev in entries else ""
    if not prev:
        older = [v for v in entries if _ver_tuple(v) < _ver_tuple(new_version)]
        prev = max(older, key=_ver_tuple) if older else ""
    if not prev:
        raise RuntimeError(
            f"could not determine the previous version: no versions.*.current "
            f"and no entry below v{new_version} in the FBC"
        )

    new_entry, prev_entry = entries[new_version], entries[prev]

    components = []
    to_images: list[str] = []
    warnings: list[str] = []
    for name, repo_name, _vkey in COMPONENTS:
        to_digest = new_entry["digests"].get(repo_name)
        from_digest = prev_entry["digests"].get(repo_name)
        if to_digest:
            to_image = f"{stage_reg}/cert-manager/{repo_name}@{to_digest}"
            to_images.append(to_image)
        else:
            to_image = ""
            warnings.append(f"{name}: no {repo_name} image in the v{new_version} FBC entry")
        if from_digest:
            from_image = f"{prod_reg}/cert-manager/{repo_name}@{from_digest}"
        else:
            from_image = ""
            warnings.append(f"{name}: no {repo_name} image in the v{prev} FBC entry")
        components.append({"name": name, "from_image": from_image, "to_image": to_image})

    bundle_digest = ""
    bundle_image = new_entry.get("image") or ""
    if "@" in bundle_image:
        bundle_digest = bundle_image.split("@", 1)[1]

    # Metadata-only sanity check against the stage registry (non-fatal).
    warnings += _stage_sanity_check(to_images)

    return {
        "previous_version": prev,
        "bundle_digest": bundle_digest,
        "components": components,
        "source_index": source_index,
        "warnings": warnings,
    }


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
