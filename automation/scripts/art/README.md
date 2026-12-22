# ART scripts

`run-qe.sh` is the QE step after ART stage is green. Order: **verify** → **CVE compare** → **upgrade paths** (all clusters in parallel) → **e2e** (all clusters that passed upgrade, in parallel). It writes `releases/<release>/qe-report.md` and `releases/<release>/cve-compare/`. It does not launch a cluster, and it does not approve or merge.

The dashboard QE panel drives the same steps as sub-stages: Compare CVEs → Verify → Upgrade path (first OCP / AWS + last OCP / GCP, both with `--no-cleanup`) → e2e (per cluster, each unlocking after its own upgrade). The **Get stage images** button (`qe-inputs/resolve-stage-images` API) extracts `catalog.yaml` from a pasted ART FBC index and autofills the staged `to` digests, the previous prod `from` digests, and the bundle digest. `run-e2e.sh` wraps `make test-e2e` with the platform-correct Ginkgo filter (`--platform aws|gcp --kubeconfig <path> --repo-dir <operator checkout>`). Cluster kubeconfigs and platforms live in `release-state.yaml → qe.clusters`.

| Script | Role |
|--------|------|
| `verify-staged-release.sh` | Offline bundle, FBC index, channel, and image checks (`RELEASE_REPO`). Cross-checks the staged bundle digest against the ART FBC index; repo-side checks (channel entry, `images_digest.conf`) are WARN-only pre-GA. |
| `verify-release.sh` | State-driven wrapper: renders the temp `qe-catalog` worktree (`render-qe-catalog.sh`), then runs `verify-staged-release.sh` against it with the FBC index from the state. Run this **before** the upgrade tests. |
| `render-qe-catalog.sh` | Renders the pre-GA temp catalog (channel.yaml entry + `bundle-v<VERSION>.yaml` per OCP version) into `releases/<release>/qe-catalog`. |
| `compare-cves.sh` | Trivy prod vs staged image compare (upstream copy in this folder). |
| `compare-release-cves.sh` | Runs `compare-cves.sh` for each component; keeps **fixed CVE IDs only**. |
| `test-upgrade-paths.sh` | Cluster upgrade paths from prod catalog to staged index. |
| `run-qe-upgrade.sh` | Upgrade-path wrapper; consumes the `qe-catalog` worktree rendered by the Verify step. |
| `run-qe.sh` | verify → CVE compare → upgrade → e2e. |

### CVE compare inputs

Set `versions.*.current` and `versions.*.new` in the state file. The script compares:

`registry.redhat.io/cert-manager/<image>:<current>` → `registry.stage.redhat.io/cert-manager/<image>:<new>`

Components: operator, jetstack, acmesolver (jetstack tag), istio-csr. Unchanged tags are skipped.

After a release has shipped, stage images may be gone. Use prod digests from the prior and new bundle `relatedImages`:

```yaml
cve_compare:
  post_release: true
  components:
    - name: cert-manager-operator
      from: registry.redhat.io/...@sha256:<1.18.1 digest>
      to: registry.redhat.io/...@sha256:<1.18.2 digest>
```

During a live stage QE, omit `post_release` and set `versions.*.current` / `new` tags (stage uses `registry.stage.redhat.io`).

Override registries or image pullspecs:

```yaml
cve_compare:
  prod_registry: registry.redhat.io
  stage_registry: registry.stage.redhat.io
  components:
    - name: cert-manager-operator
      from: registry.redhat.io/cert-manager/cert-manager-operator-rhel9:v1.18.1
      to: registry.stage.redhat.io/cert-manager/cert-manager-operator-rhel9:v1.18.2
```

### Outputs under `releases/<release>/`

| Path | Content |
|------|---------|
| `cve-compare/<component>/fixed-cves.txt` | Fixed CVE IDs for that component |
| `cve-compare/fixed-cves-merged.txt` | Sorted union of all fixed CVE IDs |
| `cve-compare/fixed-cves-by-component.yaml` | Per-component lists |
| `qe-report.md` | verify, CVE compare, and cluster results |

```bash
./scripts/art/compare-release-cves.sh --state releases/cm-1.18.2/release-state.yaml
./scripts/art/run-qe.sh --state releases/cm-1.18.2/release-state.yaml
./scripts/art/run-qe.sh --state releases/cm-1.18.2/release-state.yaml --skip-cve-compare
./scripts/art/run-qe.sh --state releases/cm-1.18.2/release-state.yaml --only-cluster 4.17-aws
```

### Manual commands (same as `run-qe.sh`)

Upgrade path (`RELEASE_REPO` = `cert-manager-operator-release` checkout):

```bash
export KUBECONFIG=/path/to/kubeconfig
export RELEASE_REPO=/path/to/cert-manager-operator-release
./scripts/art/test-upgrade-paths.sh \
  --staged-index-image quay.io/.../cert-manager-operator-index-4-21@sha256:... \
  --channel stable-v1.18 \
  --catalog-dir catalogs/v4.21/catalog/openshift-cert-manager-operator
```

e2e from `cert-manager-operator`:

```bash
export KUBECONFIG=/path/to/kubeconfig
make test-e2e E2E_GINKGO_LABEL_FILTER='"Platform: isSubsetOf {AWS,Generic} && CredentialsMode: isSubsetOf {Mint} && !Feature:ServiceMesh && !TechPreview"'

make test-e2e E2E_GINKGO_LABEL_FILTER='"Platform: isSubsetOf {GCP,Generic} && CredentialsMode: isSubsetOf {Mint} && !TechPreview"'
```

Requires `trivy`, `jq`, `podman`, `go`, and registry login for prod and stage. CVE compare failure does not block cluster QE; the report records the status.