# Z-Stream scripts (ART path)

| Script | Purpose |
|--------|---------|
| `validate-release-state.sh` | Validate state files against the v2 schema; `--expect-invalid` proves the template is refused |
| `tag-collision-check.sh` | Verify proposed registry tags are unused (before version bump) |
| `lib/common.sh` | Shared helpers (`require_live_state`, `state_get`, `state_list`, `replace_in_file`) |
| `art/check-art-files.sh` | Step 3 — `Containerfile.art` (+ operator `bundle/art.yaml`, `bundle/image-references`) on every branch |
| `art/check-ocp-build-data.sh` | Step 4 — compare ocp-build-data `art_branch` with the state file; exit 0 = no edit |
| `art/bump-operator-version.sh` | Step 2 — bump operator version on a new branch, tag check, open PR (never pushes the release branch) |
| `art/rebase-operand.sh` | Step 1 — z-stream rebase PR for an operand fork: merge the upstream patch tag into `release-X.Y` (jetstack-cert-manager#53 style) |
| `art/sync-operand-deps.sh` | Optional, after step 1 — refresh the operator's `go.mod`/`go.sum`/vendor for the rebased operand, open its own PR (bump-operator-version.sh only edits version strings) |
| `art/run-qe.sh` | QE after stage is green: verify → CVE compare → upgrade paths → e2e (see [`art/README.md`](art/README.md)) |

Shipment digest check and `/release` land in CM-1543 Tasks 5–6.

The prep scripts (`check-*`, `bump-operator-version.sh`) take `--state releases/<release>/release-state.yaml`, refuse
files with `<PLACEHOLDER>` values or `schema_version` ≠ `"2"`, and need
[mikefarah `yq` v4](https://github.com/mikefarah/yq).

## Operand rebase PR (`art/rebase-operand.sh`)

Rebases an operand fork's release branch onto a newer upstream **patch** of the
same `X.Y` line, the way
[openshift/jetstack-cert-manager#53](https://github.com/openshift/jetstack-cert-manager/pull/53)
was done: branch `rebase-<tag>-<jira>` from `origin/release-X.Y`, one `--no-ff`
merge of the upstream tag (downstream `<carry>` commits are kept), then a PR
with the upstream changelog, summary, carried commits, compare link and Jira.

```bash
# one-time: a clone of the fork with your fork as a push remote
git clone -b release-1.20 https://github.com/openshift/jetstack-cert-manager.git ~/src/jetstack-cert-manager
git -C ~/src/jetstack-cert-manager remote add fork git@github.com:<you>/jetstack-cert-manager.git

scripts/art/rebase-operand.sh --component cert-manager --to v1.20.5 \
  --repo-dir ~/src/jetstack-cert-manager --base-branch release-1.20 \
  --jira CM-1541 --operator-version 1.20.2 --push-remote fork --dry-run   # preview
# drop --dry-run to push the branch and open the PR (gh, or a printed compare URL)
```

- Refuses a different minor (`v1.21.x` on `release-1.20`), an older/equal tag,
  a missing tag, a dirty checkout or an existing branch. A tag already merged
  is a no-op (exit 0).
- On a merge conflict it aborts, lists the files, cleans up and exits 1 — it
  never resolves conflicts.
- Pushes only the rebase branch; never the release branch.
- `--component istio-csr` works too, but istio-csr is normally handled with
  dependency-bump PRs.
- Offline tests: `scripts/art/test-rebase-operand.sh`.

## Sync operand deps (`art/sync-operand-deps.sh`)

The one gap between an operand rebase and the operator's own version bump:
`rebase-operand.sh` only touches the operand's **fork**, and
`bump-operator-version.sh` only edits version strings (Makefile/CSV/package) —
neither one refreshes the operator's vendored Go dependency on that operand.
`sync-operand-deps.sh` closes that gap: on a new branch off the operator's
release branch it runs `go get <module>@<tag>`, `go mod tidy`, `go mod vendor`
(only if a `vendor/` dir exists), verifies the result, builds (`go build
./...`, `--no-build-check` to skip), commits and opens its own PR.

```bash
sync-operand-deps.sh --component cert-manager --to v1.19.7 \
  --repo-dir ~/src/cert-manager-operator --operator-branch cert-manager-1.19 \
  --push-remote fork --jira CM-1541 --dry-run   # preview
# drop --dry-run to push the branch and open the PR (gh, or a printed compare URL)
```

- `--component` is `cert-manager` (`github.com/cert-manager/cert-manager`) or
  `istio-csr` (`github.com/cert-manager/istio-csr`); `--state` can supply
  `--operator-branch`/`--to`/`--jira` from a release-state.yaml instead.
- Already at `--to`: prints `already pinned` and exits 0 — safe to run even
  when there was nothing to sync.
- Refuses a dirty checkout or an existing branch; a build failure after
  vendoring aborts and restores the checkout — nothing broken is ever committed.
- Pushes only the sync branch; never the release branch. Never edits the
  Makefile, CSV or package file — that stays `bump-operator-version.sh`'s job.
- Only needed when Step 0 actually rebased that operand's fork for this
  z-stream; most CVE-only z-streams never touch it.
- Offline tests: `scripts/art/test-sync-operand-deps.sh`.

## Prep checks

```bash
STATE=releases/cm-1.19.3/release-state.yaml

# Step 3 — ART files. Local clones are optional (otherwise GitHub API; set GITHUB_TOKEN to avoid rate limits)
scripts/art/check-art-files.sh --state "$STATE" \
  --repo-dir cert-manager-operator=~/src/cert-manager-operator

# Step 4 — ocp-build-data (shallow-clones art_branch unless --obd-dir is given). Never opens a PR.
scripts/art/check-ocp-build-data.sh --state "$STATE" [--obd-dir ~/src/ocp-build-data]

# Step 2 — operator version bump PR. Try --dry-run first.
scripts/art/bump-operator-version.sh --state "$STATE" \
  --repo-dir ~/src/cert-manager-operator --push-remote <your-fork-remote> --dry-run
```

`bump-operator-version.sh` edits `Makefile` (`DEFAULT_VERSION`),
`config/manager/manager.yaml` (`OPERATOR_IMAGE_VERSION`), both CSVs (name,
version, `olm.skipRange`, `replaces`) and `bundle/cert-manager-operator.package.yaml`
(`currentCSV`). It works on branch `zstream/<release>-operator-version`, pushes
only that branch, and opens the PR with `gh` (or prints the compare URL).
If `operator_branch` is already at the new version it prints `already X.Y.Z`
and exits 0. It runs `tag-collision-check.sh` for every component whose tag
changes (needs `skopeo` + registry login; `--skip-tag-check` to bypass).

## Tag collision check

```bash
./scripts/tag-collision-check.sh \
  --map jetstack-cert-manager-rhel9=v1.19.6-2,cert-manager-operator-rhel9=v1.19.3
```

Requires `skopeo`, `jq`, and registry login to `registry.redhat.io` when checking prod tags.

## Removed (Konflux / CM-1510)

The following were removed from this repo; ART builds do not use Konflux RPAs, Tekton version bumps, or `fetch-digests` in this workspace:

- `bump-rpa-tags.sh`, `bump-releaseplan-versions.sh`, `bump-tekton-versions.sh`, `fetch-digests.sh`

See [`ART-COMPLETE-AUTOMATION.md`](../ART-COMPLETE-AUTOMATION.md) for the supported path.
