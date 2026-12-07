# Z-Stream Release Automation (ART path)

Workspace for cert-manager z-stream release automation: **schema v2** (ART phases),
live `release-state.yaml` per release, ART scripts and Cursor skills.

> This folder is the `automation/` part of **release-planner-poc** (previously
> the separate `sujkini/z-stream-automation` repo). The dashboard's Z-Stream
> tab runs these scripts — see the [top-level README](../README.md). All
> commands below are run from this folder: `cd automation`.

**Epic:** [CM-1509](https://redhat.atlassian.net/browse/CM-1509) / [CM-1143](https://redhat.atlassian.net/browse/CM-1143)  
**Automation plan:** [ART-COMPLETE-AUTOMATION.md](ART-COMPLETE-AUTOMATION.md)

## Schema v2 (CM-1543 Task 1)

| File | Role |
|------|------|
| `schema/release-state.schema.yaml` | Validates ART phase machine (`schema_version: "2"`) |
| `schema/release-state.template.yaml` | Placeholders — copy to start a release |
| `releases/cm-X.Y.Z/release-state.yaml` | Live state for one z-stream |
| `examples/release-state.demo-*.yaml` | Demos for `/zstream-status` |

ART top-level fields: `art_group`, `art_branch`, `channels`, `ocp_versions`, `shipment_mr_url`, `qe_report`.
Optional QE inputs: `qe` (clusters, kubeconfig paths, staged index) and `cve_compare` — see `scripts/art/README.md`.

Phases: `art_contract`, `cve_prs`, `version_bump`, `art_files`, `ocp_build_data`, `art_build`, `dashboard`, `stage_release`, `stage_green`, `qe`, `shipment_mr`, `prod`, `jira`.

## Layout

```
automation/
├── ART-COMPLETE-AUTOMATION.md          # ART /release task plan
├── README.md
├── schema/                             # release-state schema v2 + template
├── releases/                           # live release-state.yaml per release
├── examples/                           # demo state files
├── skills/
│   └── zstream-status/SKILL.md
└── scripts/
    ├── README.md
    ├── lib/common.sh
    ├── validate-release-state.sh       # schema v2 validation (Task 1)
    ├── tag-collision-check.sh          # reused by the version bump
    └── art/
        ├── check-art-files.sh          # prep: step 3 (Task 3)
        ├── check-ocp-build-data.sh     # prep: step 4 (Task 3)
        ├── bump-operator-version.sh    # prep: step 2 (Task 3)
        ├── rebase-operand.sh           # operand fork rebase PR (jetstack-cert-manager)
        ├── test-rebase-operand.sh      # offline tests for rebase-operand.sh
        ├── sync-operand-deps.sh        # optional: refresh operator go.mod/vendor after an operand rebase
        ├── test-sync-operand-deps.sh   # offline tests for sync-operand-deps.sh
        ├── run-qe.sh                   # QE (Task 4)
        ├── compare-release-cves.sh
        ├── verify-staged-release.sh
        ├── test-upgrade-paths.sh
        └── check-shipment-mr.sh        # shipment digest check (Task 5)
```

`/release` runner skill: `skills/zstream-release` (Task 6).

## Validate a state file

```bash
scripts/validate-release-state.sh releases/cm-1.19.3/release-state.yaml        # must be VALID
scripts/validate-release-state.sh --expect-invalid schema/release-state.template.yaml  # must be REFUSED
```

Requires `yq` (mikefarah v4) and `python3 -m pip install jsonschema`.

## Prep checks (scripts/art)

See [scripts/README.md](scripts/README.md). All read the live state file and refuse the template.

## Start a release

The dashboard writes this file for you (Z-Stream tab → step 3). By hand:

```bash
cd automation
RELEASE=cm-1.19.3
mkdir -p "releases/${RELEASE}"
cp schema/release-state.template.yaml "releases/${RELEASE}/release-state.yaml"
# Fill every <PLACEHOLDER>
```

## Status skill

```bash
mkdir -p ~/.cursor/skills
cp -a skills/zstream-status ~/.cursor/skills/
```

```text
/zstream-status                  # list live releases under releases/
/zstream-status cm-1.18.3        # only works after that specific state exists
/zstream-status --demo           # optional: use examples/demo-in-progress
```

If no live release exists yet, say so and point to the template.
Do **not** treat template placeholders as a real release.

## ART release automation

The complete `/release` vision and task list are in [`ART-COMPLETE-AUTOMATION.md`](ART-COMPLETE-AUTOMATION.md).

After ART stage is green, run QE:

```bash
./scripts/art/run-qe.sh --state releases/cm-X.Y.Z/release-state.yaml
```

Details: `scripts/art/README.md`. QE logs and CVE compare output under `releases/<release>/` are gitignored.

Before bumping tags, use `./scripts/tag-collision-check.sh` (see `scripts/README.md`).

## Tickets

| Ticket | Deliverable |
|--------|-------------|
| CM-1508 | Original state schema (superseded by v2 for ART) |
| CM-1543 Task 1 | ART schema + demos + `validate-release-state.sh` |
| CM-1543 Task 2 | zstream-status prints ART steps + next action; template refused |
| CM-1543 Task 3 | `scripts/art/` prep checks (ART files, ocp-build-data, version bump PR) |
| CM-1543 Task 4 | `scripts/art/run-qe.sh` (verify → CVE compare → upgrade → e2e) |
| CM-1543 Tasks 5–7 | `check-shipment-mr.sh`, `/release` skill, docs |
