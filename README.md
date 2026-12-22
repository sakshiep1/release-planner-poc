# Cert-Manager Release Planner & Z-Stream Automation

One web dashboard for cert-manager-operator z-stream releases:

- **Release Planner** tabs (CVE Matrix, Effort Summary, Release Plan, Report):
  find the CVEs affecting each release branch (from Jira), classify how hard
  each fix is, estimate effort and suggest a release schedule.
- **Z-Stream Automation** tab: a guided, step-by-step release (rebase check →
  tracker → CVEs → release-state.yaml → version bump PR → ART prep checks →
  ART handoff → QE → shipment MR → production). It runs the scripts in
  [`automation/`](automation/README.md) and shows their logs live.

**Jira:** CM-1217, CM-1543 | **Epic:** CM-1143

## Repository layout

```
release-planner-poc/
├── src/            # FastAPI backend (API, pipeline, Jira, script runner)
├── web/            # React dashboard
├── scripts/        # dashboard helpers (check_rebase.py, analyze_cve_comments.py)
├── automation/     # ART release automation: scripts/art/*.sh, schema/, releases/, skills/
├── tests/          # pytest
├── config.json.template   # copy to config.json (git-ignored, holds tokens)
└── releases.yaml   # release branches, Jira JQL, effort/urgency rules
```

## 1. One-time setup

### 1.1 Tools

| Tool | Needed for |
|------|------------|
| Python 3.10+, Node.js 18+ / npm, `git` | backend, dashboard |
| `yq` — **mikefarah v4** (`yq --version` must say mikefarah) | every ART script |
| `jq` | ART scripts |
| `gh` (GitHub CLI, run `gh auth login` **once**, separately from `config.json`) | required to open PRs automatically (rebase PR, sync-operand-deps PR, version bump PR); without `gh` authenticated, each script prints a compare URL to open the PR by hand instead |
| `skopeo` + `skopeo login registry.redhat.io` | tag collision check in the version bump |
| `trivy`, `podman`, `go`, `oc` | QE step only |

The Z-Stream tab shows a red banner if a required tool is missing.

### 1.2 Install

```bash
git clone git@github.com:sakshiep1/release-planner-poc.git
cd release-planner-poc
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
(cd web && npm install)
```

### 1.3 Configure

```bash
cp config.json.template config.json     # git-ignored — never commit it
```

| `config.json` key | What to put |
|-----|-------------|
| `jira.email`, `jira.api_token` | Red Hat Jira email + Atlassian API token |
| `zstream.credentials.github_token` | GitHub token for **reads only** — avoids API rate limits on the rebase check and ART file check. It does **not** let any script open a PR; see [GitHub auth](#github-auth-reads-vs-pr-writes) below |
| `zstream.repo_dirs.cert-manager-operator` | Clone of `openshift/cert-manager-operator` (version PR, ART file check) |
| `zstream.repo_dirs.jetstack-cert-manager` | Clone of `openshift/jetstack-cert-manager` (Raise rebase PR) |
| `zstream.repo_dirs.ocp-build-data` | Optional clone of `openshift-eng/ocp-build-data` |
| `zstream.repo_dirs.cert-manager-operator-release` | Clone of `cert-manager-operator-release` (QE step) |
| `zstream.fork_remote` | Remote name pointing at **your fork** in those clones (default `fork`) |
| `zstream.go_versions` | Go per branch, e.g. `"cert-manager-1.20": "1.26"` (ocp-build-data `group.yml` → `vars.GO_LATEST`) |
| `zstream.safe_mode` | `true` = all scripts dry-run (nothing pushed, no PR/Jira); `false` for a real release |

#### GitHub auth: reads vs PR writes

These are two separate, unrelated credentials — setting one does **not** set up the other:

| | `zstream.credentials.github_token` (config.json) | `gh auth login` (machine-wide) |
|---|---|---|
| Used for | GitHub **API reads**: the rebase check's version lookups, the ART file check | **Everything that opens a PR**: rebase PR, sync-operand-deps PR, version bump PR |
| Set via | `config.json` → injected as the `GITHUB_TOKEN` env var by the script runner | `gh auth login` once on the machine running the dashboard/scripts — independent of this repo |
| Without it | GitHub API calls fall back to unauthenticated rate limits (~60/hr) — the rebase check may show "unknown" | The script still does the merge/edit/commit locally, then **prints a compare URL** to open the PR by hand instead of calling `gh pr create` |

So a fully unattended release (no manual "open this PR" step) needs **both**:
`zstream.credentials.github_token` set in `config.json` for reads, **and**
`gh auth login` run once for the account that should open PRs.

In `releases.yaml` set `jira.enabled: true` and `active: true` for your branches.

Clone the work repos with your fork as a push remote (repeat for `jetstack-cert-manager`):

```bash
git clone https://github.com/openshift/cert-manager-operator.git ~/src/cert-manager-operator
git -C ~/src/cert-manager-operator remote add fork git@github.com:<your-github-user>/cert-manager-operator.git
```

> Jira Vulnerability tickets are security-restricted. If the CVE Matrix stays
> empty, ask your Jira admin for access to the CM project's security level.

## 2. Run

```bash
make dev          # backend :8000, UI http://localhost:5173  (API docs: :8000/docs)
```

## 3. Release Planner tabs

1. Pick a branch in the header (inactive ones are greyed; enable in `releases.yaml` + **Sync Branches**). **CVE Matrix**, **Release Plan** and **Report** all follow this selection.
2. **Analyze Branch** — Jira Vulnerability tickets for that branch → `analyze-cve` enrichment (if `CURSOR_API_KEY` is set) → fix type + effort. Fills the **CVE Matrix**; click a row for details.
3. **Generate Plan** — schedule from those CVEs (urgency rules in `releases.yaml`) → **Release Plan** / **Report** tabs, filtered to the selected branch.
4. **Discover from Jira** — attaches Jira PR links / rebase stories to CVEs already found.

### How effort is calculated

Each (CVE, branch) pair gets hours by fix type (`effort_defaults` in `releases.yaml`):
version bump **3h**, trivial backport **8h**, non-trivial backport **20h**, needs review **28h**
(×1.2 if CVSS ≥ 9). **Branch effort (days) = sum of hours × `testing_overhead_multiplier` ÷ 8.**
The same pair is counted once per branch it affects.

CVEs with no `analyze-cve` data (no dependency type, no fixed/current version — true for
Jira-only discovery) are classified **NEEDS_REVIEW**, the largest size, so the total can look
very high until **Analyze Branch** is run with `CURSOR_API_KEY` set. The Report tab shows a
warning with how many pairs are still unanalyzed.

### Restarting or deleting a z-stream

On the Z-Stream tab's **Overview** step: **Restart (keep versions)** resets every step to
not started but keeps the rebase-check versions and selected CVEs; **Restart (clear
everything)** also clears those and the saved release-state.yaml text; **Delete automation**
removes the run so you can start that version from scratch. None of these touch PRs, pushed
branches, Jira tickets, or files already written to disk.

## 4. Running a z-stream (Z-Stream Automation tab)

Click **Start automation**, enter the operator version (`1.20.2`) and release branch (`cert-manager-1.20`); channel, previous version and replaces fill in automatically. Each step unlocks when the previous required step is done:

| Step | You | Runs |
|------|-----|------|
| 0 · Rebase Check *(optional)* | **Check rebase**; if a patch exists, **Raise rebase PR** | `scripts/check_rebase.py` (newer upstream **patch** on the same X.Y line); `automation/scripts/art/rebase-operand.sh` (merges it into `jetstack-cert-manager` `release-X.Y`, opens the PR) |
| 1 · Release Tracker | — (created with the run) | optional Jira tracker |
| 2 · Select & Analyze CVEs | search Jira, tick CVEs, analyze | chai-bot prompt |
| 3 · release-state.yaml | generate, review, save | writes `automation/releases/cm-X.Y.Z/release-state.yaml` and validates it |
| 4 · Version Bump | *(optional)* **Sync deps** if step 0 rebased an operand, then **Open version PR** | `sync-operand-deps.sh` (new branch, `go get`/`mod tidy`/`mod vendor`, build check, PR) *(optional)*; `bump-operator-version.sh` (new branch, Makefile/CSV/package bump, tag check, PR) |
| 5 · ART Prep | run both checks | `check-art-files.sh`, `check-ocp-build-data.sh` |
| 6–7 · ART handoff / Build & Stage | ask ART to build; mark done | manual |
| 8 · QE Validation | fill the QE form (imported from release-state.yaml + the per-OCP FBC index images from the shipment MR), click **Get stage images** to autofill the compare pairs from the FBC, then run each sub-step | `compare-release-cves.sh` → `verify-release.sh` (renders the per-release `qe-catalog` temp catalog from `qe.bundle_digest`, then verifies it offline — bundle digest + channel head cross-checked against the ART FBC index from the shipment MR) → `run-qe-upgrade.sh` (first OCP/AWS + last OCP/GCP, `--no-cleanup`, reusing the same `qe-catalog` worktree) → `run-e2e.sh` (per cluster, after its own upgrade) |
| 9 · Shipment MR | run | `check-shipment-mr.sh` |
| 10 · Production | mark done when ART ships | manual |

**Safe mode** (green banner, default) runs everything as a dry run. Do a full dry run first, then set `zstream.safe_mode: false` and restart the backend for the real release.

## 5. Troubleshooting

| Symptom | Fix |
|---------|-----|
| "Missing required tooling" banner | install mikefarah `yq` v4, `jq`, `git` |
| "Script not found" | `zstream.scripts_repo_path` must be `automation`; set the `zstream.repo_dirs.*` clones |
| Rebase check "unknown" / GitHub 403 | rate limit — set `zstream.credentials.github_token` |
| CVE Matrix empty | click **Analyze Branch**; check `jira.enabled` and Jira security access |
| "Raise rebase PR" disabled | set `zstream.repo_dirs.jetstack-cert-manager` and add the `fork` remote there |
| Version PR: "uncommitted changes" | clean the operator clone (`git status`) |

## 6. Reference

### Z-stream rebase check (stage 0)

`scripts/check_rebase.py` reads the cert-manager / istio-csr versions pinned in the
operator `Makefile` on the release branch and looks for a newer upstream **patch**
release on the same `X.Y` line — a z-stream never changes the minor. For
`cert-manager-1.18` pinning `v1.18.6` / `v0.14.2`, only `v1.18.*` / `v0.14.*` tags are
candidates. A newer minor (e.g. `v1.21.3`) is printed as information only and is
never written to the release tracker.

`zstream.rebase_repos.<name>.minor` in `config.json` overrides the line; leave it
`""` to use the pinned version's line. Set `GITHUB_TOKEN` (or
`zstream.credentials.github_token`) to avoid GitHub API rate limits.

```bash
python3 scripts/check_rebase.py --config config.json --branch cert-manager-1.18
```

When a patch is available, the row shows **Raise rebase PR**. It runs
`automation/scripts/art/rebase-operand.sh`, which merges the
upstream tag into the operand fork's `release-X.Y` on a new branch and opens a
PR shaped like
[jetstack-cert-manager#53](https://github.com/openshift/jetstack-cert-manager/pull/53).
Configure in `config.json`:

| Key | Meaning |
|-----|---------|
| `zstream.repo_dirs.jetstack-cert-manager` | Local clone of `openshift/jetstack-cert-manager` |
| `zstream.fork_remote` | Remote in that clone pointing at your fork (default `fork`) |
| `zstream.rebase_pr_components` | Components with a button (default `["jetstack"]`; istio-csr normally uses dependency-bump PRs) |

In safe mode the button runs `--dry-run` (previews the merge, opens nothing).
A real rebase PR marks the CVE analysis for re-check.

### Sync operand deps (step 4, optional)

`rebase-operand.sh` only rebases the operand's **fork**; `bump-operator-version.sh`
(step 4's "Open version PR") only edits version strings (Makefile, CSVs,
package file) — neither refreshes the operator's own Go dependency on that
operand. `sync-operand-deps.sh` is the one step that closes that gap: it runs
`go get`/`go mod tidy`/`go mod vendor` for the rebased component on a new
branch off the operator's release branch, verifies the result (including a
`go build ./...` check), and opens its own PR.

It only shows a target once step 0's rebase check found a same-line patch for
that component — most CVE-only z-streams never need it. In safe mode it runs
`--dry-run` (previews the dependency bump, discards it, opens nothing).

### Jira credentials (`config.json`)

```json
"jira": {
  "url": "https://redhat.atlassian.net",
  "email": "your-redhat-email@redhat.com",
  "api_token": "your-atlassian-api-token"
}
```

Also set `jira.enabled: true` in `releases.yaml`. Environment variables (`JIRA_EMAIL`, `JIRA_TOKEN`, `JIRA_BASE_URL`) override `config.json` if set.

Set `CURSOR_API_KEY` (env, or `scanner.cursor_api_key`) for `analyze-cve` enrichment; it also needs `pip install cursor-sdk` and the ai-helpers `compliance:analyze-cve` skill. `govulncheck` (`go install golang.org/x/vuln/cmd/govulncheck@latest`) is optional for the delta scan.

### Automation scripts without the dashboard

Every step's script also runs on its own from `automation/` — see
[automation/README.md](automation/README.md) and
[automation/scripts/README.md](automation/scripts/README.md).

### CLI and evidence import

```bash
python -m src.cli.main config show
python -m src.cli.main import <path/to/analyze-cve-evidence-dir>
python -m src.cli.main classify && python -m src.cli.main estimate && python -m src.cli.main plan
python -m src.cli.main report --output release-plan.md
```

## Architecture

```
Input Sources           Processing Pipeline          Output
─────────────          ────────────────────         ──────
Jira Vuln JQL   ──►    Jira Discovery (primary)──►  SQLite DB
govulncheck     ──►    Delta Scanner           ──►      │
evidence.json   ──►    Evidence Importer        ──►     ▼
releases.yaml   ──►    Config Loader            ──►  FastAPI API ──► React Dashboard
                       Fix Classifier           ──►  CLI Reports
                       Effort Estimator         ──►  Markdown Report
                       Plan Generator           ──►
```

## Configuration

Edit `releases.yaml` to configure:
- Release branches and OCP version mappings
- Support windows (start/end dates, EUS flag)
- CVE analysis filters (`scanner.min_cve_year`, `max_analyze_per_branch`, `analyze_cve_allowlist`)
- Effort estimation defaults (hours per fix type)
- Urgency rules (SLA days for CRITICAL/HIGH CVEs)

Set `CURSOR_API_KEY` in your shell for Full Analysis. Leave `scanner.cursor_api_key` empty in `config.json`.

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/branches` | GET | List release branches |
| `/api/v1/branches/sync` | POST | Sync branches from config |
| `/api/v1/cves` | GET | List CVEs |
| `/api/v1/cves/{cve_id}` | GET | CVE detail with evidence |
| `/api/v1/matrix` | GET | CVE-branch applicability matrix |
| `/api/v1/plan` | GET | Current release plan |
| `/api/v1/plan/generate` | POST | Generate release plan |
| `/api/v1/effort` | GET | Effort summary per branch |
| `/api/v1/report` | GET | Markdown report |
| `/api/v1/scans/import` | POST | Import cached evidence |
| `/api/v1/scans/run` | POST | Trigger scan (`jira`, `govulncheck`, or `full`) |
| `/api/v1/zstream/preflight` | GET | Tool check, safe mode, automation path |
| `/api/v1/zstream/runs` | GET / POST | List / create z-stream runs |
| `/api/v1/zstream/runs/{version}` | GET | Run with all stages |
| `/api/v1/zstream/runs/{version}/stages/{stage}/run` | POST | Run a stage's script (`sub_key`, `force`, `extra_args`) |
| `/api/v1/zstream/runs/{version}/stages/{stage}/log` | GET | Stage log (`?sub_key=`) |
| `/api/v1/zstream/runs/{version}/release-yaml` | GET / PUT | Read / save release-state.yaml |
| `/api/v1/zstream/runs/{version}/release-yaml/generate` | POST | Generate release-state.yaml from the run |
| `/api/v1/zstream/runs/{version}/reset` | POST | Restart (`?keep_versions=false` also clears versions/CVEs/YAML) |
| `/api/v1/zstream/runs/{version}` | DELETE | Delete the run so the version can be started again |
| `/api/v1/plan?branches=a,b` | GET | Filter the release plan to specific branches |
| `/api/v1/report?branches=a,b` | GET | Filter the markdown report to specific branches |

## Testing

```bash
python -m pytest tests/ -v                          # backend + rebase check
bash automation/scripts/art/test-rebase-operand.sh  # rebase PR script (offline)
bash automation/scripts/art/test-sync-operand-deps.sh # sync-operand-deps.sh (offline)
(cd web && npm run build)                           # frontend type-check
```

## Tech Stack

- **Backend:** Python 3.10+, FastAPI, SQLAlchemy (async), SQLite
- **Frontend:** React, TypeScript, Vite, Tailwind CSS
- **CLI:** Click
- **CVE Discovery:** Jira Vulnerability tickets (primary) + govulncheck (delta)
- **Evidence Format:** Compatible with OAPE-390 compliance plugin output
