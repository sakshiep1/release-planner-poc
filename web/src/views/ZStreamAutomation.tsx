import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../services/api";
import type {
  ReleaseBranch,
  ZStreamAvailableVersion,
  ZStreamPreflight,
  ZStreamRun,
  ZStreamRunSummary,
} from "../types";
import CreateRunForm from "./CreateRunForm";
import CveSelectionPanel from "./CveSelectionPanel";
import QeValidationPanel from "./QeValidationPanel";
import RebaseCheckPanel from "./RebaseCheckPanel";
import ReleaseYamlPanel from "./ReleaseYamlPanel";
import VersionBumpPanel from "./VersionBumpPanel";
import StageCard from "./StageCard";
import { btnGhost, btnPrimary, btnWarn, jiraUrl, statusBadge } from "./zstreamUi";

type LiveLogs = Record<string, string[]>;

const logKey = (stageKey: string, subKey: string) =>
  subKey ? `${stageKey}:${subKey}` : stageKey;

/** Per-version run metadata, shown on the Overview step. */
function RunHeader({ run, jiraBaseUrl }: { run: ZStreamRun; jiraBaseUrl: string }) {
  const cell = (label: string, value: React.ReactNode) => (
    <div className="bg-terminal-bg/50 rounded px-2 py-1.5">
      <div className="text-terminal-muted text-[10px] uppercase">{label}</div>
      <div className="text-xs text-terminal-text font-mono truncate">{value || "—"}</div>
    </div>
  );

  return (
    <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
      {cell("Version", run.version)}
      {cell("Branch", run.branch_name)}
      {cell("Channel", run.channel)}
      {cell("Upstream", run.upstream_version)}
      {cell("CSV", run.csv_name)}
      {cell("Replaces", run.replaces_csv)}
      {cell("OCP targets", run.ocp_versions.join(", "))}
      {cell(
        "Jira",
        run.jira_key ? (
          <a
            href={jiraUrl(jiraBaseUrl, run.jira_key)}
            target="_blank"
            rel="noopener noreferrer"
            className="text-purple-400 hover:underline"
          >
            {run.jira_key}
          </a>
        ) : (
          "—"
        ),
      )}
    </div>
  );
}

/** Restart / delete this run's automation. Dashboard data only — never
 * touches PRs, pushed branches, Jira tickets or files already written. */
function RunLifecycle({
  run,
  onChanged,
  onDeleted,
}: {
  run: ZStreamRun;
  onChanged: () => void;
  onDeleted: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState<"reset" | "reset-all" | "delete" | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const prodComplete = run.status === "production_complete";

  const run_ = async (action: () => Promise<void>) => {
    setBusy(true);
    setErr(null);
    try {
      await action();
    } catch (e: any) {
      setErr(e.message || "Failed");
    } finally {
      setBusy(false);
      setConfirming(null);
    }
  };

  return (
    <div className="border border-terminal-border rounded-lg p-3 space-y-2">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div>
          <h3 className="text-xs font-bold text-terminal-muted uppercase tracking-wider">
            Restart or delete this automation
          </h3>
          <p className="text-[10px] text-terminal-muted mt-0.5">
            Only resets data in this dashboard — any PR, pushed branch, Jira ticket or
            file already written is untouched.
          </p>
        </div>
        <div className="flex gap-2 flex-wrap">
          <button
            className={btnGhost}
            disabled={busy}
            onClick={() => setConfirming(confirming === "reset" ? null : "reset")}
          >
            Restart (keep versions)
          </button>
          <button
            className={btnGhost}
            disabled={busy}
            onClick={() => setConfirming(confirming === "reset-all" ? null : "reset-all")}
          >
            Restart (clear everything)
          </button>
          <button
            className={btnWarn}
            disabled={busy || prodComplete}
            title={
              prodComplete
                ? "Production complete — shipped releases are kept and cannot be deleted"
                : undefined
            }
            onClick={() => setConfirming(confirming === "delete" ? null : "delete")}
          >
            Delete automation
          </button>
        </div>
      </div>

      {confirming === "reset" && (
        <div className="bg-terminal-yellow/10 border border-terminal-yellow/40 rounded px-3 py-2 text-xs space-y-2">
          <p>
            Sets every step back to <strong>not started</strong> and clears logs. Keeps the
            tracker (version, branch, Jira key) and the rebase-check versions / selected CVEs.
          </p>
          <div className="flex gap-2">
            <button
              className={btnWarn}
              disabled={busy}
              onClick={() => run_(async () => { await api.resetZStreamRun(run.version, true); onChanged(); })}
            >
              {busy ? "Restarting…" : "Confirm restart"}
            </button>
            <button className={btnGhost} onClick={() => setConfirming(null)}>Cancel</button>
          </div>
        </div>
      )}
      {confirming === "reset-all" && (
        <div className="bg-terminal-yellow/10 border border-terminal-yellow/40 rounded px-3 py-2 text-xs space-y-2">
          <p>
            Same as above, plus clears the rebase-check versions, selected CVEs, chai-bot
            prompt and the saved release-state.yaml text (the on-disk file is untouched
            until you regenerate it).
          </p>
          <div className="flex gap-2">
            <button
              className={btnWarn}
              disabled={busy}
              onClick={() => run_(async () => { await api.resetZStreamRun(run.version, false); onChanged(); })}
            >
              {busy ? "Restarting…" : "Confirm restart"}
            </button>
            <button className={btnGhost} onClick={() => setConfirming(null)}>Cancel</button>
          </div>
        </div>
      )}
      {confirming === "delete" && (
        <div className="bg-terminal-red/10 border border-terminal-red/40 rounded px-3 py-2 text-xs space-y-2">
          <p>
            Deletes this automation for v{run.version} entirely. You can start it again
            from scratch with the same version.
          </p>
          <div className="flex gap-2">
            <button
              className={btnWarn}
              disabled={busy}
              onClick={() => run_(async () => { await api.deleteZStreamRun(run.version); onDeleted(); })}
            >
              {busy ? "Deleting…" : "Confirm delete"}
            </button>
            <button className={btnGhost} onClick={() => setConfirming(null)}>Cancel</button>
          </div>
        </div>
      )}
      {err && <div className="text-terminal-red text-xs">{err}</div>}
    </div>
  );
}

/** Compact progress list on the Overview step. */
function RunOverview({
  run,
  jiraBaseUrl,
  onJump,
  onChanged,
  onDeleted,
}: {
  run: ZStreamRun;
  jiraBaseUrl: string;
  onJump: (stepKey: string) => void;
  onChanged: () => void;
  onDeleted: () => void;
}) {
  return (
    <div className="space-y-4">
      <RunHeader run={run} jiraBaseUrl={jiraBaseUrl} />
      {run.notes && (
        <div className="text-xs text-terminal-muted whitespace-pre-wrap bg-terminal-surface/30 border border-terminal-border rounded px-3 py-2">
          {run.notes}
        </div>
      )}
      <div className="border border-terminal-border rounded-lg divide-y divide-terminal-border/50">
        {run.stages.map((s) => (
          <button
            key={s.id}
            onClick={() => onJump(s.stage_key)}
            className="w-full flex items-center gap-3 px-3 py-2 text-left hover:bg-terminal-surface/50 transition"
          >
            <span className="text-xs text-terminal-text flex-1 truncate">
              {s.title}
              {s.sub_key && <span className="text-terminal-muted"> · {s.sub_key}</span>}
            </span>
            {s.optional && (
              <span className="text-[10px] text-terminal-muted uppercase">optional</span>
            )}
            {statusBadge(s.status)}
          </button>
        ))}
      </div>
      <RunLifecycle run={run} onChanged={onChanged} onDeleted={onDeleted} />
    </div>
  );
}

// Step sub-tabs within a version workspace.
const STEP_TABS: { key: string; label: string }[] = [
  { key: "overview", label: "Overview" },
  { key: "rebase_check", label: "0 · Rebase Check" },
  { key: "create_tracker", label: "1 · Release Tracker" },
  { key: "cve_selection", label: "2 · Select & Analyze CVEs" },
  { key: "release_yaml", label: "3 · release-state.yaml" },
  { key: "version_bump", label: "4 · Version Bump" },
  { key: "art_prep", label: "5 · ART Prep" },
  { key: "art_handoff", label: "6 · ART Handoff" },
  { key: "art_stage_builds", label: "7 · Build & Stage" },
  { key: "qe_validation", label: "8 · QE Validation" },
  { key: "shipment_mr", label: "9 · Shipment MR" },
  { key: "prod", label: "10 · Production" },
];

export default function ZStreamAutomation({
  branches,
  jiraBaseUrl,
  selectedVersion,
  selectedGroup = "",
  runs = [],
  onVersionsChange,
  availableVersions = [],
  onVersionDraft,
}: {
  branches: ReleaseBranch[];
  jiraBaseUrl: string;
  /** Version chosen in the global header; drives the whole tab. */
  selectedVersion: string;
  /** Release group (minor, e.g. "1.19") picked in the header dropdown. */
  selectedGroup?: string;
  /** All runs, used to list a group's existing automations. */
  runs?: ZStreamRunSummary[];
  onVersionsChange: (runs: ZStreamRunSummary[]) => void;
  /** All available CM versions discovered from the operator repo. */
  availableVersions?: ZStreamAvailableVersion[];
  /** Reports the version being typed in the create form (drives the header dropdown). */
  onVersionDraft?: (version: string) => void;
}) {
  const [run, setRun] = useState<ZStreamRun | null>(null);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  // Step tab is tracked per version so switching versions preserves position.
  const [stepByVersion, setStepByVersion] = useState<Record<string, string>>({});
  // Live logs are namespaced per version so runs never bleed into each other.
  const [liveLogs, setLiveLogs] = useState<Record<string, LiveLogs>>({});
  const [preflight, setPreflight] = useState<ZStreamPreflight | null>(null);
  const selectedRef = useRef("");
  selectedRef.current = selectedVersion;

  const step = stepByVersion[selectedVersion] || "overview";
  const setStep = (s: string) =>
    setStepByVersion((prev) => ({ ...prev, [selectedVersion]: s }));
  const logs = liveLogs[selectedVersion] || {};

  // Drop a version's in-memory live log lines (on delete / re-create) so
  // output from a previous automation never bleeds into a fresh one.
  const clearLiveLogs = (version: string) => {
    setLiveLogs((prev) => {
      if (!(version in prev)) return prev;
      const next = { ...prev };
      delete next[version];
      return next;
    });
  };

  const loadRun = useCallback(async (version: string) => {
    if (!version) {
      setRun(null);
      return;
    }
    setLoading(true);
    try {
      setRun(await api.getZStreamRun(version));
      setError(null);
    } catch (e: any) {
      setRun(null);
      // A selected version with no automation yet is a normal state (picked
      // from the available-versions list), not an error.
      if (!String(e.message || "").startsWith("404")) setError(e.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    // Only auto-load an automation that actually exists. A version being typed
    // into the create form (not yet a run) must not trigger a 404 round-trip
    // whose loading state unmounts the form and wipes the input.
    if (!selectedVersion || runs.some((r) => r.version === selectedVersion)) {
      loadRun(selectedVersion);
    }
  }, [selectedVersion, runs, loadRun]);

  useEffect(() => {
    api.getZStreamPreflight().then(setPreflight).catch(() => {});
  }, []);

  // SSE: live script output + stage state, bucketed by version.
  useEffect(() => {
    const es = new EventSource("/api/v1/events/stream");

    es.addEventListener("zstream_log", (e) => {
      try {
        const d = JSON.parse((e as MessageEvent).data);
        const key = logKey(d.stage_key, d.sub_key || "");
        setLiveLogs((prev) => {
          const forVersion = prev[d.version] || {};
          return {
            ...prev,
            [d.version]: {
              ...forVersion,
              [key]: [...(forVersion[key] || []), d.line],
            },
          };
        });
      } catch {
        /* ignore */
      }
    });

    es.addEventListener("zstream_progress", (e) => {
      try {
        const d = JSON.parse((e as MessageEvent).data);
        if (d.status === "running") {
          const key = logKey(d.stage_key, d.sub_key || "");
          setLiveLogs((prev) => ({
            ...prev,
            [d.version]: { ...(prev[d.version] || {}), [key]: [] },
          }));
        }
        if (d.version === selectedRef.current) loadRun(d.version);
      } catch {
        /* ignore */
      }
    });

    return () => es.close();
  }, [loadRun]);

  const refresh = useCallback(() => {
    loadRun(selectedRef.current);
    api.getZStreamRuns().then(onVersionsChange).catch(() => {});
  }, [loadRun, onVersionsChange]);

  const onCreated = async (version: string) => {
    setCreating(false);
    const list = await api.getZStreamRuns().catch(() => []);
    onVersionsChange(list);
    clearLiveLogs(version);
    loadRun(version);
  };

  // ── Group selected, no run loaded: the create form + the group's runs ──
  if (!run && !loading && selectedGroup) {
    const groupRuns = runs.filter(
      (r) =>
        r.version.startsWith(`${selectedGroup}.`) ||
        (r.branch_name || "").replace("cert-manager-", "") === selectedGroup,
    );
    return (
      <div className="space-y-4">
        {groupRuns.length > 0 && (
          <div className="border border-terminal-border rounded-lg divide-y divide-terminal-border/50">
            <p className="px-3 py-2 text-[10px] uppercase tracking-wider text-terminal-muted">
              Existing automations for cert-manager-{selectedGroup}
            </p>
            {groupRuns.map((r) => (
              <button
                key={r.version}
                onClick={() => onVersionDraft?.(r.version)}
                className="w-full flex items-center gap-3 px-3 py-2 text-left hover:bg-terminal-surface/50 transition"
              >
                <span className="text-xs text-terminal-text flex-1">v{r.version}</span>
                {statusBadge(r.status)}
              </button>
            ))}
          </div>
        )}
        <CreateRunForm
          key={selectedGroup}
          branches={branches}
          availableVersions={availableVersions}
          initialGroup={selectedGroup}
          onVersionChange={onVersionDraft}
          onCreated={onCreated}
        />
      </div>
    );
  }

  // ── No run for the selected version yet ──
  if (creating || (!run && !loading && selectedVersion)) {
    return (
      <div className="space-y-4">
        {!creating && (
          <div className="bg-terminal-surface/40 border border-terminal-border rounded-lg p-5 max-w-2xl">
            <h2 className="text-base font-bold text-terminal-text">
              No z-stream automation for v{selectedVersion}
            </h2>
            <p className="text-xs text-terminal-muted mt-1">
              Each cert-manager version has its own independent automation.
            </p>
            <button className={`${btnPrimary} mt-3`} onClick={() => setCreating(true)}>
              Start automation for v{selectedVersion}
            </button>
          </div>
        )}
        {creating && (
          <>
            <button className={btnGhost} onClick={() => setCreating(false)}>
              ← Cancel
            </button>
            <CreateRunForm
              key={selectedVersion}
              branches={branches}
              availableVersions={availableVersions}
              initialVersion={selectedVersion}
              onVersionChange={onVersionDraft}
              onCreated={onCreated}
            />
          </>
        )}
      </div>
    );
  }

  if (!selectedVersion) {
    return (
      <div className="space-y-4">
        <p className="text-sm text-terminal-muted">
          No z-stream automations yet. Create one to get started.
        </p>
        <CreateRunForm
          branches={branches}
          availableVersions={availableVersions}
          onVersionChange={onVersionDraft}
          onCreated={onCreated}
        />
      </div>
    );
  }

  if (!run) {
    return (
      <p className="text-terminal-muted italic text-sm">Loading v{selectedVersion}…</p>
    );
  }

  const stagesFor = (key: string) => run.stages.filter((s) => s.stage_key === key);
  // The main row of a non-group stage (action rows like rebase PRs have a sub_key).
  const single = (key: string) => stagesFor(key).find((s) => !s.sub_key) || stagesFor(key)[0];
  const stepIndex = (key: string) => run.stages.findIndex((s) => s.stage_key === key);

  const renderStep = () => {
    if (step === "overview") {
      return (
        <RunOverview
          run={run}
          jiraBaseUrl={jiraBaseUrl}
          onJump={setStep}
          onChanged={refresh}
          onDeleted={() => {
            setStep("overview");
            // Drop the whole client-side run state with it: stale stages,
            // stored logs and live SSE log lines all go away.
            setRun(null);
            clearLiveLogs(selectedVersion);
            api.getZStreamRuns().then(onVersionsChange).catch(() => {});
          }}
        />
      );
    }

    if (step === "rebase_check") {
      const s = single("rebase_check");
      const prStages = Object.fromEntries(
        stagesFor("rebase_check")
          .filter((x) => x.sub_key.startsWith("pr_"))
          .map((x) => [x.sub_key.slice("pr_".length), x]),
      );
      return s ? (
        <RebaseCheckPanel
          run={run}
          stage={s}
          prStages={prStages}
          prComponents={preflight?.rebase_pr_components ?? ["cert-manager"]}
          safeMode={preflight?.safe_mode ?? true}
          liveLines={logs[logKey("rebase_check", "")] || []}
          liveLogs={logs}
          onChanged={refresh}
        />
      ) : null;
    }

    if (step === "version_bump") {
      return (
        <VersionBumpPanel
          run={run}
          stages={stagesFor("version_bump")}
          liveLogs={logs}
          safeMode={preflight?.safe_mode ?? true}
          onChanged={refresh}
        />
      );
    }

    if (step === "create_tracker") {
      return (
        <div className="space-y-4">
          <div>
            <h2 className="text-base font-bold text-terminal-text">
              Release Tracker
            </h2>
            <p className="text-xs text-terminal-muted mt-1">
              Version metadata for v{run.version}. Component versions are filled
              by the rebase check and can be edited there.
            </p>
          </div>
          <RunHeader run={run} jiraBaseUrl={jiraBaseUrl} />
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
            {[
              ["Previous version", run.previous_version],
              ["cert-manager", run.upstream_version],
              ["istio-csr", run.istio_csr_version],
              ["Target date", run.target_date || ""],
            ].map(([label, value]) => (
              <div key={label} className="bg-terminal-bg/50 rounded px-2 py-1.5">
                <div className="text-terminal-muted text-[10px] uppercase">
                  {label}
                </div>
                <div className="text-xs text-terminal-text font-mono truncate">
                  {value || "—"}
                </div>
              </div>
            ))}
          </div>
          {run.notes && (
            <div className="text-xs text-terminal-muted whitespace-pre-wrap bg-terminal-surface/30 border border-terminal-border rounded px-3 py-2">
              {run.notes}
            </div>
          )}
        </div>
      );
    }

    if (step === "cve_selection") {
      return (
        <CveSelectionPanel
          run={run}
          stage={single("cve_selection")}
          liveLines={logs[logKey("cve_selection", "")] || []}
          onChanged={refresh}
        />
      );
    }

    if (step === "release_yaml") {
      const s = single("release_yaml");
      return s ? (
        <ReleaseYamlPanel
          version={run.version}
          stage={s}
          liveLines={logs[logKey("release_yaml", "")] || []}
          onChanged={refresh}
        />
      ) : null;
    }

    if (step === "art_prep") {
      return (
        <div className="space-y-3">
          <div>
            <h2 className="text-base font-bold text-terminal-text">ART Prep Checks</h2>
            <p className="text-xs text-terminal-muted mt-1">
              Read-only checks, then the version bump PR. All driven by
              release-state.yaml; none of them push to the release branch.
            </p>
          </div>
          {stagesFor("art_prep").map((s, i) => (
            <StageCard
              key={s.id}
              version={run.version}
              stage={s}
              index={i + 1}
              liveLines={logs[logKey(s.stage_key, s.sub_key)] || []}
              onChanged={refresh}
            />
          ))}
        </div>
      );
    }

    if (step === "qe_validation") {
      return (
        <QeValidationPanel
          version={run.version}
          stages={stagesFor("qe_validation")}
          liveLogs={logs}
          onChanged={refresh}
        />
      );
    }

    const s = single(step);
    return s ? (
      <StageCard
        version={run.version}
        stage={s}
        index={stepIndex(step)}
        liveLines={logs[logKey(s.stage_key, s.sub_key)] || []}
        onChanged={refresh}
      />
    ) : (
      <p className="text-terminal-muted italic text-sm">Step not available.</p>
    );
  };

  // Status dot per step tab, so progress is visible without leaving the step.
  const dotFor = (key: string) => {
    if (key === "overview") return null;
    const group = stagesFor(key);
    if (group.length === 0) return null;
    const cls = group.some((s) => s.status === "failed")
      ? "bg-terminal-red"
      : group.some((s) => s.status === "running")
        ? "bg-terminal-yellow animate-pulse"
        : group.every((s) => s.status === "completed" || s.status === "skipped")
          ? "bg-terminal-green"
          : "bg-terminal-border";
    return <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${cls}`} />;
  };

  return (
    <div className="space-y-4">
      {preflight?.safe_mode && (
        <div className="bg-terminal-green/10 border border-terminal-green/40 text-terminal-green px-3 py-2 rounded text-xs">
          <span className="font-bold">Safe mode on</span> — scripts run with
          their dry-run flags: no branch is pushed, no PR or MR is opened.
          Set <span className="font-mono">zstream.safe_mode: false</span> in
          config.json for a real release.
        </div>
      )}

      {preflight && preflight.missing_required.length > 0 && (
        <div className="bg-terminal-red/10 border border-terminal-red/50 text-terminal-red px-3 py-2 rounded text-xs">
          <span className="font-bold">Missing required tooling: </span>
          {preflight.missing_required.join(", ")} — the ART scripts will fail
          until these are installed (yq must be{" "}
          <span className="font-mono">mikefarah yq v4</span>).
        </div>
      )}

      {preflight && !preflight.automation_root_exists && (
        <div className="bg-terminal-red/10 border border-terminal-red/50 text-terminal-red px-3 py-2 rounded text-xs">
          Automation workspace not found at{" "}
          <span className="font-mono">{preflight.automation_root}</span> — it ships in
          this repo as <span className="font-mono">automation/</span>; set
          <span className="font-mono"> zstream.scripts_repo_path</span> to{" "}
          <span className="font-mono">"automation"</span> in config.json.
        </div>
      )}

      {run.cve_recheck_pending && (
        <div className="flex items-start gap-3 bg-terminal-yellow/10 border border-terminal-yellow/50 text-terminal-yellow px-3 py-2 rounded text-xs">
          <span className="shrink-0">⚠</span>
          <span className="flex-1">
            A rebase landed — the CVE analysis was reset. Some CVEs may already be
            fixed by the rebase, so re-check your selection and re-run the analysis.
          </span>
          <button
            className="shrink-0 underline hover:no-underline"
            onClick={() => api.ackCveRecheck(run.version).then(refresh).catch(() => {})}
          >
            Dismiss
          </button>
        </div>
      )}

      {error && (
        <div className="bg-red-900/30 border border-terminal-red text-terminal-red px-4 py-2 rounded text-sm">
          {error}
        </div>
      )}

      {/* Step sub-tabs — each step is its own page */}
      <nav className="flex gap-1 flex-wrap border-b border-terminal-border pb-2">
        {STEP_TABS.map((t) => (
          <button
            key={t.key}
            onClick={() => setStep(t.key)}
            className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition ${
              step === t.key
                ? "bg-terminal-accent/20 text-terminal-accent border border-terminal-accent/50"
                : "text-terminal-muted hover:text-terminal-text border border-transparent"
            }`}
          >
            {dotFor(t.key)}
            {t.label}
          </button>
        ))}
      </nav>

      {renderStep()}
    </div>
  );
}

