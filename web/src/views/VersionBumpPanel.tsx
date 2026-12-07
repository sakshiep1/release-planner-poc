import { useEffect, useState } from "react";
import { api } from "../services/api";
import type { SyncDepsArtifacts, ZStreamRun, ZStreamStage } from "../types";
import {
  btnGhost,
  btnWarn,
  fmtTime,
  statusBadge,
} from "./zstreamUi";

/** Colour a log line by its [LEVEL] tag, matching the script's own scheme. */
function logLineClass(line: string): string {
  if (line.startsWith("[ERROR]")) return "text-terminal-red";
  if (line.startsWith("[SUCCESS]")) return "text-terminal-green";
  if (line.startsWith("[WARNING]")) return "text-terminal-yellow";
  if (line.startsWith("[INFO]")) return "text-terminal-accent";
  if (line.startsWith("$ ")) return "text-terminal-muted font-bold";
  return "text-terminal-muted";
}

function LogView({ text }: { text: string }) {
  if (!text) {
    return (
      <pre className="mt-2 bg-terminal-bg border border-terminal-border rounded p-3 text-[11px] text-terminal-muted font-mono">
        No output yet.
      </pre>
    );
  }
  return (
    <pre className="mt-2 bg-terminal-bg border border-terminal-border rounded p-3 text-[11px] font-mono leading-relaxed max-h-80 overflow-auto whitespace-pre-wrap">
      {text.split("\n").map((line, i) => (
        <div key={i} className={logLineClass(line)}>
          {line || "\u00A0"}
        </div>
      ))}
    </pre>
  );
}

/** Result of one sync-operand-deps.sh run (go.mod/go.sum/vendor refresh). */
function SyncDepsResult({ artifacts }: { artifacts: SyncDepsArtifacts }) {
  if (!artifacts.status) return null;
  return (
    <div className="space-y-1 border border-terminal-border rounded-lg p-3 bg-terminal-bg/40 text-xs">
      <div className="flex items-center gap-2">
        <span className="text-terminal-muted">status:</span>
        <span className="font-mono text-terminal-text">{artifacts.status}</span>
      </div>
      {artifacts.module && artifacts.to && (
        <div>
          <span className="text-terminal-muted">target: </span>
          <span className="font-mono text-terminal-text">
            {artifacts.module}@{artifacts.to}
          </span>
        </div>
      )}
      {artifacts.branch && (
        <div>
          <span className="text-terminal-muted">branch: </span>
          <span className="font-mono text-terminal-text">{artifacts.branch}</span>
        </div>
      )}
      {artifacts.pr_url && (
        <div>
          <a
            href={artifacts.pr_url}
            target="_blank"
            rel="noopener noreferrer"
            className="text-terminal-accent underline hover:no-underline"
          >
            {artifacts.pr_url}
          </a>
        </div>
      )}
    </div>
  );
}

/**
 * Sync deps · <component> — driven by `sync-operand-deps.sh`. Refreshes
 * go.mod/go.sum/vendor on the operator repo for one operand, opening its own
 * PR against the release branch. Only relevant when Step 0 rebased that
 * operand's fork for this z-stream.
 */
function SyncDepsRow({
  stage,
  component,
  target,
  safeMode,
  liveLogs,
  version,
  onChanged,
}: {
  stage: ZStreamStage;
  component: string;
  /** z-stream-safe target version from the tracker, if any. */
  target: string;
  safeMode: boolean;
  liveLogs: Record<string, string[]>;
  version: string;
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [log, setLog] = useState("");
  const [open, setOpen] = useState(false);

  useEffect(() => {
    api
      .getZStreamStageLog(version, stage.stage_key, stage.sub_key)
      .then((r) => setLog(r.log || ""))
      .catch(() => {});
  }, [version, stage.status]);

  const live = liveLogs[`version_bump:${stage.sub_key}`] || [];
  const logText = live.length > 0 ? live.join("\n") : log;
  const artifacts = (stage.artifacts || {}) as SyncDepsArtifacts;

  const run = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.runZStreamStage(version, stage.stage_key, {
        subKey: stage.sub_key,
        force: true,
      });
      setOpen(true);
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to start");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="border border-terminal-border rounded-lg p-3 space-y-2">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div>
          <div className="flex items-center gap-2">
            <span className="text-xs font-bold text-terminal-text">
              Sync deps · {component}
            </span>
            {stage.status !== "not_started" && statusBadge(stage.status)}
          </div>
          <p className="text-[10px] text-terminal-muted mt-0.5">
            {target
              ? `go get/tidy/vendor ${component} → v${target} on a new branch, then opens a PR.`
              : `No rebased ${component} target from Step 0 — nothing to sync yet.`}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            className={safeMode ? btnGhost : btnWarn}
            disabled={busy || stage.status === "running" || !target}
            title={
              !target
                ? "Run Step 0's rebase PR for this component first"
                : safeMode
                  ? "Safe mode is on — runs with --dry-run, nothing pushed"
                  : "Edits go.mod/go.sum/vendor on a new branch and opens a PR"
            }
            onClick={run}
          >
            {stage.status === "running" ? "Syncing…" : "Sync deps"}
          </button>
          <button className={btnGhost} onClick={() => setOpen((o) => !o)}>
            {open ? "Hide" : "Details"}
          </button>
        </div>
      </div>
      {err && <div className="text-xs text-terminal-red">{err}</div>}
      {open && (
        <>
          <SyncDepsResult artifacts={artifacts} />
          <LogView text={logText} />
        </>
      )}
    </div>
  );
}

/**
 * Step 4 — Version Bump, driven by `bump-operator-version.sh`. Operand
 * targets come from the release tracker (seeded by the Step 0 rebase check).
 */
export default function VersionBumpPanel({
  run,
  stages,
  liveLogs,
  safeMode,
  onChanged,
}: {
  run: ZStreamRun;
  stages: ZStreamStage[];
  liveLogs: Record<string, string[]>;
  safeMode: boolean;
  onChanged: () => void;
}) {
  const pr = stages.find((s) => s.sub_key === "pr");
  const syncCertManager = stages.find((s) => s.sub_key === "sync_deps_cert-manager");
  const syncIstioCsr = stages.find((s) => s.sub_key === "sync_deps_istio-csr");

  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [log, setLog] = useState("");

  const prStatus = pr?.status;
  useEffect(() => {
    if (!pr) return;
    api
      .getZStreamStageLog(run.version, pr.stage_key, pr.sub_key)
      .then((r) => setLog(r.log || ""))
      .catch(() => {});
  }, [run.version, prStatus]);

  if (!pr) return null;

  const bare = (v: string) => v.trim().replace(/^v/, "");
  // Same "changed on the same X.Y line" test the backend's rebase_target()
  // uses — only then does sync-operand-deps.sh get a --to target.
  const sameLine = (a: string, b: string) =>
    a.split(".").slice(0, 2).join(".") === b.split(".").slice(0, 2).join(".");
  const target = (next: string, prev: string) =>
    bare(next) && bare(next) !== bare(prev) && sameLine(bare(next), bare(prev || next))
      ? bare(next)
      : "";
  const certManagerTarget = target(run.upstream_version, run.previous_upstream_version);
  const istioCsrTarget = target(run.istio_csr_version, run.previous_istio_csr_version);

  const runPr = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.runZStreamStage(run.version, pr.stage_key, {
        subKey: pr.sub_key,
        force: true,
      });
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to start");
    } finally {
      setBusy(false);
    }
  };

  const live = liveLogs["version_bump:pr"] || [];
  const logText = live.length > 0 ? live.join("\n") : log;

  return (
    <div className="space-y-4">
      <div>
        <div className="flex items-center gap-2 flex-wrap">
          <h2 className="text-base font-bold text-terminal-text">Version Bump</h2>
          {statusBadge(pr.status)}
        </div>
        <p className="text-xs text-terminal-muted mt-1">
          <span className="font-mono">bump-operator-version.sh</span> creates{" "}
          <span className="font-mono">zstream/cm-{bare(run.version)}-operator-version</span>{" "}
          from the release branch, bumps the operator version (Makefile, manager,
          CSVs incl. replaces/skipRange, package), runs the tag collision check and
          opens the version PR.
        </p>
      </div>


      {/* ── Sync operand deps (sync-operand-deps.sh) ──────── */}
      {(syncCertManager || syncIstioCsr) && (
        <div className="space-y-2">
          <h3 className="text-xs font-bold text-terminal-muted uppercase tracking-wider">
            Sync dependencies <span className="normal-case font-normal">(optional)</span>
          </h3>
          <p className="text-[10px] text-terminal-muted">
            Bridges Step 0's operand rebase PR and the version bump: refreshes
            go.mod/go.sum/vendor for the component Step 0 rebased, on its own
            branch and PR.{" "}
            <span className="font-mono">bump-operator-version.sh</span> only
            edits version strings — it assumes vendoring is already correct.
          </p>
          {syncCertManager && (
            <SyncDepsRow
              stage={syncCertManager}
              component="cert-manager"
              target={certManagerTarget}
              safeMode={safeMode}
              liveLogs={liveLogs}
              version={run.version}
              onChanged={onChanged}
            />
          )}
          {syncIstioCsr && (
            <SyncDepsRow
              stage={syncIstioCsr}
              component="istio-csr"
              target={istioCsrTarget}
              safeMode={safeMode}
              liveLogs={liveLogs}
              version={run.version}
              onChanged={onChanged}
            />
          )}
        </div>
      )}

      {/* ── Version PR ───────────────────────────────────── */}
      <div className="border border-terminal-border rounded-lg p-4 space-y-3">
        <div className="flex items-start justify-between gap-3 flex-wrap">
          <div>
            <h3 className="text-xs font-bold text-terminal-muted uppercase tracking-wider">
              Versions
            </h3>
            <p className="text-[10px] text-terminal-muted mt-1">
              Inherited from the release tracker (seeded by the rebase check).
            </p>
          </div>
          <button
            className={safeMode ? btnGhost : btnWarn}
            disabled={busy || pr.status === "running" || !bare(run.version)}
            title={
              safeMode
                ? "Safe mode is on — runs with --dry-run --skip-tag-check, no PR is opened"
                : "Runs the tag collision check and opens the version PR"
            }
            onClick={runPr}
          >
            {pr.status === "running" ? "Opening…" : "Open version PR"}
          </button>
        </div>

        {/* Read-only summary of the inherited values */}
        <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
          {[
            ["Bundle", `${run.previous_version || "auto"} → ${bare(run.version)}`],
            [
              "cert-manager",
              run.upstream_version
                ? `${run.previous_upstream_version || "auto"} → ${bare(run.upstream_version)}`
                : "— not set —",
            ],
            [
              "istio-csr",
              run.istio_csr_version
                ? `${run.previous_istio_csr_version || "auto"} → ${bare(run.istio_csr_version)}`
                : "— not set —",
            ],
          ].map(([label, value]) => (
            <div key={label} className="bg-terminal-bg/50 rounded px-2 py-1.5">
              <div className="text-terminal-muted text-[10px] uppercase">{label}</div>
              <div className="text-xs font-mono text-terminal-text truncate">
                {value}
              </div>
            </div>
          ))}
        </div>

        {safeMode && (
          <div className="text-[10px] text-terminal-green">
            safe mode: PR runs with --dry-run --skip-tag-check — nothing is pushed
          </div>
        )}
        {err && (
          <div className="bg-red-900/30 border border-terminal-red text-terminal-red px-2 py-1 rounded text-[11px]">
            {err}
          </div>
        )}
      </div>

      {/* ── Output ─────────────────────────────────────── */}
      <div className="flex items-center gap-2">
        <h3 className="text-xs font-bold text-terminal-muted uppercase tracking-wider">
          Version PR
        </h3>
        {pr.completed_at && (
          <span className="text-[10px] text-terminal-muted">
            {fmtTime(pr.completed_at)}
            {pr.exit_code !== null && ` · exit ${pr.exit_code}`}
          </span>
        )}
      </div>
      <LogView text={logText} />
    </div>
  );
}

