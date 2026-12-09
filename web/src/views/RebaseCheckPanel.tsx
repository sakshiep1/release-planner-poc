import { useEffect, useState } from "react";
import { api } from "../services/api";
import type {
  RebaseCheckArtifacts,
  RebaseComponent,
  ZStreamRun,
  ZStreamStage,
} from "../types";
import { btnGreen, btnWarn, fmtTime, statusBadge } from "./zstreamUi";

type PrArtifacts = { status?: string; pr_url?: string; branch?: string; commits?: number };

/** "Raise rebase PR" cell for one component row. */
function RebasePrCell({
  comp,
  prStage,
  enabled,
  safeMode,
  busy,
  onRaise,
}: {
  comp: RebaseComponent;
  prStage?: ZStreamStage;
  enabled: boolean;
  safeMode: boolean;
  busy: boolean;
  onRaise: (stage: ZStreamStage) => void;
}) {
  if (!comp.rebase_available) return <span className="text-terminal-muted">—</span>;
  if (!enabled || !prStage) {
    return (
      <span className="text-terminal-muted" title="Not enabled in zstream.rebase_pr_components">
        optional — normally dependency-bump PRs
      </span>
    );
  }
  const art = (prStage.artifacts || {}) as PrArtifacts;
  const running = prStage.status === "running";
  const missing = !prStage.script_available;
  return (
    <div className="space-y-1">
      <button
        className={safeMode ? btnGreen : btnWarn}
        disabled={busy || running || missing}
        title={
          missing
            ? "scripts/art/rebase-operand.sh not found in the automation workspace"
            : safeMode
              ? `Safe mode: dry run — previews merging v${comp.latest} into the fork, no PR opened`
              : `Merge upstream v${comp.latest} into the fork's release branch and open the PR`
        }
        onClick={() => onRaise(prStage)}
      >
        {running ? "Raising…" : prStage.status === "completed" ? "Re-run" : "Raise rebase PR"}
      </button>
      {prStage.status !== "not_started" && (
        <div className="flex items-center gap-1.5 flex-wrap">
          {statusBadge(prStage.status)}
          {art.status === "dry_run" && (
            <span className="text-[10px] text-terminal-muted">dry run · {art.commits} commits</span>
          )}
          {art.status === "conflict" && (
            <span className="text-[10px] text-terminal-red">merge conflict — see log</span>
          )}
          {art.pr_url && (
            <a
              href={art.pr_url}
              target="_blank"
              rel="noopener noreferrer"
              className="text-[11px] text-terminal-accent hover:underline"
            >
              open PR
            </a>
          )}
        </div>
      )}
    </div>
  );
}

/**
 * Step 0 — read-only rebase availability check, plus an optional
 * "Raise rebase PR" per component (scripts/art/rebase-operand.sh).
 *
 * Compares the newest upstream patch on the pinned X.Y line with the version
 * pinned in the downstream Makefile. Its results seed the release tracker.
 */
export default function RebaseCheckPanel({
  run,
  stage,
  prStages = {},
  prComponents = ["jetstack"],
  safeMode = true,
  liveLines,
  liveLogs = {},
  onChanged,
}: {
  run: ZStreamRun;
  stage: ZStreamStage;
  /** Rebase-PR action rows keyed by component name. */
  prStages?: Record<string, ZStreamStage>;
  /** Components that get a "Raise rebase PR" button. */
  prComponents?: string[];
  safeMode?: boolean;
  liveLines: string[];
  /** Live logs keyed by "rebase_check:<sub_key>". */
  liveLogs?: Record<string, string[]>;
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [storedLog, setStoredLog] = useState("");
  const [logKey, setLogKey] = useState(""); // "" = check log, else PR sub_key
  const prStatuses = Object.values(prStages).map((s) => s.status).join(",");

  useEffect(() => {
    api
      .getZStreamStageLog(run.version, stage.stage_key, logKey)
      .then((r) => setStoredLog(r.log || ""))
      .catch(() => setStoredLog(""));
  }, [run.version, stage.stage_key, stage.status, logKey, prStatuses]);

  const raisePr = async (pr: ZStreamStage) => {
    setBusy(true);
    setErr(null);
    try {
      await api.runZStreamStage(run.version, pr.stage_key, { subKey: pr.sub_key, force: true });
      setLogKey(pr.sub_key);
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to start the rebase PR");
    } finally {
      setBusy(false);
    }
  };

  const artifacts = (stage.artifacts || {}) as RebaseCheckArtifacts;
  const comps = artifacts.components || [];
  const checked = stage.status === "completed";
  const available = artifacts.rebase_available === true;
  const unknown = comps.filter((c) => c.state === "unknown").map((c) => c.name);
  const lineOf = (c: (typeof comps)[number]) => (c.line ? `${c.line}.x` : "?");
  const running = stage.status === "running";
  const live = logKey ? liveLogs[`rebase_check:${logKey}`] || [] : liveLines;
  const log = live.length > 0 ? live.join("\n") : storedLog;

  const runCheck = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.runZStreamStage(run.version, stage.stage_key, { force: true });
      setLogKey("");
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to start the check");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div>
        <div className="flex items-center gap-2 flex-wrap">
          <h2 className="text-base font-bold text-terminal-text">Rebase Check</h2>
          <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase border border-terminal-border text-terminal-muted">
            optional
          </span>
          {stage.status !== "not_started" && statusBadge(stage.status)}
        </div>
        <p className="text-xs text-terminal-muted mt-1">
          For each component pinned in{" "}
          <span className="font-mono">{run.branch_name || "the release branch"}</span>,
          looks for a newer upstream <strong>patch</strong> release on the same X.Y
          line (a z-stream never changes the minor). The check itself is read-only;
          a matching target fills in the component version on the Release Tracker.
          When a patch is available, <strong>Raise rebase PR</strong> merges it into
          the operand fork's release branch and opens the PR.
        </p>
      </div>

      {err && (
        <div className="bg-red-900/30 border border-terminal-red text-terminal-red px-3 py-2 rounded text-xs">
          {err}
        </div>
      )}

      {checked && (
        <div
          className={`px-3 py-2 rounded border text-xs ${
            available
              ? "border-terminal-yellow/50 bg-terminal-yellow/10 text-terminal-yellow"
              : "border-terminal-green/50 bg-terminal-green/10 text-terminal-green"
          }`}
        >
          {available ? (
            <>
              <strong>Z-stream rebase available.</strong> The new patch versions were
              written to the Release Tracker. Use <strong>Raise rebase PR</strong> below
              to open the fork rebase PR.
            </>
          ) : unknown.length > 0 ? (
            <>
              <strong>Could not check {unknown.join(", ")}.</strong> No version was
              written for it — see the log (GitHub rate limit? set GITHUB_TOKEN).
            </>
          ) : (
            <>
              <strong>No z-stream rebase needed.</strong>{" "}
              {comps
                .map((c) => `${c.name} ${c.current} is the newest ${lineOf(c)}`)
                .join("; ")}
              .
            </>
          )}
        </div>
      )}

      <div className="flex gap-2 items-center flex-wrap">
        <button className={btnGreen} disabled={busy || running} onClick={runCheck}>
          {running ? "Checking…" : checked ? "Re-check" : "Check rebase"}
        </button>
        {stage.completed_at && (
          <span className="text-[10px] text-terminal-muted">
            {fmtTime(stage.completed_at)}
            {stage.exit_code !== null && ` · exit ${stage.exit_code}`}
          </span>
        )}
      </div>

      {comps.length > 0 && (
        <div className="border border-terminal-border rounded-lg overflow-hidden">
          <table className="w-full text-sm">
            <thead className="bg-terminal-surface">
              <tr className="text-terminal-muted text-xs uppercase tracking-wider">
                <th className="px-3 py-2 text-left">Component</th>
                <th className="px-3 py-2 text-left">Line</th>
                <th className="px-3 py-2 text-left">Downstream</th>
                <th className="px-3 py-2 text-left">Latest on line</th>
                <th className="px-3 py-2 text-left">Status</th>
                <th className="px-3 py-2 text-left">Rebase PR</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-terminal-border/40">
              {comps.map((c) => (
                <tr key={c.name}>
                  <td className="px-3 py-2 text-terminal-text">{c.name}</td>
                  <td className="px-3 py-2 font-mono text-terminal-muted">{lineOf(c)}</td>
                  <td className="px-3 py-2 font-mono text-terminal-muted">
                    {c.current || "?"}
                  </td>
                  <td
                    className={`px-3 py-2 font-mono ${
                      c.rebase_available ? "text-terminal-green" : "text-terminal-muted"
                    }`}
                  >
                    {c.latest || "?"}
                  </td>
                  <td className="px-3 py-2 text-xs">
                    {c.rebase_available ? (
                      <span className="text-terminal-yellow">rebase available</span>
                    ) : c.state === "unknown" ? (
                      <span className="text-terminal-red">unknown</span>
                    ) : (
                      <span className="text-terminal-muted">up to date</span>
                    )}
                  </td>
                  <td className="px-3 py-2 text-xs">
                    <RebasePrCell
                      comp={c}
                      prStage={prStages[c.name]}
                      enabled={prComponents.includes(c.name)}
                      safeMode={safeMode}
                      busy={busy}
                      onRaise={raisePr}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {(log || Object.keys(prStages).length > 0) && (
        <div className="flex gap-1 items-center flex-wrap">
          <span className="text-[10px] text-terminal-muted uppercase mr-1">Log:</span>
          {[["", "Rebase check"], ...Object.values(prStages)
            .filter((s) => s.status !== "not_started")
            .map((s) => [s.sub_key, s.title])].map(([key, label]) => (
            <button
              key={key || "check"}
              onClick={() => setLogKey(key)}
              className={`px-2 py-0.5 text-[11px] rounded border ${
                logKey === key
                  ? "border-terminal-accent text-terminal-accent"
                  : "border-terminal-border text-terminal-muted hover:text-terminal-text"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      )}

      {log && (
        <pre className="bg-terminal-bg border border-terminal-border rounded p-3 text-[11px] text-terminal-muted font-mono leading-relaxed max-h-60 overflow-auto whitespace-pre-wrap">
          {log}
        </pre>
      )}
    </div>
  );
}
