import { useEffect, useState } from "react";
import { api } from "../services/api";
import type { RebaseCheckArtifacts, ZStreamRun, ZStreamStage } from "../types";
import { btnGreen, fmtTime, statusBadge } from "./zstreamUi";

/**
 * Step 0 — read-only rebase availability check.
 *
 * Compares the newest upstream release tag with the version pinned in the
 * downstream Makefile for each configured component. Its results seed the
 * release tracker, so it runs before any version is typed in by hand.
 */
export default function RebaseCheckPanel({
  run,
  stage,
  liveLines,
  onChanged,
}: {
  run: ZStreamRun;
  stage: ZStreamStage;
  liveLines: string[];
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [storedLog, setStoredLog] = useState("");

  useEffect(() => {
    api
      .getZStreamStageLog(run.version, stage.stage_key, stage.sub_key)
      .then((r) => setStoredLog(r.log || ""))
      .catch(() => setStoredLog(""));
  }, [run.version, stage.stage_key, stage.status]);

  const artifacts = (stage.artifacts || {}) as RebaseCheckArtifacts;
  const comps = artifacts.components || [];
  const checked = stage.status === "completed";
  const available = artifacts.rebase_available === true;
  const running = stage.status === "running";
  const log = liveLines.length > 0 ? liveLines.join("\n") : storedLog;

  const runCheck = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.runZStreamStage(run.version, stage.stage_key, { force: true });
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
            optional · read-only
          </span>
          {stage.status !== "not_started" && statusBadge(stage.status)}
        </div>
        <p className="text-xs text-terminal-muted mt-1">
          Compares the newest upstream tags with the versions pinned in{" "}
          <span className="font-mono">{run.branch_name || "the release branch"}</span>.
          The results fill in the component versions on the Release Tracker, which
          the version bump then uses.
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
              <strong>Rebase available.</strong> Component versions were written
              to the Release Tracker — review them, then run the Version Bump.
            </>
          ) : (
            <>
              <strong>No rebase needed.</strong> Every component is already at the
              newest upstream release.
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
                <th className="px-3 py-2 text-left">Downstream</th>
                <th className="px-3 py-2 text-left">Upstream latest</th>
                <th className="px-3 py-2 text-left">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-terminal-border/40">
              {comps.map((c) => (
                <tr key={c.name}>
                  <td className="px-3 py-2 text-terminal-text">{c.name}</td>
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
                    ) : (
                      <span className="text-terminal-muted">up to date</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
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
