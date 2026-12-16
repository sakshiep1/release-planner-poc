import { useEffect, useState } from "react";
import { api } from "../services/api";
import type { ZStreamStage } from "../types";
import {
  ArtifactList,
  btnGhost,
  btnGreen,
  btnPrimary,
  btnWarn,
  fmtTime,
  statusBadge,
} from "./zstreamUi";

/** Live log console for one stage. */
function LogConsole({
  version,
  stage,
  liveLines,
}: {
  version: string;
  stage: ZStreamStage;
  liveLines: string[];
}) {
  const [stored, setStored] = useState<string>("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setLoading(true);
    api
      .getZStreamStageLog(version, stage.stage_key, stage.sub_key)
      .then((r) => setStored(r.log || ""))
      .catch(() => setStored(""))
      .finally(() => setLoading(false));
    // Re-fetch whenever the stage reaches a new state.
  }, [version, stage.stage_key, stage.sub_key, stage.status]);

  // Prefer the live SSE stream only while the stage is running; once it
  // stops/resets, the stored log (empty after a reset) takes over so the
  // console actually goes blank.
  const text =
    stage.status === "running" && liveLines.length > 0
      ? liveLines.join("\n")
      : stored;

  return (
    <pre className="mt-2 bg-terminal-bg border border-terminal-border rounded p-3 text-[11px] text-terminal-muted font-mono leading-relaxed max-h-72 overflow-auto whitespace-pre-wrap">
      {loading && !text ? "Loading log…" : text || "No output yet."}
    </pre>
  );
}

export default function StageCard({
  version,
  stage,
  index,
  liveLines,
  onChanged,
}: {
  version: string;
  stage: ZStreamStage;
  index: number;
  liveLines: string[];
  onChanged: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  // Auto-open the console while a stage is running.
  useEffect(() => {
    if (stage.status === "running") setOpen(true);
  }, [stage.status]);

  const isScript = stage.kind === "script" || stage.kind === "group";
  const running = stage.status === "running";
  const ran = stage.status === "completed" || stage.status === "failed";

  const trigger = async (force = false) => {
    setBusy(true);
    setErr(null);
    try {
      await api.runZStreamStage(version, stage.stage_key, {
        subKey: stage.sub_key,
        force,
      });
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to start stage");
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.stopZStreamStage(version, stage.stage_key, stage.sub_key);
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to stop stage");
    } finally {
      setBusy(false);
    }
  };

  const setStatus = async (status: string) => {
    setBusy(true);
    setErr(null);
    try {
      await api.updateZStreamStage(version, stage.stage_key, { status }, stage.sub_key);
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to update stage");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className={`border rounded-lg p-4 transition ${
        running
          ? "border-terminal-yellow/60 bg-terminal-yellow/5"
          : "border-terminal-border bg-terminal-surface/30"
      }`}
    >
      <div className="flex items-start gap-3">
        <div className="w-6 h-6 shrink-0 rounded-full bg-terminal-bg border border-terminal-border flex items-center justify-center text-[11px] font-bold text-terminal-muted">
          {index}
        </div>

        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <h3 className="text-sm font-bold text-terminal-text">{stage.title}</h3>
            {statusBadge(stage.status)}
            {!stage.unlocked && stage.status === "not_started" && (
              <span className="text-[10px] text-terminal-muted">🔒 locked</span>
            )}
            {isScript && !stage.script_available && (
              <span
                className="text-[10px] text-terminal-orange"
                title="Set the path in config.json → zstream.scripts"
              >
                script not configured
              </span>
            )}
          </div>

          <div className="text-[10px] text-terminal-muted mt-1 flex gap-3 flex-wrap">
            {stage.started_at && <span>started {fmtTime(stage.started_at)}</span>}
            {stage.completed_at && <span>finished {fmtTime(stage.completed_at)}</span>}
            {stage.exit_code !== null && <span>exit {stage.exit_code}</span>}
          </div>

          <ArtifactList artifacts={stage.artifacts} />

          {err && (
            <div className="mt-2 bg-red-900/30 border border-terminal-red text-terminal-red px-2 py-1 rounded text-[11px]">
              {err}
            </div>
          )}

          <div className="mt-3 flex gap-2 flex-wrap items-center">
            {isScript && (
              <>
                <button
                  className={btnPrimary}
                  disabled={busy || running || !stage.unlocked}
                  onClick={() => trigger()}
                >
                  {running ? "Running…" : ran ? "Re-run" : "Run"}
                </button>
                {running && (
                  <button
                    className={btnWarn}
                    disabled={busy}
                    onClick={stop}
                    title="Stop the script (kills the whole process tree) and reset the stage so it can be re-run from the start"
                  >
                    Stop
                  </button>
                )}
                {!stage.unlocked && (
                  <button
                    className={btnWarn}
                    disabled={busy || running}
                    onClick={() => trigger(true)}
                    title="Run even though earlier stages are incomplete"
                  >
                    Force run
                  </button>
                )}
              </>
            )}

            {stage.kind === "manual" && (
              <>
                <button
                  className={btnGreen}
                  disabled={busy || stage.status === "completed"}
                  onClick={() => setStatus("completed")}
                >
                  Mark done
                </button>
                <button
                  className={btnGhost}
                  disabled={busy || stage.status === "skipped"}
                  onClick={() => setStatus("skipped")}
                >
                  Mark skipped
                </button>
                {stage.status !== "not_started" && (
                  <button
                    className={btnGhost}
                    disabled={busy}
                    onClick={() => setStatus("not_started")}
                  >
                    Reset
                  </button>
                )}
              </>
            )}

            {isScript && (
              <button className={btnGhost} onClick={() => setOpen(!open)}>
                {open ? "Hide log" : "Show log"}
              </button>
            )}
          </div>

          {isScript && open && (
            <LogConsole version={version} stage={stage} liveLines={liveLines} />
          )}
        </div>
      </div>
    </div>
  );
}
