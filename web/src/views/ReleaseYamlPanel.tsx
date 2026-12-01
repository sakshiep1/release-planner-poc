import { useEffect, useState } from "react";
import { api } from "../services/api";
import type { ZStreamStage } from "../types";
import { btnGhost, btnGreen, btnPrimary, fmtTime, statusBadge } from "./zstreamUi";

/**
 * Step 2 — release-state.yaml (schema v2).
 *
 * This is the file every ART script is driven by (`--state ...`). It can be
 * generated from the run metadata, edited here, and written into the
 * z-stream-automation workspace at releases/<release>/release-state.yaml.
 * "Validate" runs scripts/validate-release-state.sh against it.
 */
export default function ReleaseYamlPanel({
  version,
  stage,
  liveLines,
  onChanged,
}: {
  version: string;
  stage: ZStreamStage;
  liveLines: string[];
  onChanged: () => void;
}) {
  const [content, setContent] = useState("");
  const [path, setPath] = useState("");
  const [onDisk, setOnDisk] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [storedLog, setStoredLog] = useState("");
  const [showLog, setShowLog] = useState(false);

  const running = stage.status === "running";

  const load = () => {
    api
      .getReleaseYaml(version)
      .then((r) => {
        setContent(r.content || "");
        setPath(r.path);
        setOnDisk(r.exists_on_disk);
        setDirty(false);
      })
      .catch((e) => setErr(e.message));
  };

  useEffect(load, [version]);

  useEffect(() => {
    api
      .getZStreamStageLog(version, stage.stage_key, stage.sub_key)
      .then((r) => setStoredLog(r.log || ""))
      .catch(() => setStoredLog(""));
  }, [version, stage.stage_key, stage.sub_key, stage.status]);

  const generate = async () => {
    setBusy(true);
    setErr(null);
    try {
      const r = await api.generateReleaseYaml(version);
      setContent(r.content);
      setDirty(true);
    } catch (e: any) {
      setErr(e.message || "Failed to generate");
    } finally {
      setBusy(false);
    }
  };

  const save = async (markCompleted: boolean) => {
    setBusy(true);
    setErr(null);
    try {
      const r = await api.saveReleaseYaml(version, content, markCompleted);
      setPath(r.path);
      setOnDisk(true);
      setDirty(false);
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to save");
    } finally {
      setBusy(false);
    }
  };

  const validate = async () => {
    setBusy(true);
    setErr(null);
    try {
      if (dirty) await api.saveReleaseYaml(version, content, false);
      await api.runZStreamStage(version, "release_yaml", { force: true });
      setShowLog(true);
      setDirty(false);
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to validate");
    } finally {
      setBusy(false);
    }
  };

  const log = liveLines.length > 0 ? liveLines.join("\n") : storedLog;

  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between gap-3 flex-wrap">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-base font-bold text-terminal-text">
              release-state.yaml
            </h2>
            {statusBadge(stage.status)}
            {onDisk ? (
              <span className="text-[10px] text-terminal-green uppercase">on disk</span>
            ) : (
              <span className="text-[10px] text-terminal-yellow uppercase">not saved</span>
            )}
          </div>
          <p className="text-xs text-terminal-muted mt-1">
            Schema v2 state file that drives every ART script. Generate it from the
            run, edit as needed, save, then validate.
          </p>
          {path && (
            <p className="text-[10px] text-terminal-muted font-mono mt-1 break-all">
              {path}
            </p>
          )}
        </div>
        {stage.completed_at && (
          <span className="text-[10px] text-terminal-muted">
            validated {fmtTime(stage.completed_at)}
          </span>
        )}
      </div>

      <div className="flex gap-2 flex-wrap items-center">
        <button className={btnGhost} disabled={busy} onClick={generate}>
          Generate from run
        </button>
        <button className={btnPrimary} disabled={busy || !dirty} onClick={() => save(false)}>
          {busy ? "Working…" : "Save to workspace"}
        </button>
        <button
          className={btnGreen}
          disabled={busy || running || !content.trim()}
          onClick={validate}
          title="Save, then run scripts/validate-release-state.sh"
        >
          {running ? "Validating…" : "Save & validate"}
        </button>
        <button className={btnGhost} disabled={busy} onClick={load}>
          Reload from disk
        </button>
        {dirty && <span className="text-[10px] text-terminal-yellow">unsaved changes</span>}
      </div>

      {err && (
        <div className="bg-red-900/30 border border-terminal-red text-terminal-red px-3 py-2 rounded text-xs">
          {err}
        </div>
      )}

      <textarea
        className="w-full h-96 px-3 py-2 bg-terminal-bg border border-terminal-border rounded text-xs text-terminal-text font-mono leading-relaxed resize-y focus:border-terminal-accent focus:outline-none"
        placeholder="# Click 'Generate from run' to render a schema v2 state file"
        value={content}
        spellCheck={false}
        onChange={(e) => {
          setContent(e.target.value);
          setDirty(true);
        }}
      />

      {log && (
        <div>
          <button
            className="text-xs text-terminal-muted hover:text-terminal-text"
            onClick={() => setShowLog(!showLog)}
          >
            {showLog ? "▾ Hide validation log" : "▸ Show validation log"}
          </button>
          {showLog && (
            <pre className="mt-2 bg-terminal-bg border border-terminal-border rounded p-3 text-[11px] text-terminal-muted font-mono leading-relaxed max-h-60 overflow-auto whitespace-pre-wrap">
              {log}
            </pre>
          )}
        </div>
      )}
    </div>
  );
}
