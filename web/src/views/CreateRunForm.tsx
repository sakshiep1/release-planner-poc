import { useEffect, useState } from "react";
import { api } from "../services/api";
import type { ReleaseBranch } from "../types";
import { btnPrimary, inputCls, labelCls } from "./zstreamUi";

/** Stage 0 — collect version metadata and create the pipeline run. */
export default function CreateRunForm({
  branches,
  onCreated,
}: {
  branches: ReleaseBranch[];
  onCreated: (version: string) => void;
}) {
  const [version, setVersion] = useState("");
  const [branch, setBranch] = useState("");
  const [upstream, setUpstream] = useState("");
  const [istioCsr, setIstioCsr] = useState("");
  const [prevVersion, setPrevVersion] = useState("");
  const [channel, setChannel] = useState("");
  const [replaces, setReplaces] = useState("");
  const [ocp, setOcp] = useState("");
  const [targetDate, setTargetDate] = useState("");
  const [notes, setNotes] = useState("");
  const [createJira, setCreateJira] = useState(false);
  const [existingJira, setExistingJira] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  // Auto-derive channel / replaces / OCP targets from the version.
  useEffect(() => {
    const v = version.trim();
    if (!v) return;
    let cancelled = false;
    api
      .getZStreamDefaults(v, branch)
      .then((d) => {
        if (cancelled) return;
        setChannel((c) => c || d.channel || "");
        setReplaces((r) => r || d.replaces_csv || "");
        setPrevVersion((p) => p || d.previous_version || "");
        setOcp((o) => o || (d.ocp_versions || []).join(", "));
        setBranch((b) => b || d.branch_name || "");
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [version, branch]);

  const submit = async () => {
    if (!version.trim()) {
      setErr("Version is required");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      await api.createZStreamRun({
        version: version.trim(),
        branch_name: branch,
        channel,
        replaces_csv: replaces,
        upstream_version: upstream,
        istio_csr_version: istioCsr,
        previous_version: prevVersion,
        ocp_versions: ocp.split(",").map((s) => s.trim()).filter(Boolean),
        target_date: targetDate || null,
        notes,
        create_jira_ticket: createJira,
        existing_jira_key: existingJira.trim(),
      });
      onCreated(version.trim());
    } catch (e: any) {
      setErr(e.message || "Failed to create run");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="max-w-3xl space-y-4 bg-terminal-surface/40 border border-terminal-border rounded-lg p-5">
      <div>
        <h2 className="text-base font-bold text-terminal-text">Create Release Tracker</h2>
        <p className="text-xs text-terminal-muted mt-1">
          Starts a new z-stream automation. One automation per operator version.
          The component versions below are reused by the rebase step and the
          generated release-state.yaml.
        </p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label className={labelCls}>Operator version *</label>
          <input
            className={inputCls}
            placeholder="1.18.2"
            value={version}
            onChange={(e) => setVersion(e.target.value)}
          />
        </div>
        <div>
          <label className={labelCls}>Release branch</label>
          <select className={inputCls} value={branch} onChange={(e) => setBranch(e.target.value)}>
            <option value="">— select —</option>
            {branches.map((b) => (
              <option key={b.name} value={b.name}>
                {b.name}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className={labelCls}>Previous operator version</label>
          <input
            className={inputCls}
            placeholder="1.18.1"
            value={prevVersion}
            onChange={(e) => setPrevVersion(e.target.value)}
          />
        </div>
        <div>
          <label className={labelCls}>Upstream cert-manager version</label>
          <input
            className={inputCls}
            placeholder="1.18.6"
            value={upstream}
            onChange={(e) => setUpstream(e.target.value)}
          />
        </div>
        <div>
          <label className={labelCls}>istio-csr version</label>
          <input
            className={inputCls}
            placeholder="0.16.0"
            value={istioCsr}
            onChange={(e) => setIstioCsr(e.target.value)}
          />
        </div>
        <div>
          <label className={labelCls}>Channel</label>
          <input className={inputCls} value={channel} onChange={(e) => setChannel(e.target.value)} />
        </div>
        <div>
          <label className={labelCls}>Replaces CSV</label>
          <input
            className={inputCls}
            value={replaces}
            onChange={(e) => setReplaces(e.target.value)}
          />
        </div>
        <div>
          <label className={labelCls}>Target release date</label>
          <input
            type="date"
            className={inputCls}
            value={targetDate}
            onChange={(e) => setTargetDate(e.target.value)}
          />
        </div>
        <div className="sm:col-span-2">
          <label className={labelCls}>Target OCP versions (comma separated)</label>
          <input className={inputCls} value={ocp} onChange={(e) => setOcp(e.target.value)} />
        </div>
        <div className="sm:col-span-2">
          <label className={labelCls}>Notes</label>
          <textarea
            className={`${inputCls} h-16 resize-y font-mono text-xs`}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
        </div>
      </div>

      <div className="border-t border-terminal-border pt-3 space-y-2">
        <label className="flex items-center gap-2 text-sm text-terminal-text cursor-pointer">
          <input
            type="checkbox"
            checked={createJira}
            onChange={(e) => setCreateJira(e.target.checked)}
          />
          Create a Jira release tracker ticket
        </label>
        <div>
          <label className={labelCls}>…or link an existing ticket</label>
          <input
            className={`${inputCls} max-w-xs`}
            placeholder="CM-1216"
            value={existingJira}
            onChange={(e) => setExistingJira(e.target.value)}
          />
        </div>
        <p className="text-[10px] text-terminal-muted">
          If Jira creation fails (e.g. no write permission) the run is still created.
        </p>
      </div>

      {err && (
        <div className="bg-red-900/30 border border-terminal-red text-terminal-red px-3 py-2 rounded text-xs">
          {err}
        </div>
      )}

      <button className={btnPrimary} disabled={busy} onClick={submit}>
        {busy ? "Creating…" : "Start Z-Stream Automation"}
      </button>
    </div>
  );
}
