import { useEffect, useState } from "react";
import { api } from "../services/api";
import type { ReleaseBranch, ZStreamAvailableVersion } from "../types";
import { btnPrimary, inputCls, labelCls } from "./zstreamUi";

/** Stage 0 — collect version metadata and create the pipeline run. */
export default function CreateRunForm({
  branches,
  availableVersions = [],
  initialVersion = "",
  onCreated,
}: {
  branches: ReleaseBranch[];
  /** All available CM versions discovered from the operator repo. */
  availableVersions?: ZStreamAvailableVersion[];
  /** Version pre-selected in the header dropdown, if any. */
  initialVersion?: string;
  onCreated: (version: string) => void;
}) {
  const [version, setVersion] = useState(initialVersion);
  const [branch, setBranch] = useState("");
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

  // Fields the user has edited by hand are never overwritten by the
  // auto-derived defaults; everything else keeps following the version.
  const [edited, setEdited] = useState<Record<string, boolean>>({});
  const markEdited = (field: string) => setEdited((e) => ({ ...e, [field]: true }));

  // Auto-derive channel / replaces / OCP targets / branch from the version.
  // Debounced so typing a version does not capture derivations from partial
  // versions ("1."), and non-edited fields are re-derived (not fill-once)
  // so an early bogus derivation can never stick.
  useEffect(() => {
    const v = version.trim();
    if (!v) return;
    let stale = false;
    const timer = setTimeout(() => {
      api
        .getZStreamDefaults(v, branch)
        .then((d) => {
          if (stale) return;
          if (!edited.channel) setChannel(d.channel || "");
          if (!edited.replaces) setReplaces(d.replaces_csv || "");
          if (!edited.prevVersion) setPrevVersion(d.previous_version || "");
          if (!edited.ocp) setOcp((d.ocp_versions || []).join(", "));
          if (!edited.branch) setBranch(d.branch_name || branch);
        })
        .catch(() => {});
    }, 300);
    return () => {
      stale = true;
      clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [version, branch]);

  const submit = async () => {
    if (!version.trim()) {
      setErr("Version is required");
      return;
    }
    if (!branch) {
      setErr("Release branch is required");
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
          The cert-manager and istio-csr versions are not entered here — step 0
          (Rebase Check) reads them from the release branch and finds any newer
          upstream patch.
        </p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label className={labelCls}>Operator version *</label>
          <input
            className={inputCls}
            list="cm-available-versions"
            placeholder="1.18.2"
            value={version}
            onChange={(e) => setVersion(e.target.value)}
          />
          <datalist id="cm-available-versions">
            {availableVersions.map((v) => (
              <option key={v.version} value={v.version}>
                {v.branch}
                {v.cert_manager_version ? ` · cert-manager ${v.cert_manager_version}` : ""}
                {v.istio_csr_version ? ` · istio-csr ${v.istio_csr_version}` : ""}
              </option>
            ))}
          </datalist>
          {availableVersions.length > 0 && (
            <p className="text-[10px] text-terminal-muted mt-1">
              Suggestions cover every cert-manager-X.Y branch of the downstream
              operator repo, with its current operator/operand pins.
            </p>
          )}
        </div>
        <div>
          <label className={labelCls}>Release branch *</label>
          <select
            className={inputCls}
            value={branch}
            onChange={(e) => {
              setBranch(e.target.value);
              markEdited("branch");
            }}
          >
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
            onChange={(e) => {
              setPrevVersion(e.target.value);
              markEdited("prevVersion");
            }}
          />
        </div>
        <div>
          <label className={labelCls}>Channel</label>
          <input
            className={inputCls}
            value={channel}
            onChange={(e) => {
              setChannel(e.target.value);
              markEdited("channel");
            }}
          />
        </div>
        <div>
          <label className={labelCls}>Replaces CSV</label>
          <input
            className={inputCls}
            value={replaces}
            onChange={(e) => {
              setReplaces(e.target.value);
              markEdited("replaces");
            }}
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
          <input
            className={inputCls}
            value={ocp}
            onChange={(e) => {
              setOcp(e.target.value);
              markEdited("ocp");
            }}
          />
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
