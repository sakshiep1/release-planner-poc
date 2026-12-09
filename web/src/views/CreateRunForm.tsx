import { useState } from "react";
import { api } from "../services/api";
import type { ReleaseBranch, ZStreamAvailableVersion, ZStreamPrefill } from "../types";
import { btnPrimary, inputCls, labelCls } from "./zstreamUi";

/** Stage 0 — the user gives the version; everything else is fetched from the
 *  operator repo and ocp-build-data, shown read-only with an override toggle. */
export default function CreateRunForm({
  branches,
  availableVersions = [],
  initialVersion = "",
  initialGroup = "",
  onVersionChange,
  onCreated,
}: {
  branches: ReleaseBranch[];
  /** All available CM versions discovered from the operator repo. */
  availableVersions?: ZStreamAvailableVersion[];
  /** Version pre-selected in the header dropdown, if any. */
  initialVersion?: string;
  /** Release group (minor, e.g. "1.19") picked in the header dropdown. */
  initialGroup?: string;
  /** Notifies the parent (header dropdown) of the version being typed. */
  onVersionChange?: (version: string) => void;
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

  // Auto-fetched values for the entered version (operator repo + ocp-build-data).
  const [prefill, setPrefill] = useState<ZStreamPrefill | null>(null);
  const [prefillErr, setPrefillErr] = useState<string | null>(null);
  const [showOverride, setShowOverride] = useState(false);

  // Whether the user has clicked "Start Z-Stream Automation" for the current
  // version. Until then only the version input + button are shown; the fetch
  // from ocp-build-data happens on that click, not while typing.
  const [started, setStarted] = useState(false);

  // Fields the user has edited by hand are never overwritten by the
  // auto-fetched values; everything else keeps following the version.
  const [edited, setEdited] = useState<Record<string, boolean>>({});
  const markEdited = (field: string) => setEdited((e) => ({ ...e, [field]: true }));

  // Reset the two-phase flow whenever the version changes: collapse back to the
  // minimal input + button and drop any previously fetched values. The typed
  // version is still reported up so the header dropdown follows it.
  const onVersionInput = (v: string) => {
    setVersion(v);
    setStarted(false);
    setPrefill(null);
    setPrefillErr(null);
    setShowOverride(false);
    if (onVersionChange && /^\d+\.\d+/.test(v.trim())) onVersionChange(v.trim());
  };

  // First click: fetch every field for the version from the real repos
  // (operator repo + ocp-build-data) and reveal them as a read-only summary.
  const start = async () => {
    const v = version.trim();
    if (!v) {
      setErr("Version is required");
      return;
    }
    setBusy(true);
    setErr(null);
    setPrefillErr(null);
    try {
      const p = await api.getZStreamPrefill(v);
      setPrefill(p);
      setPrefillErr(null);
      // Seed the editable state so a submit works even without the card,
      // and so "Override" opens pre-filled with the fetched values.
      if (!edited.branch) setBranch(p.branch_name || "");
      if (!edited.channel) setChannel(p.channel || "");
      if (!edited.replaces) setReplaces(p.replaces_csv || "");
      if (!edited.prevVersion) setPrevVersion(p.previous_version || "");
      if (!edited.ocp) setOcp((p.ocp_versions || []).join(", "));
    } catch (e: any) {
      setPrefill(null);
      setPrefillErr(e.message || "Could not fetch from GitHub — enter values by hand");
      setShowOverride(true);
    } finally {
      setStarted(true);
      setBusy(false);
    }
  };

  const submit = async () => {
    if (!version.trim()) {
      setErr("Version is required");
      return;
    }
    if (prefill?.obd_missing && !ocp.trim()) {
      setErr(
        `${prefill.branch_name || "This group"} needs to be onboarded with ART — ` +
          "no ocp-build-data for it. Enter target OCP versions (Override) to create the run anyway.",
      );
      return;
    }
    if (!branch) {
      setErr("Release branch could not be derived — open Override and pick one");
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
          Type the version and click Start — every other field is then fetched
          live from the operator repo and ocp-build-data.
        </p>
      </div>

      <div>
        <label className={labelCls}>
          {initialGroup ? `Release version for cert-manager-${initialGroup}` : "Operator version"} *
        </label>
        <div className="flex gap-2">
          <input
            className={`${inputCls} font-mono flex-1 ${
              prefill && version.trim()
                ? "border-terminal-green/60 focus:border-terminal-green"
                : ""
            }`}
            list="cm-available-versions"
            placeholder="Enter the full release version"
            value={version}
            onChange={(e) => onVersionInput(e.target.value)}
          />
          {!started ? (
            <button
              className={btnPrimary}
              disabled={busy || !version.trim()}
              title={!version.trim() ? "Type the release version first" : undefined}
              onClick={start}
            >
              {busy ? "Fetching…" : "Start Z-Stream Automation"}
            </button>
          ) : (
            <button
              className={btnPrimary}
              disabled={busy || !version.trim() || (!!prefill?.obd_missing && !ocp.trim())}
              title={
                prefill?.obd_missing && !ocp.trim()
                  ? "No ocp-build-data for this group — onboard it with ART or enter OCP versions via Override"
                  : undefined
              }
              onClick={submit}
            >
              {busy ? "Creating…" : "Create run"}
            </button>
          )}
        </div>
        <datalist id="cm-available-versions">
          {availableVersions.map((v) => (
            <option key={v.version} value={v.version}>
              {v.branch}
              {v.cert_manager_version ? ` · cert-manager ${v.cert_manager_version}` : ""}
              {v.istio_csr_version ? ` · istio-csr ${v.istio_csr_version}` : ""}
            </option>
          ))}
        </datalist>
        {!started && version.trim() && (
          <p className="text-[10px] mt-1 text-terminal-muted">
            Click Start to fetch branch metadata from GitHub and ocp-build-data for this version.
          </p>
        )}
        {started && version.trim() && (
          <p
            className={`text-[10px] mt-1 ${
              prefill?.obd_missing ? "text-terminal-red" : "text-terminal-muted"
            }`}
          >
            {!prefill
              ? "Fetching branch metadata from GitHub…"
              : prefill.obd_missing
                ? `${prefill.branch_name} needs to be onboarded with ART — no ocp-build-data for this group`
                : prefill.shipped_version
                  ? `Latest shipped on ${prefill.branch_name}: v${prefill.shipped_version} — this release will be v${version.trim()}`
                  : "Pick or type an X.Y.Z version; suggestions list every branch's current pins."}
          </p>
        )}
      </div>

      {started && prefill?.obd_missing && (
        <div className="bg-red-900/30 border border-terminal-red text-terminal-red px-3 py-2 rounded text-xs">
          ⚠ {prefill.branch_name || "This group"} needs to be onboarded with ART — no
          ocp-build-data (group.yml / OCP_TARGET_VERSIONS) found for it. Onboard the
          group, or use Override to enter target OCP versions by hand.
        </div>
      )}
      {started && prefillErr && (
        <div className="bg-yellow-900/30 border border-yellow-600 text-yellow-300 px-3 py-2 rounded text-xs">
          {prefillErr} — showing the editable fields instead.
        </div>
      )}
      {started && prefill && prefill.warnings.length > 0 && (
        <div className="bg-yellow-900/30 border border-yellow-600 text-yellow-300 px-3 py-2 rounded text-xs">
          {prefill.warnings.join(" · ")}
        </div>
      )}

      {started && prefill && !showOverride ? (
        <div className="border border-terminal-border rounded p-3 space-y-1 text-xs font-mono">
          <p className="text-[10px] uppercase tracking-wide text-terminal-muted pb-1">
            Auto-fetched for v{version.trim()} — branch {prefill.branch_name}
          </p>
          {(
            [
              ["Release branch", prefill.branch_name],
              ["Channel", prefill.channel],
              ["Previous operator version", prefill.previous_version],
              ["Shipped on branch", prefill.shipped_version],
              ["Replaces CSV", prefill.replaces_csv],
              ["cert-manager pin", prefill.upstream_version],
              ["istio-csr pin", prefill.istio_csr_version],
              ["OCP target versions", prefill.ocp_versions.join(", ")],
              ["Go version", prefill.go_version],
            ] as [string, string][]
          ).map(([label, value]) => (
            <div key={label} className="flex gap-3">
              <span className="text-terminal-muted w-56 shrink-0">{label}</span>
              <span className="text-terminal-text break-all">{value || "—"}</span>
            </div>
          ))}
          <p className="text-[10px] text-terminal-muted pt-1">
            Sources: openshift/cert-manager-operator (Makefile pins, CSV replaces)
            and openshift-eng/ocp-build-data group.yml (OCP_TARGET_VERSIONS,
            vars.GO_LATEST) — the same values check-ocp-build-data.sh compares
            against.
          </p>
          <button
            className="text-[10px] underline text-terminal-muted hover:text-terminal-text"
            onClick={() => setShowOverride(true)}
          >
            Override values
          </button>
        </div>
      ) : (
        started &&
        showOverride && (
          <button
            className="text-[10px] underline text-terminal-muted hover:text-terminal-text"
            onClick={() => setShowOverride(false)}
          >
            Hide editable fields (use fetched values)
          </button>
        )
      )}

      {started && (showOverride || !prefill) && (
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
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
      </div>
      )}

      {started && (
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label className={labelCls}>Target release date</label>
          <input
            type="date"
            className={inputCls}
            value={targetDate}
            onChange={(e) => setTargetDate(e.target.value)}
          />
        </div>
        <div>
          <label className={labelCls}>Notes</label>
          <textarea
            className={`${inputCls} h-16 resize-y font-mono text-xs`}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
        </div>
      </div>
      )}

      {started && (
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
      )}

      {err && (
        <div className="bg-red-900/30 border border-terminal-red text-terminal-red px-3 py-2 rounded text-xs">
          {err}
        </div>
      )}
    </div>
  );
}
