import { useEffect, useMemo, useState } from "react";
import { api } from "../services/api";
import type { JqlCveHit, ZStreamRun, ZStreamStage } from "../types";
import { btnGhost, btnGreen, btnPrimary, fmtTime, statusBadge } from "./zstreamUi";

const SEV_ORDER: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  UNKNOWN: 4,
};

// Display order for the triage buckets (matches the zstream-cve-triage skill).
// Entries are "<cve>" (no Jira ticket found) or "<cve>:<component>" (one per
// affected component — the same CVE commonly has a separate Jira ticket per
// component, e.g. operator / jetstack / istio-csr / trust-manager).
const BUCKET_ORDER = [
  "version-bump",
  "trivial-backport",
  "non-trivial-backport",
  "sustaining-tag-needed",
  "go-stdlib-rebuild",
  "not-reachable",
  "not-affected",
  "no-chai-bot-analysis",
  "needs-secondary-review",
];

// Human-readable labels for the buckets (kebab-case ids read poorly inline).
const BUCKET_LABELS: Record<string, string> = {
  "no-chai-bot-analysis": "no chai-bot analysis",
  "needs-secondary-review": "needs secondary review",
};

const SEV_CLS: Record<string, string> = {
  CRITICAL: "text-red-400",
  HIGH: "text-orange-400",
  MEDIUM: "text-yellow-400",
  LOW: "text-green-400",
  UNKNOWN: "text-terminal-muted",
};

/** A CVE candidate, from either the planner matrix or a JQL query. */
type Candidate = {
  cve_id: string;
  severity: string;
  cvss_score: number | null;
  jira_key: string;
  detail: string;
};

const inputBase =
  "w-full px-2 py-1.5 bg-terminal-bg border border-terminal-border rounded text-sm " +
  "text-terminal-text focus:border-terminal-accent focus:outline-none";

export default function CveSelectionPanel({
  run,
  stage,
  liveLines,
  onChanged,
}: {
  run: ZStreamRun;
  stage: ZStreamStage | undefined;
  liveLines: string[];
  onChanged: () => void;
}) {
  const [source, setSource] = useState<"matrix" | "jql">(run.cve_jql ? "jql" : "matrix");
  const [candidates, setCandidates] = useState<Candidate[]>([]);
  const [loading, setLoading] = useState(false);
  const [jql, setJql] = useState(run.cve_jql || "");
  const [picked, setPicked] = useState<Set<string>>(new Set(run.selected_cve_ids));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [showLog, setShowLog] = useState(false);
  const [storedLog, setStoredLog] = useState("");
  // True when the matrix had no rows for this branch and the candidates come
  // from a live Jira query instead.
  const [fellBackToJira, setFellBackToJira] = useState(false);
  // The standard per-branch vulnerability JQL (releases.yaml
  // jira.vulnerability_jql), with {project_key} already substituted.
  const [vulnJql, setVulnJql] = useState("");

  const running = stage?.status === "running";

  useEffect(() => {
    setPicked(new Set(run.selected_cve_ids));
  }, [run.version, run.selected_cve_ids]);

  // The vulnerability JQL template for the live fallback.
  useEffect(() => {
    api
      .getConfig()
      .then((cfg) => {
        const j = (cfg.jira || {}) as { project_key?: string; vulnerability_jql?: string };
        setVulnJql(
          (j.vulnerability_jql || "").replace(/\{project_key\}/g, j.project_key || "CM"),
        );
      })
      .catch(() => {});
  }, []);

  const hitsToCandidates = (results: JqlCveHit[]): Candidate[] =>
    results.map((r) => ({
      cve_id: r.cve_id,
      severity: r.severity,
      cvss_score: r.cvss_score,
      jira_key: r.jira_key,
      detail: r.due_date ? `due ${r.due_date}` : r.affected_image,
    }));

  // Load candidates from the Release Planner matrix; when the branch has no
  // scan data yet (e.g. a version the matrix does not cover), fall back to a
  // live Jira query so the selection is never empty.
  useEffect(() => {
    if (source !== "matrix") return;
    let cancelled = false;
    setLoading(true);
    api
      .getMatrix(run.branch_name ? [run.branch_name] : undefined)
      .then(async (m) => {
        if (cancelled) return;
        setCandidates(
          m.rows.map((r) => ({
            cve_id: r.cve_id,
            severity: r.severity,
            cvss_score: r.cvss_score,
            jira_key: r.jira_key || "",
            detail: r.affected_module,
          })),
        );
        setFellBackToJira(false);
        if (m.rows.length === 0 && run.branch_name && vulnJql) {
          try {
            const res = await api.searchCvesByJql(
              vulnJql.replace(/\{branch\}/g, run.branch_name),
            );
            if (cancelled) return;
            if (res.results.length > 0) {
              setCandidates(hitsToCandidates(res.results));
              // Live results are the intended scope — preselect them all.
              setPicked(new Set(res.results.map((r) => r.cve_id)));
              setFellBackToJira(true);
            }
          } catch {
            /* keep the empty matrix result */
          }
        }
      })
      .catch((e) => setErr(e.message))
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [source, run.branch_name, vulnJql]);

  // Pull the persisted log when the stage finishes.
  useEffect(() => {
    if (!stage) return;
    api
      .getZStreamStageLog(run.version, stage.stage_key, stage.sub_key)
      .then((r) => setStoredLog(r.log || ""))
      .catch(() => setStoredLog(""));
  }, [run.version, stage?.stage_key, stage?.sub_key, stage?.status]);

  const runJql = async () => {
    setLoading(true);
    setErr(null);
    setFellBackToJira(false);
    try {
      const res = await api.searchCvesByJql(jql);
      setCandidates(hitsToCandidates(res.results));
      // JQL results are usually the intended scope — preselect them all.
      setPicked(new Set(res.results.map((r) => r.cve_id)));
    } catch (e: any) {
      setErr(e.message || "JQL search failed");
    } finally {
      setLoading(false);
    }
  };

  const rows = useMemo(
    () =>
      [...candidates].sort(
        (a, b) =>
          (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9) ||
          a.cve_id.localeCompare(b.cve_id),
      ),
    [candidates],
  );

  const toggle = (id: string) =>
    setPicked((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const save = async (markCompleted: boolean) => {
    setBusy(true);
    setErr(null);
    try {
      await api.saveSelectedCves(
        run.version, [...picked], markCompleted, source === "jql" ? jql : undefined,
      );
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to save selection");
    } finally {
      setBusy(false);
    }
  };

  // Analysis runs server-side on the saved selection, so save first.
  const analyze = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.saveSelectedCves(
        run.version, [...picked], false, source === "jql" ? jql : undefined,
      );
      await api.runZStreamStage(run.version, "cve_selection", { force: true });
      setShowLog(true);
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to start analysis");
    } finally {
      setBusy(false);
    }
  };

  const copyPrompt = async () => {
    try {
      await navigator.clipboard.writeText(run.chaibot_prompt);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setErr("Clipboard unavailable — select the text and copy manually.");
    }
  };

  const dirty =
    picked.size !== run.selected_cve_ids.length ||
    run.selected_cve_ids.some((id) => !picked.has(id));
  const log = liveLines.length > 0 ? liveLines.join("\n") : storedLog;

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex items-start justify-between gap-3 flex-wrap">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-base font-bold text-terminal-text">
              Select &amp; Analyze CVEs — v{run.version}
            </h2>
            {stage && statusBadge(stage.status)}
          </div>
          <p className="text-xs text-terminal-muted mt-1">
            Pick the CVEs in scope (usually all, minus any you drop), then run the
            analysis to bucket them and generate the chai-bot prompt.
          </p>
        </div>
        <div className="text-right">
          <div className="text-2xl font-bold text-terminal-accent">{picked.size}</div>
          <div className="text-[10px] text-terminal-muted uppercase">selected</div>
        </div>
      </div>

      {/* Source toggle */}
      <div className="flex gap-1">
        {(["matrix", "jql"] as const).map((s) => (
          <button
            key={s}
            onClick={() => setSource(s)}
            className={`px-3 py-1.5 text-xs rounded border transition ${
              source === s
                ? "bg-terminal-accent/20 border-terminal-accent text-terminal-accent"
                : "bg-terminal-surface border-terminal-border text-terminal-muted hover:text-terminal-text"
            }`}
          >
            {s === "matrix" ? "From Release Planner" : "From JQL"}
          </button>
        ))}
      </div>

      {source === "jql" && (
        <div className="space-y-2">
          <textarea
            className={`${inputBase} h-20 font-mono text-xs resize-y`}
            placeholder={`project = CM AND issuetype = Vulnerability AND summary ~ "${
              run.branch_name || "cert-manager-1.x"
            }" AND statusCategory != Done`}
            value={jql}
            onChange={(e) => setJql(e.target.value)}
          />
          <button className={btnPrimary} disabled={loading || !jql.trim()} onClick={runJql}>
            {loading ? "Searching…" : "Run JQL"}
          </button>
        </div>
      )}

      {fellBackToJira && (
        <div className="text-[11px] text-terminal-yellow bg-terminal-yellow/10 border border-terminal-yellow/40 rounded px-3 py-2">
          No scan data for <span className="font-mono">{run.branch_name}</span> yet —
          showing live Jira Vulnerability results instead (preselected). Run a scan
          from the CVE Matrix tab for full triage data (fix type, effort,
          reachability).
        </div>
      )}

      {err && (
        <div className="bg-red-900/30 border border-terminal-red text-terminal-red px-3 py-2 rounded text-xs">
          {err}
        </div>
      )}

      {/* Candidate list */}
      {loading ? (
        <p className="text-terminal-muted italic text-sm">Loading CVEs…</p>
      ) : rows.length === 0 ? (
        <p className="text-terminal-muted italic text-sm">
          {source === "jql"
            ? "No results. Run a JQL query above."
            : "No CVEs found. Run a scan from the CVE Matrix tab first."}
        </p>
      ) : (
        <div className="border border-terminal-border rounded-lg overflow-auto max-h-80">
          <table className="w-full text-sm">
            <thead className="sticky top-0 bg-terminal-surface">
              <tr className="border-b border-terminal-border text-terminal-muted text-xs uppercase tracking-wider">
                <th className="px-3 py-2 w-8"></th>
                <th className="px-3 py-2 text-left">CVE</th>
                <th className="px-3 py-2 text-left">Severity</th>
                <th className="px-3 py-2 text-right">CVSS</th>
                <th className="px-3 py-2 text-left">Jira</th>
                <th className="px-3 py-2 text-left">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-terminal-border/40">
              {rows.map((r) => {
                const on = picked.has(r.cve_id);
                return (
                  <tr
                    key={r.cve_id}
                    onClick={() => toggle(r.cve_id)}
                    className={`cursor-pointer transition-colors ${
                      on ? "bg-terminal-accent/10" : "hover:bg-terminal-surface/60"
                    }`}
                  >
                    <td className="px-3 py-2">
                      <input
                        type="checkbox"
                        checked={on}
                        onChange={() => toggle(r.cve_id)}
                        onClick={(e) => e.stopPropagation()}
                      />
                    </td>
                    <td className="px-3 py-2 font-medium text-terminal-accent whitespace-nowrap">
                      {r.cve_id}
                    </td>
                    <td
                      className={`px-3 py-2 text-xs font-bold ${
                        SEV_CLS[r.severity] || SEV_CLS.UNKNOWN
                      }`}
                    >
                      {r.severity}
                    </td>
                    <td className="px-3 py-2 text-right tabular-nums">
                      {r.cvss_score != null ? r.cvss_score.toFixed(1) : "—"}
                    </td>
                    <td className="px-3 py-2 text-xs text-purple-400">
                      {r.jira_key || "—"}
                    </td>
                    <td className="px-3 py-2 text-terminal-muted text-xs truncate max-w-[220px]">
                      {r.detail}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Actions */}
      <div className="flex gap-2 flex-wrap items-center">
        <button
          className={btnGhost}
          disabled={busy || rows.length === 0}
          onClick={() => setPicked(new Set(rows.map((r) => r.cve_id)))}
        >
          Select all
        </button>
        <button className={btnGhost} disabled={busy} onClick={() => setPicked(new Set())}>
          Clear
        </button>
        <button className={btnGhost} disabled={busy || !dirty} onClick={() => save(false)}>
          {busy ? "Saving…" : "Save selection"}
        </button>
        <button
          className={btnPrimary}
          disabled={busy || running || picked.size === 0}
          onClick={analyze}
          title="Save the selection, then analyze CVE comments and build the chai-bot prompt"
        >
          {running ? "Analyzing…" : "Analyze & generate chai-bot prompt"}
        </button>
        {dirty && <span className="text-[10px] text-terminal-yellow">unsaved changes</span>}
      </div>

      {/* Analysis output */}
      {(log || run.chaibot_prompt || Object.keys(run.cve_buckets || {}).length > 0) && (
        <div className="space-y-3 pt-2 border-t border-terminal-border">
          {/* Triage buckets: every selected CVE categorized per the skill */}
          {run.cve_buckets && Object.keys(run.cve_buckets).length > 0 && (
            <div>
              <h3 className="text-xs font-bold text-terminal-muted uppercase tracking-wider mb-1">
                CVE buckets
              </h3>
              <div className="space-y-2">
                {/* Every bucket, one below the other — empty ones show "0
                    CVEs" instead of being hidden, so the full taxonomy is
                    always visible. */}
                {(() => {
                  // Runs triaged before the split/renamed buckets stored the
                  // old "needs-review" key — fold it into the new one.
                  const stored = { ...(run.cve_buckets || {}) };
                  if (Array.isArray(stored["needs-review"])) {
                    stored["needs-secondary-review"] = [
                      ...(stored["needs-secondary-review"] || []),
                      ...stored["needs-review"],
                    ];
                    delete stored["needs-review"];
                  }
                  return BUCKET_ORDER.map((bucket) => {
                    const cves = stored[bucket] || [];
                    return (
                      <div
                        key={bucket}
                        className="bg-terminal-bg border border-terminal-border rounded p-2"
                      >
                        <div className="flex items-center justify-between">
                          <span className="text-xs font-bold text-terminal-accent">
                            {BUCKET_LABELS[bucket] || bucket}
                          </span>
                          <span className="text-[10px] text-terminal-muted">
                            {cves.length} {cves.length === 1 ? "CVE" : "CVEs"}
                          </span>
                        </div>
                        {cves.length === 0 ? (
                          <p className="mt-1 text-[11px] text-terminal-muted italic">
                            0 CVEs
                          </p>
                        ) : (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {cves.map((cve) => (
                              <span
                                key={cve}
                                className="text-[10px] font-mono text-terminal-text bg-terminal-surface/60 rounded px-1.5 py-0.5"
                              >
                                {cve}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  });
                })()}
              </div>
            </div>
          )}

          {run.chaibot_prompt && (
            <div>
              <div className="flex items-center justify-between gap-2 mb-1">
                <h3 className="text-xs font-bold text-terminal-muted uppercase tracking-wider">
                  Chai-bot prompt
                </h3>
                <div className="flex items-center gap-2">
                  {stage?.completed_at && (
                    <span className="text-[10px] text-terminal-muted">
                      {fmtTime(stage.completed_at)}
                    </span>
                  )}
                  <button className={btnGreen} onClick={copyPrompt}>
                    {copied ? "Copied ✓" : "Copy for Slack"}
                  </button>
                </div>
              </div>
              <pre className="bg-terminal-bg border border-terminal-green/40 rounded p-3 text-[11px] text-terminal-text font-mono leading-relaxed max-h-72 overflow-auto whitespace-pre-wrap">
                {run.chaibot_prompt}
              </pre>
            </div>
          )}

          {log && (
            <div>
              <button
                className="text-xs text-terminal-muted hover:text-terminal-text"
                onClick={() => setShowLog(!showLog)}
              >
                {showLog ? "▾ Hide analysis log" : "▸ Show analysis log"}
              </button>
              {showLog && (
                <pre className="mt-2 bg-terminal-bg border border-terminal-border rounded p-3 text-[11px] text-terminal-muted font-mono leading-relaxed max-h-60 overflow-auto whitespace-pre-wrap">
                  {log}
                </pre>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
