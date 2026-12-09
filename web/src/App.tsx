import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { api } from "./services/api";
import ZStreamAutomation from "./views/ZStreamAutomation";
import type {
  MatrixOut,
  MatrixCell,
  MatrixRow,
  ReleasePlanOut,
  EffortSummaryOut,
  ReleaseBranch,
  CVEDetailOut,
  ScanRunOut,
  JiraStatus,
  ZStreamRunSummary,
  ZStreamAvailableVersion,
} from "./types";

// ─── Color helpers ───────────────────────────────────────────
const SEV_COLORS: Record<string, string> = {
  CRITICAL: "bg-red-900/60 text-red-300 border-red-700",
  HIGH: "bg-orange-900/50 text-orange-300 border-orange-700",
  MEDIUM: "bg-yellow-900/40 text-yellow-300 border-yellow-700",
  LOW: "bg-green-900/40 text-green-300 border-green-700",
  UNKNOWN: "bg-terminal-surface text-terminal-muted border-terminal-border",
};

const FIX_COLORS: Record<string, string> = {
  VERSION_BUMP: "bg-blue-900/50 text-blue-300",
  TRIVIAL_BACKPORT: "bg-cyan-900/50 text-cyan-300",
  NON_TRIVIAL_BACKPORT: "bg-orange-900/50 text-orange-300",
  NEEDS_REVIEW: "bg-red-900/50 text-red-300",
  NOT_APPLICABLE: "bg-terminal-surface text-terminal-muted",
};

const URGENCY_COLORS: Record<string, string> = {
  CRITICAL: "text-terminal-red border-terminal-red",
  HIGH: "text-terminal-orange border-terminal-orange",
  ROUTINE: "text-terminal-green border-terminal-green",
};

const FIX_LABELS: Record<string, string> = {
  VERSION_BUMP: "BUMP",
  TRIVIAL_BACKPORT: "BACKPORT",
  NON_TRIVIAL_BACKPORT: "HARD-BP",
  NEEDS_REVIEW: "REVIEW",
  NOT_APPLICABLE: "N/A",
};

const FIX_TYPE_COLORS: Record<string, string> = {
  VERSION_BUMP: "text-blue-400",
  TRIVIAL_BACKPORT: "text-cyan-400",
  NON_TRIVIAL_BACKPORT: "text-orange-400",
  NEEDS_REVIEW: "text-red-400",
  NOT_APPLICABLE: "text-gray-500",
};

const SOURCE_LABELS: Record<string, { icon: string; label: string; cls: string }> = {
  evidence: { icon: "📄", label: "Evidence", cls: "text-terminal-muted" },
  govulncheck: { icon: "🛡️", label: "govulncheck", cls: "text-blue-400" },
  jira: { icon: "🎫", label: "Jira", cls: "text-purple-400" },
  both: { icon: "🔗", label: "Both", cls: "text-green-400" },
};

function sevBadge(sev: string) {
  const cls = SEV_COLORS[sev] || SEV_COLORS.UNKNOWN;
  return (
    <span className={`px-2 py-0.5 rounded text-xs font-bold border ${cls}`}>
      {sev}
    </span>
  );
}

function sourceBadge(source: string) {
  const info = SOURCE_LABELS[source] || SOURCE_LABELS.evidence;
  return (
    <span className={`text-xs ${info.cls}`} title={info.label}>
      {info.icon}
    </span>
  );
}

function fixTypeBadge(fixType: string | null | undefined) {
  if (!fixType) return <span className="text-terminal-muted text-xs">—</span>;
  const cls = FIX_TYPE_COLORS[fixType] || "text-terminal-muted";
  const label = FIX_LABELS[fixType] || fixType;
  return (
    <span className={`text-xs font-medium ${cls}`}>
      {label}
    </span>
  );
}

/** A branch whose support window (releases.yaml support_end) has ended. */
function isEolBranch(b: ReleaseBranch): boolean {
  return !!b.support_end && new Date(b.support_end).getTime() < Date.now();
}

/** Compare two [major, minor] tuples. */
function cmpMinor(a: [number, number], b: [number, number]): number {
  return a[0] - b[0] || a[1] - b[1];
}

/** Parse 'cert-manager-1.16' / '1.16' / '1.16.2' into [major, minor]. */
function minorOf(nameOrVersion: string): [number, number] | null {
  const m = /(\d+)\.(\d+)/.exec(nameOrVersion || "");
  return m ? [parseInt(m[1], 10), parseInt(m[2], 10)] : null;
}

/** The newest version whose support window has ended, or null if none. */
function latestEolMinor(bs: ReleaseBranch[]): [number, number] | null {
  const minors = bs
    .filter(isEolBranch)
    .map((b) => minorOf(b.name) || minorOf(b.cert_manager_version))
    .filter((m): m is [number, number] => !!m);
  if (!minors.length) return null;
  return minors.reduce((a, c) => (cmpMinor(c, a) > 0 ? c : a));
}

// ─── Branch Single-Select Dropdown ────────────────────────────
function BranchSelector({
  branches,
  selected,
  onChange,
  disabled,
  disabledReason,
}: {
  branches: ReleaseBranch[];
  selected: string;
  onChange: (name: string) => void;
  /** Locked while a scan runs — switching mid-scan mixes progress and data. */
  disabled?: boolean;
  disabledReason?: string;
}) {
  // Only post-EOL versions are passed in (App filters them); inactive ones
  // are listed greyed out so it is clear why they have no data.
  const activeBranches = branches.filter((b) => b.active && !isEolBranch(b));
  const inactiveBranches = branches.filter((b) => !b.active);
  return (
    <select
      value={selected}
      onChange={(e) => onChange(e.target.value)}
      disabled={disabled}
      title={
        disabled
          ? disabledReason
          : "Only versions newer than the last EOL release (releases.yaml support_end) are listed."
      }
      className={`px-3 py-1.5 bg-terminal-surface border rounded text-sm text-terminal-text focus:outline-none transition ${
        disabled
          ? "border-terminal-border opacity-50 cursor-not-allowed"
          : "border-terminal-border hover:border-terminal-accent focus:border-terminal-accent"
      }`}
    >
      {activeBranches.map((b) => (
        <option key={b.name} value={b.name}>
          {b.name} ({b.cve_count} CVEs)
        </option>
      ))}
      {inactiveBranches.length > 0 && (
        <optgroup label="Inactive (releases.yaml active: false)">
          {inactiveBranches.map((b) => (
            <option key={b.name} value={b.name} disabled>
              {b.name} (inactive)
            </option>
          ))}
        </optgroup>
      )}
    </select>
  );
}

// ─── Matrix cell ─────────────────────────────────────────────
function CellBadge({ cell }: { cell: MatrixCell | undefined }) {
  if (!cell)
    return (
      <td className="px-2 py-2 text-center text-terminal-muted">—</td>
    );
  const ft = cell.fix_type || "";
  const cls = FIX_COLORS[ft] || FIX_COLORS.NOT_APPLICABLE;
  const label = FIX_LABELS[ft] || ft.slice(0, 8);
  return (
    <td className="px-2 py-2 text-center">
      <div
        className={`inline-block px-2 py-0.5 rounded text-xs font-medium ${cls}`}
      >
        {label || "—"}
      </div>
      <div className="text-[10px] text-terminal-muted mt-0.5">
        {cell.effort_tshirt} · {cell.effort_hours}h
      </div>
    </td>
  );
}

function jiraTicketUrl(jiraBaseUrl: string, jiraKey: string) {
  const base = jiraBaseUrl.replace(/\/$/, "");
  return `${base}/browse/${jiraKey}`;
}

// ─── CVE Matrix view ─────────────────────────────────────────
function CVEMatrix({
  data,
  jiraBaseUrl,
  onCVEClick,
  branch,
  lastScan,
}: {
  data: MatrixOut | null;
  jiraBaseUrl: string;
  onCVEClick: (cveId: string) => void;
  /** Selected branch metadata (for the EOL empty state). */
  branch?: ReleaseBranch | null;
  /** Latest completed scan of this branch (for the "found nothing" state). */
  lastScan?: ScanRunOut | null;
}) {
  if (!data || data.rows.length === 0) {
    // EOL branch — Jira has no open tickets for it and plans skip it.
    if (branch && isEolBranch(branch)) {
      return (
        <p className="text-terminal-muted italic">
          {branch.name} reached end of life on{" "}
          {new Date(branch.support_end!).toLocaleDateString(undefined, {
            year: "numeric",
            month: "short",
            day: "numeric",
          })}{" "}
          — Jira has no open tickets for it and it is excluded from release
          plans. Select a supported branch in the dropdown above.
        </p>
      );
    }
    // A scan already ran and found nothing — say so instead of asking the
    // user to scan again.
    if (lastScan) {
      return (
        <p className="text-terminal-muted italic">
          Last scan (
          {new Date(lastScan.started_at).toLocaleString(undefined, {
            month: "short",
            day: "numeric",
            hour: "2-digit",
            minute: "2-digit",
          })}
          ) found no open Vulnerability tickets for this branch in Jira.
        </p>
      );
    }
    return (
      <p className="text-terminal-muted italic">
        No CVE data for this branch yet — click <strong>Analyze Branch</strong> in the
        sidebar to discover its CVEs from Jira.
      </p>
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-terminal-border text-terminal-muted text-xs uppercase tracking-wider">
            <th className="px-2 py-2 text-center w-8">Src</th>
            <th className="px-3 py-2 text-left">CVE</th>
            <th className="px-3 py-2 text-left">Severity</th>
            <th className="px-3 py-2 text-right">CVSS</th>
            <th className="px-3 py-2 text-left">Fix Type</th>
            <th className="px-3 py-2 text-left">Module</th>
            <th className="px-2 py-2 text-center w-10">Jira</th>
            {data.branch_names.map((b) => (
              <th key={b} className="px-2 py-2 text-center whitespace-nowrap">
                {b.replace("cert-manager-", "")}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-terminal-border/40">
          {data.rows.map((row) => {
            const branchCell = data.branch_names.length > 0 ? row.branches[data.branch_names[0]] : undefined;
            return (
              <tr
                key={row.cve_id}
                className="hover:bg-terminal-surface/60 transition-colors cursor-pointer"
                onClick={() => onCVEClick(row.cve_id)}
              >
                <td className="px-2 py-2 text-center">
                  {sourceBadge(row.source)}
                </td>
                <td className="px-3 py-2 font-medium whitespace-nowrap">
                  <span className="text-terminal-accent">{row.cve_id}</span>
                  {row.jira_key && (
                    <span className="ml-1.5 text-[10px] text-purple-400" title={`Jira: ${row.jira_key}`}>
                      [{row.jira_key}]
                    </span>
                  )}
                  {row.jira_ticket_count > 1 && (
                    <span className="ml-1 px-1.5 py-0.5 bg-purple-900/40 text-purple-300 text-[9px] rounded-full font-medium" title={`${row.jira_ticket_count} Jira tickets`}>
                      {row.jira_ticket_count} tickets
                    </span>
                  )}
                </td>
                <td className="px-3 py-2">{sevBadge(row.severity)}</td>
                <td className="px-3 py-2 text-right tabular-nums">
                  {row.cvss_score != null ? row.cvss_score.toFixed(1) : "—"}
                </td>
                <td className="px-3 py-2">
                  {fixTypeBadge(branchCell?.fix_type)}
                </td>
                <td className="px-3 py-2 text-terminal-muted text-xs truncate max-w-[200px]">
                  {row.affected_module}
                </td>
                <td
                  className="px-2 py-2 text-center"
                  onClick={(e) => e.stopPropagation()}
                >
                  {row.jira_key ? (
                    <a
                      href={jiraTicketUrl(jiraBaseUrl, row.jira_key)}
                      target="_blank"
                      rel="noopener noreferrer"
                      title={`Open ${row.jira_key} in Jira`}
                      className="inline-flex p-1 text-purple-400 hover:text-purple-300 hover:bg-purple-900/30 rounded transition"
                    >
                      <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
                      </svg>
                    </a>
                  ) : (
                    <span className="text-terminal-muted">—</span>
                  )}
                </td>
                {data.branch_names.map((b) => (
                  <CellBadge key={b} cell={row.branches[b]} />
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

// ─── CVE Detail Slide-out Panel ──────────────────────────────
function CVEDetailPanel({
  cveId,
  jiraBaseUrl,
  onClose,
}: {
  cveId: string;
  jiraBaseUrl: string;
  onClose: () => void;
}) {
  const [detail, setDetail] = useState<CVEDetailOut | null>(null);
  const [loading, setLoading] = useState(true);
  const [showEvidence, setShowEvidence] = useState(false);

  useEffect(() => {
    setLoading(true);
    api
      .getCVEDetail(cveId)
      .then(setDetail)
      .catch(() => setDetail(null))
      .finally(() => setLoading(false));
  }, [cveId]);

  const linkedPrs = (() => {
    if (!detail?.linked_prs) return [];
    try {
      return JSON.parse(detail.linked_prs) as string[];
    } catch {
      return [];
    }
  })();

  return (
    <>
      <div
        className="fixed inset-0 bg-black/40 z-40"
        onClick={onClose}
      />
      <div className="fixed right-0 top-0 h-full w-full max-w-lg bg-terminal-bg border-l border-terminal-border z-50 overflow-y-auto shadow-2xl">
        <div className="sticky top-0 bg-terminal-bg border-b border-terminal-border px-5 py-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <h2 className="text-lg font-bold text-terminal-text">{cveId}</h2>
            {detail && sourceBadge(detail.source)}
          </div>
          <button
            onClick={onClose}
            className="p-1 text-terminal-muted hover:text-terminal-text transition"
          >
            <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>

        {loading ? (
          <div className="flex items-center justify-center h-40 text-terminal-muted">
            Loading...
          </div>
        ) : !detail ? (
          <div className="p-5 text-terminal-red">Failed to load CVE details.</div>
        ) : (
          <div className="p-5 space-y-5">
            {/* Header metadata */}
            <div className="grid grid-cols-2 gap-3 text-sm">
              <div>
                <span className="text-terminal-muted text-xs block">Severity</span>
                {sevBadge(detail.severity_rating)}
              </div>
              <div>
                <span className="text-terminal-muted text-xs block">CVSS</span>
                <span className="text-xl font-bold text-terminal-accent">
                  {detail.cvss_score != null ? detail.cvss_score.toFixed(1) : "—"}
                </span>
              </div>
              {detail.go_vuln_id && (
                <div>
                  <span className="text-terminal-muted text-xs block">Go Vuln ID</span>
                  <span className="text-sm">{detail.go_vuln_id}</span>
                </div>
              )}
              {detail.ghsa_id && (
                <div>
                  <span className="text-terminal-muted text-xs block">GHSA</span>
                  <span className="text-sm">{detail.ghsa_id}</span>
                </div>
              )}
              <div className="col-span-2">
                <span className="text-terminal-muted text-xs block">Module</span>
                <span className="text-sm font-mono">{detail.affected_module}</span>
              </div>
              {detail.affected_package && (
                <div className="col-span-2">
                  <span className="text-terminal-muted text-xs block">Package</span>
                  <span className="text-sm font-mono">{detail.affected_package}</span>
                </div>
              )}
              {detail.vulnerable_versions && (
                <div>
                  <span className="text-terminal-muted text-xs block">Vulnerable</span>
                  <span className="text-sm font-mono">{detail.vulnerable_versions}</span>
                </div>
              )}
              {detail.fixed_version && (
                <div>
                  <span className="text-terminal-muted text-xs block">Fixed in</span>
                  <span className="text-sm font-mono text-terminal-green">{detail.fixed_version}</span>
                </div>
              )}
              <div>
                <span className="text-terminal-muted text-xs block">Source</span>
                <span className="text-sm">{sourceBadge(detail.source)} {detail.source}</span>
              </div>
              {detail.jira_key && (
                <div>
                  <span className="text-terminal-muted text-xs block">Jira Ticket</span>
                  <a
                    href={jiraTicketUrl(jiraBaseUrl, detail.jira_key)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-sm text-purple-400 hover:underline"
                    onClick={(e) => e.stopPropagation()}
                  >
                    {detail.jira_key}
                  </a>
                </div>
              )}
            </div>

            {/* All linked Jira tickets across branches */}
            {(() => {
              const allTickets = detail.branches.flatMap((bc) => bc.jira_tickets || []);
              const seen = new Set<string>();
              const unique = allTickets.filter((t) => {
                if (seen.has(t.jira_key)) return false;
                seen.add(t.jira_key);
                return true;
              });
              if (unique.length <= 1) return null;
              return (
                <div>
                  <h3 className="text-xs font-bold text-terminal-muted uppercase mb-2">
                    Linked Jira Tickets ({unique.length})
                  </h3>
                  <div className="space-y-1.5">
                    {unique.map((t) => (
                      <a
                        key={t.jira_key}
                        href={jiraTicketUrl(jiraBaseUrl, t.jira_key)}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="flex items-center gap-2 px-3 py-1.5 bg-terminal-surface/40 border border-terminal-border rounded text-sm hover:border-purple-500 transition"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <span className="text-purple-400 font-medium shrink-0">{t.jira_key}</span>
                        {t.affected_image && (
                          <span className="text-terminal-muted text-xs font-mono truncate">{t.affected_image}</span>
                        )}
                        <span className={`ml-auto text-[10px] shrink-0 ${t.status?.toLowerCase().includes("done") || t.status?.toLowerCase().includes("closed") ? "text-green-400" : "text-terminal-muted"}`}>
                          {t.status}
                        </span>
                      </a>
                    ))}
                  </div>
                </div>
              );
            })()}

            {detail.description && (
              <div>
                <h3 className="text-xs font-bold text-terminal-muted uppercase mb-1">Description</h3>
                <p className="text-sm text-terminal-text leading-relaxed">{detail.description}</p>
              </div>
            )}

            {/* Linked PRs */}
            {linkedPrs.length > 0 && (
              <div>
                <h3 className="text-xs font-bold text-terminal-muted uppercase mb-2">Linked Pull Requests</h3>
                <div className="space-y-1.5">
                  {linkedPrs.map((pr) => {
                    const prNum = pr.split("/pull/")[1] || pr;
                    const repoPath = pr.replace("https://github.com/", "").split("/pull/")[0] || "";
                    return (
                      <a
                        key={pr}
                        href={pr}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="flex items-center gap-2 px-3 py-1.5 bg-terminal-surface/40 border border-terminal-border rounded text-sm hover:border-terminal-accent transition"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <svg className="w-4 h-4 text-terminal-muted" fill="currentColor" viewBox="0 0 16 16">
                          <path d="M7.177 3.073L9.573.677A.25.25 0 0110 .854v4.792a.25.25 0 01-.427.177L7.177 3.427a.25.25 0 010-.354zM3.75 2.5a.75.75 0 100 1.5.75.75 0 000-1.5zm-2.25.75a2.25 2.25 0 113 2.122v5.256a2.251 2.251 0 11-1.5 0V5.372A2.25 2.25 0 011.5 3.25zM11 2.5h-1V4h1a1 1 0 011 1v5.628a2.251 2.251 0 101.5 0V5A2.5 2.5 0 0011 2.5zm1 10.25a.75.75 0 111.5 0 .75.75 0 01-1.5 0zM3.75 12a.75.75 0 100 1.5.75.75 0 000-1.5z" />
                        </svg>
                        <span className="text-terminal-muted text-xs">{repoPath}</span>
                        <span className="text-terminal-accent font-medium">#{prNum}</span>
                      </a>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Per-branch breakdown */}
            <div>
              <h3 className="text-xs font-bold text-terminal-muted uppercase mb-2">Branch Analysis</h3>
              <div className="space-y-2">
                {detail.branches.map((bc) => (
                  <div
                    key={bc.branch_id}
                    className="bg-terminal-surface/40 border border-terminal-border rounded-lg p-3 text-sm"
                  >
                    <div className="flex justify-between items-start mb-1">
                      <span className="font-medium text-terminal-text">{bc.branch_name}</span>
                      <div className="flex items-center gap-2">
                        {fixTypeBadge(bc.fix_type)}
                        <span className="text-xs text-terminal-muted">{bc.component}</span>
                      </div>
                    </div>
                    <div className="grid grid-cols-3 gap-2 text-xs">
                      <div>
                        <span className="text-terminal-muted block">Risk</span>
                        <span className={bc.risk_level === "CRITICAL" ? "text-terminal-red font-bold" : bc.risk_level === "HIGH" ? "text-terminal-orange font-bold" : ""}>
                          {bc.risk_level}
                        </span>
                      </div>
                      <div>
                        <span className="text-terminal-muted block">Fix</span>
                        <span>{bc.fix_type ? FIX_LABELS[bc.fix_type] || bc.fix_type : "—"}</span>
                      </div>
                      <div>
                        <span className="text-terminal-muted block">Effort</span>
                        <span>{bc.effort_tshirt || "—"} ({bc.effort_hours}h)</span>
                      </div>
                      <div>
                        <span className="text-terminal-muted block">Dep Type</span>
                        <span>{bc.dependency_type}</span>
                      </div>
                      <div>
                        <span className="text-terminal-muted block">Version</span>
                        <span className="font-mono">{bc.current_version || "—"}</span>
                      </div>
                      <div>
                        <span className="text-terminal-muted block">Reachable</span>
                        <span className={bc.symbol_reachable ? "text-terminal-red" : "text-terminal-green"}>
                          {bc.symbol_reachable ? "YES" : "NO"}
                        </span>
                      </div>
                      {bc.affected_image && (
                        <div className="col-span-3">
                          <span className="text-terminal-muted block">Image</span>
                          <span className="font-mono text-xs">{bc.affected_image}</span>
                        </div>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Raw evidence */}
            <div>
              <button
                onClick={() => setShowEvidence(!showEvidence)}
                className="text-xs font-bold text-terminal-muted uppercase flex items-center gap-1 hover:text-terminal-accent transition"
              >
                <svg className={`w-3 h-3 transition-transform ${showEvidence ? "rotate-90" : ""}`} fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5l7 7-7 7" />
                </svg>
                Raw Evidence JSON
              </button>
              {showEvidence && (
                <pre className="mt-2 bg-terminal-surface p-3 rounded text-xs text-terminal-muted overflow-x-auto max-h-64 overflow-y-auto border border-terminal-border">
                  {(() => {
                    try {
                      return JSON.stringify(JSON.parse(detail.evidence_json), null, 2);
                    } catch {
                      return detail.evidence_json;
                    }
                  })()}
                </pre>
              )}
            </div>
          </div>
        )}
      </div>
    </>
  );
}

// ─── Release Plan Timeline ───────────────────────────────────
function ReleasePlan({ data, branch }: { data: ReleasePlanOut | null; branch: string }) {
  if (!data)
    return (
      <p className="text-terminal-muted italic">
        No release plan yet — it is regenerated automatically whenever data loads.
      </p>
    );
  if (!data.items || data.items.length === 0)
    return (
      <p className="text-terminal-muted italic">
        The latest plan has no items for {branch || "this branch"} (no actionable CVEs
        yet). Run <strong>Analyze Branch</strong> to discover and classify its CVEs.
      </p>
    );

  return (
    <div className="space-y-4">
      <div className="text-sm text-terminal-muted">
        {data.name} · <span className="capitalize">{data.status}</span>
        {branch && (
          <>
            {" "}· showing <span className="font-mono text-terminal-text">{branch}</span>
          </>
        )}
      </div>
      <div className="space-y-3">
        {data.items.map((item) => {
          const uc = URGENCY_COLORS[item.urgency] || URGENCY_COLORS.ROUTINE;
          return (
            <div
              key={item.id}
              className={`border rounded-lg p-4 bg-terminal-surface/40 ${uc.split(" ")[1] || "border-terminal-border"}`}
            >
              <div className="flex justify-between items-start mb-2">
                <div>
                  <span className="font-bold text-terminal-text">
                    {item.branch_name}
                  </span>
                  <span
                    className={`ml-3 text-xs font-bold uppercase ${uc.split(" ")[0]}`}
                  >
                    {item.urgency}
                  </span>
                </div>
                <div className="text-right">
                  <div className="text-sm font-medium text-terminal-accent">
                    {item.target_date}
                  </div>
                  <div className="text-xs text-terminal-muted">
                    {item.estimated_effort_days.toFixed(1)} days
                  </div>
                </div>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {item.cve_ids.map((cid) => (
                  <span
                    key={cid}
                    className="px-2 py-0.5 bg-terminal-bg rounded text-xs text-terminal-muted border border-terminal-border"
                  >
                    {cid}
                  </span>
                ))}
              </div>
              {item.notes && (
                <div className="mt-2 text-xs text-terminal-muted">
                  {item.notes}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ─── Report View ─────────────────────────────────────────────
// Explicit element styles for the report: the Tailwind typography plugin
// (prose classes) is not installed, so markdown would otherwise render as
// unstyled text.
const MD_COMPONENTS: Components = {
  h1: ({ children }) => (
    <h1 className="text-xl font-bold text-terminal-text mb-1">{children}</h1>
  ),
  h2: ({ children }) => (
    <h2 className="text-base font-bold text-terminal-accent mt-6 mb-2 pb-1 border-b border-terminal-border">
      {children}
    </h2>
  ),
  h3: ({ children }) => (
    <h3 className="text-sm font-semibold text-terminal-text mt-4 mb-1">{children}</h3>
  ),
  p: ({ children }) => <p className="text-sm text-terminal-text my-2 leading-relaxed">{children}</p>,
  ul: ({ children }) => <ul className="list-disc pl-5 my-2 space-y-1 text-sm">{children}</ul>,
  li: ({ children }) => <li className="text-terminal-text">{children}</li>,
  strong: ({ children }) => <strong className="font-semibold text-terminal-text">{children}</strong>,
  em: ({ children }) => <em className="text-terminal-muted">{children}</em>,
  code: ({ children }) => (
    <code className="px-1 py-0.5 rounded bg-terminal-bg text-terminal-cyan text-xs font-mono">{children}</code>
  ),
  table: ({ children }) => (
    <div className="overflow-x-auto my-3 border border-terminal-border rounded">
      <table className="w-full text-xs">{children}</table>
    </div>
  ),
  thead: ({ children }) => <thead className="bg-terminal-surface">{children}</thead>,
  th: ({ children }) => (
    <th className="px-3 py-2 text-left font-semibold text-terminal-muted uppercase tracking-wider whitespace-nowrap">
      {children}
    </th>
  ),
  tr: ({ children }) => <tr className="border-t border-terminal-border/50">{children}</tr>,
  td: ({ children }) => (
    <td className="px-3 py-1.5 text-terminal-text font-mono whitespace-nowrap">{children}</td>
  ),
};

function ReportView({ branch }: { branch: string }) {
  const [markdown, setMarkdown] = useState<string>("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    setLoading(true);
    api
      .getReport(branch ? [branch] : undefined)
      .then(setMarkdown)
      .catch(() => setMarkdown("*Failed to load report. Generate a plan first.*"))
      .finally(() => setLoading(false));
  }, [branch]);

  const handleDownload = () => {
    const blob = new Blob([markdown], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `release-plan-report${branch ? `-${branch}` : ""}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loading)
    return (
      <div className="text-terminal-muted italic">Loading report...</div>
    );

  return (
    <div className="space-y-3">
      <div className="flex justify-end">
        <button
          onClick={handleDownload}
          className="px-3 py-1.5 bg-terminal-accent/20 border border-terminal-accent text-terminal-accent text-sm rounded hover:bg-terminal-accent/30 transition flex items-center gap-2"
        >
          <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 10v6m0 0l-3-3m3 3l3-3m2 8H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
          </svg>
          Download .md
        </button>
      </div>
      <div className="max-w-none bg-terminal-surface/30 p-6 rounded-lg border border-terminal-border overflow-auto">
        <ReactMarkdown remarkPlugins={[remarkGfm]} components={MD_COMPONENTS}>
          {markdown}
        </ReactMarkdown>
      </div>
    </div>
  );
}

// ─── Scan History ────────────────────────────────────────────
function ScanHistory({ refreshKey }: { refreshKey?: number }) {
  const [scans, setScans] = useState<ScanRunOut[]>([]);

  useEffect(() => {
    api.getScans().then(setScans).catch(() => {});
  }, [refreshKey]);

  if (scans.length === 0)
    return <p className="text-xs text-terminal-muted italic">No scan history.</p>;

  const statusBadge = (s: string) => {
    const colors: Record<string, string> = {
      completed: "bg-terminal-green/20 text-terminal-green",
      running: "bg-terminal-yellow/20 text-terminal-yellow",
      failed: "bg-terminal-red/20 text-terminal-red",
    };
    return (
      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${colors[s] || "bg-terminal-surface text-terminal-muted"}`}>
        {s}
      </span>
    );
  };

  return (
    <div className="space-y-1.5 max-h-48 overflow-y-auto">
      {scans.map((s) => (
        <div
          key={s.id}
          className="bg-terminal-bg/50 rounded px-2 py-1.5 flex items-center justify-between text-xs"
        >
          <div className="flex items-center gap-2">
            {statusBadge(s.status)}
            <span className="text-terminal-muted capitalize">{s.scan_type}</span>
            {s.branch_name && (
              <span className="text-terminal-accent font-mono text-[10px]">{s.branch_name}</span>
            )}
          </div>
          <div className="text-right text-terminal-muted">
            <div>{s.cves_found} CVEs</div>
            <div className="text-[10px]">
              {new Date(s.started_at).toLocaleString(undefined, {
                month: "short",
                day: "numeric",
                hour: "2-digit",
                minute: "2-digit",
              })}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}

// ─── Jira Integration Panel ──────────────────────────────────
function JiraPanel() {
  const [status, setStatus] = useState<JiraStatus | null>(null);

  useEffect(() => {
    api.getJiraStatus().then(setStatus).catch(() => {});
  }, []);

  if (!status) return null;

  return (
    <div className="space-y-2">
      <h3 className="text-[10px] font-bold text-terminal-muted uppercase tracking-wider flex items-center gap-2">
        <span className="text-purple-400">🎫</span> Jira Integration
      </h3>

      <div className="grid grid-cols-2 gap-1.5 text-xs">
        <div className="bg-terminal-bg/50 rounded px-2 py-1.5">
          <div className="text-terminal-muted text-[10px]">Status</div>
          <div className={status.enabled ? "text-terminal-green font-bold" : "text-terminal-red"}>
            {status.enabled ? "Enabled" : "Disabled"}
          </div>
        </div>
        <div className="bg-terminal-bg/50 rounded px-2 py-1.5">
          <div className="text-terminal-muted text-[10px]">Project</div>
          <div className="font-bold text-terminal-accent">{status.project_key}</div>
        </div>
        <div className="bg-terminal-bg/50 rounded px-2 py-1.5">
          <div className="text-terminal-muted text-[10px]">Credentials</div>
          <div className={status.credentials_configured ? "text-terminal-green font-bold" : "text-terminal-red"}>
            {status.credentials_configured ? "Configured" : "Missing"}
          </div>
        </div>
        <div className="bg-terminal-bg/50 rounded px-2 py-1.5">
          <div className="text-terminal-muted text-[10px]">Linked CVEs</div>
          <div className="font-bold">{status.jira_linked_cves}</div>
        </div>
        <div className="bg-terminal-bg/50 rounded px-2 py-1.5">
          <div className="text-terminal-muted text-[10px]">With PRs</div>
          <div className="font-bold">{status.cves_with_pr_links}</div>
        </div>
      </div>

      {status.last_sync && (
        <div className="text-[10px] text-terminal-muted">
          Last sync: {new Date(status.last_sync).toLocaleString(undefined, {
            month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
          })}
        </div>
      )}
    </div>
  );
}

// ─── Scan progress types ─────────────────────────────────────
type ScanProgressMsg = {
  branch?: string;
  status?: string;
  cve?: string;
  progress?: string;
  cve_index?: number;
  cve_total?: number;
  cves_found?: number;
  branches_scanned?: number;
};

const SCAN_STATUS_LABELS: Record<string, string> = {
  jira_discovery: "Discovering CVEs from Jira",
  checking_out: "Checking out branch",
  analyzing: "Analyzing",
  classifying: "Classifying fix types",
  estimating: "Estimating effort",
};

function scanStatusLabel(status?: string) {
  if (!status) return "Analyzing";
  return SCAN_STATUS_LABELS[status] || status.replace(/_/g, " ");
}

// ─── SSE scan progress ────────────────────────────────────────
/**
 * App-level scan_progress listener. It lives at the App, not in the sidebar,
 * so it keeps running across tab switches — the branch dropdown stays locked
 * for the whole scan no matter which tab is open.
 */
function useScanProgress(onDone?: () => void) {
  const [msg, setMsg] = useState<ScanProgressMsg | null>(null);
  const onDoneRef = useRef(onDone);
  onDoneRef.current = onDone;

  useEffect(() => {
    const es = new EventSource("/api/v1/events/stream");
    const handle = (e: MessageEvent) => {
      try {
        const data = JSON.parse(e.data);
        setMsg(data);
        if (data.status === "all_completed" || (data.status === "completed" && data.cves_found !== undefined)) {
          setTimeout(() => {
            setMsg(null);
            onDoneRef.current?.();
          }, 1500);
        }
      } catch { /* ignore */ }
    };
    es.addEventListener("scan_progress", handle);
    es.addEventListener("jira_progress", handle);
    es.onerror = () => setMsg(null);
    return () => es.close();
  }, []);

  return msg;
}

/** Sidebar banner rendering the latest scan_progress message. */
function ScanProgressBar({ msg }: { msg: ScanProgressMsg | null }) {
  if (!msg) return null;

  // Show a completion banner briefly
  if (msg.status === "all_completed") {
    return (
      <div className="bg-terminal-green/10 border border-terminal-green/30 rounded px-3 py-2 text-xs text-terminal-green">
        <div className="flex items-center gap-2">
          <svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M5 13l4 4L19 7" />
          </svg>
          <span className="font-medium">Scan complete</span>
          <span className="text-terminal-muted">
            {msg.branches_scanned} branch{msg.branches_scanned !== 1 ? "es" : ""} scanned
          </span>
        </div>
      </div>
    );
  }

  if (msg.status === "completed" && msg.cves_found !== undefined) {
    return (
      <div className="bg-terminal-green/10 border border-terminal-green/30 rounded px-3 py-2 text-xs text-terminal-green">
        <div className="flex items-center gap-2">
          <svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M5 13l4 4L19 7" />
          </svg>
          <span className="font-medium">{msg.branch}</span>
          <span className="text-terminal-muted">{msg.cves_found} CVEs found</span>
        </div>
      </div>
    );
  }

  const pct =
    msg.cve_index && msg.cve_total
      ? Math.round((msg.cve_index / msg.cve_total) * 100)
      : null;

  return (
    <div className="bg-terminal-accent/10 border border-terminal-accent/30 rounded px-3 py-2 text-xs text-terminal-accent">
      <div className="flex items-center gap-2">
        <svg className="w-3 h-3 animate-spin shrink-0" fill="none" viewBox="0 0 24 24">
          <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
          <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
        </svg>
        <div className="flex-1 min-w-0">
          <div className="font-medium truncate">
            {msg.branch ? msg.branch.replace("cert-manager-", "") : "Branch"}
            <span className="text-terminal-muted font-normal ml-1">
              — {scanStatusLabel(msg.status)}
            </span>
          </div>
          {msg.cve && (
            <div className="font-mono text-[10px] text-terminal-muted truncate">{msg.cve}</div>
          )}
          {pct !== null && (
            <div className="mt-1.5 h-1 bg-terminal-border rounded overflow-hidden">
              <div
                className="h-full bg-terminal-accent transition-all duration-300"
                style={{ width: `${pct}%` }}
              />
            </div>
          )}
        </div>
        {(msg.progress || (msg.cve_index && msg.cve_total)) && (
          <span className="text-terminal-muted font-mono shrink-0">
            {msg.progress || `${msg.cve_index}/${msg.cve_total}`}
          </span>
        )}
      </div>
    </div>
  );
}

function AnalysisOverlay({ progress }: { progress: ScanProgressMsg | null }) {
  if (!progress || progress.status === "all_completed") return null;
  if (progress.status === "completed" && progress.cves_found !== undefined) return null;

  const pct =
    progress.cve_index && progress.cve_total
      ? Math.round((progress.cve_index / progress.cve_total) * 100)
      : null;

  return (
    <div className="absolute inset-0 z-20 bg-terminal-bg/70 backdrop-blur-[1px] flex items-center justify-center pointer-events-none">
      <div className="bg-terminal-surface border border-terminal-accent/40 rounded-lg px-6 py-5 shadow-xl max-w-md w-full mx-4 pointer-events-auto">
        <div className="flex items-start gap-3">
          <svg className="w-6 h-6 animate-spin text-terminal-accent shrink-0 mt-0.5" fill="none" viewBox="0 0 24 24">
            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
            <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
          </svg>
          <div className="flex-1 min-w-0">
            <div className="text-sm font-semibold text-terminal-text">
              {scanStatusLabel(progress.status)}
            </div>
            {progress.branch && (
              <div className="text-xs text-terminal-muted mt-0.5">
                {progress.branch.replace("cert-manager-", "")}
              </div>
            )}
            {progress.cve && (
              <div className="font-mono text-xs text-terminal-accent mt-2">{progress.cve}</div>
            )}
            {pct !== null && (
              <div className="mt-3">
                <div className="flex justify-between text-[10px] text-terminal-muted mb-1">
                  <span>CVE progress</span>
                  <span>{progress.cve_index}/{progress.cve_total} ({pct}%)</span>
                </div>
                <div className="h-1.5 bg-terminal-border rounded overflow-hidden">
                  <div
                    className="h-full bg-terminal-accent transition-all duration-300"
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </div>
            )}
            <p className="text-[10px] text-terminal-muted mt-3">
              CVEs are fetched from open Jira Vulnerability tickets — this
              usually only takes a few seconds per branch.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

// ─── Sidebar Scan Controls ───────────────────────────────────
function ScanControls({
  selectedBranch,
  busy,
  onScanStart,
  onScanEnd,
  onRefresh,
  progress,
}: {
  selectedBranch: string;
  /** True while any scan is running (App-level; survives tab switches). */
  busy: boolean;
  onScanStart: (branch: string) => void;
  onScanEnd: () => void;
  onRefresh: () => void;
  progress: ScanProgressMsg | null;
}) {
  const [err, setErr] = useState<string | null>(null);
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  // Stop polling on unmount
  useEffect(() => {
    return () => {
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, []);

  // The scan finished — stop the refresh polling.
  useEffect(() => {
    if (!busy && pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }, [busy]);

  async function doAnalyze() {
    if (!selectedBranch || busy) return;
    setErr(null);
    onScanStart(selectedBranch);
    try {
      await api.triggerScan("full", [selectedBranch]);
      let polls = 0;
      pollRef.current = setInterval(() => {
        polls++;
        onRefresh();
        if (polls > 40 && pollRef.current) {
          clearInterval(pollRef.current);
          pollRef.current = null;
          // Safety: if no completion event arrived by now, release the UI
          // lock so the button does not stay stuck on "Analyzing…".
          onScanEnd();
        }
      }, 3000);
    } catch (e: any) {
      // Start failed (e.g. 409 — a scan is already running server-side):
      // release the UI lock so it matches the server state.
      onScanEnd();
      setErr(e.message || "Failed to start scan");
      console.error(e);
    }
  }

  return (
    <div className="space-y-4">
      {/* Scan section */}
      <div className="space-y-2">
        <h3 className="text-[10px] font-bold text-terminal-muted uppercase tracking-wider">
          Analyze Branch
        </h3>
        <div className="text-[10px] text-terminal-muted mb-1">
          {selectedBranch ? selectedBranch.replace("cert-manager-", "") : "Select a branch above"}
        </div>
        <button
          className="w-full px-3 py-2 bg-terminal-green/20 border border-terminal-green text-terminal-green text-xs rounded hover:bg-terminal-green/30 transition disabled:opacity-40"
          disabled={busy || !selectedBranch}
          onClick={doAnalyze}
          title="Scan the selected branch: find open Jira Vulnerability tickets for it (severity, CVSS, status), then classify and estimate. Fix types stay empty until filled in later. Only one scan can run at a time."
        >
          {busy ? "Analyzing…" : "Analyze Branch"}
        </button>
        <p className="text-[10px] text-terminal-muted leading-relaxed">
          Jira discovery → classify &amp; estimate (fix type filled in later)
        </p>
        <p className="text-[10px] text-terminal-muted leading-relaxed">
          Branches sync from releases.yaml automatically; the release plan is
          regenerated whenever data loads.
        </p>
        {err && <div className="text-[10px] text-terminal-red">{err}</div>}
      </div>

      <ScanProgressBar msg={progress} />
    </div>
  );
}

// ─── Main App ────────────────────────────────────────────────
type Tab = "matrix" | "plan" | "report" | "zstream";

export default function App() {
  const [tab, setTab] = useState<Tab>("matrix");
  const [matrix, setMatrix] = useState<MatrixOut | null>(null);
  const [plan, setPlan] = useState<ReleasePlanOut | null>(null);
  const [effort, setEffort] = useState<EffortSummaryOut | null>(null);
  const [branches, setBranches] = useState<ReleaseBranch[]>([]);
  const [selectedBranch, setSelectedBranch] = useState<string>("");
  const [selectedCVE, setSelectedCVE] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanHistoryKey, setScanHistoryKey] = useState(0);
  const [jiraBaseUrl, setJiraBaseUrl] = useState("https://redhat.atlassian.net");
  // Scan lock: armed on the Analyze click (covers the gap before the first
  // SSE event), held by live scan_progress messages, released on completion.
  const [scanArmed, setScanArmed] = useState(false);
  const [seenActiveScan, setSeenActiveScan] = useState(false);
  const [scanningBranch, setScanningBranch] = useState("");
  const [scans, setScans] = useState<ScanRunOut[]>([]);
  const [zRuns, setZRuns] = useState<ZStreamRunSummary[]>([]);
  const [zAvailable, setZAvailable] = useState<ZStreamAvailableVersion[]>([]);
  const [zVersion, setZVersion] = useState<string>("");
  const [zGroup, setZGroup] = useState<string>("");
  const branchInitialized = useRef(false);
  // Mirror for loadZRuns (a callback), so it can keep a selected version
  // that has no automation yet but is a discovered available version.
  const zAvailableRef = useRef<ZStreamAvailableVersion[]>([]);
  zAvailableRef.current = zAvailable;
  const zGroupRef = useRef("");
  zGroupRef.current = zGroup;

  // The newest version whose support window has ended (releases.yaml
  // support_end in the past). Dropdowns only offer versions NEWER than it.
  const eolMinor = useMemo(() => latestEolMinor(branches), [branches]);

  // Branches newer than the EOL version — everything else is removed from
  // the dropdowns.
  const visibleBranches = useMemo(() => {
    if (!eolMinor) return branches;
    return branches.filter((b) => {
      const m = minorOf(b.name) || minorOf(b.cert_manager_version);
      return !!m && cmpMinor(m, eolMinor) > 0;
    });
  }, [branches, eolMinor]);

  const loadBranches = useCallback(async (sync = false) => {
    try {
      // `sync` runs the full branch sync: releases.yaml branches plus every
      // cert-manager-X.Y branch discovered on the operator repo, so new
      // versions appear without editing releases.yaml. GitHub's API is rate
      // limited (60 req/h unauthenticated), so sync runs once on mount —
      // never in the 3-second scan polling loop, which only needs to re-read
      // the branch list.
      if (sync) await api.syncBranches().catch(() => {});
      const b = await api.getBranches();
      setBranches(b);
      // Only set default branch once — never reset on refresh/poll. Prefer a
      // supported post-EOL branch; older lines have no data and no plan.
      if (!branchInitialized.current) {
        const eol = latestEolMinor(b);
        const pool = eol
          ? b.filter((br) => {
              const m = minorOf(br.name) || minorOf(br.cert_manager_version);
              return !!m && cmpMinor(m, eol) > 0;
            })
          : b;
        const first =
          pool.find((br) => br.active && !isEolBranch(br)) ||
          pool.find((br) => br.active);
        if (first) setSelectedBranch(first.name);
        branchInitialized.current = true;
      }
    } catch { /* ignore */ }
  }, []);

  const loadData = useCallback(async () => {
    setError(null);
    try {
      const filter = selectedBranch ? [selectedBranch] : undefined;
      // The release plan is a cheap pure-DB rebuild — regenerate it on every
      // load so the Plan/Report tabs always match the current CVE data
      // (no manual "Generate Plan" button needed).
      await api.generatePlan().catch(() => {});
      const [m, p, e, s] = await Promise.all([
        api.getMatrix(filter),
        api.getPlan(filter),
        api.getEffort(filter),
        api.getScans(),
      ]);
      setMatrix(m);
      setPlan(p);
      setEffort(e);
      setScans(s);
    } catch (err: any) {
      setError(err.message);
    }
  }, [selectedBranch]);

  // Z-stream runs drive the header version selector on that tab.
  const loadZRuns = useCallback((list: ZStreamRunSummary[]) => {
    setZRuns(list);
    setZVersion((cur) => {
      // Keep the selection when it is an existing run or a discovered
      // available version (a version with no automation yet).
      if (
        cur &&
        (list.some((r) => r.version === cur) ||
          zAvailableRef.current.some((v) => v.version === cur))
      ) {
        return cur;
      }
      // A group is selected with no version yet: keep it empty — the create
      // form (not a snap to the newest run) drives the selection.
      if (zGroupRef.current) return cur;
      return list.length > 0 ? list[0].version : "";
    });
  }, []);

  useEffect(() => {
    api.getZStreamRuns().then(loadZRuns).catch(() => {});
  }, [loadZRuns]);

  // All available CM versions, discovered from the downstream operator repo
  // (one cert-manager-X.Y branch per line, with its operator/operand pins).
  useEffect(() => {
    api
      .getZStreamAvailableVersions()
      .then((d) => setZAvailable(d.versions || []))
      .catch(() => {});
  }, []);

  // "1.19.3" -> "1.19" (string minor for group keys / dropdown values).
  const minorStr = (v: string): string => {
    const m = /^v?(\d+\.\d+)\./.exec(v.trim());
    return m ? m[1] : "";
  };

  // Release groups (minor lines) for the header dropdown: every discovered
  // operator branch plus any branch an existing run belongs to, newest first.
  const zGroups = useMemo(() => {
    const minors = new Set<string>();
    zAvailable.forEach((v) => {
      const m = (v.branch || "").replace("cert-manager-", "");
      if (m) minors.add(m);
    });
    zRuns.forEach((r) => {
      const m = (r.branch_name || "").replace("cert-manager-", "");
      if (m) minors.add(m);
    });
    // A version typed into the create form may belong to a branch not (yet)
    // discovered — keep its group selectable so the header follows the form.
    if (zVersion) {
      const m = minorStr(zVersion);
      if (m) minors.add(m);
    }
    const key = (m: string) => m.split(".").map((n) => parseInt(n, 10) || 0);
    const cmpGroups = (a: string, b: string) => {
      const pa = key(a);
      const pb = key(b);
      for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
        const d = (pb[i] || 0) - (pa[i] || 0);
        if (d) return d;
      }
      return 0;
    };
    return [...minors].sort(cmpGroups);
  }, [zAvailable, zRuns, zVersion]);

  // Selecting a group only sets the context — the user types the release
  // version in the create form; nothing is auto-fetched or auto-jumped.
  const handleGroupSelect = (minor: string) => {
    if (minor === "__new__") {
      setZGroup("");
      setZVersion("");
      return;
    }
    setZGroup(minor);
    setZVersion("");
  };

  // A version typed into the create form drives the selection and highlights
  // its group in the dropdown.
  const handleVersionDraft = (v: string) => {
    setZVersion(v);
    const m = minorStr(v);
    if (m) setZGroup(m);
  };

  useEffect(() => {
    loadBranches(true);
    api.getConfig().then((cfg) => {
      const url = (cfg.jira as { url?: string })?.url;
      if (url) setJiraBaseUrl(url);
    }).catch(() => {});
  }, [loadBranches]);

  useEffect(() => {
    if (selectedBranch) loadData();
  }, [selectedBranch, loadData]);

  // If the selected branch fell outside the post-EOL window (e.g. it was a
  // pre-EOL line synced earlier), fall back to the newest visible branch.
  useEffect(() => {
    if (!branches.length || !selectedBranch) return;
    if (visibleBranches.some((b) => b.name === selectedBranch)) return;
    const first =
      visibleBranches.find((b) => b.active && !isEolBranch(b)) ||
      visibleBranches.find((b) => b.active);
    if (first) setSelectedBranch(first.name);
  }, [branches, visibleBranches, selectedBranch]);

  const handleRefresh = useCallback(() => {
    loadBranches();
    loadData();
    setScanHistoryKey((k) => k + 1);
  }, [loadBranches, loadData]);

  // App-level scan progress: the listener survives tab switches (unlike the
  // sidebar), and a finished scan refreshes the data.
  const scanProgress = useScanProgress(handleRefresh);

  const scanMessageDone = (m: ScanProgressMsg | null) =>
    !m || m.status === "all_completed" || (m.status === "completed" && m.cves_found !== undefined);

  // Any non-completion message means a scan is live right now — this also
  // re-engages the lock after a page refresh mid-scan.
  useEffect(() => {
    if (scanProgress && !scanMessageDone(scanProgress)) setSeenActiveScan(true);
  }, [scanProgress]);
  // Once an active message has been seen, a completion message releases the
  // click-armed lock.
  useEffect(() => {
    if (scanArmed && seenActiveScan && scanMessageDone(scanProgress)) {
      setScanArmed(false);
      setSeenActiveScan(false);
    }
  }, [scanArmed, seenActiveScan, scanProgress]);
  useEffect(() => {
    if (scanProgress?.branch) setScanningBranch(scanProgress.branch);
  }, [scanProgress]);

  const scanBusy = scanArmed || (!!scanProgress && !scanMessageDone(scanProgress));

  // Selected branch metadata and its latest completed scan, for the CVE
  // Matrix empty states (EOL branch / scan found nothing).
  const selectedBranchObj = useMemo(
    () => branches.find((b) => b.name === selectedBranch) || null,
    [branches, selectedBranch],
  );
  const lastBranchScan = useMemo(() => {
    const done = scans.filter(
      (s) => s.branch_name === selectedBranch && s.status === "completed",
    );
    done.sort((a, b) => (a.started_at < b.started_at ? 1 : -1));
    return done[0] || null;
  }, [scans, selectedBranch]);

  const tabs: { key: Tab; label: string }[] = [
    { key: "matrix", label: "CVE Matrix" },
    { key: "plan", label: "Release Plan" },
    { key: "report", label: "Report" },
    { key: "zstream", label: "Z-Stream Automation" },
  ];

  return (
    <div className="min-h-screen flex flex-col">
      {/* Header */}
      <header className="border-b border-terminal-border bg-terminal-surface/60 px-6 py-3 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="w-2 h-2 rounded-full bg-terminal-green animate-pulse" />
          <h1 className="text-lg font-bold text-terminal-text tracking-tight">
            Release Planner
          </h1>
          <span className="text-xs text-terminal-muted">
            cert-manager z-stream
          </span>
        </div>
        <div className="flex items-center gap-4">
          {tab === "zstream" ? (
            <div className="flex items-center gap-2">
              <span className="text-[10px] text-terminal-muted uppercase tracking-wider">
                Release group
              </span>
              <select
                value={zGroup || (zVersion ? minorStr(zVersion) : "")}
                onChange={(e) => handleGroupSelect(e.target.value)}
                className="px-3 py-1.5 bg-terminal-surface border border-terminal-border rounded text-sm text-terminal-text hover:border-terminal-accent focus:border-terminal-accent focus:outline-none transition"
              >
                <option value="">— select group —</option>
                <option value="__new__">＋ New release version…</option>
                {zGroups.map((g) => (
                  <option key={g} value={g}>
                    cert-manager-{g}
                  </option>
                ))}
              </select>
            </div>
          ) : (
            <div className="flex items-center gap-2">
              <BranchSelector
                branches={visibleBranches}
                selected={selectedBranch}
                onChange={(name) => {
                  // Belt-and-braces: the dropdown is disabled while scanning.
                  if (!scanBusy) setSelectedBranch(name);
                }}
                disabled={scanBusy}
                disabledReason={
                  scanningBranch
                    ? `Analysis running for ${scanningBranch} — wait for it to finish`
                    : "Analysis running — wait for it to finish"
                }
              />
              {scanBusy && (
                <span
                  className="flex items-center gap-1 text-[11px] text-terminal-accent"
                  title="The branch dropdown is locked while a scan runs"
                >
                  <svg className="w-3 h-3 animate-spin" fill="none" viewBox="0 0 24 24">
                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                  </svg>
                  {scanningBranch ? scanningBranch.replace("cert-manager-", "") : "analyzing"}
                </span>
              )}
            </div>
          )}
        </div>
      </header>

      <div className="flex-1 flex flex-col lg:flex-row">
        {/* Sidebar — scan/Jira actions only apply to the CVE Matrix dashboard */}
        {tab === "matrix" && (
        <aside className="w-full lg:w-80 border-b lg:border-b-0 lg:border-r border-terminal-border bg-terminal-surface/30 p-4 space-y-4 overflow-y-auto">
          <h2 className="text-sm font-bold text-terminal-muted uppercase tracking-wider">
            Actions
          </h2>
          <ScanControls
            selectedBranch={selectedBranch}
            busy={scanBusy}
            onScanStart={(branch) => {
              setScanArmed(true);
              setScanningBranch(branch);
            }}
            onScanEnd={() => setScanArmed(false)}
            onRefresh={handleRefresh}
            progress={scanProgress}
          />

          {effort && (
            <div className="pt-4 border-t border-terminal-border space-y-2">
              <h3 className="text-xs font-bold text-terminal-muted uppercase">
                Summary
              </h3>
              <div className="grid grid-cols-2 gap-2 text-sm">
                <div className="bg-terminal-bg rounded p-2">
                  <div className="text-terminal-muted text-[10px] uppercase">
                    CVEs
                  </div>
                  <div className="text-xl font-bold text-terminal-accent">
                    {effort.total_cve_count}
                  </div>
                </div>
                <div className="bg-terminal-bg rounded p-2">
                  <div className="text-terminal-muted text-[10px] uppercase">
                    Effort
                  </div>
                  <div className="text-xl font-bold text-terminal-yellow">
                    {effort.total_effort_days.toFixed(1)}d
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Jira Integration */}
          <div className="pt-4 border-t border-terminal-border">
            <JiraPanel />
          </div>

          {/* Scan History */}
          <div className="pt-4 border-t border-terminal-border space-y-2">
            <h3 className="text-xs font-bold text-terminal-muted uppercase">
              Scan History
            </h3>
            <ScanHistory refreshKey={scanHistoryKey} />
          </div>
        </aside>
        )}

        {/* Main content */}
        <main className="flex-1 p-6 space-y-4 overflow-hidden relative">
          <AnalysisOverlay progress={scanProgress} />
          <nav className="flex items-end gap-1 border-b border-terminal-border pb-px">
            {tabs.map((t) => (
              <div key={t.key} className="flex items-end">
                {/* Visual break between Release Planner views and Z-Stream */}
                {t.key === "zstream" && (
                  <span className="mx-3 mb-2 h-4 w-px bg-terminal-border" />
                )}
                <button
                  className={`px-4 py-2 text-sm font-medium rounded-t transition ${
                    tab === t.key
                      ? "bg-terminal-surface text-terminal-accent border border-b-0 border-terminal-border"
                      : "text-terminal-muted hover:text-terminal-text"
                  }`}
                  onClick={() => setTab(t.key)}
                >
                  {t.label}
                </button>
              </div>
            ))}
          </nav>

          {error && (
            <div className="bg-red-900/30 border border-terminal-red text-terminal-red px-4 py-2 rounded text-sm">
              {error}
            </div>
          )}

          <div className="overflow-auto">
            {tab === "matrix" && (
              <CVEMatrix
                data={matrix}
                jiraBaseUrl={jiraBaseUrl}
                onCVEClick={setSelectedCVE}
                branch={selectedBranchObj}
                lastScan={lastBranchScan}
              />
            )}
            {tab === "plan" && <ReleasePlan data={plan} branch={selectedBranch} />}
            {tab === "report" && <ReportView branch={selectedBranch} />}
            {tab === "zstream" && (
              <ZStreamAutomation
                branches={branches}
                jiraBaseUrl={jiraBaseUrl}
                selectedVersion={zVersion}
                selectedGroup={zGroup}
                runs={zRuns}
                onVersionsChange={loadZRuns}
                availableVersions={zAvailable}
                onVersionDraft={handleVersionDraft}
              />
            )}
          </div>
        </main>
      </div>

      {/* CVE Detail Panel */}
      {selectedCVE && (
        <CVEDetailPanel
          cveId={selectedCVE}
          jiraBaseUrl={jiraBaseUrl}
          onClose={() => setSelectedCVE(null)}
        />
      )}
    </div>
  );
}
