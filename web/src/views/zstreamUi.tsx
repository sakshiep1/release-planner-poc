// Shared presentation helpers for the Z-Stream Automation view.

export const STATUS_COLORS: Record<string, string> = {
  not_started: "bg-terminal-surface text-terminal-muted border-terminal-border",
  running: "bg-terminal-yellow/20 text-terminal-yellow border-terminal-yellow",
  completed: "bg-terminal-green/20 text-terminal-green border-terminal-green",
  failed: "bg-terminal-red/20 text-terminal-red border-terminal-red",
  skipped: "bg-terminal-surface text-terminal-muted border-terminal-border",
};

export const STATUS_LABELS: Record<string, string> = {
  not_started: "Not started",
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  skipped: "Skipped",
};

export function statusBadge(status: string) {
  const cls = STATUS_COLORS[status] || STATUS_COLORS.not_started;
  return (
    <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${cls}`}>
      {STATUS_LABELS[status] || status}
    </span>
  );
}

export function fmtTime(ts: string | null) {
  if (!ts) return null;
  return new Date(ts).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function jiraUrl(base: string, key: string) {
  return `${base.replace(/\/$/, "")}/browse/${key}`;
}

const btnBase =
  "px-3 py-1.5 text-xs rounded border transition disabled:opacity-40 disabled:cursor-not-allowed";

export const btnPrimary = `${btnBase} bg-terminal-accent/20 border-terminal-accent text-terminal-accent hover:bg-terminal-accent/30`;
export const btnGhost = `${btnBase} bg-terminal-surface border-terminal-border text-terminal-text hover:bg-terminal-border/40`;
export const btnGreen = `${btnBase} bg-terminal-green/15 border-terminal-green/60 text-terminal-green hover:bg-terminal-green/25`;
export const btnWarn = `${btnBase} bg-terminal-orange/15 border-terminal-orange/60 text-terminal-orange hover:bg-terminal-orange/25`;

export const inputCls =
  "w-full px-2 py-1.5 bg-terminal-bg border border-terminal-border rounded text-sm text-terminal-text focus:border-terminal-accent focus:outline-none";
export const labelCls =
  "text-[10px] font-bold text-terminal-muted uppercase tracking-wider block mb-1";

/** Render script artifacts: URLs become links, everything else plain text. */
export function ArtifactList({ artifacts }: { artifacts: Record<string, unknown> }) {
  const entries = Object.entries(artifacts || {}).filter(
    ([, v]) => v !== "" && v !== null && v !== undefined &&
      !(Array.isArray(v) && v.length === 0),
  );
  if (entries.length === 0) return null;

  const renderValue = (value: unknown) => {
    if (Array.isArray(value)) {
      return (
        <span className="flex flex-wrap gap-2">
          {value.map((v, i) => (
            <span key={i}>{renderValue(v)}</span>
          ))}
        </span>
      );
    }
    const s = String(value);
    if (s.startsWith("http")) {
      return (
        <a
          href={s}
          target="_blank"
          rel="noopener noreferrer"
          className="text-terminal-accent hover:underline break-all"
        >
          {s}
        </a>
      );
    }
    return <span className="text-terminal-text">{s}</span>;
  };

  return (
    <div className="mt-2 space-y-1">
      {entries.map(([k, v]) => (
        <div key={k} className="flex gap-2 text-xs">
          <span className="text-terminal-muted shrink-0">{k.replace(/_/g, " ")}:</span>
          {renderValue(v)}
        </div>
      ))}
    </div>
  );
}
