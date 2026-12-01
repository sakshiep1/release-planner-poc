import { useEffect, useState } from "react";
import { api } from "../services/api";
import type { RebaseArtifacts, ZStreamRun, ZStreamStage } from "../types";
import {
  btnGhost,
  btnGreen,
  btnPrimary,
  btnWarn,
  fmtTime,
  inputCls,
  labelCls,
  statusBadge,
} from "./zstreamUi";

const SEMVER = /^\d+\.\d+\.\d+$/;

/** Colour a log line by its [LEVEL] tag, matching the script's own scheme. */
function logLineClass(line: string): string {
  if (line.startsWith("[ERROR]")) return "text-terminal-red";
  if (line.startsWith("[SUCCESS]")) return "text-terminal-green";
  if (line.startsWith("[WARNING]")) return "text-terminal-yellow";
  if (line.startsWith("[INFO]")) return "text-terminal-accent";
  if (line.startsWith("$ ")) return "text-terminal-muted font-bold";
  return "text-terminal-muted";
}

function LogView({ text }: { text: string }) {
  if (!text) {
    return (
      <pre className="mt-2 bg-terminal-bg border border-terminal-border rounded p-3 text-[11px] text-terminal-muted font-mono">
        No output yet.
      </pre>
    );
  }
  return (
    <pre className="mt-2 bg-terminal-bg border border-terminal-border rounded p-3 text-[11px] font-mono leading-relaxed max-h-80 overflow-auto whitespace-pre-wrap">
      {text.split("\n").map((line, i) => (
        <div key={i} className={logLineClass(line)}>
          {line || "\u00A0"}
        </div>
      ))}
    </pre>
  );
}

const STEP_STATUS_CLS: Record<string, string> = {
  completed: "text-terminal-green",
  planned: "text-terminal-accent",
  skipped: "text-terminal-muted",
  running: "text-terminal-yellow",
};

/** Structured result parsed out of the script log. */
function RebaseResult({ artifacts }: { artifacts: RebaseArtifacts }) {
  const {
    dry_run,
    detected_versions = {},
    version_changes = [],
    steps = [],
    planned_changes = [],
    modified_files = [],
    errors = [],
  } = artifacts;

  const hasAnything =
    version_changes.length ||
    steps.length ||
    planned_changes.length ||
    modified_files.length ||
    errors.length ||
    Object.keys(detected_versions).length;
  if (!hasAnything) return null;

  return (
    <div className="space-y-3 border border-terminal-border rounded-lg p-3 bg-terminal-bg/40">
      <div className="flex items-center gap-2">
        <h4 className="text-xs font-bold text-terminal-muted uppercase tracking-wider">
          Result
        </h4>
        {dry_run && (
          <span className="px-1.5 py-0.5 rounded text-[9px] font-bold uppercase bg-terminal-yellow/20 text-terminal-yellow">
            dry run — nothing written
          </span>
        )}
      </div>

      {errors.length > 0 && (
        <div className="space-y-1">
          {errors.map((e, i) => (
            <div key={i} className="text-xs text-terminal-red">
              {e}
            </div>
          ))}
        </div>
      )}

      {version_changes.length > 0 && (
        <div>
          <div className="text-[10px] text-terminal-muted uppercase mb-1">
            Versions
          </div>
          <div className="space-y-1">
            {version_changes.map((v) => {
              const same = v.from === v.to;
              return (
                <div key={v.component} className="flex items-center gap-2 text-xs">
                  <span className="text-terminal-text w-28 shrink-0">
                    {v.component}
                  </span>
                  <span className="font-mono text-terminal-muted">{v.from}</span>
                  {!same && (
                    <>
                      <span className="text-terminal-muted">→</span>
                      <span className="font-mono text-terminal-green">{v.to}</span>
                    </>
                  )}
                  {same && (
                    <span className="text-[10px] text-terminal-muted">(no change)</span>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {steps.length > 0 && (
        <div>
          <div className="text-[10px] text-terminal-muted uppercase mb-1">Steps</div>
          <div className="space-y-1">
            {steps.map((s) => (
              <div key={s.step} className="flex items-start gap-2 text-xs">
                <span className="text-terminal-muted w-4 shrink-0">{s.step}</span>
                <span className="text-terminal-text flex-1">{s.title}</span>
                <span
                  className={`shrink-0 ${STEP_STATUS_CLS[s.status] || "text-terminal-muted"}`}
                >
                  {s.status}
                  {s.status === "skipped" && s.detail ? ` — ${s.detail}` : ""}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {planned_changes.length > 0 && (
        <div>
          <div className="text-[10px] text-terminal-muted uppercase mb-1">
            Planned changes
          </div>
          <div className="space-y-0.5">
            {planned_changes.map((c, i) => (
              <div key={i} className="text-xs font-mono text-terminal-yellow">
                {c}
              </div>
            ))}
          </div>
        </div>
      )}

      {modified_files.length > 0 && (
        <div>
          <div className="text-[10px] text-terminal-muted uppercase mb-1">
            Modified files ({modified_files.length})
          </div>
          <div className="space-y-0.5 max-h-32 overflow-auto">
            {modified_files.map((f) => (
              <div key={f} className="text-xs font-mono text-terminal-text">
                {f}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/**
 * Step 0 — Rebase, driven by `rebase_automation.sh` (cert-manager-operator
 * PR #445). Inputs are the NEW_ and OLD_ version env vars; the OLD_ ones may
 * be left blank and the script auto-detects them from the Makefile.
 */
export default function VersionBumpPanel({
  run,
  stages,
  liveLogs,
  safeMode,
  onChanged,
}: {
  run: ZStreamRun;
  stages: ZStreamStage[];
  liveLogs: Record<string, string[]>;
  safeMode: boolean;
  onChanged: () => void;
}) {
  const dry = stages.find((s) => s.sub_key === "dry_run");
  const apply = stages.find((s) => s.sub_key === "apply");
  const pr = stages.find((s) => s.sub_key === "pr");

  const [form, setForm] = useState({
    upstream_version: run.upstream_version || "",
    istio_csr_version: run.istio_csr_version || "",
    previous_version: run.previous_version || "",
    previous_upstream_version: run.previous_upstream_version || "",
    previous_istio_csr_version: run.previous_istio_csr_version || "",
  });
  const [step, setStep] = useState("");
  // Versions come from the release tracker; overriding is the exception.
  const [override, setOverride] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [tab, setTab] = useState<"dry_run" | "apply" | "pr">("dry_run");
  const [logs, setLogs] = useState<Record<string, string>>({});

  useEffect(() => {
    setForm({
      upstream_version: run.upstream_version || "",
      istio_csr_version: run.istio_csr_version || "",
      previous_version: run.previous_version || "",
      previous_upstream_version: run.previous_upstream_version || "",
      previous_istio_csr_version: run.previous_istio_csr_version || "",
    });
  }, [run.version]);

  // Pull persisted logs whenever either sub-stage settles.
  useEffect(() => {
    for (const s of stages) {
      api
        .getZStreamStageLog(run.version, s.stage_key, s.sub_key)
        .then((r) => setLogs((p) => ({ ...p, [s.sub_key]: r.log || "" })))
        .catch(() => {});
    }
  }, [run.version, dry?.status, apply?.status, pr?.status]);

  if (!dry || !apply || !pr) return null;

  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm((f) => ({ ...f, [k]: e.target.value }));

  const bare = (v: string) => v.trim().replace(/^v/, "");
  // The script requires at least one NEW_* and validates strict X.Y.Z.
  const newVersions = [bare(run.version), bare(form.upstream_version), bare(form.istio_csr_version)];
  const badSemver = [
    ["Operator/bundle", bare(run.version)],
    ["cert-manager", bare(form.upstream_version)],
    ["istio-csr", bare(form.istio_csr_version)],
    ["Previous bundle", bare(form.previous_version)],
    ["Previous cert-manager", bare(form.previous_upstream_version)],
    ["Previous istio-csr", bare(form.previous_istio_csr_version)],
  ].filter(([, v]) => v && !SEMVER.test(v as string));
  const hasNew = newVersions.some(Boolean);
  const canRun = hasNew && badSemver.length === 0;

  const save = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.saveRebaseInputs(run.version, form);
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to save inputs");
    } finally {
      setBusy(false);
    }
  };

  const runStage = async (stage: ZStreamStage) => {
    setBusy(true);
    setErr(null);
    try {
      await api.saveRebaseInputs(run.version, form);
      const extra = step ? ["--step", step] : [];
      await api.runZStreamStage(run.version, stage.stage_key, {
        subKey: stage.sub_key,
        force: true,
        extraArgs: extra,
      });
      setTab(stage.sub_key as "dry_run" | "apply" | "pr");
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to start");
    } finally {
      setBusy(false);
    }
  };

  const byKey = { dry_run: dry, apply, pr };
  const active = byKey[tab];
  const live = liveLogs[`version_bump:${active.sub_key}`] || [];
  const logText = live.length > 0 ? live.join("\n") : logs[active.sub_key] || "";
  const artifacts = (active.artifacts || {}) as RebaseArtifacts;
  const dryOk = dry.status === "completed";
  const applyOk = apply.status === "completed";
  // rebase_automation.sh ships in the operator repo (PR #445). Until it is
  // merged and the checkout is configured, the bump edits can't run.
  const automationMissing = !dry.script_available;

  return (
    <div className="space-y-4">
      <div>
        <div className="flex items-center gap-2 flex-wrap">
          <h2 className="text-base font-bold text-terminal-text">Version Bump</h2>
          {statusBadge(pr.status !== "not_started" ? pr.status : dry.status)}
        </div>
        <p className="text-xs text-terminal-muted mt-1">
          <span className="font-mono">rebase_automation.sh</span> makes the local
          edits (go deps, Makefile versions &amp; channels, CSV name/version/
          replaces/skipRange), then{" "}
          <span className="font-mono">bump-operator-version.sh</span> runs the tag
          collision check and opens the version PR.
        </p>
      </div>

      {automationMissing && (
        <div className="px-3 py-2 rounded border border-terminal-orange/50 bg-terminal-orange/10 text-terminal-orange text-xs space-y-1">
          <div>
            <strong>rebase_automation.sh not found</strong> — “Check rebase”
            still works, but dry-run and apply are disabled.
          </div>
          <div className="text-terminal-muted">
            It ships in{" "}
            <a
              href="https://github.com/openshift/cert-manager-operator/pull/445"
              target="_blank"
              rel="noopener noreferrer"
              className="underline hover:no-underline"
            >
              cert-manager-operator PR #445
            </a>
            , which is not merged yet. Point{" "}
            <span className="font-mono">zstream.repo_dirs.cert-manager-operator</span>{" "}
            at a checkout of that branch, or set an absolute path in{" "}
            <span className="font-mono">zstream.scripts.rebase_automation</span>.
          </div>
        </div>
      )}



      {/* ── Inputs ─────────────────────────────────────── */}
      <div className="border border-terminal-border rounded-lg p-4 space-y-3">
        <div className="flex items-start justify-between gap-3 flex-wrap">
          <div>
            <h3 className="text-xs font-bold text-terminal-muted uppercase tracking-wider">
              Versions
            </h3>
            <p className="text-[10px] text-terminal-muted mt-1">
              Inherited from the release tracker. Blank “previous” values are
              auto-detected from the Makefile by the script.
            </p>
          </div>
          <label className="flex items-center gap-2 text-[11px] text-terminal-muted cursor-pointer">
            <input
              type="checkbox"
              checked={override}
              onChange={(e) => setOverride(e.target.checked)}
            />
            Override for this run
          </label>
        </div>

        {/* Read-only summary of the inherited values */}
        {!override && (
          <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
            {[
              ["Bundle", `${form.previous_version || "auto"} → ${bare(run.version)}`],
              [
                "cert-manager",
                form.upstream_version
                  ? `${form.previous_upstream_version || "auto"} → ${bare(form.upstream_version)}`
                  : "— not set —",
              ],
              [
                "istio-csr",
                form.istio_csr_version
                  ? `${form.previous_istio_csr_version || "auto"} → ${bare(form.istio_csr_version)}`
                  : "— not set —",
              ],
            ].map(([label, value]) => (
              <div key={label} className="bg-terminal-bg/50 rounded px-2 py-1.5">
                <div className="text-terminal-muted text-[10px] uppercase">{label}</div>
                <div className="text-xs font-mono text-terminal-text truncate">
                  {value}
                </div>
              </div>
            ))}
          </div>
        )}

        <div
          className={`grid grid-cols-1 sm:grid-cols-2 gap-3 ${override ? "" : "hidden"}`}
        >
          <div>
            <label className={labelCls}>
              NEW_BUNDLE_VERSION <span className="text-terminal-muted">(from run)</span>
            </label>
            <input className={`${inputCls} opacity-60`} value={bare(run.version)} readOnly />
          </div>
          <div>
            <label className={labelCls}>OLD_BUNDLE_VERSION</label>
            <input
              className={inputCls}
              placeholder="auto-detect"
              value={form.previous_version}
              onChange={set("previous_version")}
            />
          </div>
          <div>
            <label className={labelCls}>NEW_CERT_MANAGER_VERSION</label>
            <input
              className={inputCls}
              placeholder="1.19.6"
              value={form.upstream_version}
              onChange={set("upstream_version")}
            />
          </div>
          <div>
            <label className={labelCls}>OLD_CERT_MANAGER_VERSION</label>
            <input
              className={inputCls}
              placeholder="auto-detect"
              value={form.previous_upstream_version}
              onChange={set("previous_upstream_version")}
            />
          </div>
          <div>
            <label className={labelCls}>NEW_ISTIO_CSR_VERSION</label>
            <input
              className={inputCls}
              placeholder="0.16.0"
              value={form.istio_csr_version}
              onChange={set("istio_csr_version")}
            />
          </div>
          <div>
            <label className={labelCls}>OLD_ISTIO_CSR_VERSION</label>
            <input
              className={inputCls}
              placeholder="auto-detect"
              value={form.previous_istio_csr_version}
              onChange={set("previous_istio_csr_version")}
            />
          </div>
        </div>

        <div className="max-w-xs">
          <label className={labelCls}>Run only step (optional)</label>
          <select
            className={inputCls}
            value={step}
            onChange={(e) => setStep(e.target.value)}
          >
            <option value="">All steps (1–4)</option>
            <option value="1">1 · Bump deps</option>
            <option value="2">2 · Update Makefile</option>
            <option value="3">3 · Update CSV</option>
            <option value="4">4 · Manual replacements</option>
          </select>
        </div>

        {!hasNew && (
          <div className="text-xs text-terminal-yellow">
            At least one new version must be set (bundle, cert-manager or istio-csr).
          </div>
        )}
        {badSemver.length > 0 && (
          <div className="text-xs text-terminal-red">
            Must be plain semver X.Y.Z:{" "}
            {badSemver.map(([label, v]) => `${label} ("${v}")`).join(", ")}
          </div>
        )}
        {err && (
          <div className="bg-red-900/30 border border-terminal-red text-terminal-red px-2 py-1 rounded text-[11px]">
            {err}
          </div>
        )}

        <div className="flex gap-2 flex-wrap items-center">
          {override && (
            <button className={btnGhost} disabled={busy} onClick={save}>
              Save to tracker
            </button>
          )}
          <button
            className={btnPrimary}
            disabled={busy || dry.status === "running" || !canRun || automationMissing}
            title={
              automationMissing
                ? "rebase_automation.sh not found — see the notice above"
                : "Preview the rebase edits without writing anything"
            }
            onClick={() => runStage(dry)}
          >
            {dry.status === "running"
              ? "Running…"
              : dryOk
                ? "Re-run dry run"
                : "Dry run"}
          </button>
          <button
            className={safeMode ? btnGhost : btnWarn}
            disabled={
              busy ||
              apply.status === "running" ||
              !canRun ||
              !dryOk ||
              automationMissing
            }
            title={
              automationMissing
                ? "rebase_automation.sh not found — see the notice above"
                : !dryOk
                  ? "Run the dry run first"
                  : safeMode
                    ? "Safe mode is on — this still runs as a dry run"
                    : "Applies the version edits in the local checkout"
            }
            onClick={() => runStage(apply)}
          >
            {apply.status === "running" ? "Applying…" : "Apply bump"}
          </button>
          <button
            className={safeMode ? btnGhost : btnWarn}
            disabled={busy || pr.status === "running" || !applyOk}
            title={
              !applyOk
                ? "Apply the bump first"
                : safeMode
                  ? "Safe mode is on — runs with --dry-run, no PR is opened"
                  : "Runs the tag collision check and opens the version PR"
            }
            onClick={() => runStage(pr)}
          >
            {pr.status === "running" ? "Opening…" : "Open version PR"}
          </button>
          {safeMode && (
            <span className="text-[10px] text-terminal-green">
              safe mode: --dry-run --skip-commit forced
            </span>
          )}
        </div>
      </div>

      {/* ── Output ─────────────────────────────────────── */}
      <div className="flex gap-1 items-center flex-wrap">
        {([
          ["dry_run", "Dry run"],
          ["apply", "Apply"],
          ["pr", "Version PR"],
        ] as const).map(([key, label]) => (
          <button
            key={key}
            onClick={() => setTab(key)}
            className={`flex items-center gap-1.5 px-3 py-1.5 text-xs rounded border transition ${
              tab === key
                ? "bg-terminal-accent/20 border-terminal-accent text-terminal-accent"
                : "bg-terminal-surface border-terminal-border text-terminal-muted hover:text-terminal-text"
            }`}
          >
            {label}
            {byKey[key].status !== "not_started" && statusBadge(byKey[key].status)}
          </button>
        ))}
        {active.completed_at && (
          <span className="ml-auto text-[10px] text-terminal-muted">
            {fmtTime(active.completed_at)}
            {active.exit_code !== null && ` · exit ${active.exit_code}`}
          </span>
        )}
      </div>

      {tab !== "pr" && <RebaseResult artifacts={artifacts} />}
      <LogView text={logText} />
    </div>
  );
}

