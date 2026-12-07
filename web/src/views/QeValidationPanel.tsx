import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "../services/api";
import type { QeInputs, ZStreamStage } from "../types";
import StageCard from "./StageCard";
import { btnGhost, btnPrimary, inputCls, labelCls } from "./zstreamUi";

type LiveLogs = Record<string, string[]>;

const logKey = (stageKey: string, subKey: string) =>
  subKey ? `${stageKey}:${subKey}` : stageKey;

/** Step 8 — QE form + sequential sub-steps (CVE compare → verify). */
export default function QeValidationPanel({
  version,
  stages,
  liveLogs,
  onChanged,
}: {
  version: string;
  stages: ZStreamStage[];
  liveLogs: LiveLogs;
  onChanged: () => void;
}) {
  const [inputs, setInputs] = useState<QeInputs | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [resolving, setResolving] = useState(false);
  const [resolvingCat, setResolvingCat] = useState(false);
  const [catNote, setCatNote] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [viewer, setViewer] = useState<{ title: string; result: string } | null>(null);

  const cmp = stages.find((s) => s.sub_key === "cve_compare");
  const vrf = stages.find((s) => s.sub_key === "verify");
  const compareDone = cmp?.status === "completed";

  const load = useCallback(() => {
    setLoading(true);
    api
      .getQeInputs(version)
      .then((d) => {
        setInputs(d);
        setErr(null);
      })
      .catch((e) => setErr(e.message || "Failed to load QE inputs"))
      .finally(() => setLoading(false));
  }, [version]);

  useEffect(() => {
    load();
  }, [load]);

  const patch = (p: Partial<QeInputs>) =>
    setInputs((cur) => (cur ? { ...cur, ...p } : cur));

  // Per-OCP index rows always follow the current catalog list (merge images by ocp).
  const indexRows = useMemo(() => {
    if (!inputs) return [];
    const byOcp = new Map(inputs.index_images.map((r) => [r.ocp, r.image]));
    return inputs.catalog_versions.map((c) => {
      const ocp = c.replace(/^v/, "");
      return { ocp, image: byOcp.get(ocp) || "" };
    });
  }, [inputs]);

  const setComponentTo = (name: string, to: string) =>
    setInputs((cur) =>
      cur
        ? {
            ...cur,
            components: cur.components.map((c) =>
              c.name === name ? { ...c, to_image: to } : c,
            ),
          }
        : cur,
    );

  const setComponentFrom = (name: string, from: string) =>
    setInputs((cur) =>
      cur
        ? {
            ...cur,
            components: cur.components.map((c) =>
              c.name === name ? { ...c, from_image: from } : c,
            ),
          }
        : cur,
    );

  const setIndexImage = (ocp: string, image: string) =>
    setInputs((cur) => {
      if (!cur) return cur;
      const rows = cur.catalog_versions.map((c) => {
        const o = c.replace(/^v/, "");
        const existing = cur.index_images.find((r) => r.ocp === o);
        return { ocp: o, image: o === ocp ? image : existing?.image || "" };
      });
      return { ...cur, index_images: rows };
    });

  const save = async () => {
    if (!inputs) return;
    setSaving(true);
    setErr(null);
    setSaved(false);
    try {
      const payload: QeInputs = { ...inputs, index_images: indexRows };
      const next = await api.saveQeInputs(version, payload);
      setInputs(next);
      setSaved(true);
      onChanged();
    } catch (e: any) {
      setErr(e.message || "Failed to save QE inputs");
    } finally {
      setSaving(false);
    }
  };

  const resolveFromCatalog = async () => {
    setResolvingCat(true);
    setErr(null);
    setCatNote(null);
    try {
      const r = await api.resolveQeFromCatalog(version);
      const byName = new Map(r.components.map((c) => [c.name, c.from_image]));
      setInputs((cur) =>
        cur
          ? {
              ...cur,
              previous_version: r.previous_version || cur.previous_version,
              components: cur.components.map((c) =>
                byName.get(c.name)
                  ? { ...c, from_image: byName.get(c.name) as string }
                  : c,
              ),
            }
          : cur,
      );
      const filled = r.components.filter((c) => c.from_image).length;
      setCatNote(
        `Filled ${filled}/${r.components.length} “from” images from ` +
          `bundle-v${r.previous_version}.yaml (${r.source_catalog}).` +
          (r.warnings.length ? ` ⚠ ${r.warnings.join("; ")}` : ""),
      );
    } catch (e: any) {
      setErr(e.message || "Failed to resolve from catalog");
    } finally {
      setResolvingCat(false);
    }
  };

  const resolveDigest = async () => {
    setResolving(true);
    setErr(null);
    try {
      const r = await api.resolveQeDigest(version);
      patch({ bundle_digest: r.bundle_digest });
    } catch (e: any) {
      setErr(e.message || "Failed to resolve digest");
    } finally {
      setResolving(false);
    }
  };

  const viewResult = async (component: string, title: string) => {
    try {
      const r = await api.getQeResult(version, component);
      const body = r.exists
        ? r.log ||
          (r.fixed_cves.length
            ? `Fixed CVEs:\n${r.fixed_cves.join("\n")}`
            : "(empty)")
        : "No results yet — run the step first.";
      const fixed =
        r.fixed_cves.length && r.log
          ? `\n\n— Fixed CVEs —\n${r.fixed_cves.join("\n")}`
          : "";
      setViewer({ title, result: body + fixed });
    } catch (e: any) {
      setViewer({ title, result: e.message || "Failed to load result" });
    }
  };

  if (loading) {
    return <p className="text-terminal-muted italic text-sm">Loading QE inputs…</p>;
  }

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-base font-bold text-terminal-text">QE Validation — v{version}</h2>
        <p className="text-xs text-terminal-muted mt-1">
          Fill the inputs below, then run <strong>Compare CVEs</strong>; once it passes,{" "}
          <strong>Verify staged release</strong> unlocks. Upgrade-path and e2e come later.
          Values are read from / written back to this release's{" "}
          <span className="font-mono">release-state.yaml</span>.
        </p>
      </div>

      {inputs && !inputs.state_exists && (
        <div className="bg-terminal-orange/10 border border-terminal-orange/50 text-terminal-orange px-3 py-2 rounded text-xs">
          No <span className="font-mono">release-state.yaml</span> for this version yet —
          generate it in the <strong>release-state.yaml</strong> step first, then come back.
        </div>
      )}

      {err && (
        <div className="bg-red-900/30 border border-terminal-red text-terminal-red px-3 py-2 rounded text-xs">
          {err}
        </div>
      )}

      {inputs && (
        <div className="space-y-5 bg-terminal-surface/40 border border-terminal-border rounded-lg p-5">
          {/* Section A — imported from release-state.yaml */}
          <div className="space-y-3">
            <h3 className="text-[11px] font-bold text-terminal-muted uppercase tracking-wider">
              From release-state.yaml
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className={labelCls}>Operator version</label>
                <input className={inputCls} value={inputs.version} readOnly />
              </div>
              <div>
                <label className={labelCls}>Previous version</label>
                <input
                  className={inputCls}
                  value={inputs.previous_version}
                  onChange={(e) => patch({ previous_version: e.target.value })}
                />
              </div>
              <div>
                <label className={labelCls}>Channel</label>
                <input
                  className={inputCls}
                  value={inputs.channel}
                  onChange={(e) => patch({ channel: e.target.value })}
                />
              </div>
            </div>
            <div>
              <label className={labelCls}>OCP / catalog versions (comma separated)</label>
              <input
                className={inputCls}
                value={inputs.catalog_versions.join(", ")}
                onChange={(e) =>
                  patch({
                    catalog_versions: e.target.value
                      .split(",")
                      .map((s) => s.trim())
                      .filter(Boolean),
                  })
                }
              />
            </div>
          </div>

          {/* Component images — prod (from) from catalog, new (to) = ART/Konflux digests */}
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <h3 className="text-[11px] font-bold text-terminal-muted uppercase tracking-wider">
                Component images (CVE compare)
              </h3>
              <button
                className={btnGhost}
                disabled={resolvingCat}
                onClick={resolveFromCatalog}
                title="Read the previous version + its component digests from the release-repo catalog (no registry login needed)"
              >
                {resolvingCat ? "Resolving…" : "Resolve “from” from catalog"}
              </button>
            </div>
            <p className="text-[10px] text-terminal-muted">
              <strong>from</strong> = previous prod image (click <em>Resolve “from” from
              catalog</em> to fill from <span className="font-mono">bundle-v&lt;prev&gt;.yaml</span>).{" "}
              <strong>to</strong> = your new build — paste the Konflux{" "}
              <span className="font-mono">art-images@sha256:…</span> digest for each component.
            </p>
            {catNote && (
              <div className="bg-terminal-green/10 border border-terminal-green/40 text-terminal-green px-3 py-2 rounded text-[11px]">
                {catNote}
              </div>
            )}
            <div className="space-y-2">
              {inputs.components.map((c) => (
                <div key={c.name} className="grid grid-cols-1 lg:grid-cols-[180px_1fr_1fr] gap-2 items-center">
                  <span className="text-xs font-mono text-terminal-text">{c.name}</span>
                  <input
                    className={`${inputCls} text-[11px] font-mono`}
                    placeholder="prod image (from) — previous version"
                    value={c.from_image}
                    onChange={(e) => setComponentFrom(c.name, e.target.value)}
                  />
                  <input
                    className={`${inputCls} text-[11px] font-mono`}
                    placeholder="new image (to) — Konflux art-images@sha256:…"
                    value={c.to_image}
                    onChange={(e) => setComponentTo(c.name, e.target.value)}
                  />
                </div>
              ))}
            </div>
          </div>

          {/* Section B — after ART build */}
          <div className="space-y-3 border-t border-terminal-border pt-4">
            <div>
              <h3 className="text-[11px] font-bold text-terminal-orange uppercase tracking-wider">
                After ART build
              </h3>
              <p className="text-[10px] text-terminal-muted mt-0.5">
                These are only known once ART confirms the build is staged (step 7):
                the staged bundle digest and the FBC / staged index image per OCP.
              </p>
            </div>
            <div>
              <label className={labelCls}>Staged bundle digest</label>
              <div className="flex gap-2">
                <input
                  className={`${inputCls} font-mono text-[11px]`}
                  placeholder="sha256:…"
                  value={inputs.bundle_digest}
                  onChange={(e) => patch({ bundle_digest: e.target.value })}
                />
                <button
                  className={btnGhost}
                  disabled={resolving}
                  onClick={resolveDigest}
                  title="skopeo inspect the staged bundle (needs skopeo login registry.stage.redhat.io)"
                >
                  {resolving ? "Resolving…" : "Resolve via skopeo"}
                </button>
              </div>
            </div>
            <div>
              <label className={labelCls}>Staged index pullspec (overall FBC, optional)</label>
              <input
                className={`${inputCls} font-mono text-[11px]`}
                placeholder="quay.io/…/cert-manager-operator-index@sha256:…"
                value={inputs.staged_index_pullspec}
                onChange={(e) => patch({ staged_index_pullspec: e.target.value })}
              />
            </div>
            <div className="space-y-2">
              <label className={labelCls}>FBC / staged index image per OCP (for upgrade)</label>
              {indexRows.length === 0 && (
                <p className="text-[10px] text-terminal-muted">
                  Add OCP / catalog versions above to list rows here.
                </p>
              )}
              {indexRows.map((r) => (
                <div key={r.ocp} className="grid grid-cols-[80px_1fr] gap-2 items-center">
                  <span className="text-xs font-mono text-terminal-text">{r.ocp}</span>
                  <input
                    className={`${inputCls} text-[11px] font-mono`}
                    placeholder={`quay.io/…/cert-manager-operator-index-${r.ocp.replace(".", "-")}:<sha>`}
                    value={r.image}
                    onChange={(e) => setIndexImage(r.ocp, e.target.value)}
                  />
                </div>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-3 border-t border-terminal-border pt-4">
            <button className={btnPrimary} disabled={saving || !inputs.state_exists} onClick={save}>
              {saving ? "Saving…" : "Save QE inputs"}
            </button>
            {saved && <span className="text-xs text-terminal-green">Saved to release-state.yaml</span>}
          </div>
        </div>
      )}

      {/* Sub-step 1 — CVE compare */}
      {cmp && (
        <div className="space-y-2">
          <StageCard
            version={version}
            stage={cmp}
            index={1}
            liveLines={liveLogs[logKey("qe_validation", "cve_compare")] || []}
            onChanged={onChanged}
          />
          <div className="flex flex-wrap gap-2 pl-1">
            <span className="text-[10px] text-terminal-muted self-center">View results:</span>
            {(inputs?.components || []).map((c) => (
              <button
                key={c.name}
                className="text-[11px] px-2 py-1 rounded border border-terminal-border text-terminal-muted hover:text-terminal-text hover:border-terminal-accent/50"
                onClick={() => viewResult(c.name, `CVE compare — ${c.name}`)}
              >
                {c.name}
              </button>
            ))}
            <button
              className="text-[11px] px-2 py-1 rounded border border-terminal-border text-terminal-muted hover:text-terminal-text hover:border-terminal-accent/50"
              onClick={() => viewResult("__merged__", "Merged fixed CVEs")}
            >
              merged fixed CVEs
            </button>
          </div>
        </div>
      )}

      {/* Sub-step 2 — verify */}
      {vrf && (
        <div className="space-y-2">
          {!compareDone && (
            <p className="text-[10px] text-terminal-muted pl-1">
              Unlocks after Compare CVEs passes.
            </p>
          )}
          <StageCard
            version={version}
            stage={vrf}
            index={2}
            liveLines={liveLogs[logKey("qe_validation", "verify")] || []}
            onChanged={onChanged}
          />
          <div className="pl-1">
            <button
              className="text-[11px] px-2 py-1 rounded border border-terminal-border text-terminal-muted hover:text-terminal-text hover:border-terminal-accent/50"
              onClick={() => viewResult("verify", "Verify staged release — report")}
            >
              View report
            </button>
          </div>
        </div>
      )}

      {/* Deferred steps */}
      <div className="flex gap-2">
        {["3 · Upgrade paths", "4 · e2e"].map((t) => (
          <span
            key={t}
            className="text-[11px] px-3 py-1.5 rounded border border-terminal-border/50 text-terminal-muted/60"
            title="Coming next"
          >
            {t} — coming next
          </span>
        ))}
      </div>

      {/* Results viewer */}
      {viewer && (
        <div
          className="fixed inset-0 z-30 bg-black/60 flex items-center justify-center p-4"
          onClick={() => setViewer(null)}
        >
          <div
            className="bg-terminal-surface border border-terminal-border rounded-lg max-w-4xl w-full max-h-[80vh] flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between px-4 py-2 border-b border-terminal-border">
              <span className="text-sm font-bold text-terminal-text">{viewer.title}</span>
              <button className={btnGhost} onClick={() => setViewer(null)}>
                Close
              </button>
            </div>
            <pre className="flex-1 overflow-auto p-4 text-[11px] text-terminal-muted font-mono whitespace-pre-wrap">
              {viewer.result}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
