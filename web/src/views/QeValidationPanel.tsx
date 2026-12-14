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
  const [resolvingStage, setResolvingStage] = useState(false);
  const [resolvingCat, setResolvingCat] = useState(false);
  const [catNote, setCatNote] = useState<string | null>(null);
  const [stageNote, setStageNote] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [viewer, setViewer] = useState<{ title: string; result: string } | null>(null);

  const cmp = stages.find((s) => s.sub_key === "cve_compare");
  const vrf = stages.find((s) => s.sub_key === "verify");
  const upFirst = stages.find((s) => s.sub_key === "upgrade_first");
  const upLast = stages.find((s) => s.sub_key === "upgrade_last");
  const e2eFirst = stages.find((s) => s.sub_key === "e2e_first");
  const e2eLast = stages.find((s) => s.sub_key === "e2e_last");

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
  // platform/kubeconfig ride along from qe.clusters — read-only display.
  const indexRows = useMemo(() => {
    if (!inputs) return [];
    const byOcp = new Map(inputs.index_images.map((r) => [r.ocp, r]));
    return inputs.catalog_versions.map((c) => {
      const ocp = c.replace(/^v/, "");
      const existing = byOcp.get(ocp);
      return {
        ocp,
        image: existing?.image || "",
        platform: existing?.platform || "",
        kubeconfig: existing?.kubeconfig || "",
      };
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
        return {
          ocp: o,
          image: o === ocp ? image : existing?.image || "",
          platform: existing?.platform || "",
          kubeconfig: existing?.kubeconfig || "",
        };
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

  // "Get stage images" — save the pasted FBC index images first, then extract
  // the catalog from the index on the backend and autofill to/from + bundle.
  const getStageImages = async () => {
    if (!inputs) return;
    setResolvingStage(true);
    setErr(null);
    setStageNote(null);
    try {
      // Persist the pasted index images so the backend (and the later
      // upgrade/e2e steps) can read them from release-state.yaml.
      const payload: QeInputs = { ...inputs, index_images: indexRows };
      const savedInputs = await api.saveQeInputs(version, payload);
      setInputs(savedInputs);

      const r = await api.resolveQeStageImages(
        version,
        indexRows.map((x) => ({ ocp: x.ocp, image: x.image })),
      );
      const byName = new Map(r.components.map((c) => [c.name, c]));
      setInputs((cur) =>
        cur
          ? {
              ...cur,
              previous_version: r.previous_version || cur.previous_version,
              bundle_digest: r.bundle_digest || cur.bundle_digest,
              components: cur.components.map((c) => {
                const found = byName.get(c.name);
                return found
                  ? {
                      ...c,
                      from_image: found.from_image || c.from_image,
                      to_image: found.to_image || c.to_image,
                    }
                  : c;
              }),
            }
          : cur,
      );
      const filledTo = r.components.filter((c) => c.to_image).length;
      const filledFrom = r.components.filter((c) => c.from_image).length;
      setStageNote(
        `Filled ${filledTo}/${r.components.length} "to" (stage) and ` +
          `${filledFrom}/${r.components.length} "from" (prod v${r.previous_version}) ` +
          `images from the FBC index (${r.source_index}).` +
          (r.bundle_digest ? ` Bundle: ${r.bundle_digest.slice(0, 19)}…` : "") +
          (r.warnings.length ? ` ⚠ ${r.warnings.join("; ")}` : ""),
      );
    } catch (e: any) {
      setErr(e.message || "Failed to get stage images");
    } finally {
      setResolvingStage(false);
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
          Paste the per-OCP ART FBC index images below, click{" "}
          <strong>Get stage images</strong> to autofill the compare pairs, then run each step
          in order: <strong>Compare CVEs</strong> → <strong>Verify</strong> →{" "}
          <strong>Upgrade path</strong> (first OCP / AWS + last OCP / GCP) → <strong>e2e</strong>{" "}
          (per cluster, each after its own upgrade). Cluster kubeconfigs are read from{" "}
          <span className="font-mono">release-state.yaml → qe.clusters</span>.
        </p>
      </div>

      {/* Everything staged-build related is only knowable once the ART stage
          release is done - say so up front. */}
      <div className="bg-terminal-orange/10 border border-terminal-orange/50 text-terminal-orange px-3 py-2 rounded text-xs">
        <strong>Available once the ART stage release is done (step 7):</strong> the per-OCP{" "}
        <strong>FBC index images</strong> (shipment MR <span className="font-mono">components</span>{" "}
        field), and — via <strong>Get stage images</strong> — the staged component digests and the
        previous prod digests for the CVE compare.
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
              <strong>from</strong> = previous prod image (v{inputs.previous_version} — filled by{" "}
              <em>Get stage images</em> from the FBC, or <em>Resolve “from” from catalog</em> from
              the release-repo checkout). <strong>to</strong> = your new build — staged digest on{" "}
              <span className="font-mono">registry.stage.redhat.io</span>, filled by{" "}
              <em>Get stage images</em>.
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

          {/* Section B — staged-build inputs (only available after the ART
              stage release; see the banner at the top of this tab) */}
          <div className="space-y-3 border-t border-terminal-border pt-4">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <h3 className="text-[11px] font-bold text-terminal-muted uppercase tracking-wider">
                Staged build inputs
              </h3>
              <button
                className={btnPrimary}
                disabled={resolvingStage || !inputs.state_exists}
                onClick={getStageImages}
                title="Extract catalog.yaml from the FBC index and autofill the staged component digests, the previous prod digests, and the bundle digest (needs oc + quay login on the backend)"
              >
                {resolvingStage ? "Getting stage images…" : "Get stage images"}
              </button>
            </div>
            {stageNote && (
              <div className="bg-terminal-green/10 border border-terminal-green/40 text-terminal-green px-3 py-2 rounded text-[11px]">
                {stageNote}
              </div>
            )}
            <div>
              <label className={labelCls}>Staged bundle digest</label>
              <div className="flex gap-2">
                <input
                  className={`${inputCls} font-mono text-[11px]`}
                  placeholder="sha256:…"
                  value={inputs.bundle_digest}
                  onChange={(e) => patch({ bundle_digest: e.target.value })}
                />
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
              <label className={labelCls}>
                FBC index image per OCP (paste from the shipment MR — feeds the upgrade test)
              </label>
              {indexRows.length === 0 && (
                <p className="text-[10px] text-terminal-muted">
                  Add OCP / catalog versions above to list rows here.
                </p>
              )}
              {indexRows.map((r) => (
                <div key={r.ocp} className="space-y-1">
                  <div className="grid grid-cols-[80px_1fr] gap-2 items-center">
                    <span className="text-xs font-mono text-terminal-text">{r.ocp}</span>
                    <input
                      className={`${inputCls} text-[11px] font-mono`}
                      placeholder="quay.io/redhat-user-workloads/ocp-art-tenant/art-fbc@sha256:…"
                      value={r.image}
                      onChange={(e) => setIndexImage(r.ocp, e.target.value)}
                    />
                  </div>
                  <div className="grid grid-cols-[80px_1fr] gap-2 items-center pl-1">
                    <span />
                    <p className="text-[10px] text-terminal-muted">
                      platform: {r.platform || "—"} · kubeconfig:{" "}
                      {r.kubeconfig ? (
                        <span className="font-mono">{r.kubeconfig}</span>
                      ) : (
                        "not set — paste it into release-state.yaml → qe.clusters"
                      )}
                    </p>
                  </div>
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

      {/* Sub-step 2 — verify (QE sub-steps are always runnable; the numbering
          is the suggested order, not a hard gate) */}
      {vrf && (
        <div className="space-y-2">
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

      {/* Sub-steps 3-4 — upgrade path per cluster (first OCP = AWS, last = GCP).
          Both run with --no-cleanup and stream separate logs; they can run in
          parallel once verify has passed. */}
      {upFirst && (
        <StageCard
          version={version}
          stage={upFirst}
          index={3}
          liveLines={liveLogs[logKey("qe_validation", "upgrade_first")] || []}
          onChanged={onChanged}
        />
      )}
      {upLast && (
        <StageCard
          version={version}
          stage={upLast}
          index={4}
          liveLines={liveLogs[logKey("qe_validation", "upgrade_last")] || []}
          onChanged={onChanged}
        />
      )}

      {/* Sub-steps 5-6 — e2e per cluster; each unlocks after its own cluster's
          upgrade passed (the other cluster runs in parallel). */}
      {e2eFirst && (
        <StageCard
          version={version}
          stage={e2eFirst}
          index={5}
          liveLines={liveLogs[logKey("qe_validation", "e2e_first")] || []}
          onChanged={onChanged}
        />
      )}
      {e2eLast && (
        <StageCard
          version={version}
          stage={e2eLast}
          index={6}
          liveLines={liveLogs[logKey("qe_validation", "e2e_last")] || []}
          onChanged={onChanged}
        />
      )}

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
