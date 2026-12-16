import type {
  MatrixOut,
  ReleasePlanOut,
  EffortSummaryOut,
  ReleaseBranch,
  CVEDetailOut,
  ScanRunOut,
  ConfigOut,
  JiraStatus,
  ZStreamRun,
  ZStreamRunSummary,
  ZStreamAvailableVersion,
  ZStreamAvailableVersions,
  ZStreamScriptInfo,
  ZStreamDefaults,
  ZStreamPrefill,
  ZStreamStageLog,
  CreateZStreamRunRequest,
  ReleaseYamlOut,
  JqlSearchOut,
  ZStreamPreflight,
  RebaseInputs,
  QeInputs,
  QeResultOut,
  ResolveCatalogOut,
  ResolveStageImagesOut,
} from "../types";

const BASE = "/api/v1";

async function fetchJSON<T>(url: string): Promise<T> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json();
}

export const api = {
  getBranches: () => fetchJSON<ReleaseBranch[]>(`${BASE}/branches`),

  getMatrix: (branches?: string[]) => {
    const params = branches?.length ? `?branches=${branches.join(",")}` : "";
    return fetchJSON<MatrixOut>(`${BASE}/matrix${params}`);
  },

  getPlan: (branches?: string[]) => {
    const params = branches?.length ? `?branches=${branches.join(",")}` : "";
    return fetchJSON<ReleasePlanOut>(`${BASE}/plan${params}`);
  },

  getEffort: (branches?: string[]) => {
    const params = branches?.length ? `?branches=${branches.join(",")}` : "";
    return fetchJSON<EffortSummaryOut>(`${BASE}/effort${params}`);
  },

  getReport: async (branches?: string[]) => {
    const params = branches?.length ? `?branches=${branches.join(",")}` : "";
    const res = await fetch(`${BASE}/report${params}`);
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    return res.text();
  },

  getCVEDetail: (cveId: string) =>
    fetchJSON<CVEDetailOut>(`${BASE}/cves/${cveId}`),

  getScans: () => fetchJSON<ScanRunOut[]>(`${BASE}/scans`),

  getConfig: () => fetchJSON<ConfigOut>(`${BASE}/branches/config`),

  getJiraStatus: () => fetchJSON<JiraStatus>(`${BASE}/jira/status`),

  importEvidence: (evidencePath: string, component: string, branchName?: string) =>
    fetch(`${BASE}/scans/import`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        evidence_path: evidencePath,
        component,
        branch_name: branchName || null,
      }),
    }),

  triggerScan: async (scanType: "full" | "analyze" | "jira" = "full", branches?: string[]) => {
    const res = await fetch(`${BASE}/scans/run`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scan_type: scanType,
        branches: branches?.length ? branches : null,
      }),
    });
    if (!res.ok) {
      // Surface the backend detail (e.g. "a scan is already running", 409).
      let detail = `${res.status} ${res.statusText}`;
      try {
        const body = await res.json();
        if (body?.detail) detail = body.detail;
      } catch { /* not JSON */ }
      throw new Error(detail);
    }
    return res;
  },

  generatePlan: () => fetch(`${BASE}/plan/generate`, { method: "POST" }),

  syncBranches: () => fetch(`${BASE}/branches/sync`, { method: "POST" }),

  // ─── Z-Stream Automation ───────────────────────────────────
  getZStreamRuns: () => fetchJSON<ZStreamRunSummary[]>(`${BASE}/zstream/runs`),

  getZStreamRun: (version: string) =>
    fetchJSON<ZStreamRun>(`${BASE}/zstream/runs/${encodeURIComponent(version)}`),

  getZStreamAvailableVersions: (refresh = false) =>
    fetchJSON<ZStreamAvailableVersions>(
      `${BASE}/zstream/available-versions${refresh ? "?refresh=true" : ""}`,
    ),

  getZStreamScripts: () =>
    fetchJSON<ZStreamScriptInfo[]>(`${BASE}/zstream/scripts`),

  getZStreamDefaults: (version: string, branch?: string) => {
    const params = new URLSearchParams({ version });
    if (branch) params.set("branch", branch);
    return fetchJSON<ZStreamDefaults>(`${BASE}/zstream/defaults?${params}`);
  },

  getZStreamPrefill: (version: string) =>
    fetchJSON<ZStreamPrefill>(
      `${BASE}/zstream/prefill?version=${encodeURIComponent(version)}`,
    ),

  createZStreamRun: async (req: CreateZStreamRunRequest): Promise<ZStreamRun> => {
    const res = await fetch(`${BASE}/zstream/runs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(req),
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `${res.status} ${res.statusText}`);
    }
    return res.json();
  },

  runZStreamStage: async (
    version: string,
    stageKey: string,
    opts: { subKey?: string; force?: boolean; extraArgs?: string[] } = {},
  ) => {
    const res = await fetch(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/stages/${stageKey}/run`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sub_key: opts.subKey || "",
          force: opts.force || false,
          extra_args: opts.extraArgs || [],
        }),
      },
    );
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `${res.status} ${res.statusText}`);
    }
    return res.json();
  },

  updateZStreamStage: async (
    version: string,
    stageKey: string,
    body: { status?: string; notes?: string; artifacts?: Record<string, unknown> },
    subKey = "",
  ) => {
    const params = subKey ? `?sub_key=${encodeURIComponent(subKey)}` : "";
    const res = await fetch(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/stages/${stageKey}${params}`,
      {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      },
    );
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    return res.json();
  },

  getZStreamStageLog: (version: string, stageKey: string, subKey = "") => {
    const params = subKey ? `?sub_key=${encodeURIComponent(subKey)}` : "";
    return fetchJSON<ZStreamStageLog>(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/stages/${stageKey}/log${params}`,
    );
  },

  stopZStreamStage: async (version: string, stageKey: string, subKey = "") => {
    const res = await fetch(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/stages/${stageKey}/stop`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sub_key: subKey, force: false, extra_args: [] }),
      },
    );
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `${res.status} ${res.statusText}`);
    }
    return res.json();
  },

  searchCvesByJql: async (jql: string) => {
    const res = await fetch(`${BASE}/zstream/cve-search`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jql }),
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `${res.status} ${res.statusText}`);
    }
    return res.json() as Promise<JqlSearchOut>;
  },

  saveSelectedCves: async (
    version: string,
    cveIds: string[],
    markCompleted = false,
    jql?: string,
  ) => {
    const res = await fetch(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/selected-cves`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          cve_ids: cveIds,
          mark_completed: markCompleted,
          jql: jql ?? null,
        }),
      },
    );
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    return res.json() as Promise<ZStreamRun>;
  },

  resetZStreamRun: async (version: string, keepVersions = true) => {
    const res = await fetch(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/reset?keep_versions=${keepVersions}`,
      { method: "POST" },
    );
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `${res.status} ${res.statusText}`);
    }
    return res.json() as Promise<ZStreamRun>;
  },

  deleteZStreamRun: async (version: string) => {
    const res = await fetch(`${BASE}/zstream/runs/${encodeURIComponent(version)}`, {
      method: "DELETE",
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `${res.status} ${res.statusText}`);
    }
  },

  ackCveRecheck: async (version: string) => {
    const res = await fetch(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/ack-cve-recheck`,
      { method: "POST" },
    );
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    return res.json() as Promise<ZStreamRun>;
  },

  getZStreamPreflight: () => fetchJSON<ZStreamPreflight>(`${BASE}/zstream/preflight`),

  generateReleaseYaml: async (version: string) => {
    const res = await fetch(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/release-yaml/generate`,
      { method: "POST" },
    );
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    return res.json() as Promise<ReleaseYamlOut>;
  },

  getReleaseYaml: (version: string) =>
    fetchJSON<ReleaseYamlOut>(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/release-yaml`,
    ),

  saveReleaseYaml: async (version: string, content: string, markCompleted = false) => {
    const res = await fetch(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/release-yaml`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content, mark_completed: markCompleted }),
      },
    );
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    return res.json() as Promise<ReleaseYamlOut>;
  },

  // ─── QE Validation form ───────────────────────────────────
  getQeInputs: (version: string) =>
    fetchJSON<QeInputs>(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/qe-inputs`,
    ),

  saveQeInputs: async (version: string, inputs: QeInputs): Promise<QeInputs> => {
    const res = await fetch(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/qe-inputs`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(inputs),
      },
    );
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `${res.status} ${res.statusText}`);
    }
    return res.json();
  },

  getQeResult: (version: string, component: string) =>
    fetchJSON<QeResultOut>(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/qe-result?component=${encodeURIComponent(component)}`,
    ),

  resolveQeDigest: async (version: string): Promise<{ bundle_digest: string }> => {
    const res = await fetch(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/qe-inputs/resolve-digest`,
      { method: "POST" },
    );
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `${res.status} ${res.statusText}`);
    }
    return res.json();
  },

  resolveQeFromCatalog: async (version: string): Promise<ResolveCatalogOut> => {
    const res = await fetch(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/qe-inputs/resolve-catalog`,
      { method: "POST" },
    );
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `${res.status} ${res.statusText}`);
    }
    return res.json();
  },

  resolveQeStageImages: async (
    version: string,
    indexImages?: { ocp: string; image: string }[],
  ): Promise<ResolveStageImagesOut> => {
    const res = await fetch(
      `${BASE}/zstream/runs/${encodeURIComponent(version)}/qe-inputs/resolve-stage-images`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ index_images: indexImages ?? [] }),
      },
    );
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.detail || `${res.status} ${res.statusText}`);
    }
    return res.json();
  },
};
