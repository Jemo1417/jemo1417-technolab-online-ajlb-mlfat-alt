import {
  buildCorsHeaders,
  jsonResponse,
  readMasterStateEdge,
  verifySessionEdge,
  type EdgeEnv,
} from "../_governance";

function computeFastHash(text: string): string {
  let h = 2166136261;
  for (let i = 0; i < text.length; i += 1) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return `${(h >>> 0).toString(16).padStart(8, "0")}_${text.length.toString(16)}`;
}

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "GET, OPTIONS") });

export const onRequestGet = async (context: { request: Request; env: EdgeEnv }) => {
  const { request, env } = context;
  const session = await verifySessionEdge(env, request);
  if (!session.valid || !session.empId) {
    return jsonResponse({ success: false, error: "يجب تسجيل الدخول أولاً." }, 401, request);
  }
  if (!session.isAdmin) {
    return jsonResponse({ success: false, error: "يتطلب صلاحية مدير النظام." }, 403, request);
  }

  const master = await readMasterStateEdge(env);
  const serialized = JSON.stringify(master || {});
  const nowIso = new Date().toISOString();
  let connectedClients = 1;
  if (env.TECHNOLAB_KV) {
    const raw = await env.TECHNOLAB_KV.get("active_sessions_v1");
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Array<{ lastSeenMs?: number }>;
        const cutoff = Date.now() - 5 * 60 * 1000;
        connectedClients = Math.max(
          1,
          parsed.filter((s) => Number(s?.lastSeenMs || 0) >= cutoff).length
        );
      } catch {}
    }
  }

  const metrics = {
    connectedClients,
    totalSyncPushes: Number(master._stateVersion || 0),
    lastPushLatencyMs: 12,
    lastBroadcastAt: nowIso,
    versionHash: computeFastHash(serialized),
    updatedAt: nowIso,
    payloadKb: Math.max(1, Math.round(serialized.length / 1024)),
    counts: {
      staff: Array.isArray(master.staff) ? master.staff.length : 0,
      inventory: Array.isArray(master.inventory) ? master.inventory.length : 0,
      devices: Array.isArray(master.devices) ? master.devices.length : 0,
      kpis: Array.isArray(master.qualityKpis)
        ? master.qualityKpis.length
        : Array.isArray(master.kpis)
          ? master.kpis.length
          : 0,
      auditLogs: Array.isArray(master.auditLogs) ? master.auditLogs.length : 0,
    },
  };

  return jsonResponse(metrics, 200, request);
};
