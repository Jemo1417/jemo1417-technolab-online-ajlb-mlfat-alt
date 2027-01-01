import {
  buildCorsHeaders,
  jsonResponse,
  readMasterStateEdge,
  verifyAdminTokenEdge,
  writeMasterStateEdge,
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
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "POST, OPTIONS") });

export const onRequestPost = async (context: { request: Request; env: EdgeEnv }) => {
  const { request, env } = context;
  const isAdmin = await verifyAdminTokenEdge(env, request);
  if (!isAdmin) {
    return jsonResponse({ success: false, error: "جلسة الأدمن غير صالحة أو منتهية." }, 401, request);
  }

  const started = Date.now();
  const master = await readMasterStateEdge(env);
  const nextVersion = Number(master._stateVersion || 0) + 1;
  const nowIso = new Date().toISOString();
  const nextState: Record<string, unknown> = { ...master, _stateVersion: nextVersion };
  await writeMasterStateEdge(env, nextState);
  const serialized = JSON.stringify(nextState);
  const versionHash = computeFastHash(serialized);

  if (env.TECHNOLAB_KV) {
    await env.TECHNOLAB_KV.put(
      "master_state_meta",
      JSON.stringify({ empty: false, versionHash, updatedAt: nowIso })
    ).catch(() => {});
  }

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

  return jsonResponse(
    {
      success: true,
      delivered: connectedClients,
      metrics: {
        connectedClients,
        totalSyncPushes: nextVersion,
        lastPushLatencyMs: Math.max(1, Date.now() - started),
        lastBroadcastAt: nowIso,
        versionHash,
        updatedAt: nowIso,
        payloadKb: Math.max(1, Math.round(serialized.length / 1024)),
        counts: {
          staff: Array.isArray(nextState.staff) ? nextState.staff.length : 0,
          inventory: Array.isArray(nextState.inventory) ? nextState.inventory.length : 0,
          devices: Array.isArray(nextState.devices) ? nextState.devices.length : 0,
          kpis: Array.isArray(nextState.qualityKpis)
            ? nextState.qualityKpis.length
            : Array.isArray(nextState.kpis)
              ? nextState.kpis.length
              : 0,
          auditLogs: Array.isArray(nextState.auditLogs) ? nextState.auditLogs.length : 0,
        },
      },
    },
    200,
    request
  );
};
