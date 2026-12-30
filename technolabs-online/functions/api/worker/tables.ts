// Cloudflare Pages Function at /api/worker/tables
// Exposes relational D1/KV table counts (Authenticated)

import { buildCorsHeaders, jsonResponse, verifySessionEdge, type EdgeEnv } from "../_governance";

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "GET, OPTIONS") });

export const onRequestGet = async (context: { request: Request; env: EdgeEnv }) => {
  const { request, env } = context;
  const session = await verifySessionEdge(env, request);
  if (!session.valid) {
    return jsonResponse({ error: "يجب تسجيل الدخول أولاً." }, 401, request);
  }
  const counts: Record<string, number> = {
    staff: 0,
    inventory: 0,
    devices: 0,
    lot_verifications: 0,
    cap_tea_analytes: 0,
    audit_logs: 0,
    lab_kpis: 0,
    capa_logs: 0,
  };
  let updatedAt: string | null = null;

  if (env.TECHNOLAB_KV) {
    const raw = await env.TECHNOLAB_KV.get("master_state");
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        counts.staff = Array.isArray(parsed.staff) ? parsed.staff.length : 0;
        counts.inventory = Array.isArray(parsed.inventory) ? parsed.inventory.length : 0;
        counts.devices = Array.isArray(parsed.devices) ? parsed.devices.length : 0;
        counts.lot_verifications = Array.isArray(parsed.lotHistory) ? parsed.lotHistory.length : 0;
        counts.cap_tea_analytes = Array.isArray(parsed.capTea) ? parsed.capTea.length : 0;
        counts.audit_logs = Array.isArray(parsed.logs) ? parsed.logs.length : 0;
        counts.lab_kpis = Array.isArray(parsed.kpis) ? parsed.kpis.length : 0;
        counts.capa_logs = Array.isArray(parsed.capa) ? parsed.capa.length : 0;
        updatedAt = new Date().toISOString();
      } catch {
        // Ignore malformed cache
      }
    }
  }

  return jsonResponse({ updatedAt, counts }, 200, request);
};
