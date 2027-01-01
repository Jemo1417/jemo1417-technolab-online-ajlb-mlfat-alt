// Cloudflare Pages Function at /api/worker/tables
// Exposes relational D1/KV table counts (Authenticated)

import {
  buildCorsHeaders,
  jsonResponse,
  readMasterStateEdge,
  verifySessionEdge,
  type EdgeEnv,
} from "../_governance";

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "GET, OPTIONS") });

export const onRequestGet = async (context: { request: Request; env: EdgeEnv }) => {
  const { request, env } = context;
  const session = await verifySessionEdge(env, request);
  if (!session.valid) {
    return jsonResponse({ error: "يجب تسجيل الدخول أولاً." }, 401, request);
  }
  const parsed = await readMasterStateEdge(env);
  const pickArrayLen = (...candidates: unknown[]) => {
    for (const c of candidates) {
      if (Array.isArray(c)) return c.length;
    }
    return 0;
  };
  const counts: Record<string, number> = {
    staff: pickArrayLen(parsed.staff),
    inventory: pickArrayLen(parsed.inventory),
    devices: pickArrayLen(parsed.devices),
    lot_verifications: pickArrayLen(parsed.lotVerifications, parsed.lotArchive, parsed.lotHistory),
    cap_tea_analytes: pickArrayLen(parsed.capTeaCustom, parsed.customAnalytes, parsed.capTea),
    audit_logs: pickArrayLen(parsed.auditLogs, parsed.logs),
    lab_kpis: pickArrayLen(parsed.labKpis, parsed.qualityKpis, parsed.kpis),
    capa_logs: pickArrayLen(parsed.capaLogs, parsed.capa),
  };
  const updatedAt = Object.keys(parsed).length > 0 ? new Date().toISOString() : null;

  return jsonResponse({ updatedAt, counts }, 200, request);
};
