import {
  buildCorsHeaders,
  jsonResponse,
  normalizeGovernanceEdge,
  readMasterStateEdge,
  verifySessionEdge,
  writeMasterStateEdge,
  type EdgeEnv,
} from "../_governance";

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "POST, OPTIONS") });

export const onRequestPost = async (context: { request: Request; env: EdgeEnv }) => {
  const { request, env } = context;
  const session = await verifySessionEdge(env, request);
  if (!session.valid || !session.empId) {
    return jsonResponse({ success: false, error: "يجب تسجيل الدخول أولاً." }, 401, request);
  }
  try {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const empId = session.empId;
    const master = await readMasterStateEdge(env);
    const staffList = Array.isArray(master.staff) ? (master.staff as Array<Record<string, unknown>>) : [];
    const matched = staffList.find((s) => String(s.emp_id || "").trim() === empId);
    const name = String(matched?.name || body.name || empId).trim().slice(0, 80);

    const gov = normalizeGovernanceEdge(master.accessGovernance);
    if (!gov.broadcast) {
      return jsonResponse({ success: true, acknowledged: false }, 200, request);
    }

    const acks = Array.isArray(gov.broadcast.acknowledgedBy)
      ? (gov.broadcast.acknowledgedBy as Array<Record<string, unknown>>)
      : [];
    if (!acks.some((a) => String(a.emp_id || "") === empId)) {
      const nowLabel = new Date().toLocaleString("en-GB");
      acks.push({ emp_id: empId, name, at: nowLabel, acknowledgedAt: nowLabel });
      gov.broadcast.acknowledgedBy = acks;
      await writeMasterStateEdge(env, { ...master, accessGovernance: gov });
    }

    return jsonResponse({ success: true, acknowledged: true, broadcast: gov.broadcast }, 200, request);
  } catch (err) {
    return jsonResponse(
      { success: false, error: err instanceof Error ? err.message : "Ack failed" },
      500,
      request
    );
  }
};
