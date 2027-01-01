import { buildCorsHeaders, jsonResponse, verifySessionEdge, type EdgeEnv } from "../_governance";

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
    const now = Date.now();
    const entry = {
      sessionId: String(body.sessionId || `${empId}_${now}`).slice(0, 80),
      emp_id: empId,
      name: String(body.name || empId).trim().slice(0, 80),
      role: session.role || "staff",
      section: String(body.section || "").slice(0, 60),
      activeWorkspace: String(body.activeWorkspace || "technolabs").slice(0, 40),
      activeTab: String(body.activeTab || body.activeScreen || "inventory").slice(0, 40),
      activeScreen: String(body.activeScreen || body.activeTab || "inventory").slice(0, 40),
      lastSeenMs: now,
      lastSeenAt: new Date(now).toLocaleTimeString("en-GB"),
      userAgent: (request.headers.get("user-agent") || "").slice(0, 120),
    };

    if (env.TECHNOLAB_KV) {
      const raw = await env.TECHNOLAB_KV.get("active_sessions_v1");
      let sessions: Array<Record<string, unknown>> = [];
      if (raw) {
        try {
          sessions = JSON.parse(raw) as Array<Record<string, unknown>>;
        } catch {}
      }
      const cutoff = now - 5 * 60 * 1000;
      const filtered = sessions.filter(
        (s) => Number(s.lastSeenMs || 0) >= cutoff && String(s.emp_id || "") !== empId
      );
      filtered.unshift(entry);
      await env.TECHNOLAB_KV.put("active_sessions_v1", JSON.stringify(filtered.slice(0, 100)), {
        expirationTtl: 600,
      });
    }

    return jsonResponse({ success: true, session: entry }, 200, request);
  } catch (err) {
    return jsonResponse(
      { success: false, error: err instanceof Error ? err.message : "Heartbeat failed" },
      500,
      request
    );
  }
};
