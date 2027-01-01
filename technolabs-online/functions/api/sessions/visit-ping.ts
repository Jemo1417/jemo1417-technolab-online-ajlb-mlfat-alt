import {
  buildCorsHeaders,
  jsonResponse,
  readMasterStateEdge,
  resolveTrustedGoogleDeviceEdge,
  verifySessionEdge,
  writeMasterStateEdge,
  type EdgeEnv,
} from "../_governance";
import { updateVisitEntry } from "../../../shared/securityAnalytics";

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "POST, OPTIONS") });

export const onRequestPost = async (context: { request: Request; env: EdgeEnv }) => {
  const { request, env } = context;

  let body: Record<string, unknown> = {};
  try {
    const rawText = await request.text();
    if (rawText) {
      body = JSON.parse(rawText) as Record<string, unknown>;
    }
  } catch {
    body = {};
  }

  const visitId = String(body.visitId || "").trim();
  const ended = Boolean(body.ended);
  const bodyGateToken = typeof body.gateToken === "string" ? body.gateToken : undefined;
  const bodySessionToken = typeof body.sessionToken === "string" ? body.sessionToken.trim() : "";
  const effectiveRequest =
    !request.headers.get("x-session-token") && bodySessionToken
      ? new Request(request.url, {
          method: request.method,
          headers: new Headers([
            ...Array.from(request.headers.entries()),
            ["x-session-token", bodySessionToken],
          ]),
        })
      : request;
  const master = await readMasterStateEdge(env);
  const session = await verifySessionEdge(env, effectiveRequest);
  const trustedDevice = await resolveTrustedGoogleDeviceEdge(master, effectiveRequest, bodyGateToken);

  if (!session.valid && !trustedDevice) {
    return jsonResponse({ success: false, error: "غير مصرح بتحديث سجل الزيارة." }, 401, request);
  }

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  let updatedVisit = undefined as ReturnType<typeof updateVisitEntry>["updated"];
  let shouldSave = false;
  let nextState: Record<string, unknown> = { ...master };

  if (visitId) {
    const existingList = Array.isArray(master._visitLogs)
      ? (master._visitLogs as Array<Record<string, unknown>>)
      : [];
    const existingVisit = existingList.find((v) => v && String(v.visitId || "") === visitId);
    if (existingVisit && !session.isAdmin) {
      const ownerEmp = String(existingVisit.empId || "").trim();
      const ownerEmail = String(existingVisit.googleEmail || "").trim().toLowerCase();
      const callerEmp = session.valid && session.empId ? String(session.empId).trim() : "";
      const callerEmail = trustedDevice?.googleEmail ? String(trustedDevice.googleEmail).trim().toLowerCase() : "";
      const ownsByEmp = Boolean(ownerEmp && callerEmp && ownerEmp === callerEmp);
      const ownsByEmail = Boolean(ownerEmail && callerEmail && ownerEmail === callerEmail);
      if ((ownerEmp || ownerEmail) && !ownsByEmp && !ownsByEmail) {
        return jsonResponse({ success: false, error: "غير مصرح بتعديل سجل زيارة لمستخدم آخر." }, 403, request);
      }
    }
    const empId = session.valid && session.empId ? session.empId : undefined;
    const empName =
      session.valid && session.empId
        ? String(body.emp_name || body.name || session.empId).trim().slice(0, 100)
        : undefined;
    const res = updateVisitEntry(master._visitLogs, {
      visitId,
      nowMs,
      empId,
      empName,
      ended,
    });
    if (res.updated) {
      updatedVisit = res.updated;
      nextState._visitLogs = res.nextVisits;
      shouldSave = true;

      if (env.DB) {
        try {
          await env.DB.prepare(
            "UPDATE visit_logs SET last_seen_at = ?1, duration_seconds = ?2, emp_id = ?3, emp_name = ?4, active = ?5, ended_at = ?6 WHERE visit_id = ?7"
          )
            .bind(
              res.updated.lastSeenAt,
              res.updated.durationSeconds,
              res.updated.empId,
              res.updated.empName,
              res.updated.active ? 1 : 0,
              res.updated.endedAt || null,
              visitId
            )
            .run();
        } catch {
          // D1 table optional before migration
        }
      }
    }
  }

  if (trustedDevice && Array.isArray(master._trustedGoogleDevices)) {
    nextState._trustedGoogleDevices = (
      master._trustedGoogleDevices as Array<Record<string, unknown>>
    ).map((d) =>
      d && d.gateId === trustedDevice.gateId
        ? {
            ...d,
            lastSeenAt: nowIso,
            ...(session.valid && session.empId ? { empId: session.empId } : {}),
          }
        : d
    );
    shouldSave = true;
  }

  if (shouldSave) {
    await writeMasterStateEdge(env, nextState);
  }

  // Keep live online heartbeat in KV synced when user session is active
  if (session.valid && session.empId && !ended && env.TECHNOLAB_KV) {
    const entry = {
      emp_id: session.empId,
      name: String(body.emp_name || body.name || session.empId).trim().slice(0, 80),
      role: session.role || "staff",
      activeWorkspace: String(body.activeWorkspace || "technolabs").slice(0, 40),
      activeTab: String(body.activeTab || "inventory").slice(0, 40),
      lastSeenMs: nowMs,
      lastSeenAt: new Date(nowMs).toLocaleTimeString("en-GB"),
      userAgent: (request.headers.get("user-agent") || "").slice(0, 120),
    };
    try {
      const raw = await env.TECHNOLAB_KV.get("active_sessions_v1");
      let sessions: Array<Record<string, unknown>> = [];
      if (raw) {
        try {
          sessions = JSON.parse(raw) as Array<Record<string, unknown>>;
        } catch {}
      }
      const cutoff = nowMs - 5 * 60 * 1000;
      const filtered = sessions.filter(
        (s) => Number(s.lastSeenMs || 0) >= cutoff && String(s.emp_id || "") !== session.empId
      );
      filtered.unshift(entry);
      await env.TECHNOLAB_KV.put("active_sessions_v1", JSON.stringify(filtered.slice(0, 100)), {
        expirationTtl: 600,
      });
    } catch {}
  }

  return jsonResponse(
    {
      success: true,
      visitId: updatedVisit?.visitId || visitId,
      durationSeconds: updatedVisit?.durationSeconds ?? 0,
      active: updatedVisit?.active ?? !ended,
    },
    200,
    request
  );
};
