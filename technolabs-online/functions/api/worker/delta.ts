import {
  buildCorsHeaders,
  jsonResponse,
  readMasterStateEdge,
  resolveEffectiveAccessEdge,
  sanitizeHandoverPhotosEdge,
  stripProtectedEdgePatchKeys,
  verifySessionEdge,
  writeMasterStateEdge,
  type EdgeEnv,
} from "../_governance";

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request) });

export const onRequestPost = async (context: { request: Request; env: EdgeEnv }) => {
  const { request, env } = context;
  const session = await verifySessionEdge(env, request);
  if (!session.valid || !session.empId) {
    return jsonResponse({ success: false, error: "يجب تسجيل الدخول أولاً." }, 401, request);
  }
  try {
    const body = (await request.json()) as Record<string, unknown>;
    const patch = body.patch as Record<string, unknown> | undefined;
    if (!patch || typeof patch !== "object" || Array.isArray(patch)) {
      return jsonResponse({ success: false, error: "Invalid delta patch" }, 400, request);
    }

    const current = await readMasterStateEdge(env);
    if (!session.isAdmin) {
      const eff = resolveEffectiveAccessEdge(current.accessGovernance, {
        emp_id: session.empId,
        role: session.role,
      });
      if (eff.maintenanceBlocked || eff.suspended || eff.globalReadOnly) {
        return jsonResponse(
          {
            success: false,
            error: eff.maintenanceBlocked
              ? eff.maintenanceMessage
              : eff.suspended
                ? "حسابك موقوف مؤقتاً بواسطة الأدمن."
                : eff.globalReadOnlyReason,
          },
          403,
          request
        );
      }
    }

    const nextPatch = stripProtectedEdgePatchKeys(patch, Boolean(session.isAdmin));
    if (Array.isArray(nextPatch.handovers)) {
      nextPatch.handovers = (nextPatch.handovers as Array<Record<string, unknown>>).map((h) => ({
        ...h,
        photos: sanitizeHandoverPhotosEdge(h.photos),
      }));
    }

    const mergedState = { ...current, ...nextPatch };
    const updatedAt = new Date().toISOString();
    await writeMasterStateEdge(env, mergedState);
    const serialized = JSON.stringify(mergedState);
    let h = 2166136261;
    for (let i = 0; i < serialized.length; i++) {
      h ^= serialized.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    const versionHash = (h >>> 0).toString(16).padStart(8, "0") + "_" + serialized.length.toString(16);
    if (env.TECHNOLAB_KV) {
      await env.TECHNOLAB_KV.put(
        "master_state_meta",
        JSON.stringify({ empty: false, versionHash, updatedAt })
      ).catch(() => {});
    }
    return jsonResponse(
      { success: true, saved: true, versionHash, updatedAt, patchedKeys: Object.keys(nextPatch) },
      200,
      request
    );
  } catch (err) {
    return jsonResponse(
      { success: false, error: err instanceof Error ? err.message : "Delta sync failed" },
      500,
      request
    );
  }
};
