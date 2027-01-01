import {
  buildCorsHeaders,
  jsonResponse,
  readMasterStateEdge,
  resolveAdminDisplayNameEdge,
  resolveEffectiveAccessEdge,
  verifySessionEdge,
  type EdgeEnv,
} from "../_governance";

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "GET, OPTIONS") });

export const onRequestGet = async (context: { request: Request; env: EdgeEnv }) => {
  const { request, env } = context;
  const master = await readMasterStateEdge(env);
  const adminDisplayName = resolveAdminDisplayNameEdge(master);
  const session = await verifySessionEdge(env, request);

  if (!session.valid || !session.empId) {
    const guestEffective = resolveEffectiveAccessEdge(master.accessGovernance, null, adminDisplayName);
    return jsonResponse({ success: true, effective: guestEffective }, 200, request);
  }

  let resolvedRole = session.role || "staff";
  if (Array.isArray(master.staff)) {
    const matched = (master.staff as Array<Record<string, unknown>>).find(
      (s) => String(s.emp_id || "").trim() === session.empId
    );
    if (matched?.role) resolvedRole = String(matched.role);
  }

  const effective = resolveEffectiveAccessEdge(
    master.accessGovernance,
    {
      emp_id: session.empId,
      role: resolvedRole,
    },
    adminDisplayName
  );

  return jsonResponse({ success: true, effective }, 200, request);
};
