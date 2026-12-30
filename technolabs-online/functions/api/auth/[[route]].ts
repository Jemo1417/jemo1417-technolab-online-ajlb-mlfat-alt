import {
  attachSetCookies,
  buildCorsHeaders,
  buildSessionCookieList,
  checkEdgeLoginLockout,
  clearEdgeLoginFailures,
  DEFAULT_ADMIN_EMP_ID,
  hashPasswordEdge,
  isPasswordHashEdge,
  jsonResponse,
  readMasterStateEdge,
  recordEdgeLoginFailure,
  resolveEffectiveAccessEdge,
  signAdminTokenEdge,
  signUserSessionEdge,
  verifyPasswordEdge,
  verifySessionEdge,
  writeMasterStateEdge,
  type EdgeEnv,
} from "../_governance";

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "GET, POST, OPTIONS") });

export const onRequest = async (context: {
  request: Request;
  env: EdgeEnv;
  params: { route?: string | string[] };
}) => {
  const { request, env, params } = context;
  const method = request.method.toUpperCase();
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: buildCorsHeaders(request, "GET, POST, OPTIONS") });
  }

  const segments = Array.isArray(params.route)
    ? params.route
    : typeof params.route === "string"
      ? params.route.split("/").filter(Boolean)
      : [];
  const route = segments.join("/");
  const clientIp = request.headers.get("cf-connecting-ip") || "unknown";

  if (route === "login" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const empId = String(body.emp_id || "").trim();
    const password = String(body.password || "").trim();
    const rateKey = `login:${clientIp}:${empId || "empty"}`;

    const lock = await checkEdgeLoginLockout(env, rateKey);
    if (lock.locked) {
      return jsonResponse(
        {
          success: false,
          retryAfterSec: lock.retryAfterSec,
          error: "تم إيقاف محاولات الدخول مؤقتاً بسبب محاولات متكررة غير صحيحة.",
        },
        429,
        request
      );
    }

    if (!empId || !password) {
      return jsonResponse({ success: false, error: "يرجى إدخال الرقم الوظيفي وكلمة المرور." }, 400, request);
    }

    const master = await readMasterStateEdge(env);
    const staffList = Array.isArray(master.staff)
      ? (master.staff as Array<Record<string, unknown>>)
      : [];
    const matched = staffList.find((s) => String(s.emp_id || "").trim() === empId);
    const savedPwds = (
      master.staffPasswords && typeof master.staffPasswords === "object" ? master.staffPasswords : {}
    ) as Record<string, string>;

    if (empId === DEFAULT_ADMIN_EMP_ID) {
      const expected = savedPwds[DEFAULT_ADMIN_EMP_ID] || String(env.ADMIN_INITIAL_PASSWORD || "").trim();
      const check = expected ? await verifyPasswordEdge(password, expected) : { valid: false, needsRehash: false };
      if (!check.valid) {
        await recordEdgeLoginFailure(env, rateKey);
        return jsonResponse({ success: false, error: "بيانات الدخول غير صحيحة." }, 401, request);
      }
      if (!isPasswordHashEdge(savedPwds[DEFAULT_ADMIN_EMP_ID])) {
        const nextPwds = { ...savedPwds, [DEFAULT_ADMIN_EMP_ID]: await hashPasswordEdge(password) };
        await writeMasterStateEdge(env, { ...master, staffPasswords: nextPwds });
      }
      await clearEdgeLoginFailures(env, rateKey);
      const token = await signUserSessionEdge(env, DEFAULT_ADMIN_EMP_ID, "admin");
      const adminToken = await signAdminTokenEdge(env, DEFAULT_ADMIN_EMP_ID);
      const cookies = buildSessionCookieList(request, { sessionToken: token, adminToken });
      return attachSetCookies(
        jsonResponse(
          {
            success: true,
            token,
            adminToken,
            emp_id: DEFAULT_ADMIN_EMP_ID,
            mustChangePassword: false,
            user: {
              emp_id: DEFAULT_ADMIN_EMP_ID,
              name: String(matched?.name || "Jamal Asiri"),
              role: "admin",
              section: String(matched?.section || "QUALITY"),
              permissions: Array.isArray(matched?.permissions) ? matched.permissions : [],
            },
          },
          200,
          request
        ),
        cookies
      );
    }

    if (!matched) {
      await recordEdgeLoginFailure(env, rateKey);
      return jsonResponse({ success: false, error: "بيانات الدخول غير صحيحة." }, 401, request);
    }

    const storedPwd = savedPwds[empId];
    let authenticated = false;
    let mustChangePassword = false;
    if (typeof storedPwd === "string" && storedPwd.trim().length > 0) {
      const check = await verifyPasswordEdge(password, storedPwd);
      authenticated = check.valid;
      if (check.valid && check.needsRehash) {
        const nextPwds = { ...savedPwds, [empId]: await hashPasswordEdge(password) };
        await writeMasterStateEdge(env, { ...master, staffPasswords: nextPwds });
      }
    } else if (env.ALLOW_EMP_ID_INITIAL_PASSWORD !== "false") {
      const check = await verifyPasswordEdge(password, empId);
      authenticated = check.valid;
      mustChangePassword = check.valid;
    }

    if (!authenticated) {
      await recordEdgeLoginFailure(env, rateKey);
      return jsonResponse({ success: false, error: "بيانات الدخول غير صحيحة." }, 401, request);
    }

    const eff = resolveEffectiveAccessEdge(master.accessGovernance, {
      emp_id: empId,
      role: String(matched.role || "staff"),
    });
    if (eff.suspended) {
      return jsonResponse({ success: false, error: "تم إيقاف هذا الحساب مؤقتاً بواسطة مدير النظام." }, 403, request);
    }
    if (eff.maintenanceBlocked) {
      return jsonResponse({ success: false, error: eff.maintenanceMessage }, 503, request);
    }

    await clearEdgeLoginFailures(env, rateKey);
    const role = matched.role && matched.role !== "admin" ? String(matched.role) : "staff";
    const token = await signUserSessionEdge(env, empId, role);
    const cookies = buildSessionCookieList(request, { sessionToken: token });
    return attachSetCookies(
      jsonResponse(
        {
          success: true,
          token,
          emp_id: empId,
          mustChangePassword: mustChangePassword || eff.forcePasswordChange,
          user: {
            emp_id: empId,
            name: String(matched.name || empId),
            role,
            section: String(matched.section || ""),
            permissions: Array.isArray(matched.permissions) ? matched.permissions : [],
          },
        },
        200,
        request
      ),
      cookies
    );
  }

  if (route === "logout" && method === "POST") {
    const cookies = buildSessionCookieList(request, { clear: true });
    return attachSetCookies(jsonResponse({ success: true }, 200, request), cookies);
  }

  if (route === "me" && method === "GET") {
    const sess = await verifySessionEdge(env, request);
    if (!sess.valid) {
      return jsonResponse({ success: false, authenticated: false }, 401, request);
    }
    return jsonResponse(
      {
        success: true,
        authenticated: true,
        emp_id: sess.empId,
        role: sess.role,
        isAdmin: sess.isAdmin,
      },
      200,
      request
    );
  }

  if (route === "change-password" && method === "POST") {
    const sess = await verifySessionEdge(env, request);
    if (!sess.valid || !sess.empId) {
      return jsonResponse({ success: false, error: "يجب تسجيل الدخول أولاً." }, 401, request);
    }
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const currentPassword = String(body.currentPassword || "").trim();
    const newPassword = String(body.newPassword || "").trim();
    const confirmPassword = String(body.confirmPassword || "").trim();
    const minLen = sess.isAdmin ? 10 : 8;
    if (newPassword.length < minLen) {
      return jsonResponse(
        { success: false, error: `يجب أن تتكون كلمة المرور الجديدة من ${minLen} خانات على الأقل.` },
        400,
        request
      );
    }
    if (newPassword !== confirmPassword) {
      return jsonResponse({ success: false, error: "كلمة المرور الجديدة وتأكيدها غير متطابقتين." }, 400, request);
    }
    const master = await readMasterStateEdge(env);
    const savedPwds = (
      master.staffPasswords && typeof master.staffPasswords === "object" ? master.staffPasswords : {}
    ) as Record<string, string>;
    let validCur = false;
    const expected =
      savedPwds[sess.empId] ||
      (sess.empId === DEFAULT_ADMIN_EMP_ID
        ? String(env.ADMIN_INITIAL_PASSWORD || "").trim()
        : env.ALLOW_EMP_ID_INITIAL_PASSWORD !== "false"
          ? sess.empId
          : "");
    if (expected) {
      validCur = (await verifyPasswordEdge(currentPassword, expected)).valid;
    }
    if (!validCur) {
      return jsonResponse({ success: false, error: "كلمة المرور الحالية غير صحيحة." }, 401, request);
    }
    const nextPwds = { ...savedPwds, [sess.empId]: await hashPasswordEdge(newPassword) };
    await writeMasterStateEdge(env, { ...master, staffPasswords: nextPwds });
    return jsonResponse({ success: true }, 200, request);
  }

  return jsonResponse({ success: false, error: `Unknown auth route: /api/auth/${route}` }, 404, request);
};
