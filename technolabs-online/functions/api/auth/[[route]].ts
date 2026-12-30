import {
  attachSetCookies,
  buildCorsHeaders,
  buildSessionCookieList,
  checkEdgeLoginLockout,
  clearEdgeLoginFailures,
  DEFAULT_ADMIN_EMP_ID,
  hashEdgeRefreshToken,
  hashPasswordEdge,
  isPasswordHashEdge,
  issueEdgeDeviceSession,
  jsonResponse,
  parseEdgeCookies,
  readMasterStateEdge,
  recordEdgeLoginFailure,
  resolveEffectiveAccessEdge,
  revokeEdgeDeviceSessions,
  rotateEdgeDeviceSession,
  signAdminTokenEdge,
  signUserSessionEdge,
  toPublicEdgeDeviceSession,
  verifyPasswordEdge,
  verifySessionEdge,
  writeMasterStateEdge,
  type EdgeDeviceSessionRecord,
  type EdgeEnv,
  type EdgeOAuthLinkRecord,
} from "../_governance";
import { verifyOAuthIdToken } from "../../../shared/oauthVerifier";
import firebaseConfig from "../../../firebase-applet-config.json";

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "GET, POST, DELETE, OPTIONS") });

export async function handleEdgeAuthRequest(
  request: Request,
  env: EdgeEnv,
  route: string
): Promise<Response> {
  const method = request.method.toUpperCase();
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: buildCorsHeaders(request, "GET, POST, DELETE, OPTIONS") });
  }

  const clientIp = request.headers.get("cf-connecting-ip") || "unknown";
  const userAgent = request.headers.get("user-agent") || "";

  const finalizeAuthenticatedResponse = async (
    master: Record<string, unknown>,
    empId: string,
    role: string,
    matched: Record<string, unknown> | undefined,
    provider: "google" | "apple" | "password",
    deviceMeta: { deviceId?: string; deviceName?: string },
    extra: Record<string, unknown> = {},
    oauthLinksUpdate?: Record<string, EdgeOAuthLinkRecord>
  ) => {
    const isAdmin = empId === DEFAULT_ADMIN_EMP_ID;
    const issued = await issueEdgeDeviceSession(master._deviceSessions, {
      empId,
      role,
      provider,
      deviceId: deviceMeta.deviceId,
      deviceName: deviceMeta.deviceName,
      userAgent,
    });
    const nextState: Record<string, unknown> = {
      ...master,
      _deviceSessions: issued.nextSessions,
      ...(oauthLinksUpdate ? { _oauthLinks: oauthLinksUpdate } : {}),
    };
    await writeMasterStateEdge(env, nextState);

    if (env.DB) {
      try {
        await env.DB.prepare(
          "INSERT INTO device_sessions (session_id, emp_id, role, provider, token_hash, device_id, device_name, user_agent, expires_at, revoked) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0)"
        )
          .bind(
            issued.session.sessionId,
            empId,
            role,
            provider,
            issued.session.tokenHash,
            issued.session.deviceId,
            issued.session.deviceName,
            issued.session.userAgent,
            issued.session.expiresAt
          )
          .run();
      } catch {
        // Table optional before D1 migration
      }
    }

    const token = await signUserSessionEdge(env, empId, role);
    const adminToken = isAdmin ? await signAdminTokenEdge(env, DEFAULT_ADMIN_EMP_ID) : undefined;
    const cookies = buildSessionCookieList(request, {
      sessionToken: token,
      adminToken,
      refreshToken: issued.refreshToken,
    });

    return attachSetCookies(
      jsonResponse(
        {
          success: true,
          token,
          ...(adminToken ? { adminToken } : {}),
          refreshToken: issued.refreshToken,
          deviceSessionId: issued.session.sessionId,
          expiresAt: issued.session.expiresAt,
          provider,
          emp_id: empId,
          user: {
            emp_id: empId,
            name: String(matched?.name || (isAdmin ? "Jamal Asiri" : empId)),
            role,
            section: String(matched?.section || (isAdmin ? "QUALITY" : "")),
            permissions: Array.isArray(matched?.permissions) ? matched.permissions : [],
          },
          ...extra,
        },
        200,
        request
      ),
      cookies
    );
  };

  // 1. Password Login (issues 365-day persistent device refresh token by default)
  if (route === "login" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const empId = String(body.emp_id || "").trim();
    const password = String(body.password || "").trim();
    const rememberDevice = body.rememberDevice !== false;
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

    let master = await readMasterStateEdge(env);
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
        master = {
          ...master,
          staffPasswords: { ...savedPwds, [DEFAULT_ADMIN_EMP_ID]: await hashPasswordEdge(password) },
        };
      }
      await clearEdgeLoginFailures(env, rateKey);
      if (rememberDevice) {
        return finalizeAuthenticatedResponse(
          master,
          DEFAULT_ADMIN_EMP_ID,
          "admin",
          matched,
          "password",
          {
            deviceId: typeof body.deviceId === "string" ? body.deviceId : undefined,
            deviceName: typeof body.deviceName === "string" ? body.deviceName : undefined,
          },
          { mustChangePassword: false }
        );
      }
      await writeMasterStateEdge(env, master);
      const token = await signUserSessionEdge(env, DEFAULT_ADMIN_EMP_ID, "admin");
      const adminToken = await signAdminTokenEdge(env, DEFAULT_ADMIN_EMP_ID);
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
        buildSessionCookieList(request, { sessionToken: token, adminToken })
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
        master = {
          ...master,
          staffPasswords: { ...savedPwds, [empId]: await hashPasswordEdge(password) },
        };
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
    if (rememberDevice) {
      return finalizeAuthenticatedResponse(
        master,
        empId,
        role,
        matched,
        "password",
        {
          deviceId: typeof body.deviceId === "string" ? body.deviceId : undefined,
          deviceName: typeof body.deviceName === "string" ? body.deviceName : undefined,
        },
        { mustChangePassword: mustChangePassword || eff.forcePasswordChange }
      );
    }
    await writeMasterStateEdge(env, master);
    const token = await signUserSessionEdge(env, empId, role);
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
      buildSessionCookieList(request, { sessionToken: token })
    );
  }

  // 2. One-Time Apple / Google OAuth Sign-In (auto-links matching email or binds once with Employee ID + password)
  if (route === "oauth" && method === "POST") {
    const rateKey = `oauth:${clientIp}`;
    const lock = await checkEdgeLoginLockout(env, rateKey);
    if (lock.locked) {
      return jsonResponse(
        { success: false, retryAfterSec: lock.retryAfterSec, error: "تم إيقاف محاولات الدخول مؤقتاً." },
        429,
        request
      );
    }

    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const idToken = String(body.idToken || "").trim();
    const expectedProvider =
      body.provider === "apple" || body.provider === "google" ? body.provider : undefined;

    if (!idToken) {
      return jsonResponse({ success: false, error: "رمز التحقق من Apple أو Google مفقود." }, 400, request);
    }

    const identity = await verifyOAuthIdToken(idToken, {
      expectedProvider,
      firebaseProjectId: env.FIREBASE_PROJECT_ID || firebaseConfig.projectId,
      googleClientIds: [env.GOOGLE_OAUTH_CLIENT_ID || "", firebaseConfig.oAuthClientId].filter(Boolean),
      appleClientIds: [env.APPLE_CLIENT_ID || ""].filter(Boolean),
    });

    if (!identity.valid || !identity.provider || !identity.sub) {
      await recordEdgeLoginFailure(env, rateKey, 10, 600);
      return jsonResponse(
        { success: false, error: "تعذر التحقق من هوية Apple/Google. يرجى المحاولة مجدداً." },
        401,
        request
      );
    }

    let master = await readMasterStateEdge(env);
    const staffList = Array.isArray(master.staff)
      ? (master.staff as Array<Record<string, unknown>>)
      : [];
    const oauthLinks: Record<string, EdgeOAuthLinkRecord> =
      master._oauthLinks && typeof master._oauthLinks === "object"
        ? { ...(master._oauthLinks as Record<string, EdgeOAuthLinkRecord>) }
        : {};
    const linkKey = `${identity.provider}:${identity.sub}`;

    let resolvedEmpId = oauthLinks[linkKey]?.empId || "";
    let linkedNow = false;

    // Step 2a: Match verified email against staff directory or owner admin email
    if (!resolvedEmpId && identity.email && identity.emailVerified) {
      const ownerEmail = String(env.ADMIN_OWNER_EMAIL || "").trim().toLowerCase();
      if (ownerEmail && identity.email === ownerEmail) {
        resolvedEmpId = DEFAULT_ADMIN_EMP_ID;
      } else {
        const emailMatch = staffList.find(
          (s) => String(s.email || "").trim().toLowerCase() === identity.email && s.email !== "-"
        );
        if (emailMatch?.emp_id) {
          resolvedEmpId = String(emailMatch.emp_id).trim();
        }
      }
      if (resolvedEmpId) {
        oauthLinks[linkKey] = {
          empId: resolvedEmpId,
          provider: identity.provider,
          sub: identity.sub,
          email: identity.email,
          displayName: identity.name || "",
          linkedAt: new Date().toISOString(),
        };
        linkedNow = true;
      }
    }

    // Step 2b: Explicit one-time link using Employee ID + password
    if (!resolvedEmpId) {
      const linkEmpId = String(body.linkEmpId || "").trim();
      const linkPassword = String(body.linkPassword || "").trim();
      if (!linkEmpId || !linkPassword) {
        return jsonResponse(
          {
            success: false,
            needsAccountLink: true,
            provider: identity.provider,
            email: identity.email || "",
            displayName: identity.name || "",
          },
          200,
          request
        );
      }

      const savedPwds = (
        master.staffPasswords && typeof master.staffPasswords === "object" ? master.staffPasswords : {}
      ) as Record<string, string>;
      let credsOk = false;
      if (linkEmpId === DEFAULT_ADMIN_EMP_ID) {
        const expected = savedPwds[DEFAULT_ADMIN_EMP_ID] || String(env.ADMIN_INITIAL_PASSWORD || "").trim();
        if (expected) credsOk = (await verifyPasswordEdge(linkPassword, expected)).valid;
      } else {
        const member = staffList.find((s) => String(s.emp_id || "").trim() === linkEmpId);
        if (member) {
          const stored = savedPwds[linkEmpId];
          if (typeof stored === "string" && stored.trim()) {
            credsOk = (await verifyPasswordEdge(linkPassword, stored)).valid;
          } else if (env.ALLOW_EMP_ID_INITIAL_PASSWORD !== "false") {
            credsOk = (await verifyPasswordEdge(linkPassword, linkEmpId)).valid;
          }
        }
      }
      if (!credsOk) {
        await recordEdgeLoginFailure(env, `link:${clientIp}:${linkEmpId}`, 5, 900);
        return jsonResponse(
          { success: false, error: "الرقم الوظيفي أو كلمة المرور غير صحيحة لربط الحساب." },
          401,
          request
        );
      }
      resolvedEmpId = linkEmpId;
      oauthLinks[linkKey] = {
        empId: resolvedEmpId,
        provider: identity.provider,
        sub: identity.sub,
        email: identity.email || "",
        displayName: identity.name || "",
        linkedAt: new Date().toISOString(),
      };
      linkedNow = true;
    }

    const matched = staffList.find((s) => String(s.emp_id || "").trim() === resolvedEmpId);
    const isAdmin = resolvedEmpId === DEFAULT_ADMIN_EMP_ID;
    const role = isAdmin ? "admin" : matched?.role && matched.role !== "admin" ? String(matched.role) : "staff";

    if (!isAdmin) {
      const eff = resolveEffectiveAccessEdge(master.accessGovernance, { emp_id: resolvedEmpId, role });
      if (eff.suspended) {
        return jsonResponse({ success: false, error: "تم إيقاف هذا الحساب مؤقتاً بواسطة مدير النظام." }, 403, request);
      }
      if (eff.maintenanceBlocked) {
        return jsonResponse({ success: false, error: eff.maintenanceMessage }, 503, request);
      }
    }

    if (linkedNow && env.DB) {
      try {
        await env.DB.prepare(
          "INSERT INTO staff_oauth_links (provider, provider_sub, emp_id, email, display_name) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(provider, provider_sub) DO UPDATE SET emp_id = ?3, email = ?4, display_name = ?5"
        )
          .bind(identity.provider, identity.sub, resolvedEmpId, identity.email || "", identity.name || "")
          .run();
      } catch {
        // Table optional before D1 migration
      }
    }

    await clearEdgeLoginFailures(env, rateKey);
    return finalizeAuthenticatedResponse(
      master,
      resolvedEmpId,
      role,
      matched,
      identity.provider,
      {
        deviceId: typeof body.deviceId === "string" ? body.deviceId : undefined,
        deviceName: typeof body.deviceName === "string" ? body.deviceName : undefined,
      },
      { linkedNow },
      linkedNow ? oauthLinks : undefined
    );
  }

  // 3. Silent Persistent Mobile Session Refresh (rotating 365-day refresh token)
  if (route === "refresh" && method === "POST") {
    const cookies = parseEdgeCookies(request.headers.get("cookie"));
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const provided = String(
      cookies.tl_refresh || request.headers.get("x-refresh-token") || body.refreshToken || ""
    ).trim();

    if (!provided) {
      return attachSetCookies(
        jsonResponse({ success: false, error: "لا توجد جلسة محفوظة لهذا الجهاز." }, 401, request),
        buildSessionCookieList(request, { clear: true })
      );
    }

    const master = await readMasterStateEdge(env);
    const rotated = await rotateEdgeDeviceSession(master._deviceSessions, provided);
    if (!rotated.valid || !rotated.session || !rotated.newRefreshToken) {
      return attachSetCookies(
        jsonResponse({ success: false, error: "انتهت الجلسة المحفوظة أو تم إلغاؤها." }, 401, request),
        buildSessionCookieList(request, { clear: true })
      );
    }

    const empId = rotated.session.empId;
    const isAdmin = empId === DEFAULT_ADMIN_EMP_ID;
    const staffList = Array.isArray(master.staff)
      ? (master.staff as Array<Record<string, unknown>>)
      : [];
    const matched = staffList.find((s) => String(s.emp_id || "").trim() === empId);
    const role = isAdmin ? "admin" : matched?.role && matched.role !== "admin" ? String(matched.role) : rotated.session.role || "staff";

    if (!isAdmin) {
      const eff = resolveEffectiveAccessEdge(master.accessGovernance, { emp_id: empId, role });
      if (eff.suspended) {
        return attachSetCookies(
          jsonResponse({ success: false, error: "تم إيقاف هذا الحساب مؤقتاً بواسطة مدير النظام." }, 403, request),
          buildSessionCookieList(request, { clear: true })
        );
      }
      if (eff.maintenanceBlocked) {
        return jsonResponse({ success: false, error: eff.maintenanceMessage }, 503, request);
      }
    }

    await writeMasterStateEdge(env, { ...master, _deviceSessions: rotated.nextSessions });

    const token = await signUserSessionEdge(env, empId, role);
    const adminToken = isAdmin ? await signAdminTokenEdge(env, DEFAULT_ADMIN_EMP_ID) : undefined;
    const cookieList = buildSessionCookieList(request, {
      sessionToken: token,
      adminToken,
      refreshToken: rotated.newRefreshToken,
    });

    return attachSetCookies(
      jsonResponse(
        {
          success: true,
          token,
          ...(adminToken ? { adminToken } : {}),
          refreshToken: rotated.newRefreshToken,
          deviceSessionId: rotated.session.sessionId,
          expiresAt: rotated.session.expiresAt,
          provider: rotated.session.provider,
          emp_id: empId,
          user: {
            emp_id: empId,
            name: String(matched?.name || (isAdmin ? "Jamal Asiri" : empId)),
            role,
            section: String(matched?.section || (isAdmin ? "QUALITY" : "")),
            permissions: Array.isArray(matched?.permissions) ? matched.permissions : [],
          },
        },
        200,
        request
      ),
      cookieList
    );
  }

  // 4. Logout (revokes current device refresh token)
  if (route === "logout" && method === "POST") {
    const cookies = parseEdgeCookies(request.headers.get("cookie"));
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const provided = String(
      cookies.tl_refresh || request.headers.get("x-refresh-token") || body.refreshToken || ""
    ).trim();
    if (provided) {
      const master = await readMasterStateEdge(env);
      const tokenHash = await hashEdgeRefreshToken(provided);
      const nextSessions = revokeEdgeDeviceSessions(master._deviceSessions, { tokenHash });
      await writeMasterStateEdge(env, { ...master, _deviceSessions: nextSessions });
    }
    return attachSetCookies(
      jsonResponse({ success: true }, 200, request),
      buildSessionCookieList(request, { clear: true })
    );
  }

  // 5. Current Session Check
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

  // 6. Saved Mobile/Desktop Devices & Linked OAuth Providers
  if (route === "devices" && method === "GET") {
    const sess = await verifySessionEdge(env, request);
    if (!sess.valid || !sess.empId) {
      return jsonResponse({ success: false, error: "يجب تسجيل الدخول أولاً." }, 401, request);
    }
    const master = await readMasterStateEdge(env);
    const sessions = (Array.isArray(master._deviceSessions) ? master._deviceSessions : []) as EdgeDeviceSessionRecord[];
    const devices = sessions
      .filter((s) => s && s.empId === sess.empId && !s.revoked)
      .map(toPublicEdgeDeviceSession);
    const linksRaw =
      master._oauthLinks && typeof master._oauthLinks === "object"
        ? (master._oauthLinks as Record<string, EdgeOAuthLinkRecord>)
        : {};
    const linkedProviders = Object.values(linksRaw)
      .filter((l) => l && l.empId === sess.empId)
      .map((l) => ({ provider: l.provider, email: l.email, linkedAt: l.linkedAt }));
    return jsonResponse({ success: true, devices, linkedProviders }, 200, request);
  }

  if (route.startsWith("devices/") && method === "DELETE") {
    const sess = await verifySessionEdge(env, request);
    if (!sess.valid || !sess.empId) {
      return jsonResponse({ success: false, error: "يجب تسجيل الدخول أولاً." }, 401, request);
    }
    const sessionId = decodeURIComponent(route.slice("devices/".length)).trim();
    const master = await readMasterStateEdge(env);
    const nextSessions = revokeEdgeDeviceSessions(master._deviceSessions, {
      sessionId,
      empId: sess.empId,
    });
    await writeMasterStateEdge(env, { ...master, _deviceSessions: nextSessions });
    return jsonResponse({ success: true, revokedSessionId: sessionId }, 200, request);
  }

  // 7. Password Change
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
}

export const onRequest = async (context: {
  request: Request;
  env: EdgeEnv;
  params: { route?: string | string[] };
}) => {
  const { request, env, params } = context;
  const segments = Array.isArray(params.route)
    ? params.route
    : typeof params.route === "string"
      ? params.route.split("/").filter(Boolean)
      : [];
  return handleEdgeAuthRequest(request, env, segments.join("/"));
};
