import {
  attachSetCookies,
  buildCorsHeaders,
  buildGoogleGateCookie,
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
  resolveAdminDisplayNameEdge,
  resolveEffectiveAccessEdge,
  resolveOwnerEmailListEdge,
  resolveTrustedGoogleDeviceEdge,
  revokeEdgeDeviceSessions,
  rotateEdgeDeviceSession,
  signAdminTokenEdge,
  signPending2faTokenEdge,
  signUserSessionEdge,
  toPublicEdgeDeviceSession,
  verifyPasswordEdge,
  verifyPending2faTokenEdge,
  verifySessionEdge,
  writeMasterStateEdge,
  type EdgeDeviceSessionRecord,
  type EdgeEnv,
  type EdgeOAuthLinkRecord,
  type EdgeTrustedGoogleDeviceRecord,
} from "../_governance";
import { verifyOAuthIdToken } from "../../../shared/oauthVerifier";
import { computeSha256Hex } from "../../../shared/sha256Seal";
import {
  buildOtpAuthUri,
  generateBackupCodes,
  generateNumericOtp,
  generateTotpSecret,
  verifyTotpCode,
} from "../../../shared/totp";
import {
  buildEmailOtpHtml,
  DEFAULT_RESEND_FROM,
  sendResendEmail,
} from "../../../shared/resendMailer";
import {
  createVisitEntry,
  DEFAULT_TRUSTED_GATE_TTL_MS,
  generateOpaqueGateToken,
  hashOtpWithSalt,
  maskEmail,
  MAX_TRUSTED_GOOGLE_DEVICES,
  OTP_MAX_ATTEMPTS,
  OTP_TTL_MS,
  randomHexId,
  updateVisitEntry,
  verifyOtpWithSalt,
  type PendingOtpRecord,
  type Staff2FaProfile,
} from "../../../shared/securityAnalytics";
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
  const resendFromEmail = String(env.RESEND_FROM_EMAIL || DEFAULT_RESEND_FROM).trim() || DEFAULT_RESEND_FROM;
  const resendConfigured = Boolean(String(env.RESEND_API_KEY || "").trim());
  const defaultOwnerEmail = String(env.ADMIN_OWNER_EMAIL || "alalkmy777@gmail.com").trim().toLowerCase();

  const resolveStaffEmailFromState = (
    master: Record<string, unknown>,
    empId: string,
    fallbackGateEmail = ""
  ): string => {
    const cleanGate = String(fallbackGateEmail || "").trim().toLowerCase();
    if (cleanGate) return cleanGate;
    const profiles = (
      master._staff2fa && typeof master._staff2fa === "object" ? master._staff2fa : {}
    ) as Record<string, Staff2FaProfile>;
    if (profiles[empId]?.linkedGoogleEmail) {
      return String(profiles[empId].linkedGoogleEmail).trim().toLowerCase();
    }
    const oauthLinks = (
      master._oauthLinks && typeof master._oauthLinks === "object" ? master._oauthLinks : {}
    ) as Record<string, EdgeOAuthLinkRecord>;
    for (const link of Object.values(oauthLinks)) {
      if (link && link.empId === empId && link.email) {
        return String(link.email).trim().toLowerCase();
      }
    }
    const staffList = Array.isArray(master.staff)
      ? (master.staff as Array<Record<string, unknown>>)
      : [];
    const matched = staffList.find((s) => String(s.emp_id || "").trim() === empId);
    const raw = String(matched?.email || "").trim().toLowerCase();
    if (raw && raw !== "-" && raw.includes("@")) return raw;
    if (empId === DEFAULT_ADMIN_EMP_ID) return defaultOwnerEmail;
    return "";
  };

  const findStaffByIdentifier = (
    master: Record<string, unknown>,
    rawIdentifier: string
  ): { empId: string; member?: Record<string, unknown>; email: string } | null => {
    const clean = String(rawIdentifier || "").trim();
    if (!clean) return null;
    const lower = clean.toLowerCase();
    const staffList = Array.isArray(master.staff)
      ? (master.staff as Array<Record<string, unknown>>)
      : [];
    const profiles = (
      master._staff2fa && typeof master._staff2fa === "object" ? master._staff2fa : {}
    ) as Record<string, Staff2FaProfile>;
    const oauthLinks = (
      master._oauthLinks && typeof master._oauthLinks === "object" ? master._oauthLinks : {}
    ) as Record<string, EdgeOAuthLinkRecord>;

    if (!lower.includes("@")) {
      const matched = staffList.find((s) => String(s.emp_id || "").trim() === clean);
      if (matched || clean === DEFAULT_ADMIN_EMP_ID) {
        return {
          empId: clean,
          member: matched,
          email: resolveStaffEmailFromState(master, clean),
        };
      }
      return null;
    }

    // Search by email across _staff2fa, _oauthLinks, staff, and _trustedGoogleDevices
    for (const [empId, prof] of Object.entries(profiles)) {
      if (String(prof?.linkedGoogleEmail || "").trim().toLowerCase() === lower) {
        return {
          empId,
          member: staffList.find((s) => String(s.emp_id || "").trim() === empId),
          email: lower,
        };
      }
    }
    for (const link of Object.values(oauthLinks)) {
      if (link && String(link.email || "").trim().toLowerCase() === lower && link.empId) {
        return {
          empId: link.empId,
          member: staffList.find((s) => String(s.emp_id || "").trim() === link.empId),
          email: lower,
        };
      }
    }
    const staffMatch = staffList.find(
      (s) => String(s.email || "").trim().toLowerCase() === lower && s.email !== "-"
    );
    if (staffMatch?.emp_id) {
      return { empId: String(staffMatch.emp_id).trim(), member: staffMatch, email: lower };
    }
    const devices = Array.isArray(master._trustedGoogleDevices)
      ? (master._trustedGoogleDevices as EdgeTrustedGoogleDeviceRecord[])
      : [];
    const devMatch = devices.find(
      (d) => d && d.empId && String(d.googleEmail || "").trim().toLowerCase() === lower
    );
    if (devMatch?.empId) {
      return {
        empId: devMatch.empId,
        member: staffList.find((s) => String(s.emp_id || "").trim() === devMatch.empId),
        email: lower,
      };
    }
    return null;
  };

  const resolve2faActor = async (
    body: Record<string, unknown>
  ): Promise<{ ok: true; empId: string; email: string; visitId: string; isPending: boolean } | null> => {
    const pendingToken = String(body.pending2faToken || request.headers.get("x-2fa-token") || "").trim();
    if (pendingToken) {
      const verified = await verifyPending2faTokenEdge(env, pendingToken);
      if (verified.valid && verified.empId) {
        return {
          ok: true,
          empId: verified.empId,
          email: verified.email || "",
          visitId: verified.visitId || String(body.visitId || "").trim(),
          isPending: true,
        };
      }
    }
    const sess = await verifySessionEdge(env, request);
    if (sess.valid && sess.empId) {
      return {
        ok: true,
        empId: sess.empId,
        email: "",
        visitId: String(body.visitId || "").trim(),
        isPending: false,
      };
    }
    return null;
  };

  const persistTrustedDeviceD1 = async (rec: EdgeTrustedGoogleDeviceRecord) => {
    if (!env.DB) return;
    try {
      await env.DB.prepare(
        "INSERT INTO trusted_google_devices (gate_id, device_id, device_name, google_sub, google_email, google_name, token_hash, emp_id, admin_bypass, expires_at, revoked) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0)"
      )
        .bind(
          rec.gateId,
          rec.deviceId,
          rec.deviceName,
          rec.googleSub,
          rec.googleEmail,
          rec.googleName,
          rec.tokenHash,
          rec.empId || "",
          rec.adminBypass ? 1 : 0,
          rec.expiresAt
        )
        .run();
    } catch {}
  };

  const persistVisitD1 = async (visit: ReturnType<typeof createVisitEntry>["visit"]) => {
    if (!env.DB) return;
    try {
      await env.DB.prepare(
        "INSERT INTO visit_logs (visit_id, google_email, google_name, emp_id, emp_name, device_id, device_name, user_agent, auth_method, started_at, last_seen_at, duration_seconds, active) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 1)"
      )
        .bind(
          visit.visitId,
          visit.googleEmail,
          visit.googleName,
          visit.empId,
          visit.empName,
          visit.deviceId,
          visit.deviceName,
          visit.userAgent,
          visit.authMethod,
          visit.startedAt,
          visit.lastSeenAt,
          visit.durationSeconds
        )
        .run();
    } catch {}
  };

  const persistStaff2faD1 = async (prof: Staff2FaProfile) => {
    if (!env.DB) return;
    try {
      await env.DB.prepare(
        "INSERT INTO staff_2fa (emp_id, activated, activated_at, email_otp_enabled, totp_enabled, totp_secret, backup_codes_json, linked_google_email, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, CURRENT_TIMESTAMP) ON CONFLICT(emp_id) DO UPDATE SET activated = ?2, activated_at = ?3, email_otp_enabled = ?4, totp_enabled = ?5, totp_secret = ?6, backup_codes_json = ?7, linked_google_email = ?8, updated_at = CURRENT_TIMESTAMP"
      )
        .bind(
          prof.empId,
          prof.activated ? 1 : 0,
          prof.activatedAt || null,
          prof.emailOtpEnabled ? 1 : 0,
          prof.totpEnabled ? 1 : 0,
          prof.totpSecret || null,
          JSON.stringify(prof.backupCodeHashes || []),
          prof.linkedGoogleEmail || ""
        )
        .run();
    } catch {}
  };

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
    const gateDevice = await resolveTrustedGoogleDeviceEdge(
      master,
      request,
      typeof body.gateToken === "string" ? body.gateToken : undefined
    );
    const activeVisitId = String(body.visitId || "").trim();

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
      if (activeVisitId) {
        const upd = updateVisitEntry(master._visitLogs, {
          visitId: activeVisitId,
          empId: DEFAULT_ADMIN_EMP_ID,
          empName: String(matched?.name || "Jamal Asiri"),
        });
        if (upd.updated) master = { ...master, _visitLogs: upd.nextVisits };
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
          { mustChangePassword: false, activated: true, adminBypass: true }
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
            activated: true,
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

    // Link verified Google email from gate device to staff profile & visit log
    const profiles: Record<string, Staff2FaProfile> =
      master._staff2fa && typeof master._staff2fa === "object"
        ? { ...(master._staff2fa as Record<string, Staff2FaProfile>) }
        : {};
    const existingProf: Staff2FaProfile = profiles[empId] || {
      empId,
      activated: false,
      emailOtpEnabled: false,
      totpEnabled: false,
    };
    const linkedEmail = resolveStaffEmailFromState(master, empId, gateDevice?.googleEmail || "");
    profiles[empId] = {
      ...existingProf,
      ...(linkedEmail ? { linkedGoogleEmail: linkedEmail } : {}),
      lastLoginAt: new Date().toISOString(),
      ...(activeVisitId ? { lastVisitId: activeVisitId } : {}),
    };

    const nextStaffList =
      linkedEmail && (!matched.email || matched.email === "-")
        ? staffList.map((s) => (String(s.emp_id || "").trim() === empId ? { ...s, email: linkedEmail } : s))
        : staffList;

    const nextTrustedDevices =
      gateDevice && Array.isArray(master._trustedGoogleDevices)
        ? (master._trustedGoogleDevices as EdgeTrustedGoogleDeviceRecord[]).map((d) =>
            d.gateId === gateDevice.gateId ? { ...d, empId, lastSeenAt: new Date().toISOString() } : d
          )
        : master._trustedGoogleDevices;

    let nextVisits = master._visitLogs;
    if (activeVisitId) {
      const upd = updateVisitEntry(master._visitLogs, {
        visitId: activeVisitId,
        empId,
        empName: String(matched.name || empId),
      });
      if (upd.updated) nextVisits = upd.nextVisits;
    }

    master = {
      ...master,
      staff: nextStaffList,
      _staff2fa: profiles,
      _trustedGoogleDevices: nextTrustedDevices,
      _visitLogs: nextVisits,
    };

    await clearEdgeLoginFailures(env, rateKey);

    // First-login 2FA activation gate for non-admin employees
    if (!profiles[empId].activated) {
      await writeMasterStateEdge(env, master);
      const pending2faToken = await signPending2faTokenEdge(env, empId, linkedEmail, activeVisitId);
      return jsonResponse(
        {
          success: false,
          requires2faActivation: true,
          pending2faToken,
          emp_id: empId,
          name: String(matched.name || empId),
          maskedEmail: maskEmail(linkedEmail),
          hasEmail: Boolean(linkedEmail),
          totpEnabled: Boolean(profiles[empId].totpEnabled && profiles[empId].totpSecret),
          resendConfigured,
        },
        200,
        request
      );
    }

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
        {
          mustChangePassword: mustChangePassword || eff.forcePasswordChange,
          activated: true,
          linkedGoogleEmail: linkedEmail,
          emailOtpEnabled: Boolean(profiles[empId].emailOtpEnabled),
          totpEnabled: Boolean(profiles[empId].totpEnabled && profiles[empId].totpSecret),
        }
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
          activated: true,
          linkedGoogleEmail: linkedEmail,
          emailOtpEnabled: Boolean(profiles[empId].emailOtpEnabled),
          totpEnabled: Boolean(profiles[empId].totpEnabled && profiles[empId].totpSecret),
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

      const linkLockKey = `link:${clientIp}:${linkEmpId}`;
      const linkLock = await checkEdgeLoginLockout(env, linkLockKey);
      if (linkLock.locked) {
        return jsonResponse(
          {
            success: false,
            retryAfterSec: linkLock.retryAfterSec,
            error: "تم إيقاف محاولات ربط الحساب مؤقتاً بسبب محاولات خاطئة متكررة.",
          },
          429,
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
    if (!isAdmin && staffList.length > 0 && !matched) {
      return jsonResponse({ success: false, error: "لم يعد هذا الحساب نشطاً في النظام." }, 403, request);
    }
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
    if (!isAdmin && staffList.length > 0 && !matched) {
      return attachSetCookies(
        jsonResponse({ success: false, error: "لم يعد هذا الحساب نشطاً في النظام." }, 401, request),
        buildSessionCookieList(request, { clear: true })
      );
    }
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

  // 5. Current Session Check (returns fresh tokens + user profile so reloads never drop adminToken)
  if (route === "me" && method === "GET") {
    const sess = await verifySessionEdge(env, request);
    if (!sess.valid || !sess.empId) {
      return jsonResponse({ success: false, authenticated: false }, 401, request);
    }
    const master = await readMasterStateEdge(env);
    const tokenVersions =
      master._tokenVersions && typeof master._tokenVersions === "object"
        ? (master._tokenVersions as Record<string, unknown>)
        : {};
    const expectedTv = Number(tokenVersions[sess.empId] || 0);
    if (Number.isFinite(expectedTv) && expectedTv > 0 && (sess.tokenVersion ?? 0) < expectedTv) {
      return jsonResponse({ success: false, authenticated: false, error: "تم إنهاء الجلسة." }, 401, request);
    }
    const staffList = Array.isArray(master.staff)
      ? (master.staff as Array<Record<string, unknown>>)
      : [];
    const matched = staffList.find((s) => String(s.emp_id || "").trim() === sess.empId);
    const isAdmin = Boolean(sess.isAdmin || sess.empId === DEFAULT_ADMIN_EMP_ID);
    if (!isAdmin && staffList.length > 0 && !matched) {
      return jsonResponse({ success: false, authenticated: false, error: "لم يعد هذا الحساب نشطاً." }, 401, request);
    }
    if (!isAdmin) {
      const eff = resolveEffectiveAccessEdge(master.accessGovernance, {
        emp_id: sess.empId,
        role: String(matched?.role || sess.role || "staff"),
      });
      if (eff.suspended) {
        return jsonResponse({ success: false, authenticated: false, error: "تم إيقاف هذا الحساب مؤقتاً." }, 403, request);
      }
    }
    const role = isAdmin ? "admin" : String(matched?.role || sess.role || "staff");
    const adminDisplayName = resolveAdminDisplayNameEdge(master);
    const userName = isAdmin
      ? adminDisplayName
      : String(matched?.name || sess.empId);
    try {
      const token = await signUserSessionEdge(env, sess.empId, role);
      const adminToken = isAdmin ? await signAdminTokenEdge(env, DEFAULT_ADMIN_EMP_ID) : undefined;
      const cookies = buildSessionCookieList(request, { sessionToken: token, adminToken });
      return attachSetCookies(
        jsonResponse(
          {
            success: true,
            authenticated: true,
            emp_id: sess.empId,
            role,
            isAdmin,
            token,
            ...(adminToken ? { adminToken } : {}),
            user: {
              emp_id: sess.empId,
              name: userName,
              role,
              section: String(matched?.section || (isAdmin ? "QUALITY" : "")),
              permissions: Array.isArray(matched?.permissions) ? matched.permissions : [],
            },
          },
          200,
          request
        ),
        cookies
      );
    } catch {
      return jsonResponse(
        {
          success: true,
          authenticated: true,
          emp_id: sess.empId,
          role,
          isAdmin,
          user: {
            emp_id: sess.empId,
            name: userName,
            role,
            section: String(matched?.section || (isAdmin ? "QUALITY" : "")),
            permissions: Array.isArray(matched?.permissions) ? matched.permissions : [],
          },
        },
        200,
        request
      );
    }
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

  // 8. Pre-App Google Gate Status (trusted saved device check + optional visit start)
  if (route === "gate/status" && method === "GET") {
    const url = new URL(request.url);
    const startVisit = url.searchParams.get("startVisit") === "1";
    const existingVisitId = url.searchParams.get("visitId") || "";
    const sess = await verifySessionEdge(env, request);
    if (sess.valid && sess.isAdmin) {
      return jsonResponse(
        {
          success: true,
          allowed: true,
          adminBypass: true,
          trustedDevice: true,
          googleEmail: defaultOwnerEmail,
          googleName: "Jamal Asiri (Admin)",
          empId: DEFAULT_ADMIN_EMP_ID,
          visitId: existingVisitId,
        },
        200,
        request
      );
    }

    const master = await readMasterStateEdge(env);
    const headerGateToken = request.headers.get("x-google-gate-token") || undefined;
    const gate = await resolveTrustedGoogleDeviceEdge(master, request, headerGateToken);
    if (!gate) {
      return jsonResponse({ success: true, allowed: false, trustedDevice: false }, 200, request);
    }

    let visitId = existingVisitId;
    if (startVisit && !existingVisitId) {
      const created = createVisitEntry(master._visitLogs, {
        googleEmail: gate.googleEmail,
        googleName: gate.googleName,
        empId: sess.valid && sess.empId ? sess.empId : gate.empId || "",
        deviceId: gate.deviceId,
        deviceName: gate.deviceName,
        userAgent,
        authMethod: gate.adminBypass ? "admin_bypass" : "trusted_device",
      });
      visitId = created.visit.visitId;
      const nextTrusted = Array.isArray(master._trustedGoogleDevices)
        ? (master._trustedGoogleDevices as EdgeTrustedGoogleDeviceRecord[]).map((d) =>
            d.gateId === gate.gateId ? { ...d, lastSeenAt: new Date().toISOString() } : d
          )
        : [];
      await writeMasterStateEdge(env, {
        ...master,
        _visitLogs: created.nextVisits,
        _trustedGoogleDevices: nextTrusted,
      });
      await persistVisitD1(created.visit);
    }

    return jsonResponse(
      {
        success: true,
        allowed: true,
        trustedDevice: true,
        adminBypass: Boolean(gate.adminBypass),
        gateId: gate.gateId,
        googleEmail: gate.googleEmail,
        googleName: gate.googleName,
        googlePicture: gate.googlePicture || "",
        empId: gate.empId || "",
        visitId,
      },
      200,
      request
    );
  }

  // 9. Pre-App Google Gate Verification (saves trusted device for 365 days + logs visit immediately)
  if (route === "gate/google" && method === "POST") {
    const rateKey = `gate_google:${clientIp}`;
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
    if (!idToken) {
      return jsonResponse({ success: false, error: "رمز التحقق من Google مفقود." }, 400, request);
    }

    const identity = await verifyOAuthIdToken(idToken, {
      expectedProvider: "google",
      firebaseProjectId: env.FIREBASE_PROJECT_ID || firebaseConfig.projectId,
      googleClientIds: [env.GOOGLE_OAUTH_CLIENT_ID || "", firebaseConfig.oAuthClientId].filter(Boolean),
    });
    if (!identity.valid || !identity.sub || !identity.email) {
      await recordEdgeLoginFailure(env, rateKey, 10, 600);
      return jsonResponse(
        { success: false, error: "تعذر التحقق من حساب Google. يرجى المحاولة مجدداً." },
        401,
        request
      );
    }

    const master = await readMasterStateEdge(env);
    const adminDisplayName = resolveAdminDisplayNameEdge(master);
    const gateToken = generateOpaqueGateToken();
    const tokenHash = await computeSha256Hex(gateToken);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const deviceId = String(body.deviceId || "").trim().slice(0, 80);
    const deviceName = String(body.deviceName || "متصفح ويب").trim().slice(0, 80);
    const ownerEmails = resolveOwnerEmailListEdge(env, master);
    const isOwnerAdmin = Boolean(
      identity.emailVerified && ownerEmails.includes(String(identity.email).trim().toLowerCase())
    );
    const matchedByEmail = identity.emailVerified ? findStaffByIdentifier(master, identity.email) : null;
    const matchedEmpId = isOwnerAdmin ? DEFAULT_ADMIN_EMP_ID : matchedByEmail?.empId || "";

    const gateRecord: EdgeTrustedGoogleDeviceRecord = {
      gateId: randomHexId("gt_"),
      deviceId,
      deviceName,
      googleSub: identity.sub,
      googleEmail: identity.email,
      googleName: identity.name || identity.email,
      googlePicture: identity.picture || "",
      tokenHash,
      empId: matchedEmpId,
      adminBypass: isOwnerAdmin,
      createdAt: nowIso,
      lastSeenAt: nowIso,
      expiresAt: new Date(nowMs + DEFAULT_TRUSTED_GATE_TTL_MS).toISOString(),
      revoked: false,
    };

    const existingDevices = Array.isArray(master._trustedGoogleDevices)
      ? (master._trustedGoogleDevices as EdgeTrustedGoogleDeviceRecord[]).filter(
          (d) =>
            d &&
            typeof d === "object" &&
            !d.revoked &&
            !(deviceId && d.deviceId === deviceId && d.googleSub === identity.sub)
        )
      : [];
    const nextDevices = [gateRecord, ...existingDevices].slice(0, MAX_TRUSTED_GOOGLE_DEVICES);

    const createdVisit = createVisitEntry(master._visitLogs, {
      googleEmail: identity.email,
      googleName: identity.name || identity.email,
      empId: matchedEmpId,
      empName: String(matchedByEmail?.member?.name || (isOwnerAdmin ? adminDisplayName : "")),
      deviceId,
      deviceName,
      userAgent,
      authMethod: isOwnerAdmin ? "admin_bypass" : "google_gate",
      nowMs,
    });

    let nextState: Record<string, unknown> = {
      ...master,
      _trustedGoogleDevices: nextDevices,
      _visitLogs: createdVisit.nextVisits,
    };
    const cookies: string[] = [buildGoogleGateCookie(request, gateToken)];
    let adminSessionExtras: Record<string, unknown> = {};

    if (isOwnerAdmin) {
      const issued = await issueEdgeDeviceSession(master._deviceSessions, {
        empId: DEFAULT_ADMIN_EMP_ID,
        role: "admin",
        provider: "google",
        deviceId,
        deviceName,
        userAgent,
      });
      nextState = { ...nextState, _deviceSessions: issued.nextSessions };
      try {
        const token = await signUserSessionEdge(env, DEFAULT_ADMIN_EMP_ID, "admin");
        const adminToken = await signAdminTokenEdge(env, DEFAULT_ADMIN_EMP_ID);
        cookies.push(
          ...buildSessionCookieList(request, {
            sessionToken: token,
            adminToken,
            refreshToken: issued.refreshToken,
          })
        );
        adminSessionExtras = {
          token,
          adminToken,
          refreshToken: issued.refreshToken,
          emp_id: DEFAULT_ADMIN_EMP_ID,
          user: {
            emp_id: DEFAULT_ADMIN_EMP_ID,
            name: adminDisplayName,
            role: "admin",
            section: "QUALITY",
            permissions: [],
          },
        };
      } catch {
        // Fallback: gate still passes if signing secret is unconfigured
      }
    }

    await writeMasterStateEdge(env, nextState);
    await persistTrustedDeviceD1(gateRecord);
    await persistVisitD1(createdVisit.visit);
    await clearEdgeLoginFailures(env, rateKey);

    return attachSetCookies(
      jsonResponse(
        {
          success: true,
          allowed: true,
          gateToken,
          gateId: gateRecord.gateId,
          visitId: createdVisit.visit.visitId,
          googleEmail: gateRecord.googleEmail,
          googleName: gateRecord.googleName,
          googlePicture: gateRecord.googlePicture || "",
          isOwnerAdmin,
          adminBypass: isOwnerAdmin,
          matchedEmpId,
          ...adminSessionExtras,
        },
        200,
        request
      ),
      cookies
    );
  }

  // 10. Admin Bypass for Google Gate (Admin 32726 with password)
  if (route === "gate/admin-bypass" && method === "POST") {
    const rateKey = `gate_admin_bypass:${clientIp}`;
    const lock = await checkEdgeLoginLockout(env, rateKey);
    if (lock.locked) {
      return jsonResponse(
        { success: false, retryAfterSec: lock.retryAfterSec, error: "تم قفل محاولات الدخول مؤقتاً." },
        429,
        request
      );
    }

    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const empId = String(body.emp_id || DEFAULT_ADMIN_EMP_ID).trim();
    const password = String(body.password || "").trim();
    if (empId !== DEFAULT_ADMIN_EMP_ID || !password) {
      await recordEdgeLoginFailure(env, rateKey);
      return jsonResponse({ success: false, error: "بيانات دخول مدير النظام غير صحيحة." }, 401, request);
    }

    let master = await readMasterStateEdge(env);
    const savedPwds = (
      master.staffPasswords && typeof master.staffPasswords === "object" ? master.staffPasswords : {}
    ) as Record<string, string>;
    const expected = savedPwds[DEFAULT_ADMIN_EMP_ID] || String(env.ADMIN_INITIAL_PASSWORD || "").trim();
    const check = expected ? await verifyPasswordEdge(password, expected) : { valid: false, needsRehash: false };
    if (!check.valid) {
      await recordEdgeLoginFailure(env, rateKey);
      return jsonResponse({ success: false, error: "كلمة مرور مدير النظام غير صحيحة." }, 401, request);
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const deviceId = String(body.deviceId || "").trim().slice(0, 80);
    const deviceName = String(body.deviceName || "جهاز مدير النظام").trim().slice(0, 80);
    const gateToken = generateOpaqueGateToken();
    const tokenHash = await computeSha256Hex(gateToken);
    const gateRecord: EdgeTrustedGoogleDeviceRecord = {
      gateId: randomHexId("gt_"),
      deviceId,
      deviceName,
      googleSub: "admin_bypass_32726",
      googleEmail: defaultOwnerEmail,
      googleName: "Jamal Asiri (Admin)",
      tokenHash,
      empId: DEFAULT_ADMIN_EMP_ID,
      adminBypass: true,
      createdAt: nowIso,
      lastSeenAt: nowIso,
      expiresAt: new Date(nowMs + DEFAULT_TRUSTED_GATE_TTL_MS).toISOString(),
      revoked: false,
    };

    const existingDevices = Array.isArray(master._trustedGoogleDevices)
      ? (master._trustedGoogleDevices as EdgeTrustedGoogleDeviceRecord[]).filter((d) => d && !d.revoked)
      : [];
    const createdVisit = createVisitEntry(master._visitLogs, {
      googleEmail: defaultOwnerEmail,
      googleName: "Jamal Asiri (Admin)",
      empId: DEFAULT_ADMIN_EMP_ID,
      empName: "Jamal Asiri",
      deviceId,
      deviceName,
      userAgent,
      authMethod: "admin_bypass",
      nowMs,
    });

    const issued = await issueEdgeDeviceSession(master._deviceSessions, {
      empId: DEFAULT_ADMIN_EMP_ID,
      role: "admin",
      provider: "password",
      deviceId,
      deviceName,
      userAgent,
    });

    master = {
      ...master,
      _trustedGoogleDevices: [gateRecord, ...existingDevices].slice(0, MAX_TRUSTED_GOOGLE_DEVICES),
      _visitLogs: createdVisit.nextVisits,
      _deviceSessions: issued.nextSessions,
    };
    await writeMasterStateEdge(env, master);
    await persistTrustedDeviceD1(gateRecord);
    await persistVisitD1(createdVisit.visit);
    await clearEdgeLoginFailures(env, rateKey);

    const token = await signUserSessionEdge(env, DEFAULT_ADMIN_EMP_ID, "admin");
    const adminToken = await signAdminTokenEdge(env, DEFAULT_ADMIN_EMP_ID);
    const cookies = [
      ...buildSessionCookieList(request, {
        sessionToken: token,
        adminToken,
        refreshToken: issued.refreshToken,
      }),
      buildGoogleGateCookie(request, gateToken),
    ];

    return attachSetCookies(
      jsonResponse(
        {
          success: true,
          allowed: true,
          adminBypass: true,
          gateToken,
          gateId: gateRecord.gateId,
          visitId: createdVisit.visit.visitId,
          googleEmail: defaultOwnerEmail,
          googleName: "Jamal Asiri (Admin)",
          token,
          adminToken,
          refreshToken: issued.refreshToken,
          emp_id: DEFAULT_ADMIN_EMP_ID,
          user: {
            emp_id: DEFAULT_ADMIN_EMP_ID,
            name: "Jamal Asiri",
            role: "admin",
            section: "QUALITY",
            permissions: [],
          },
        },
        200,
        request
      ),
      cookies
    );
  }

  // 11. Google Gate Logout (revokes current trusted device cookie)
  if (route === "gate/logout" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const gate = await resolveTrustedGoogleDeviceEdge(
      master,
      request,
      typeof body.gateToken === "string" ? body.gateToken : undefined
    );
    const visitId = String(body.visitId || "").trim();
    let changed = false;
    let nextDevices = master._trustedGoogleDevices;
    let nextVisits = master._visitLogs;
    if (gate && Array.isArray(master._trustedGoogleDevices)) {
      nextDevices = (master._trustedGoogleDevices as EdgeTrustedGoogleDeviceRecord[]).map((d) =>
        d.gateId === gate.gateId ? { ...d, revoked: true } : d
      );
      changed = true;
    }
    if (visitId) {
      const upd = updateVisitEntry(master._visitLogs, { visitId, ended: true });
      if (upd.updated) {
        nextVisits = upd.nextVisits;
        changed = true;
      }
    }
    if (changed) {
      await writeMasterStateEdge(env, {
        ...master,
        _trustedGoogleDevices: nextDevices,
        _visitLogs: nextVisits,
      });
    }
    return attachSetCookies(
      jsonResponse({ success: true }, 200, request),
      [buildGoogleGateCookie(request, "", true)]
    );
  }

  // 12. Dual-2FA: Send Email OTP (Resend noreply@technolabs.online)
  if (route === "2fa/send-email-otp" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const actor = await resolve2faActor(body);
    if (!actor) {
      return jsonResponse({ success: false, error: "يجب التحقق من كلمة المرور أو تسجيل الدخول أولاً." }, 401, request);
    }

    const cooldownKey = `otp_cd:${actor.empId}`;
    const cd = await checkEdgeLoginLockout(env, cooldownKey);
    if (cd.locked) {
      return jsonResponse(
        { success: false, retryAfterSec: cd.retryAfterSec, error: `انتظر ${cd.retryAfterSec} ثانية قبل طلب رمز جديد.` },
        429,
        request
      );
    }

    const master = await readMasterStateEdge(env);
    const targetEmail = resolveStaffEmailFromState(master, actor.empId, actor.email);
    if (!targetEmail) {
      return jsonResponse(
        {
          success: false,
          error: "لا يوجد بريد إلكتروني مرتبط بهذا الحساب. يمكنك التفعيل عبر تطبيق المصادقة Google Authenticator.",
        },
        400,
        request
      );
    }

    const staffList = Array.isArray(master.staff)
      ? (master.staff as Array<Record<string, unknown>>)
      : [];
    const matched = staffList.find((s) => String(s.emp_id || "").trim() === actor.empId);
    const otpCode = generateNumericOtp(6);
    const salt = randomHexId("s_", 8);
    const hashHex = await hashOtpWithSalt(otpCode, salt);
    const nowMs = Date.now();
    const record: PendingOtpRecord = {
      id: randomHexId("otp_"),
      purpose: "first_login",
      empId: actor.empId,
      email: targetEmail,
      salt,
      hashHex,
      createdAtMs: nowMs,
      expiresAtMs: nowMs + OTP_TTL_MS,
      attempts: 0,
      maxAttempts: OTP_MAX_ATTEMPTS,
    };

    const existingOtps = Array.isArray(master._pendingOtps)
      ? (master._pendingOtps as PendingOtpRecord[]).filter(
          (o) =>
            o &&
            o.expiresAtMs > nowMs &&
            !(o.empId === actor.empId && o.purpose === "first_login")
        )
      : [];
    await writeMasterStateEdge(env, {
      ...master,
      _pendingOtps: [record, ...existingOtps].slice(0, 200),
    });
    if (env.TECHNOLAB_KV) {
      await env.TECHNOLAB_KV.put(`rl_lock:${cooldownKey}`, String(nowMs + 60_000), { expirationTtl: 60 }).catch(() => {});
    }

    const mail = buildEmailOtpHtml({
      recipientName: String(matched?.name || actor.empId),
      empId: actor.empId,
      otpCode,
      purpose: "first_login",
      expiresMinutes: 10,
    });
    const sendRes = await sendResendEmail({
      apiKey: env.RESEND_API_KEY,
      from: resendFromEmail,
      to: targetEmail,
      subject: mail.subject,
      html: mail.html,
    });

    return jsonResponse(
      {
        success: true,
        sent: sendRes.sent,
        resendConfigured: sendRes.configured,
        maskedEmail: maskEmail(targetEmail),
        expiresInSec: 600,
        ...(sendRes.sent
          ? {}
          : {
              warning: !sendRes.configured
                ? "مفتاح Resend غير مضبوط بعد — يمكنك استخدام تطبيق المصادقة Google Authenticator فوراً."
                : `تعذر إرسال البريد حالياً (${sendRes.error || "خطأ"})`,
            }),
      },
      200,
      request
    );
  }

  // 13. Dual-2FA: Setup Authenticator App (Google Authenticator / TOTP)
  if (route === "2fa/totp/setup" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const actor = await resolve2faActor(body);
    if (!actor) {
      return jsonResponse({ success: false, error: "يجب التحقق من كلمة المرور أو تسجيل الدخول أولاً." }, 401, request);
    }

    const master = await readMasterStateEdge(env);
    const profiles: Record<string, Staff2FaProfile> =
      master._staff2fa && typeof master._staff2fa === "object"
        ? { ...(master._staff2fa as Record<string, Staff2FaProfile>) }
        : {};
    const existing: Staff2FaProfile = profiles[actor.empId] || {
      empId: actor.empId,
      activated: false,
      emailOtpEnabled: false,
      totpEnabled: false,
    };
    const secret = generateTotpSecret(20);
    const issuer = "TechnoLabs — مستشفى الحياة";
    const email = resolveStaffEmailFromState(master, actor.empId, actor.email);
    const accountLabel = email ? `${actor.empId} (${email})` : actor.empId;
    const otpauthUri = buildOtpAuthUri({ issuer, accountLabel, secret });

    profiles[actor.empId] = {
      ...existing,
      pendingTotpSecret: secret,
      ...(email ? { linkedGoogleEmail: email } : {}),
    };
    await writeMasterStateEdge(env, { ...master, _staff2fa: profiles });

    return jsonResponse(
      {
        success: true,
        secret,
        otpauthUri,
        issuer,
        accountLabel,
      },
      200,
      request
    );
  }

  // 14. Dual-2FA: Verify Activation (Email OTP OR TOTP) & Complete First Login
  if (route === "2fa/verify-activation" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const actor = await resolve2faActor(body);
    if (!actor) {
      return jsonResponse({ success: false, error: "انتهت مهلة التفعيل. يرجى إعادة إدخال الرقم الوظيفي وكلمة المرور." }, 401, request);
    }

    const methodType = body.method === "totp" ? "totp" : "email_otp";
    const code = String(body.code || "").trim();
    if (!code) {
      return jsonResponse({ success: false, error: "يرجى إدخال رمز التحقق المكون من 6 أرقام." }, 400, request);
    }

    let master = await readMasterStateEdge(env);
    const profiles: Record<string, Staff2FaProfile> =
      master._staff2fa && typeof master._staff2fa === "object"
        ? { ...(master._staff2fa as Record<string, Staff2FaProfile>) }
        : {};
    const prof: Staff2FaProfile = profiles[actor.empId] || {
      empId: actor.empId,
      activated: false,
      emailOtpEnabled: false,
      totpEnabled: false,
    };

    let backupCodes: string[] | undefined;
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    if (methodType === "email_otp") {
      const otps = Array.isArray(master._pendingOtps)
        ? [...(master._pendingOtps as PendingOtpRecord[])]
        : [];
      const idx = otps.findIndex(
        (o) => o && o.empId === actor.empId && o.purpose === "first_login"
      );
      if (idx < 0) {
        return jsonResponse({ success: false, error: "لا يوجد رمز بريد نشط. اطلب رمزاً جديداً أولاً." }, 400, request);
      }
      const otpRec = otps[idx];
      if (otpRec.expiresAtMs < nowMs) {
        otps.splice(idx, 1);
        await writeMasterStateEdge(env, { ...master, _pendingOtps: otps });
        return jsonResponse({ success: false, error: "انتهت صلاحية الرمز (10 دقائق). اطلب رمزاً جديداً." }, 400, request);
      }
      if (otpRec.attempts >= otpRec.maxAttempts) {
        otps.splice(idx, 1);
        await writeMasterStateEdge(env, { ...master, _pendingOtps: otps });
        return jsonResponse({ success: false, error: "تم استنفاد المحاولات المسموحة. اطلب رمزاً جديداً." }, 400, request);
      }
      const ok = await verifyOtpWithSalt(code, otpRec.salt, otpRec.hashHex);
      if (!ok) {
        otps[idx] = { ...otpRec, attempts: otpRec.attempts + 1 };
        await writeMasterStateEdge(env, { ...master, _pendingOtps: otps });
        return jsonResponse({ success: false, error: "رمز التحقق غير صحيح." }, 401, request);
      }
      otps.splice(idx, 1);
      prof.emailOtpEnabled = true;
      prof.activated = true;
      prof.activatedAt = prof.activatedAt || nowIso;
      master = { ...master, _pendingOtps: otps };
    } else {
      const secret = prof.pendingTotpSecret || prof.totpSecret || "";
      if (!secret) {
        return jsonResponse({ success: false, error: "لم يتم إنشاء مفتاح المصادقة بعد. اضغط على إعداد التطبيق أولاً." }, 400, request);
      }
      const totpLockKey = `totp_verify:${clientIp}:${actor.empId}`;
      const totpLock = await checkEdgeLoginLockout(env, totpLockKey);
      if (totpLock.locked) {
        return jsonResponse(
          { success: false, retryAfterSec: totpLock.retryAfterSec, error: "تم إيقاف التحقق مؤقتاً بسبب محاولات متكررة خاطئة." },
          429,
          request
        );
      }
      const validTotp = await verifyTotpCode(secret, code, nowMs, 1);
      if (!validTotp) {
        await recordEdgeLoginFailure(env, totpLockKey, 5, 900);
        return jsonResponse({ success: false, error: "الرمز من تطبيق المصادقة غير صحيح. تأكد من وقت الجهاز." }, 401, request);
      }
      backupCodes = generateBackupCodes(8);
      const backupHashes: string[] = [];
      for (const bc of backupCodes) {
        backupHashes.push(await computeSha256Hex(bc));
      }
      prof.totpSecret = secret;
      delete prof.pendingTotpSecret;
      prof.totpEnabled = true;
      prof.totpEnrolledAt = nowIso;
      prof.backupCodeHashes = backupHashes;
      prof.activated = true;
      prof.activatedAt = prof.activatedAt || nowIso;
    }

    const email = resolveStaffEmailFromState(master, actor.empId, actor.email);
    if (email) prof.linkedGoogleEmail = email;
    profiles[actor.empId] = prof;
    master = { ...master, _staff2fa: profiles };

    await persistStaff2faD1(prof);

    if (actor.isPending) {
      const staffList = Array.isArray(master.staff)
        ? (master.staff as Array<Record<string, unknown>>)
        : [];
      const matched = staffList.find((s) => String(s.emp_id || "").trim() === actor.empId);
      const isAdmin = actor.empId === DEFAULT_ADMIN_EMP_ID;
      const role = isAdmin ? "admin" : matched?.role && matched.role !== "admin" ? String(matched.role) : "staff";
      return finalizeAuthenticatedResponse(
        master,
        actor.empId,
        role,
        matched,
        "password",
        {
          deviceId: typeof body.deviceId === "string" ? body.deviceId : undefined,
          deviceName: typeof body.deviceName === "string" ? body.deviceName : undefined,
        },
        {
          activatedNow: true,
          activated: true,
          emailOtpEnabled: prof.emailOtpEnabled,
          totpEnabled: prof.totpEnabled,
          linkedGoogleEmail: email,
          ...(backupCodes ? { backupCodes } : {}),
        }
      );
    }

    await writeMasterStateEdge(env, master);
    return jsonResponse(
      {
        success: true,
        activated: true,
        emailOtpEnabled: prof.emailOtpEnabled,
        totpEnabled: prof.totpEnabled,
        ...(backupCodes ? { backupCodes } : {}),
      },
      200,
      request
    );
  }

  // 15. Employee Password & Username Recovery Request (sends Employee ID + 6-digit OTP via Resend)
  if (route === "recovery/request" && method === "POST") {
    const rateKey = `recovery_req:${clientIp}`;
    const lock = await checkEdgeLoginLockout(env, rateKey);
    if (lock.locked) {
      return jsonResponse(
        { success: false, retryAfterSec: lock.retryAfterSec, error: "تم تجاوز حد طلبات الاستعادة. يرجى الانتظار قليلاً." },
        429,
        request
      );
    }

    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const identifier = String(body.identifier || "").trim();
    if (!identifier) {
      return jsonResponse({ success: false, error: "أدخل بريد Google الإلكتروني أو الرقم الوظيفي." }, 400, request);
    }

    const master = await readMasterStateEdge(env);
    const found = findStaffByIdentifier(master, identifier);
    if (!found) {
      await recordEdgeLoginFailure(env, rateKey, 10, 600);
      return jsonResponse(
        { success: false, error: "لم يتم العثور على حساب مطابق لهذا البريد أو الرقم الوظيفي." },
        404,
        request
      );
    }
    if (found.empId === DEFAULT_ADMIN_EMP_ID) {
      return jsonResponse(
        {
          success: false,
          error: "استعادة حساب الأدمن الرئيسي (32726) تتم من لوحة استعادة الأدمن المخصصة.",
        },
        400,
        request
      );
    }
    const empRecRateKey = `recovery_emp:${found.empId}`;
    const empRecLock = await checkEdgeLoginLockout(env, empRecRateKey);
    if (empRecLock.locked) {
      return jsonResponse(
        { success: false, retryAfterSec: empRecLock.retryAfterSec, error: "تم إرسال رمز استعادة لهذا الحساب مؤخراً. يرجى الانتظار قليلاً." },
        429,
        request
      );
    }
    await recordEdgeLoginFailure(env, empRecRateKey, 3, 600);

    const profiles = (
      master._staff2fa && typeof master._staff2fa === "object" ? master._staff2fa : {}
    ) as Record<string, Staff2FaProfile>;
    const prof = profiles[found.empId];
    const hasTotp = Boolean(prof?.totpEnabled && prof?.totpSecret);

    if (!found.email && !hasTotp) {
      return jsonResponse(
        {
          success: false,
          error: "لا يوجد بريد إلكتروني أو تطبيق مصادقة مرتبط بهذا الحساب. تواصل مع مدير النظام لإعادة الضبط.",
        },
        400,
        request
      );
    }

    let sendRes: { sent: boolean; configured: boolean; error?: string } = { sent: false, configured: resendConfigured };
    if (found.email) {
      const otpCode = generateNumericOtp(6);
      const salt = randomHexId("rs_", 8);
      const hashHex = await hashOtpWithSalt(otpCode, salt);
      const nowMs = Date.now();
      const otpRec: PendingOtpRecord = {
        id: randomHexId("otpr_"),
        purpose: "password_reset",
        empId: found.empId,
        email: found.email,
        salt,
        hashHex,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + OTP_TTL_MS,
        attempts: 0,
        maxAttempts: OTP_MAX_ATTEMPTS,
      };
      const existingOtps = Array.isArray(master._pendingOtps)
        ? (master._pendingOtps as PendingOtpRecord[]).filter(
            (o) =>
              o &&
              o.expiresAtMs > nowMs &&
              !(o.empId === found.empId && o.purpose === "password_reset")
          )
        : [];
      await writeMasterStateEdge(env, {
        ...master,
        _pendingOtps: [otpRec, ...existingOtps].slice(0, 200),
      });

      const mail = buildEmailOtpHtml({
        recipientName: String(found.member?.name || found.empId),
        empId: found.empId,
        otpCode,
        purpose: "password_reset",
        expiresMinutes: 10,
      });
      sendRes = await sendResendEmail({
        apiKey: env.RESEND_API_KEY,
        from: resendFromEmail,
        to: found.email,
        subject: mail.subject,
        html: mail.html,
      });
    }

    return jsonResponse(
      {
        success: true,
        emp_id_hint_sent: Boolean(found.email && sendRes.sent),
        maskedEmail: maskEmail(found.email),
        hasEmail: Boolean(found.email),
        hasTotp,
        sent: sendRes.sent,
        resendConfigured,
        ...(sendRes.sent || !found.email
          ? {}
          : {
              warning: !resendConfigured
                ? "مفتاح Resend غير مضبوط بعد — يمكنك الاستعادة عبر تطبيق Google Authenticator إن كان مفعلاً، أو التواصل مع الأدمن."
                : `تعذر إرسال البريد (${sendRes.error || "خطأ"})`,
            }),
      },
      200,
      request
    );
  }

  // 16. Employee Password Recovery Confirm (Email OTP OR Google Authenticator TOTP)
  if (route === "recovery/confirm" && method === "POST") {
    const rateKey = `recovery_confirm:${clientIp}`;
    const lock = await checkEdgeLoginLockout(env, rateKey);
    if (lock.locked) {
      return jsonResponse(
        { success: false, retryAfterSec: lock.retryAfterSec, error: "تم إيقاف المحاولات مؤقتاً." },
        429,
        request
      );
    }

    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const identifier = String(body.identifier || "").trim();
    const methodType = body.method === "totp" ? "totp" : "email_otp";
    const code = String(body.code || "").trim();
    const newPassword = String(body.newPassword || "").trim();
    const confirmPassword = String(body.confirmPassword || "").trim();

    if (newPassword.length < 8) {
      return jsonResponse({ success: false, error: "يجب أن تتكون كلمة المرور الجديدة من 8 خانات على الأقل." }, 400, request);
    }
    if (newPassword !== confirmPassword) {
      return jsonResponse({ success: false, error: "كلمة المرور الجديدة وتأكيدها غير متطابقتين." }, 400, request);
    }

    let master = await readMasterStateEdge(env);
    const found = findStaffByIdentifier(master, identifier);
    if (!found || found.empId === DEFAULT_ADMIN_EMP_ID) {
      await recordEdgeLoginFailure(env, rateKey, 5, 900);
      return jsonResponse({ success: false, error: "الحساب غير موجود أو غير مخول للاستعادة من هذه الواجهة." }, 404, request);
    }

    const profiles: Record<string, Staff2FaProfile> =
      master._staff2fa && typeof master._staff2fa === "object"
        ? { ...(master._staff2fa as Record<string, Staff2FaProfile>) }
        : {};
    const prof: Staff2FaProfile = profiles[found.empId] || {
      empId: found.empId,
      activated: false,
      emailOtpEnabled: false,
      totpEnabled: false,
    };

    if (methodType === "email_otp") {
      const otps = Array.isArray(master._pendingOtps)
        ? [...(master._pendingOtps as PendingOtpRecord[])]
        : [];
      const idx = otps.findIndex(
        (o) => o && o.empId === found.empId && o.purpose === "password_reset"
      );
      if (idx < 0) {
        return jsonResponse({ success: false, error: "لا يوجد رمز استعادة نشط. اطلب رمزاً جديداً أولاً." }, 400, request);
      }
      const rec = otps[idx];
      if (rec.expiresAtMs < Date.now() || rec.attempts >= rec.maxAttempts) {
        otps.splice(idx, 1);
        await writeMasterStateEdge(env, { ...master, _pendingOtps: otps });
        return jsonResponse({ success: false, error: "انتهت صلاحية الرمز أو تم استنفاد المحاولات." }, 400, request);
      }
      const ok = await verifyOtpWithSalt(code, rec.salt, rec.hashHex);
      if (!ok) {
        otps[idx] = { ...rec, attempts: rec.attempts + 1 };
        await writeMasterStateEdge(env, { ...master, _pendingOtps: otps });
        await recordEdgeLoginFailure(env, rateKey, 5, 900);
        return jsonResponse({ success: false, error: "رمز التحقق غير صحيح." }, 401, request);
      }
      otps.splice(idx, 1);
      prof.emailOtpEnabled = true;
      master = { ...master, _pendingOtps: otps };
    } else {
      if (!prof.totpEnabled || !prof.totpSecret) {
        return jsonResponse({ success: false, error: "تطبيق المصادقة غير مفعّل لهذا الحساب." }, 400, request);
      }
      const ok = await verifyTotpCode(prof.totpSecret, code, Date.now(), 1);
      if (!ok) {
        await recordEdgeLoginFailure(env, rateKey, 5, 900);
        return jsonResponse({ success: false, error: "رمز تطبيق المصادقة غير صحيح." }, 401, request);
      }
    }

    const savedPwds = (
      master.staffPasswords && typeof master.staffPasswords === "object" ? { ...master.staffPasswords } : {}
    ) as Record<string, string>;
    savedPwds[found.empId] = await hashPasswordEdge(newPassword);
    prof.activated = true;
    prof.activatedAt = prof.activatedAt || new Date().toISOString();
    profiles[found.empId] = prof;

    const nextDeviceSessions = revokeEdgeDeviceSessions(master._deviceSessions, { empId: found.empId });
    await writeMasterStateEdge(env, {
      ...master,
      staffPasswords: savedPwds,
      _staff2fa: profiles,
      _deviceSessions: nextDeviceSessions,
    });
    await persistStaff2faD1(prof);
    await clearEdgeLoginFailures(env, rateKey);

    return jsonResponse(
      {
        success: true,
        emp_id: found.empId,
        message: `تم تحديث كلمة المرور بنجاح. رقمك الوظيفي هو (${found.empId}) ويمكنك الدخول الآن.`,
      },
      200,
      request
    );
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
