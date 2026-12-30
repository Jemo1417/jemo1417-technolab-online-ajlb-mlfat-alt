import {
  attachSetCookies,
  buildCorsHeaders,
  buildSessionCookieList,
  bumpEdgeTokenVersion,
  checkEdgeLoginLockout,
  clearEdgeLoginFailures,
  computeAccreditationReadinessEdge,
  createDefaultGovernanceEdge,
  DEFAULT_ADMIN_EMP_ID,
  hashPasswordEdge,
  isPasswordHashEdge,
  jsonResponse,
  normalizeGovernanceEdge,
  readMasterStateEdge,
  recordEdgeLoginFailure,
  revokeEdgeDeviceSessions,
  signAdminTokenEdge,
  signUserSessionEdge,
  verifyAdminTokenEdge,
  verifyPasswordEdge,
  writeMasterStateEdge,
  type EdgeEnv,
} from "../_governance";

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request) });

export const onRequest = async (context: {
  request: Request;
  env: EdgeEnv;
  params: { route?: string | string[] };
}) => {
  const { request, env, params } = context;
  const method = request.method.toUpperCase();
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: buildCorsHeaders(request) });
  }

  const segments = Array.isArray(params.route)
    ? params.route
    : typeof params.route === "string"
      ? params.route.split("/").filter(Boolean)
      : [];
  const route = segments.join("/");
  const clientIp = request.headers.get("cf-connecting-ip") || "unknown";

  // 1. POST /api/admin/auth (rate-limited, no hardcoded default password)
  if (route === "auth" && method === "POST") {
    const rateKey = `admin_auth:${clientIp}`;
    const lock = await checkEdgeLoginLockout(env, rateKey);
    if (lock.locked) {
      return jsonResponse(
        {
          success: false,
          retryAfterSec: lock.retryAfterSec,
          error: "تم قفل محاولات دخول الأدمن مؤقتاً بسبب تكرار الخطأ.",
        },
        429,
        request
      );
    }

    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const empId = String(body.emp_id || "").trim();
    const password = String(body.password || "").trim();
    if (empId !== DEFAULT_ADMIN_EMP_ID) {
      await recordEdgeLoginFailure(env, rateKey);
      return jsonResponse({ success: false, error: "غير مصرح: هذه الواجهة مخصصة للأدمن فقط (32726)." }, 403, request);
    }
    const master = await readMasterStateEdge(env);
    const savedPwds = (
      master.staffPasswords && typeof master.staffPasswords === "object" ? master.staffPasswords : {}
    ) as Record<string, string>;
    const expected = savedPwds[DEFAULT_ADMIN_EMP_ID] || String(env.ADMIN_INITIAL_PASSWORD || "").trim();
    const check = expected ? await verifyPasswordEdge(password, expected) : { valid: false, needsRehash: false };
    if (!check.valid) {
      await recordEdgeLoginFailure(env, rateKey);
      return jsonResponse({ success: false, error: "كلمة مرور الأدمن غير صحيحة." }, 401, request);
    }
    if (!isPasswordHashEdge(savedPwds[DEFAULT_ADMIN_EMP_ID])) {
      const nextPwds = { ...savedPwds, [DEFAULT_ADMIN_EMP_ID]: await hashPasswordEdge(password) };
      await writeMasterStateEdge(env, { ...master, staffPasswords: nextPwds });
    }
    await clearEdgeLoginFailures(env, rateKey);
    const token = await signAdminTokenEdge(env, DEFAULT_ADMIN_EMP_ID);
    const sessionToken = await signUserSessionEdge(env, DEFAULT_ADMIN_EMP_ID, "admin");
    const cookies = buildSessionCookieList(request, { sessionToken, adminToken: token });
    return attachSetCookies(
      jsonResponse({ success: true, token, sessionToken, emp_id: DEFAULT_ADMIN_EMP_ID }, 200, request),
      cookies
    );
  }

  // All remaining /api/admin/* endpoints require verified Admin HMAC token
  const authed = await verifyAdminTokenEdge(env, request);
  if (!authed) {
    return jsonResponse({ success: false, error: "جلسة الأدمن غير صالحة أو منتهية." }, 401, request);
  }

  // 2. GET / POST /api/admin/governance
  if (route === "governance" && method === "GET") {
    const master = await readMasterStateEdge(env);
    const governance = normalizeGovernanceEdge(master.accessGovernance);
    const readiness = computeAccreditationReadinessEdge(master);
    return jsonResponse({ success: true, governance, readiness }, 200, request);
  }

  if (route === "governance" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const normalized = normalizeGovernanceEdge(body.governance || body);
    normalized.updatedAt = new Date().toISOString();
    normalized.version = Number(normalized.version || 0) + 1;
    await writeMasterStateEdge(env, { ...master, accessGovernance: normalized });
    return jsonResponse(
      {
        success: true,
        governance: normalized,
        readiness: computeAccreditationReadinessEdge(master),
      },
      200,
      request
    );
  }

  // 3. POST /api/admin/governance/reset
  if (route === "governance/reset" && method === "POST") {
    const master = await readMasterStateEdge(env);
    const fresh = createDefaultGovernanceEdge();
    await writeMasterStateEdge(env, { ...master, accessGovernance: fresh });
    return jsonResponse({ success: true, governance: fresh }, 200, request);
  }

  // 4. GET / POST /api/admin/controls
  if (route === "controls" && method === "GET") {
    const master = await readMasterStateEdge(env);
    return jsonResponse(
      {
        success: true,
        controls: master.adminControls || {},
        deletedArchive: Array.isArray(master.deletedArchive) ? master.deletedArchive : [],
      },
      200,
      request
    );
  }

  if (route === "controls" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const prevControls =
      master.adminControls && typeof master.adminControls === "object"
        ? (master.adminControls as Record<string, unknown>)
        : {};
    const nextControls = { ...prevControls, ...body };
    await writeMasterStateEdge(env, { ...master, adminControls: nextControls });
    return jsonResponse({ success: true, controls: nextControls }, 200, request);
  }

  // 5. POST /api/admin/change-password
  if (route === "change-password" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const targetEmpId = String(body.emp_id || DEFAULT_ADMIN_EMP_ID).trim();
    const newPassword = String(body.newPassword || "").trim();
    const minLen = targetEmpId === DEFAULT_ADMIN_EMP_ID ? 10 : 8;
    if (newPassword.length < minLen) {
      return jsonResponse(
        { success: false, error: `يجب أن تتكون كلمة المرور الجديدة من ${minLen} خانات على الأقل.` },
        400,
        request
      );
    }
    const master = await readMasterStateEdge(env);
    const savedPwds = (
      master.staffPasswords && typeof master.staffPasswords === "object" ? master.staffPasswords : {}
    ) as Record<string, string>;
    const nextPwds = { ...savedPwds, [targetEmpId]: await hashPasswordEdge(newPassword) };
    await writeMasterStateEdge(env, { ...master, staffPasswords: nextPwds });
    return jsonResponse({ success: true, emp_id: targetEmpId }, 200, request);
  }

  // 6. POST /api/admin/staff-permissions
  if (route === "staff-permissions" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const staff = Array.isArray(master.staff)
      ? [...(master.staff as Array<Record<string, unknown>>)]
      : [];
    const savedPwds = (
      master.staffPasswords && typeof master.staffPasswords === "object" ? { ...master.staffPasswords } : {}
    ) as Record<string, string>;

    if (body.action === "set_password") {
      const empId = String(body.emp_id || "").trim();
      const customPwd = String(body.password || "").trim();
      const minLen = empId === DEFAULT_ADMIN_EMP_ID ? 10 : 8;
      if (!empId || customPwd.length < minLen) {
        return jsonResponse(
          { success: false, error: `الرقم الوظيفي وكلمة مرور (${minLen} خانات فأكثر) مطلوبان.` },
          400,
          request
        );
      }
      savedPwds[empId] = await hashPasswordEdge(customPwd);
      await writeMasterStateEdge(env, { ...master, staffPasswords: savedPwds });
      return jsonResponse({ success: true, staff }, 200, request);
    }

    if (body.action === "reset_password") {
      const empId = String(body.emp_id || "").trim();
      if (!empId || empId === DEFAULT_ADMIN_EMP_ID) {
        return jsonResponse(
          { success: false, error: "لا يتم إعادة تعيين كلمة مرور الأدمن إلى قيمة افتراضية." },
          400,
          request
        );
      }
      delete savedPwds[empId];
      await writeMasterStateEdge(env, { ...master, staffPasswords: savedPwds });
      return jsonResponse({ success: true, staff }, 200, request);
    }

    const empId = String(body.emp_id || "").trim();
    if (body.action === "add_staff") {
      const name = String(body.name || "").trim();
      if (!empId || !name) {
        return jsonResponse({ success: false, error: "الرقم الوظيفي والاسم مطلوبان." }, 400, request);
      }
      if (!staff.some((s) => String(s.emp_id || "").trim() === empId)) {
        staff.push({
          id: Date.now(),
          emp_id: empId,
          name,
          phone: String(body.phone || "").trim(),
          section: String(body.section || "CORE LAB").trim(),
          role: String(body.role || "staff").trim(),
          permissions: Array.isArray(body.permissions) ? body.permissions : [],
        });
      }
    } else if (body.action === "delete_staff") {
      if (!empId || empId === DEFAULT_ADMIN_EMP_ID) {
        return jsonResponse({ success: false, error: "لا يمكن حذف حساب الأدمن الرئيسي." }, 400, request);
      }
      const nextStaff = staff.filter((s) => String(s.emp_id || "").trim() !== empId);
      await writeMasterStateEdge(env, { ...master, staff: nextStaff, staffPasswords: savedPwds });
      return jsonResponse({ success: true, staff: nextStaff }, 200, request);
    } else if (empId) {
      for (let i = 0; i < staff.length; i += 1) {
        if (String(staff[i].emp_id || "").trim() === empId) {
          staff[i] = {
            ...staff[i],
            ...(typeof body.name === "string" && body.name.trim() ? { name: body.name.trim() } : {}),
            ...(typeof body.section === "string" ? { section: body.section.trim() } : {}),
            ...(typeof body.phone === "string" ? { phone: body.phone.trim() } : {}),
            ...(empId !== DEFAULT_ADMIN_EMP_ID && typeof body.role === "string" ? { role: body.role } : {}),
            ...(Array.isArray(body.permissions) ? { permissions: body.permissions } : {}),
          };
        }
      }
    }

    await writeMasterStateEdge(env, { ...master, staff, staffPasswords: savedPwds });
    return jsonResponse({ success: true, staff }, 200, request);
  }

  // 7. POST /api/admin/broadcast
  if (route === "broadcast" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const gov = normalizeGovernanceEdge(master.accessGovernance);
    const message = String(body.message || "").trim().slice(0, 320);
    if (!message || body.clear) {
      gov.broadcast = null;
    } else {
      gov.broadcast = {
        id: `bc_${Date.now()}`,
        message,
        tone: ["info", "warning", "urgent"].includes(String(body.tone)) ? String(body.tone) : "info",
        requireAck: Boolean(body.requireAck),
        createdAt: new Date().toLocaleString("en-GB"),
        createdBy: "Jamal Asiri (32726)",
        acknowledgedBy: [],
      };
    }
    gov.updatedAt = new Date().toISOString();
    await writeMasterStateEdge(env, { ...master, accessGovernance: gov });
    return jsonResponse({ success: true, broadcast: gov.broadcast, governance: gov }, 200, request);
  }

  // 8. GET /api/admin/sessions & POST /api/admin/sessions/revoke
  if (route === "sessions" && method === "GET") {
    let sessions: Array<Record<string, unknown>> = [];
    if (env.TECHNOLAB_KV) {
      const raw = await env.TECHNOLAB_KV.get("active_sessions_v1");
      if (raw) {
        try {
          const parsed = JSON.parse(raw) as Array<Record<string, unknown>>;
          const cutoff = Date.now() - 5 * 60 * 1000;
          sessions = parsed.filter((s) => Number(s.lastSeenMs || 0) >= cutoff);
        } catch {}
      }
    }
    return jsonResponse({ success: true, sessions }, 200, request);
  }

  if (route === "sessions/revoke" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const targetEmpId = String(body.emp_id || body.targetEmpId || "").trim();
    if (!targetEmpId || targetEmpId === DEFAULT_ADMIN_EMP_ID) {
      return jsonResponse({ success: false, error: "لا يمكن إنهاء جلسة الأدمن الرئيسي (32726)." }, 400, request);
    }
    const revokeAll = targetEmpId === "ALL" || targetEmpId === "ALL_NON_ADMIN";
    const master = await readMasterStateEdge(env);
    const nextDeviceSessions = revokeEdgeDeviceSessions(master._deviceSessions, {
      ...(revokeAll ? { allNonAdmin: true } : { empId: targetEmpId }),
    });
    const nextTokenVersions = revokeAll
      ? master._tokenVersions
      : bumpEdgeTokenVersion(master._tokenVersions, targetEmpId);
    await writeMasterStateEdge(env, {
      ...master,
      _deviceSessions: nextDeviceSessions,
      _tokenVersions: nextTokenVersions,
    });
    let remaining: Array<Record<string, unknown>> = [];
    if (env.TECHNOLAB_KV) {
      const raw = await env.TECHNOLAB_KV.get("active_sessions_v1");
      if (raw) {
        try {
          const parsed = JSON.parse(raw) as Array<Record<string, unknown>>;
          remaining = parsed.filter((s) => {
            const id = String(s.emp_id || "");
            if (id === DEFAULT_ADMIN_EMP_ID) return true;
            if (revokeAll) return false;
            return id !== targetEmpId;
          });
          await env.TECHNOLAB_KV.put("active_sessions_v1", JSON.stringify(remaining), { expirationTtl: 600 });
        } catch {}
      }
    }
    return jsonResponse({ success: true, delivered: 0, sessions: remaining }, 200, request);
  }

  // 8b. POST /api/admin/archive/restore (Edge parity with Express)
  if (route === "archive/restore" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const archiveId = String(body.archiveId || "").trim();
    const master = await readMasterStateEdge(env);
    const archive = Array.isArray(master.deletedArchive)
      ? [...(master.deletedArchive as Array<Record<string, unknown>>)]
      : [];
    const idx = archive.findIndex((a) => String(a?.archiveId || "") === archiveId);
    if (idx < 0) {
      return jsonResponse({ success: false, error: "العنصر غير موجود في الأرشيف." }, 404, request);
    }
    const [entry] = archive.splice(idx, 1);
    const category = String(entry?.category || "");
    const data = entry?.data;
    const nextState: Record<string, unknown> = { ...master, deletedArchive: archive };
    if (data && typeof data === "object" && Array.isArray(master[category])) {
      nextState[category] = [data, ...(master[category] as unknown[])];
    }
    await writeMasterStateEdge(env, nextState);
    return jsonResponse({ success: true, restored: entry, deletedArchive: archive }, 200, request);
  }

  // 9. POST /api/admin/ai-executive-brief (API key sent via header)
  if (route === "ai-executive-brief" && method === "POST") {
    const master = await readMasterStateEdge(env);
    const readiness = computeAccreditationReadinessEdge(master);
    const inv = Array.isArray(master.inventory) ? master.inventory : [];
    const handovers = Array.isArray(master.handovers) ? (master.handovers as Array<Record<string, unknown>>) : [];
    if (!env.GEMINI_API_KEY) {
      return jsonResponse(
        {
          success: true,
          model: "local_summary",
          readiness,
          brief:
            `• الجاهزية الكلية للاعتماد: ${readiness.overallPercent}%.\n` +
            `• الأصناف المسجلة بالمخزون: ${inv.length} صنف.\n` +
            `• تسليمات الشفت المسجلة: ${handovers.length} (منها ${readiness.handoversWithPhotos} موثّقة بالصور).\n` +
            `• لتفعيل التحليل التنفيذي المتقدم عبر Gemini على Cloudflare Pages، أضف GEMINI_API_KEY في متغيرات مشروع Pages.`,
        },
        200,
        request
      );
    }

    const prompt = [
      "أعد موجزاً تنفيذياً سريرياً وإدارياً مختصراً باللغة العربية لمدير المختبر (جمال عسيري):",
      `- جاهزية الاعتماد الكلية: ${readiness.overallPercent}%`,
      ...readiness.pillars.map((p) => `- ${p.label} (${p.standard}): ${p.score}% (${p.detail})`),
      `- عدد الأصناف بالمخزون: ${inv.length}`,
      `- عدد تسليمات الشفت: ${handovers.length} (منها ${readiness.handoversWithPhotos} موثقة بالصور)`,
      "أعطني 4 نقاط مركزة: أبرز خطر تشغيلي اليوم، تقليل الهدر، رفع جاهزية CAP/CBAHI، وخلاصة الشفتات.",
    ].join("\n");

    const aiRes = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": env.GEMINI_API_KEY,
        },
        body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }] }),
      }
    );
    const aiJson = (await aiRes.json().catch(() => ({}))) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    const reply = aiJson?.candidates?.[0]?.content?.parts?.[0]?.text || "تعذر توليد الموجز حالياً.";
    return jsonResponse({ success: true, brief: reply, model: "gemini-4-hydrogen", readiness }, 200, request);
  }

  return jsonResponse({ success: false, error: `Unknown admin edge route: /api/admin/${route}` }, 404, request);
};
