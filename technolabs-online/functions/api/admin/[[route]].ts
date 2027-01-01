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
  normalizeAdminControlsEdge,
  normalizeGovernanceEdge,
  readMasterStateEdge,
  recordEdgeLoginFailure,
  resolveAdminDisplayNameEdge,
  resolveOwnerEmailListEdge,
  revokeEdgeDeviceSessions,
  signAdminTokenEdge,
  signUserSessionEdge,
  stripProtectedEdgePatchKeys,
  timingSafeEqualStr,
  verifyAdminTokenEdge,
  verifyPasswordEdge,
  writeMasterStateEdge,
  type EdgeEnv,
  type EdgeOAuthLinkRecord,
  type EdgeTrustedGoogleDeviceRecord,
} from "../_governance";
import { buildAdminSecurityOverview, hashOtpWithSalt, maskEmail, OTP_MAX_ATTEMPTS, OTP_TTL_MS, randomHexId, verifyOtpWithSalt, type PendingOtpRecord, type Staff2FaProfile } from "../../../shared/securityAnalytics";
import { buildEmailOtpHtml, DEFAULT_RESEND_FROM, sendResendEmail } from "../../../shared/resendMailer";
import { generateNumericOtp } from "../../../shared/totp";
import { verifyOAuthIdToken } from "../../../shared/oauthVerifier";
import { computeSha256Hex } from "../../../shared/sha256Seal";
import firebaseConfig from "../../../firebase-applet-config.json";

const SNAPSHOTS_KV_KEY = "technolab_snapshots_v1";
const MAX_EDGE_SNAPSHOTS = 20;

interface EdgeSnapshotRecord {
  id: string;
  label: string;
  createdAt: string;
  createdBy: string;
  versionHash: string;
  sha256: string;
  sizeBytes: number;
  counts: {
    staff: number;
    inventory: number;
    devices: number;
    kpis: number;
    auditLogs: number;
  };
  state: Record<string, unknown>;
}

function normalizeWaPhoneEdge(raw: unknown, fallback = "966505610803"): string {
  const arabicMap: Record<string, string> = {
    "٠": "0", "١": "1", "٢": "2", "٣": "3", "٤": "4",
    "٥": "5", "٦": "6", "٧": "7", "٨": "8", "٩": "9",
  };
  const ascii = String(raw || "").replace(/[٠-٩]/g, (d) => arabicMap[d] || d);
  let digits = ascii.replace(/[^0-9]/g, "");
  if (digits.startsWith("00")) digits = digits.slice(2);
  if (digits.startsWith("96605") && digits.length === 13) digits = "966" + digits.slice(4);
  else if (/^05\d{8}$/.test(digits)) digits = "966" + digits.slice(1);
  else if (/^5\d{8}$/.test(digits)) digits = "966" + digits;
  return digits || fallback;
}

function maskSaudiPhoneEdge(phone: string): string {
  const clean = String(phone || "").replace(/\D/g, "");
  if (clean.length < 6) return "****";
  return `${clean.slice(0, 3)}****${clean.slice(-2)}`;
}

async function readSnapshotsEdge(env: EdgeEnv): Promise<EdgeSnapshotRecord[]> {
  if (!env.TECHNOLAB_KV) return [];
  const raw = await env.TECHNOLAB_KV.get(SNAPSHOTS_KV_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as EdgeSnapshotRecord[]) : [];
  } catch {
    return [];
  }
}

async function writeSnapshotsEdge(env: EdgeEnv, list: EdgeSnapshotRecord[]): Promise<void> {
  if (!env.TECHNOLAB_KV) return;
  await env.TECHNOLAB_KV.put(SNAPSHOTS_KV_KEY, JSON.stringify(list.slice(0, MAX_EDGE_SNAPSHOTS)));
}

function toSnapshotSummary(s: EdgeSnapshotRecord) {
  return {
    id: s.id,
    label: s.label,
    createdAt: s.createdAt,
    createdBy: s.createdBy,
    versionHash: s.versionHash,
    sha256: s.sha256,
    sizeBytes: s.sizeBytes,
    counts: s.counts,
  };
}

function computeFastHashEdge(text: string): string {
  let h = 2166136261;
  for (let i = 0; i < text.length; i += 1) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return `${(h >>> 0).toString(16).padStart(8, "0")}_${text.length.toString(16)}`;
}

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
    const controls = normalizeAdminControlsEdge(master.adminControls);
    const token = await signAdminTokenEdge(env, DEFAULT_ADMIN_EMP_ID);
    const sessionToken = await signUserSessionEdge(env, DEFAULT_ADMIN_EMP_ID, "admin");
    const cookies = buildSessionCookieList(request, { sessionToken, adminToken: token });
    return attachSetCookies(
      jsonResponse({ success: true, token, sessionToken, emp_id: DEFAULT_ADMIN_EMP_ID, controls }, 200, request),
      cookies
    );
  }

  // 1b. Unauthenticated Admin (32726) Self-Service Password Recovery Routes
  if (route === "password-recovery/status" && method === "GET") {
    const master = await readMasterStateEdge(env);
    const controls = normalizeAdminControlsEdge(master.adminControls);
    const ownerEmails = resolveOwnerEmailListEdge(env, master);
    const hasMeta = Boolean(env.WHATSAPP_API_TOKEN && env.WHATSAPP_PHONE_NUMBER_ID);
    const hasCallMeBot = Boolean(env.CALLMEBOT_APIKEY);
    const hasWebhook = Boolean(env.WHATSAPP_API_URL);
    const waConfigured = hasMeta || hasCallMeBot || hasWebhook;
    const recoveryKeyConfigured = String(env.ADMIN_RECOVERY_KEY || "").trim().length >= 6;
    let hasActiveOtp = false;
    if (env.TECHNOLAB_KV) {
      const rawOtp = await env.TECHNOLAB_KV.get("admin_recovery_otp_v1");
      if (rawOtp) {
        try {
          const rec = JSON.parse(rawOtp) as { expiresAtMs?: number; attempts?: number };
          hasActiveOtp = Number(rec.expiresAtMs || 0) > Date.now() && Number(rec.attempts || 0) < OTP_MAX_ATTEMPTS;
        } catch {}
      }
    }
    return jsonResponse(
      {
        success: true,
        adminEmpId: DEFAULT_ADMIN_EMP_ID,
        googleOwnerEnabled: true,
        maskedOwnerEmail: maskEmail(ownerEmails[0] || "alalkmy777@gmail.com"),
        whatsappGatewayConfigured: waConfigured,
        whatsappProviderLabel: hasMeta
          ? "Meta WhatsApp Cloud API"
          : hasCallMeBot
            ? "CallMeBot WhatsApp Gateway"
            : hasWebhook
              ? "Custom WhatsApp Webhook"
              : "Direct wa.me Push",
        maskedAdminPhone: maskSaudiPhoneEdge(controls.adminPhone),
        recoveryKeyConfigured,
        hasActiveOtp,
      },
      200,
      request
    );
  }

  if (route === "password-recovery/request" && method === "POST") {
    const clientIp = (request.headers.get("cf-connecting-ip") || "edge").trim();
    const reqLock = await checkEdgeLoginLockout(env, `admin_rec_req:${clientIp}`);
    if (reqLock.locked) {
      return jsonResponse(
        { success: false, retryAfterSec: reqLock.retryAfterSec, error: "تم إيقاف طلبات الاسترداد مؤقتاً." },
        429,
        request
      );
    }
    await recordEdgeLoginFailure(env, `admin_rec_req:${clientIp}`, 8, 900);
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const empId = String(body.emp_id || "").trim();
    const adminPhone = String(body.adminPhone || "").trim();
    if (empId !== DEFAULT_ADMIN_EMP_ID) {
      return jsonResponse(
        { success: false, error: "الاسترداد الذاتي عبر النظام مخصص لحساب مدير النظام (32726) فقط." },
        400,
        request
      );
    }
    const master = await readMasterStateEdge(env);
    const controls = normalizeAdminControlsEdge(master.adminControls);
    if (normalizeWaPhoneEdge(adminPhone, "") !== normalizeWaPhoneEdge(controls.adminPhone)) {
      return jsonResponse(
        { success: false, error: "رقم الجوال المدخل لا يطابق رقم جوال الأدمن المعتمد في النظام." },
        403,
        request
      );
    }
    const hasCallMeBot = Boolean(env.CALLMEBOT_APIKEY);
    const hasMeta = Boolean(env.WHATSAPP_API_TOKEN && env.WHATSAPP_PHONE_NUMBER_ID);
    const hasWebhook = Boolean(env.WHATSAPP_API_URL);
    if (!hasCallMeBot && !hasMeta && !hasWebhook) {
      return jsonResponse(
        {
          success: false,
          code: "WHATSAPP_GATEWAY_NOT_CONFIGURED",
          error: "بوابة الإرسال التلقائي لواتساب غير مفعّلة على الخادم حالياً. استخدم خيار «التحقق بحساب Google المالك» للاسترداد الفوري.",
        },
        400,
        request
      );
    }
    const otpCode = generateNumericOtp(6);
    const salt = randomHexId("adm_", 8);
    const hashHex = await hashOtpWithSalt(otpCode, salt);
    const nowMs = Date.now();
    if (env.TECHNOLAB_KV) {
      await env.TECHNOLAB_KV.put(
        "admin_recovery_otp_v1",
        JSON.stringify({ salt, hashHex, expiresAtMs: nowMs + OTP_TTL_MS, attempts: 0 }),
        { expirationTtl: 660 }
      );
    }
    const targetPhone = normalizeWaPhoneEdge(controls.adminPhone);
    const text = `*[TechnoLab]* رمز استرداد كلمة مرور الأدمن (32726): *${otpCode}*\nصالح لمدة 10 دقائق.`;
    let sent = false;
    try {
      if (hasMeta && env.WHATSAPP_API_TOKEN && env.WHATSAPP_PHONE_NUMBER_ID) {
        const res = await fetch(
          `https://graph.facebook.com/v20.0/${encodeURIComponent(env.WHATSAPP_PHONE_NUMBER_ID)}/messages`,
          {
            method: "POST",
            headers: { Authorization: `Bearer ${env.WHATSAPP_API_TOKEN}`, "Content-Type": "application/json" },
            body: JSON.stringify({ messaging_product: "whatsapp", to: targetPhone, type: "text", text: { body: text } }),
          }
        );
        sent = res.ok;
      } else if (hasCallMeBot && env.CALLMEBOT_APIKEY) {
        const res = await fetch(
          `https://api.callmebot.com/whatsapp.php?phone=${encodeURIComponent(targetPhone)}&text=${encodeURIComponent(text)}&apikey=${encodeURIComponent(env.CALLMEBOT_APIKEY)}`
        );
        sent = res.ok;
      } else if (hasWebhook && env.WHATSAPP_API_URL) {
        const res = await fetch(env.WHATSAPP_API_URL, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(env.WHATSAPP_API_TOKEN ? { Authorization: `Bearer ${env.WHATSAPP_API_TOKEN}` } : {}),
          },
          body: JSON.stringify({ phone: targetPhone, to: targetPhone, body: text }),
        });
        sent = res.ok;
      }
    } catch {
      sent = false;
    }
    if (!sent) {
      return jsonResponse(
        { success: false, error: "تعذر تسليم رمز التحقق عبر واتساب حالياً. استخدم التحقق بحساب Google المالك." },
        502,
        request
      );
    }
    return jsonResponse(
      {
        success: true,
        delivery: "whatsapp_gateway",
        maskedPhone: maskSaudiPhoneEdge(controls.adminPhone),
        expiresInSeconds: Math.floor(OTP_TTL_MS / 1000),
        message: `تم إرسال رمز تحقق مكون من 6 أرقام إلى جوال الأدمن المسجل (${maskSaudiPhoneEdge(controls.adminPhone)}).`,
      },
      200,
      request
    );
  }

  if (route === "password-recovery/verify" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const empId = String(body.emp_id || "").trim();
    const recMethod = String(body.method || "").trim();
    const newPassword = String(body.newPassword || "").trim();
    const confirmPassword = String(body.confirmPassword || "").trim();
    if (empId !== DEFAULT_ADMIN_EMP_ID) {
      return jsonResponse({ success: false, error: "إعادة تعيين كلمة مرور الأدمن محصورة بالرقم الوظيفي (32726) فقط." }, 403, request);
    }
    if (newPassword.length < 6 || newPassword !== confirmPassword) {
      return jsonResponse({ success: false, error: "كلمة المرور يجب أن تكون 6 خانات على الأقل ومتطابقة مع التأكيد." }, 400, request);
    }
    const master = await readMasterStateEdge(env);
    let methodLabel = "";
    if (recMethod === "google_owner") {
      const idToken = String(body.firebaseIdToken || "").trim();
      if (!idToken) {
        return jsonResponse({ success: false, error: "يرجى إتمام التحقق عبر حساب Google المالك أولاً." }, 400, request);
      }
      const identity = await verifyOAuthIdToken(idToken, {
        expectedProvider: "google",
        firebaseProjectId: env.FIREBASE_PROJECT_ID || firebaseConfig.projectId,
        googleClientIds: [env.GOOGLE_OAUTH_CLIENT_ID || "", firebaseConfig.oAuthClientId].filter(Boolean),
      });
      const ownerEmails = resolveOwnerEmailListEdge(env, master);
      if (!identity.valid || !identity.emailVerified || !identity.email || !ownerEmails.includes(identity.email.toLowerCase())) {
        return jsonResponse({ success: false, error: "حساب Google المستخدم لا يطابق بريد مالك النظام المعتمد." }, 403, request);
      }
      methodLabel = `حساب Google المالك (${maskEmail(identity.email)})`;
    } else if (recMethod === "whatsapp_otp") {
      const otpCode = String(body.otpCode || "").trim();
      const rawOtp = env.TECHNOLAB_KV ? await env.TECHNOLAB_KV.get("admin_recovery_otp_v1") : null;
      if (!rawOtp) {
        return jsonResponse({ success: false, error: "رمز التحقق منتهي الصلاحية أو غير موجود." }, 401, request);
      }
      let rec: { salt: string; hashHex: string; expiresAtMs: number; attempts: number };
      try {
        rec = JSON.parse(rawOtp) as { salt: string; hashHex: string; expiresAtMs: number; attempts: number };
      } catch {
        return jsonResponse({ success: false, error: "سجل رمز التحقق غير صالح. اطلب رمزاً جديداً." }, 401, request);
      }
      if (rec.expiresAtMs <= Date.now() || rec.attempts >= OTP_MAX_ATTEMPTS) {
        return jsonResponse({ success: false, error: "انتهت صلاحية رمز التحقق." }, 401, request);
      }
      const ok = await verifyOtpWithSalt(otpCode, rec.salt, rec.hashHex);
      if (!ok) {
        if (env.TECHNOLAB_KV) {
          await env.TECHNOLAB_KV.put(
            "admin_recovery_otp_v1",
            JSON.stringify({ ...rec, attempts: rec.attempts + 1 }),
            { expirationTtl: 660 }
          );
        }
        return jsonResponse({ success: false, error: "رمز التحقق غير صحيح." }, 401, request);
      }
      if (env.TECHNOLAB_KV && typeof env.TECHNOLAB_KV.delete === "function") {
        await env.TECHNOLAB_KV.delete("admin_recovery_otp_v1").catch(() => {});
      }
      methodLabel = "رمز تحقق OTP عبر واتساب الأدمن";
    } else if (recMethod === "recovery_key") {
      const clientIp = (request.headers.get("cf-connecting-ip") || "edge").trim();
      const rkLock = await checkEdgeLoginLockout(env, `admin_rec_key:${clientIp}`);
      if (rkLock.locked) {
        return jsonResponse(
          { success: false, retryAfterSec: rkLock.retryAfterSec, error: "تم قفل التحقق بمفتاح الاسترداد مؤقتاً." },
          429,
          request
        );
      }
      const recoveryKey = String(body.recoveryKey || "").trim();
      const expectedKey = String(env.ADMIN_RECOVERY_KEY || "").trim();
      if (expectedKey.length < 6 || !(await timingSafeEqualStr(recoveryKey, expectedKey))) {
        await recordEdgeLoginFailure(env, `admin_rec_key:${clientIp}`, 5, 900);
        return jsonResponse({ success: false, error: "مفتاح الاسترداد السري غير صحيح." }, 401, request);
      }
      methodLabel = "مفتاح الاسترداد السري (ADMIN_RECOVERY_KEY)";
    } else {
      return jsonResponse({ success: false, error: "طريقة الاسترداد غير مدعومة." }, 400, request);
    }

    const savedPwds = (
      master.staffPasswords && typeof master.staffPasswords === "object" ? { ...master.staffPasswords } : {}
    ) as Record<string, string>;
    savedPwds[DEFAULT_ADMIN_EMP_ID] = await hashPasswordEdge(newPassword);
    const adminName = resolveAdminDisplayNameEdge(master);
    const existingLogs = Array.isArray(master.auditLogs) ? (master.auditLogs as Array<Record<string, unknown>>) : [];
    await writeMasterStateEdge(env, {
      ...master,
      staffPasswords: savedPwds,
      auditLogs: [
        {
          user: `${adminName} (${DEFAULT_ADMIN_EMP_ID}) [RECOVERY]`,
          action: `إعادة تعيين كلمة مرور الأدمن عبر ${methodLabel}`,
          time: new Date().toLocaleString("en-GB"),
        },
        ...existingLogs.slice(0, 299),
      ],
    });
    const token = await signAdminTokenEdge(env, DEFAULT_ADMIN_EMP_ID);
    const sessionToken = await signUserSessionEdge(env, DEFAULT_ADMIN_EMP_ID, "admin");
    const controls = normalizeAdminControlsEdge(master.adminControls);
    const cookies = buildSessionCookieList(request, { sessionToken, adminToken: token });
    return attachSetCookies(
      jsonResponse(
        {
          success: true,
          token,
          sessionToken,
          emp_id: DEFAULT_ADMIN_EMP_ID,
          controls,
          message: "تم التحقق من هويتك وتعيين كلمة المرور الجديدة لحساب الأدمن (32726) بنجاح.",
        },
        200,
        request
      ),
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
    let sessions: Array<Record<string, unknown>> = [];
    if (env.TECHNOLAB_KV) {
      const raw = await env.TECHNOLAB_KV.get("active_sessions_v1");
      if (raw) {
        try {
          const parsed = JSON.parse(raw) as Array<Record<string, unknown>>;
          const cutoff = Date.now() - 5 * 60 * 1000;
          sessions = parsed.filter((s) => Number(s?.lastSeenMs || 0) >= cutoff);
        } catch {}
      }
    }
    return jsonResponse({ success: true, governance, readiness, sessions }, 200, request);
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
    const safeArchive = Array.isArray(master.deletedArchive)
      ? (master.deletedArchive as Array<Record<string, unknown>>).map((entry) => {
          if (!entry || typeof entry !== "object") return entry;
          const cleanEntry: Record<string, unknown> = { ...entry };
          if (cleanEntry.data && typeof cleanEntry.data === "object") {
            const cleanData: Record<string, unknown> = { ...(cleanEntry.data as Record<string, unknown>) };
            delete cleanData._savedPassword;
            cleanEntry.data = cleanData;
          }
          return cleanEntry;
        })
      : [];
    return jsonResponse(
      {
        success: true,
        controls: normalizeAdminControlsEdge(master.adminControls || { adminDisplayName: master.adminDisplayName }),
        deletedArchive: safeArchive,
      },
      200,
      request
    );
  }

  if (route === "controls" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const prevControls = normalizeAdminControlsEdge(
      master.adminControls || { adminDisplayName: master.adminDisplayName }
    );
    const nextControls = normalizeAdminControlsEdge({ ...prevControls, ...body });
    const staffList = Array.isArray(master.staff)
      ? (master.staff as Array<Record<string, unknown>>).map((s) =>
          String(s?.emp_id || "").trim() === DEFAULT_ADMIN_EMP_ID
            ? { ...s, name: nextControls.adminDisplayName, phone: nextControls.adminPhone }
            : s
        )
      : [];
    const existingLogs = Array.isArray(master.auditLogs) ? (master.auditLogs as Array<Record<string, unknown>>) : [];
    const waAdmin = normalizeWaPhoneEdge(nextControls.adminPhone, "966505610803");
    const waLab = normalizeWaPhoneEdge(nextControls.labPhone, "966543296054");
    await writeMasterStateEdge(env, {
      ...master,
      staff: staffList,
      adminDisplayName: nextControls.adminDisplayName,
      adminPhone: nextControls.adminPhone,
      labPhone: nextControls.labPhone,
      waTargetPhone: nextControls.waRoutingMode === "lab" ? waLab : waAdmin,
      waLabPhone: waLab,
      adminControls: nextControls,
      auditLogs: [
        {
          user: `${nextControls.adminDisplayName} (${DEFAULT_ADMIN_EMP_ID}) [ADMIN]`,
          action: `تحديث إعدادات التواصل والاسم العام (${nextControls.adminDisplayName} · الأدمن: ${nextControls.adminPhone} · المختبر: ${nextControls.labPhone})`,
          time: new Date().toLocaleString("en-GB"),
        },
        ...existingLogs.slice(0, 299),
      ],
    });
    return jsonResponse({ success: true, controls: nextControls }, 200, request);
  }

  // 4b. POST /api/admin/whatsapp/dispatch
  if (route === "whatsapp/dispatch" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const controls = normalizeAdminControlsEdge(master.adminControls || { adminDisplayName: master.adminDisplayName });
    const target = String(body.target || controls.waRoutingMode || "both");
    const title = String(body.title || "تنبيه إداري من TechnoLabs Pro").trim();
    const message = String(
      body.message ||
        `رسالة مباشرة من لوحة تحكم الإدارة (${controls.adminDisplayName} - ${DEFAULT_ADMIN_EMP_ID})\nجوال الأدمن: ${controls.adminPhone}\nجوال المختبر: ${controls.labPhone}`
    ).trim();
    const phones: Array<{ label: string; phone: string }> = [];
    if (target === "admin" || target === "both") phones.push({ label: "جوال الأدمن", phone: controls.adminPhone });
    if (target === "lab" || target === "both") phones.push({ label: "جوال المختبر", phone: controls.labPhone });
    const results = phones.map((entry) => {
      const normalized = normalizeWaPhoneEdge(entry.phone);
      const waMeUrl = `https://wa.me/${normalized}?text=${encodeURIComponent(`*${title}*\n\n${message}`)}`;
      return {
        label: entry.label,
        phone: entry.phone,
        log: {
          id: `wa_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          timestamp: new Date().toISOString(),
          recipientPhone: normalized,
          status: "SIMULATED",
          waMeUrl,
        },
      };
    });
    return jsonResponse({ success: true, results }, 200, request);
  }

  // 4c. Snapshots (GET / POST / restore / restore-partial / DELETE)
  if (route === "snapshots" && method === "GET") {
    const list = await readSnapshotsEdge(env);
    return jsonResponse({ success: true, snapshots: list.map(toSnapshotSummary) }, 200, request);
  }

  if (route === "snapshots" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const adminName = resolveAdminDisplayNameEdge(master);
    const serialized = JSON.stringify(master);
    const sha256 = await computeSha256Hex(serialized);
    const snap: EdgeSnapshotRecord = {
      id: randomHexId("snp_"),
      label: String(body.label || `نقطة استعادة — ${new Date().toLocaleTimeString("en-GB")}`).trim().slice(0, 120),
      createdAt: new Date().toISOString(),
      createdBy: String(body.createdBy || `${adminName} (${DEFAULT_ADMIN_EMP_ID})`),
      versionHash: computeFastHashEdge(serialized),
      sha256,
      sizeBytes: serialized.length,
      counts: {
        staff: Array.isArray(master.staff) ? master.staff.length : 0,
        inventory: Array.isArray(master.inventory) ? master.inventory.length : 0,
        devices: Array.isArray(master.devices) ? master.devices.length : 0,
        kpis: Array.isArray(master.qualityKpis)
          ? master.qualityKpis.length
          : Array.isArray(master.kpis)
            ? master.kpis.length
            : 0,
        auditLogs: Array.isArray(master.auditLogs) ? master.auditLogs.length : 0,
      },
      state: master,
    };
    const existing = await readSnapshotsEdge(env);
    const next = [snap, ...existing].slice(0, MAX_EDGE_SNAPSHOTS);
    await writeSnapshotsEdge(env, next);
    return jsonResponse(
      { success: true, snapshot: toSnapshotSummary(snap), snapshots: next.map(toSnapshotSummary) },
      200,
      request
    );
  }

  if (route.startsWith("snapshots/") && method === "POST" && route.endsWith("/restore")) {
    const id = decodeURIComponent(route.slice("snapshots/".length, -"/restore".length));
    const list = await readSnapshotsEdge(env);
    const found = list.find((s) => s.id === id);
    if (!found) return jsonResponse({ success: false, error: "نقطة الاستعادة غير موجودة." }, 404, request);
    const live = await readMasterStateEdge(env);
    const mergedRestore: Record<string, unknown> = { ...found.state };
    for (const secKey of ["_deviceSessions", "_trustedGoogleDevices", "_pendingOtps", "_tokenVersions"] as const) {
      if (secKey in live) {
        mergedRestore[secKey] = live[secKey];
      } else {
        delete mergedRestore[secKey];
      }
    }
    await writeMasterStateEdge(env, mergedRestore);
    return jsonResponse({ success: true, snapshot: toSnapshotSummary(found) }, 200, request);
  }

  if (route.startsWith("snapshots/") && method === "POST" && route.endsWith("/restore-partial")) {
    const id = decodeURIComponent(route.slice("snapshots/".length, -"/restore-partial".length));
    const body = (await request.json().catch(() => ({}))) as { sections?: string[] };
    const sections = Array.isArray(body.sections) ? body.sections : [];
    const list = await readSnapshotsEdge(env);
    const found = list.find((s) => s.id === id);
    if (!found) return jsonResponse({ success: false, error: "نقطة الاستعادة غير موجودة." }, 404, request);
    const master = await readMasterStateEdge(env);
    const sectionKeyMap: Record<string, string[]> = {
      inventory: ["inventory", "dispenseLogs", "poOrders"],
      staff: ["staff", "staffPasswords"],
      devices: ["devices"],
      fridges: ["fridges", "biosafetyLogs"],
      quality: ["qualityKpis", "kpis", "capaLogs", "lotVerifications"],
      clinical: ["criticalLogs", "bloodBankUnits", "refRanges"],
      handovers: ["handovers", "shifts", "tasks"],
      policies: ["policies"],
      governance: ["accessGovernance", "adminControls", "adminDisplayName"],
    };
    const nextState: Record<string, unknown> = { ...master };
    const restoredSections: string[] = [];
    for (const sec of sections) {
      const keys = sectionKeyMap[sec];
      if (!keys) continue;
      for (const k of keys) {
        if (k in found.state) nextState[k] = found.state[k];
      }
      restoredSections.push(sec);
    }
    await writeMasterStateEdge(env, nextState);
    return jsonResponse({ success: true, restoredSections }, 200, request);
  }

  if (route.startsWith("snapshots/") && method === "DELETE") {
    const id = decodeURIComponent(route.slice("snapshots/".length));
    const list = await readSnapshotsEdge(env);
    const next = list.filter((s) => s.id !== id);
    await writeSnapshotsEdge(env, next);
    return jsonResponse({ success: true, snapshots: next.map(toSnapshotSummary) }, 200, request);
  }

  // 4d. POST /api/admin/restore-json
  if (route === "restore-json" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const rawState =
      body.masterState && typeof body.masterState === "object"
        ? (body.masterState as Record<string, unknown>)
        : body.state && typeof body.state === "object"
          ? (body.state as Record<string, unknown>)
          : body.master_state && typeof body.master_state === "object"
            ? (body.master_state as Record<string, unknown>)
            : body;
    const cleaned = stripProtectedEdgePatchKeys(rawState, true);
    const master = await readMasterStateEdge(env);
    const nextState = { ...master, ...cleaned };
    await writeMasterStateEdge(env, nextState);
    return jsonResponse({ success: true, updatedAt: new Date().toISOString() }, 200, request);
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
      const target = staff.find((s) => String(s.emp_id || "").trim() === empId);
      const nextStaff = staff.filter((s) => String(s.emp_id || "").trim() !== empId);
      const nextArchive = Array.isArray(master.deletedArchive)
        ? [...(master.deletedArchive as Array<Record<string, unknown>>)]
        : [];
      if (target) {
        nextArchive.unshift({
          archiveId: `DEL_${Date.now()}_${Math.floor(Math.random() * 10000)}`,
          category: "staff",
          categoryLabel: "بيانات موظف",
          title: `${target.name || empId} (${empId}) — ${target.section || "LAB"}`,
          data: { ...target, _savedPassword: savedPwds[empId] || "" },
          deletedBy: `${resolveAdminDisplayNameEdge(master)} (${DEFAULT_ADMIN_EMP_ID}) [ADMIN]`,
          deletedByEmpId: DEFAULT_ADMIN_EMP_ID,
          deletedAt: new Date().toLocaleString("en-GB"),
          deletedIso: new Date().toISOString(),
        });
      }
      delete savedPwds[empId];
      const nextDeviceSessions = revokeEdgeDeviceSessions(master._deviceSessions, { empId });
      const nextTokenVersions = bumpEdgeTokenVersion(master._tokenVersions, empId);
      const nextTrusted = Array.isArray(master._trustedGoogleDevices)
        ? (master._trustedGoogleDevices as Array<Record<string, unknown>>).map((d) =>
            d && String(d.empId || "") === empId ? { ...d, revoked: true } : d
          )
        : master._trustedGoogleDevices;
      let nextOAuthLinks = master._oauthLinks;
      if (master._oauthLinks && typeof master._oauthLinks === "object") {
        const filteredLinks: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(master._oauthLinks as Record<string, { empId?: string }>)) {
          if (v && v.empId !== empId) filteredLinks[k] = v;
        }
        nextOAuthLinks = filteredLinks;
      }
      await writeMasterStateEdge(env, {
        ...master,
        staff: nextStaff,
        staffPasswords: savedPwds,
        deletedArchive: nextArchive,
        _deviceSessions: nextDeviceSessions,
        _tokenVersions: nextTokenVersions,
        _trustedGoogleDevices: nextTrusted,
        _oauthLinks: nextOAuthLinks,
      });
      const safeArchive = nextArchive.map((entry) => {
        if (!entry || typeof entry !== "object") return entry;
        const cleanEntry: Record<string, unknown> = { ...entry };
        if (cleanEntry.data && typeof cleanEntry.data === "object") {
          const cleanData: Record<string, unknown> = { ...(cleanEntry.data as Record<string, unknown>) };
          delete cleanData._savedPassword;
          cleanEntry.data = cleanData;
        }
        return cleanEntry;
      });
      return jsonResponse({ success: true, staff: nextStaff, deletedArchive: safeArchive }, 200, request);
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
    const adminName = resolveAdminDisplayNameEdge(master);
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
        createdBy: `${adminName} (32726)`,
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
    let nextTokenVersions = master._tokenVersions;
    if (revokeAll) {
      const staffList = Array.isArray(master.staff) ? (master.staff as Array<Record<string, unknown>>) : [];
      for (const s of staffList) {
        const eid = String(s?.emp_id || "").trim();
        if (eid && eid !== DEFAULT_ADMIN_EMP_ID) {
          nextTokenVersions = bumpEdgeTokenVersion(nextTokenVersions, eid);
        }
      }
    } else {
      nextTokenVersions = bumpEdgeTokenVersion(nextTokenVersions, targetEmpId);
    }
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
    const rawData = entry?.data;
    const nextState: Record<string, unknown> = { ...master, deletedArchive: archive };
    const nextPasswords =
      master.staffPasswords && typeof master.staffPasswords === "object"
        ? { ...(master.staffPasswords as Record<string, string>) }
        : {};
    let restoredTitle = String(entry?.title || category || "عنصر مستعاد");

    if (rawData && typeof rawData === "object") {
      const dataObj = { ...(rawData as Record<string, unknown>) };
      if (category === "staff") {
        const savedPwd = typeof dataObj._savedPassword === "string" ? dataObj._savedPassword : "";
        delete dataObj._savedPassword;
        const staffArr = Array.isArray(master.staff) ? [...(master.staff as Array<Record<string, unknown>>)] : [];
        const empKey = String(dataObj.emp_id || "").trim();
        if (empKey && !staffArr.some((s) => String(s?.emp_id || "").trim() === empKey)) {
          staffArr.push(dataObj);
        }
        nextState.staff = staffArr;
        if (empKey && savedPwd) {
          nextPasswords[empKey] = savedPwd;
          nextState.staffPasswords = nextPasswords;
        }
        restoredTitle = String(dataObj.name || empKey || restoredTitle);
      } else if (category === "device" || category === "devices") {
        const devicesArr = Array.isArray(master.devices) ? [...(master.devices as unknown[])] : [];
        devicesArr.unshift(dataObj);
        nextState.devices = devicesArr;
        restoredTitle = String(dataObj.name || restoredTitle);
      } else if (category === "task" || category === "tasks") {
        const tasksArr = Array.isArray(master.tasks) ? [...(master.tasks as unknown[])] : [];
        tasksArr.unshift(dataObj);
        nextState.tasks = tasksArr;
        restoredTitle = String(dataObj.title || dataObj.name || restoredTitle);
      } else if (Array.isArray(master[category])) {
        nextState[category] = [dataObj, ...(master[category] as unknown[])];
      }
    }
    await writeMasterStateEdge(env, nextState);
    const safeArchive = archive.map((a) => {
      if (!a || typeof a !== "object") return a;
      const cleanEntry: Record<string, unknown> = { ...a };
      if (cleanEntry.data && typeof cleanEntry.data === "object") {
        const cleanData: Record<string, unknown> = { ...(cleanEntry.data as Record<string, unknown>) };
        delete cleanData._savedPassword;
        cleanEntry.data = cleanData;
      }
      return cleanEntry;
    });
    return jsonResponse(
      { success: true, restored: entry, restoredTitle, deletedArchive: safeArchive },
      200,
      request
    );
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

  // 10. GET /api/admin/security/overview — Google emails, Employee IDs, Visit Logs + Duration, 2FA, Active/Activated Accounts
  if (route === "security/overview" && method === "GET") {
    const master = await readMasterStateEdge(env);
    let activeSessions: Array<Record<string, unknown>> = [];
    if (env.TECHNOLAB_KV) {
      const raw = await env.TECHNOLAB_KV.get("active_sessions_v1");
      if (raw) {
        try {
          activeSessions = JSON.parse(raw) as Array<Record<string, unknown>>;
        } catch {}
      }
    }
    const overview = buildAdminSecurityOverview(master, activeSessions, {
      resendConfigured: Boolean(String(env.RESEND_API_KEY || "").trim()),
      resendFromEmail: String(env.RESEND_FROM_EMAIL || DEFAULT_RESEND_FROM).trim() || DEFAULT_RESEND_FROM,
    });
    return jsonResponse({ success: true, ...overview }, 200, request);
  }

  // 11. POST /api/admin/security/action — Admin Override (direct password reset, email reset, activate/deactivate, reset 2FA, revoke trusted Google device, test Resend)
  if (route === "security/action" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const action = String(body.action || "").trim();
    const master = await readMasterStateEdge(env);
    const resendFrom = String(env.RESEND_FROM_EMAIL || DEFAULT_RESEND_FROM).trim() || DEFAULT_RESEND_FROM;
    const staffList = Array.isArray(master.staff)
      ? (master.staff as Array<Record<string, unknown>>)
      : [];
    const profiles: Record<string, Staff2FaProfile> =
      master._staff2fa && typeof master._staff2fa === "object"
        ? { ...(master._staff2fa as Record<string, Staff2FaProfile>) }
        : {};

    const resolveEmail = (empId: string): string => {
      if (profiles[empId]?.linkedGoogleEmail) return String(profiles[empId].linkedGoogleEmail).trim().toLowerCase();
      const oauthLinks = (master._oauthLinks && typeof master._oauthLinks === "object" ? master._oauthLinks : {}) as Record<string, EdgeOAuthLinkRecord>;
      for (const l of Object.values(oauthLinks)) {
        if (l?.empId === empId && l.email) return String(l.email).trim().toLowerCase();
      }
      const m = staffList.find((s) => String(s.emp_id || "").trim() === empId);
      const raw = String(m?.email || "").trim().toLowerCase();
      if (raw && raw !== "-" && raw.includes("@")) return raw;
      if (empId === DEFAULT_ADMIN_EMP_ID) return String(env.ADMIN_OWNER_EMAIL || "alalkmy777@gmail.com").trim().toLowerCase();
      return "";
    };

    if (action === "reset_password_direct") {
      const empId = String(body.emp_id || "").trim();
      const newPassword = String(body.newPassword || "").trim();
      const notifyEmail = Boolean(body.notifyEmail);
      if (!empId || newPassword.length < 6) {
        return jsonResponse({ success: false, error: "الرقم الوظيفي وكلمة مرور من 6 خانات على الأقل مطلوبان." }, 400, request);
      }
      const savedPwds = (master.staffPasswords && typeof master.staffPasswords === "object" ? { ...master.staffPasswords } : {}) as Record<string, string>;
      savedPwds[empId] = await hashPasswordEdge(newPassword);
      const nextSessions = empId === DEFAULT_ADMIN_EMP_ID ? master._deviceSessions : revokeEdgeDeviceSessions(master._deviceSessions, { empId });
      const nextTokenVersions = empId === DEFAULT_ADMIN_EMP_ID ? master._tokenVersions : bumpEdgeTokenVersion(master._tokenVersions, empId);
      await writeMasterStateEdge(env, {
        ...master,
        staffPasswords: savedPwds,
        _deviceSessions: nextSessions,
        _tokenVersions: nextTokenVersions,
      });

      let emailSent = false;
      const targetEmail = resolveEmail(empId);
      if (notifyEmail && targetEmail) {
        const m = staffList.find((s) => String(s.emp_id || "").trim() === empId);
        const mail = buildEmailOtpHtml({
          recipientName: String(m?.name || empId),
          empId,
          purpose: "admin_reset_notice",
        });
        const sr = await sendResendEmail({
          apiKey: env.RESEND_API_KEY,
          from: resendFrom,
          to: targetEmail,
          subject: mail.subject,
          html: mail.html,
        });
        emailSent = sr.sent;
      }
      return jsonResponse({ success: true, emp_id: empId, emailSent, message: `تم تحديث كلمة مرور الموظف (${empId}) بنجاح.` }, 200, request);
    }

    if (action === "send_reset_email") {
      const empId = String(body.emp_id || "").trim();
      const targetEmail = resolveEmail(empId);
      if (!empId || !targetEmail) {
        return jsonResponse({ success: false, error: "لا يوجد بريد إلكتروني مرتبط بهذا الموظف." }, 400, request);
      }
      const m = staffList.find((s) => String(s.emp_id || "").trim() === empId);
      const otpCode = generateNumericOtp(6);
      const salt = randomHexId("ar_", 8);
      const hashHex = await hashOtpWithSalt(otpCode, salt);
      const nowMs = Date.now();
      const rec: PendingOtpRecord = {
        id: randomHexId("otpa_"),
        purpose: "password_reset",
        empId,
        email: targetEmail,
        salt,
        hashHex,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + OTP_TTL_MS,
        attempts: 0,
        maxAttempts: OTP_MAX_ATTEMPTS,
      };
      const existingOtps = Array.isArray(master._pendingOtps)
        ? (master._pendingOtps as PendingOtpRecord[]).filter((o) => o && o.expiresAtMs > nowMs && !(o.empId === empId && o.purpose === "password_reset"))
        : [];
      await writeMasterStateEdge(env, { ...master, _pendingOtps: [rec, ...existingOtps].slice(0, 200) });

      const mail = buildEmailOtpHtml({
        recipientName: String(m?.name || empId),
        empId,
        otpCode,
        purpose: "password_reset",
        expiresMinutes: 10,
      });
      const sendRes = await sendResendEmail({
        apiKey: env.RESEND_API_KEY,
        from: resendFrom,
        to: targetEmail,
        subject: mail.subject,
        html: mail.html,
      });
      return jsonResponse({ success: sendRes.sent, sent: sendRes.sent, configured: sendRes.configured, to: targetEmail, error: sendRes.error }, sendRes.sent ? 200 : 400, request);
    }

    if (action === "toggle_activated") {
      const empId = String(body.emp_id || "").trim();
      const activated = Boolean(body.activated);
      if (!empId || empId === DEFAULT_ADMIN_EMP_ID) {
        return jsonResponse({ success: false, error: "حساب الأدمن مفعّل دائماً." }, 400, request);
      }
      const prev = profiles[empId] || { empId, activated: false, emailOtpEnabled: false, totpEnabled: false };
      profiles[empId] = {
        ...prev,
        activated,
        ...(activated ? { activatedAt: prev.activatedAt || new Date().toISOString() } : {}),
      };
      await writeMasterStateEdge(env, { ...master, _staff2fa: profiles });
      return jsonResponse({ success: true, emp_id: empId, activated }, 200, request);
    }

    if (action === "reset_2fa") {
      const empId = String(body.emp_id || "").trim();
      if (!empId || empId === DEFAULT_ADMIN_EMP_ID) {
        return jsonResponse({ success: false, error: "لا يمكن تصفير 2FA لحساب الأدمن من هنا." }, 400, request);
      }
      const prev = profiles[empId] || { empId, activated: false, emailOtpEnabled: false, totpEnabled: false };
      profiles[empId] = {
        empId,
        activated: false,
        emailOtpEnabled: false,
        totpEnabled: false,
        linkedGoogleEmail: prev.linkedGoogleEmail,
      };
      await writeMasterStateEdge(env, { ...master, _staff2fa: profiles });
      return jsonResponse({ success: true, emp_id: empId, message: "تم تصفير التحقق الثنائي — سيُطلب من الموظف التفعيل عند الدخول القادم." }, 200, request);
    }

    if (action === "revoke_google_device") {
      const gateId = String(body.gateId || "").trim();
      const empId = String(body.emp_id || "").trim();
      const list = Array.isArray(master._trustedGoogleDevices)
        ? (master._trustedGoogleDevices as EdgeTrustedGoogleDeviceRecord[])
        : [];
      const next = list.map((d) => {
        if (!d) return d;
        if (gateId && d.gateId === gateId) return { ...d, revoked: true };
        if (empId && d.empId === empId && !d.adminBypass) return { ...d, revoked: true };
        return d;
      });
      await writeMasterStateEdge(env, { ...master, _trustedGoogleDevices: next });
      return jsonResponse({ success: true, message: "تم إلغاء توثيق الجهاز الموثوق." }, 200, request);
    }

    if (action === "test_resend_email") {
      const recipientEmail = String(body.recipientEmail || env.ADMIN_OWNER_EMAIL || "").trim();
      const mail = buildEmailOtpHtml({
        recipientName: "Jamal Asiri (Admin)",
        empId: DEFAULT_ADMIN_EMP_ID,
        purpose: "test",
      });
      const sendRes = await sendResendEmail({
        apiKey: env.RESEND_API_KEY,
        from: resendFrom,
        to: recipientEmail,
        subject: mail.subject,
        html: mail.html,
      });
      return jsonResponse({ success: sendRes.sent, ...sendRes }, sendRes.sent ? 200 : 400, request);
    }

    return jsonResponse({ success: false, error: `Unknown security action: ${action}` }, 400, request);
  }

  return jsonResponse({ success: false, error: `Unknown admin edge route: /api/admin/${route}` }, 404, request);
};
