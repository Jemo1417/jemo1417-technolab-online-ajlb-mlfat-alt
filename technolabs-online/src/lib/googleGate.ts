import {
  browserLocalPersistence,
  getRedirectResult,
  GoogleAuthProvider,
  setPersistence,
  signInWithPopup,
  signInWithRedirect,
} from "firebase/auth";
import { firebaseAuth } from "./googleDrive";
import {
  detectFriendlyDeviceName,
  getOrCreateDeviceId,
  getSessionAuthHeaders,
  savePersistentSession,
  type ActiveAuthSnapshot,
  type PersistentSessionPayload,
} from "./authHeaders";

const GOOGLE_GATE_STORAGE_KEY = "technolab_google_gate_v1";
const PENDING_GATE_REDIRECT_KEY = "technolab_pending_gate_redirect_v1";

export interface StoredGoogleGateInfo {
  gateToken: string;
  gateId: string;
  googleEmail: string;
  googleName: string;
  googlePicture?: string;
  adminBypass?: boolean;
  empId?: string;
  visitId?: string;
}

export interface GateCheckResult {
  allowed: boolean;
  trustedDevice: boolean;
  adminBypass?: boolean;
  gate?: StoredGoogleGateInfo;
  redirecting?: boolean;
  error?: string;
  adminSession?: {
    snapshot: ActiveAuthSnapshot;
    token: string;
    adminToken: string;
  };
}

function getLocalStorageSafe(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

export function readStoredGoogleGate(): StoredGoogleGateInfo | null {
  try {
    const raw = getLocalStorageSafe()?.getItem(GOOGLE_GATE_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as StoredGoogleGateInfo;
    if (!parsed || typeof parsed.googleEmail !== "string") return null;
    return parsed;
  } catch {
    return null;
  }
}

export function saveStoredGoogleGate(info: StoredGoogleGateInfo): void {
  try {
    getLocalStorageSafe()?.setItem(GOOGLE_GATE_STORAGE_KEY, JSON.stringify(info));
  } catch {
    // Ignore quota errors
  }
}

export function clearStoredGoogleGate(): void {
  try {
    getLocalStorageSafe()?.removeItem(GOOGLE_GATE_STORAGE_KEY);
  } catch {
    // Ignore errors
  }
}

export function getGoogleGateHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const gate = readStoredGoogleGate();
  return {
    ...extra,
    ...(gate?.gateToken ? { "x-google-gate-token": gate.gateToken } : {}),
  };
}

function isPopupFallbackError(err: unknown): boolean {
  const code = (err as { code?: string })?.code || "";
  return (
    code === "auth/popup-blocked" ||
    code === "auth/operation-not-supported-in-this-environment" ||
    code === "auth/cancelled-popup-request"
  );
}

export async function checkGoogleGateStatus(startVisit = true): Promise<GateCheckResult> {
  const stored = readStoredGoogleGate();
  try {
    const qs = new URLSearchParams();
    if (startVisit) qs.set("startVisit", "1");
    if (stored?.visitId && !startVisit) qs.set("visitId", stored.visitId);
    const res = await fetch(`/api/auth/gate/status?${qs.toString()}`, {
      method: "GET",
      credentials: "include",
      cache: "no-store",
      headers: getGoogleGateHeaders(getSessionAuthHeaders()),
    });
    if (!res.ok) {
      return { allowed: false, trustedDevice: false };
    }
    const data = (await res.json().catch(() => ({}))) as {
      allowed?: boolean;
      trustedDevice?: boolean;
      adminBypass?: boolean;
      gateId?: string;
      googleEmail?: string;
      googleName?: string;
      googlePicture?: string;
      empId?: string;
      visitId?: string;
    };
    if (!data.allowed) {
      clearStoredGoogleGate();
      return { allowed: false, trustedDevice: false };
    }
    const nextGate: StoredGoogleGateInfo = {
      gateToken: stored?.gateToken || "",
      gateId: data.gateId || stored?.gateId || "",
      googleEmail: data.googleEmail || stored?.googleEmail || "",
      googleName: data.googleName || stored?.googleName || "",
      googlePicture: data.googlePicture || stored?.googlePicture || "",
      adminBypass: Boolean(data.adminBypass),
      empId: data.empId || stored?.empId || "",
      visitId: data.visitId || stored?.visitId || "",
    };
    saveStoredGoogleGate(nextGate);
    return {
      allowed: true,
      trustedDevice: Boolean(data.trustedDevice),
      adminBypass: Boolean(data.adminBypass),
      gate: nextGate,
    };
  } catch {
    // Offline fallback if device already passed Google Gate previously
    if (stored?.gateToken || stored?.googleEmail) {
      return { allowed: true, trustedDevice: true, gate: stored };
    }
    return { allowed: false, trustedDevice: false };
  }
}

async function exchangeGoogleGateToken(idToken: string): Promise<GateCheckResult> {
  try {
    const res = await fetch("/api/auth/gate/google", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        idToken,
        deviceId: getOrCreateDeviceId(),
        deviceName: detectFriendlyDeviceName(),
      }),
    });
    const data = (await res.json().catch(() => ({}))) as {
      success?: boolean;
      allowed?: boolean;
      gateToken?: string;
      gateId?: string;
      visitId?: string;
      googleEmail?: string;
      googleName?: string;
      googlePicture?: string;
      isOwnerAdmin?: boolean;
      matchedEmpId?: string;
      error?: string;
    };
    if (!res.ok || !data.success || !data.allowed) {
      return {
        allowed: false,
        trustedDevice: false,
        error: data.error || "تعذر التحقق من حساب Google للدخول.",
      };
    }
    const info: StoredGoogleGateInfo = {
      gateToken: data.gateToken || "",
      gateId: data.gateId || "",
      googleEmail: data.googleEmail || "",
      googleName: data.googleName || "",
      googlePicture: data.googlePicture || "",
      adminBypass: Boolean(data.isOwnerAdmin),
      empId: data.matchedEmpId || "",
      visitId: data.visitId || "",
    };
    saveStoredGoogleGate(info);
    return {
      allowed: true,
      trustedDevice: true,
      adminBypass: Boolean(data.isOwnerAdmin),
      gate: info,
    };
  } catch {
    return {
      allowed: false,
      trustedDevice: false,
      error: "تعذر الاتصال بالخادم لتوثيق حساب Google.",
    };
  }
}

export async function startGoogleGateSignIn(): Promise<GateCheckResult> {
  await setPersistence(firebaseAuth, browserLocalPersistence).catch(() => {});
  const provider = new GoogleAuthProvider();
  provider.addScope("email");
  provider.addScope("profile");
  provider.setCustomParameters({ prompt: "select_account" });

  try {
    const result = await signInWithPopup(firebaseAuth, provider);
    const idToken = await result.user.getIdToken(true);
    return await exchangeGoogleGateToken(idToken);
  } catch (err) {
    if (isPopupFallbackError(err)) {
      try {
        window.sessionStorage.setItem(PENDING_GATE_REDIRECT_KEY, "1");
      } catch {}
      await signInWithRedirect(firebaseAuth, provider);
      return { allowed: false, trustedDevice: false, redirecting: true };
    }
    const code = (err as { code?: string })?.code || "";
    if (code === "auth/popup-closed-by-user") {
      return { allowed: false, trustedDevice: false, error: "تم إلغاء نافذة تسجيل الدخول بـ Google." };
    }
    return {
      allowed: false,
      trustedDevice: false,
      error: err instanceof Error ? err.message : "تعذر فتح نافذة تسجيل الدخول عبر Google.",
    };
  }
}

export async function consumePendingGateRedirect(): Promise<GateCheckResult | null> {
  let pending = false;
  try {
    pending = window.sessionStorage.getItem(PENDING_GATE_REDIRECT_KEY) === "1";
    if (!pending) return null;
    window.sessionStorage.removeItem(PENDING_GATE_REDIRECT_KEY);
  } catch {
    return null;
  }
  try {
    const result = await getRedirectResult(firebaseAuth);
    if (!result?.user) return null;
    const idToken = await result.user.getIdToken(true);
    return await exchangeGoogleGateToken(idToken);
  } catch {
    return null;
  }
}

export async function submitAdminGateBypass(password: string): Promise<GateCheckResult> {
  try {
    const res = await fetch("/api/auth/gate/admin-bypass", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        emp_id: "32726",
        password: password.trim(),
        deviceId: getOrCreateDeviceId(),
        deviceName: detectFriendlyDeviceName(),
      }),
    });
    const data = (await res.json().catch(() => ({}))) as PersistentSessionPayload & {
      success?: boolean;
      allowed?: boolean;
      gateToken?: string;
      gateId?: string;
      visitId?: string;
      googleEmail?: string;
      googleName?: string;
      error?: string;
    };
    if (!res.ok || !data.success || !data.allowed) {
      return {
        allowed: false,
        trustedDevice: false,
        error: data.error || "كلمة مرور مدير النظام غير صحيحة.",
      };
    }
    const info: StoredGoogleGateInfo = {
      gateToken: data.gateToken || "",
      gateId: data.gateId || "",
      googleEmail: data.googleEmail || "",
      googleName: data.googleName || "Jamal Asiri (Admin)",
      adminBypass: true,
      empId: "32726",
      visitId: data.visitId || "",
    };
    saveStoredGoogleGate(info);
    const snapshot = savePersistentSession({ ...data, emp_id: "32726", provider: "password" });
    return {
      allowed: true,
      trustedDevice: true,
      adminBypass: true,
      gate: info,
      adminSession: {
        snapshot,
        token: data.token || "",
        adminToken: data.adminToken || "",
      },
    };
  } catch {
    return {
      allowed: false,
      trustedDevice: false,
      error: "تعذر الاتصال بالخادم لتنفيذ تجاوز الأدمن.",
    };
  }
}

export async function logoutGoogleGate(visitId?: string): Promise<void> {
  const gate = readStoredGoogleGate();
  try {
    await fetch("/api/auth/gate/logout", {
      method: "POST",
      credentials: "include",
      headers: getGoogleGateHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        gateToken: gate?.gateToken || "",
        visitId: visitId || gate?.visitId || "",
      }),
    });
  } catch {
    // Best-effort
  }
  clearStoredGoogleGate();
}

export async function pingActiveVisit(params: {
  visitId: string;
  empId?: string;
  empName?: string;
  activeTab?: string;
  ended?: boolean;
}): Promise<void> {
  if (!params.visitId) return;
  const gate = readStoredGoogleGate();
  try {
    await fetch("/api/sessions/visit-ping", {
      method: "POST",
      credentials: "include",
      headers: getGoogleGateHeaders(getSessionAuthHeaders({ "Content-Type": "application/json" })),
      body: JSON.stringify({
        visitId: params.visitId,
        gateToken: gate?.gateToken || "",
        emp_name: params.empName || params.empId || "",
        activeWorkspace: "technolabs",
        activeTab: params.activeTab || "technolabs",
        ended: Boolean(params.ended),
      }),
    });
  } catch {
    // Non-fatal
  }
}

export function sendVisitEndBeacon(visitId: string): void {
  if (!visitId || typeof navigator === "undefined" || typeof navigator.sendBeacon !== "function") return;
  const gate = readStoredGoogleGate();
  try {
    const payload = JSON.stringify({
      visitId,
      gateToken: gate?.gateToken || "",
      ended: true,
    });
    const blob = new Blob([payload], { type: "application/json" });
    navigator.sendBeacon("/api/sessions/visit-ping", blob);
  } catch {
    // Non-fatal
  }
}

export async function sendFirstLoginEmailOtp(pending2faToken?: string): Promise<{
  success: boolean;
  sent?: boolean;
  resendConfigured?: boolean;
  maskedEmail?: string;
  warning?: string;
  error?: string;
}> {
  const res = await fetch("/api/auth/2fa/send-email-otp", {
    method: "POST",
    credentials: "include",
    headers: getSessionAuthHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(pending2faToken ? { pending2faToken } : {}),
  });
  return (await res.json().catch(() => ({ success: false, error: "تعذر إرسال الرمز." }))) as {
    success: boolean;
    sent?: boolean;
    resendConfigured?: boolean;
    maskedEmail?: string;
    warning?: string;
    error?: string;
  };
}

export async function setupTotp2fa(pending2faToken?: string): Promise<{
  success: boolean;
  secret?: string;
  otpauthUri?: string;
  issuer?: string;
  accountLabel?: string;
  error?: string;
}> {
  const res = await fetch("/api/auth/2fa/totp/setup", {
    method: "POST",
    credentials: "include",
    headers: getSessionAuthHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(pending2faToken ? { pending2faToken } : {}),
  });
  return (await res.json().catch(() => ({ success: false, error: "تعذر إعداد تطبيق المصادقة." }))) as {
    success: boolean;
    secret?: string;
    otpauthUri?: string;
    issuer?: string;
    accountLabel?: string;
    error?: string;
  };
}

export async function verify2faActivation(params: {
  method: "email_otp" | "totp";
  code: string;
  pending2faToken?: string;
  visitId?: string;
}): Promise<{
  success: boolean;
  activatedNow?: boolean;
  activated?: boolean;
  emailOtpEnabled?: boolean;
  totpEnabled?: boolean;
  backupCodes?: string[];
  snapshot?: ActiveAuthSnapshot;
  token?: string;
  adminToken?: string;
  error?: string;
}> {
  const res = await fetch("/api/auth/2fa/verify-activation", {
    method: "POST",
    credentials: "include",
    headers: getGoogleGateHeaders(getSessionAuthHeaders({ "Content-Type": "application/json" })),
    body: JSON.stringify({
      method: params.method,
      code: params.code.trim(),
      deviceId: getOrCreateDeviceId(),
      deviceName: detectFriendlyDeviceName(),
      ...(params.pending2faToken ? { pending2faToken: params.pending2faToken } : {}),
      ...(params.visitId ? { visitId: params.visitId } : {}),
    }),
  });
  const data = (await res.json().catch(() => ({}))) as PersistentSessionPayload & {
    success?: boolean;
    activatedNow?: boolean;
    activated?: boolean;
    emailOtpEnabled?: boolean;
    totpEnabled?: boolean;
    backupCodes?: string[];
    error?: string;
  };
  if (!res.ok || !data.success) {
    return { success: false, error: data.error || "رمز التحقق غير صحيح." };
  }
  if (data.activatedNow && data.emp_id) {
    const snapshot = savePersistentSession({ ...data, provider: "password" });
    return {
      success: true,
      activatedNow: true,
      activated: true,
      emailOtpEnabled: data.emailOtpEnabled,
      totpEnabled: data.totpEnabled,
      backupCodes: data.backupCodes,
      snapshot,
      token: data.token || "",
      adminToken: snapshot.isJamalAdmin ? data.adminToken || "" : "",
    };
  }
  return {
    success: true,
    activated: data.activated,
    emailOtpEnabled: data.emailOtpEnabled,
    totpEnabled: data.totpEnabled,
    backupCodes: data.backupCodes,
  };
}

export async function requestEmployeeRecovery(identifier: string): Promise<{
  success: boolean;
  sent?: boolean;
  resendConfigured?: boolean;
  maskedEmail?: string;
  hasEmail?: boolean;
  hasTotp?: boolean;
  warning?: string;
  error?: string;
}> {
  const res = await fetch("/api/auth/recovery/request", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ identifier: identifier.trim() }),
  });
  return (await res.json().catch(() => ({ success: false, error: "تعذر إرسال طلب الاستعادة." }))) as {
    success: boolean;
    sent?: boolean;
    resendConfigured?: boolean;
    maskedEmail?: string;
    hasEmail?: boolean;
    hasTotp?: boolean;
    warning?: string;
    error?: string;
  };
}

export async function confirmEmployeeRecovery(params: {
  identifier: string;
  method: "email_otp" | "totp";
  code: string;
  newPassword: string;
  confirmPassword: string;
}): Promise<{ success: boolean; emp_id?: string; message?: string; error?: string }> {
  const res = await fetch("/api/auth/recovery/confirm", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  return (await res.json().catch(() => ({ success: false, error: "تعذر إعادة ضبط كلمة المرور." }))) as {
    success: boolean;
    emp_id?: string;
    message?: string;
    error?: string;
  };
}
