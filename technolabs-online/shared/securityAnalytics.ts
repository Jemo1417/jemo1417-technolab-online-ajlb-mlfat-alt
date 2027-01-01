// Shared Pure Web-Crypto Security Analytics, Trusted Google Gate Device Records,
// Visit Logs with Duration Tracking, Dual-2FA Staff Profiles, and Admin Security Overview.
// Zero Node.js built-ins — runs identically on Cloudflare Pages Functions and Node 20+.

import { computeSha256Hex } from "./sha256Seal";

export interface TrustedGoogleDeviceRecord {
  gateId: string;
  deviceId: string;
  deviceName: string;
  googleSub: string;
  googleEmail: string;
  googleName: string;
  googlePicture?: string;
  tokenHash: string;
  empId?: string;
  adminBypass?: boolean;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  revoked: boolean;
}

export interface VisitLogRecord {
  visitId: string;
  googleEmail: string;
  googleName: string;
  empId: string;
  empName: string;
  deviceId: string;
  deviceName: string;
  userAgent: string;
  authMethod: "google_gate" | "trusted_device" | "admin_bypass";
  startedAt: string;
  lastSeenAt: string;
  endedAt?: string;
  durationSeconds: number;
  active: boolean;
}

export interface Staff2FaProfile {
  empId: string;
  activated: boolean;
  activatedAt?: string;
  emailOtpEnabled: boolean;
  totpEnabled: boolean;
  totpSecret?: string;
  pendingTotpSecret?: string;
  totpEnrolledAt?: string;
  backupCodeHashes?: string[];
  linkedGoogleEmail?: string;
  lastLoginAt?: string;
  lastVisitId?: string;
}

export interface PendingOtpRecord {
  id: string;
  purpose: "first_login" | "password_reset" | "totp_setup";
  empId: string;
  email: string;
  salt: string;
  hashHex: string;
  createdAtMs: number;
  expiresAtMs: number;
  attempts: number;
  maxAttempts: number;
}

export interface ActiveHeartbeatLike {
  emp_id?: string;
  name?: string;
  role?: string;
  activeWorkspace?: string;
  activeTab?: string;
  activeScreen?: string;
  lastSeenMs?: number;
  lastSeenAt?: string;
}

export interface AdminSecurityAccountRow {
  emp_id: string;
  name: string;
  role: string;
  section: string;
  phone: string;
  googleEmail: string;
  activated: boolean;
  activatedAt: string;
  emailOtpEnabled: boolean;
  totpEnabled: boolean;
  onlineNow: boolean;
  lastSeenAt: string;
  lastWorkspace: string;
  totalVisits: number;
  totalDurationSeconds: number;
  totalDurationLabel: string;
  trustedDevicesCount: number;
}

export interface AdminSecurityVisitRow extends VisitLogRecord {
  onlineNow: boolean;
  durationLabel: string;
}

export interface AdminSecurityTrustedDeviceRow {
  gateId: string;
  deviceId: string;
  deviceName: string;
  googleSub: string;
  googleEmail: string;
  googleName: string;
  empId: string;
  adminBypass: boolean;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
  revoked: boolean;
}

export interface AdminSecurityOverview {
  stats: {
    totalStaff: number;
    activatedCount: number;
    unactivatedCount: number;
    onlineCount: number;
    emailOtpCount: number;
    totpCount: number;
    totalVisits: number;
    visitsToday: number;
    activeVisitsNow: number;
    trustedDevicesCount: number;
    resendConfigured: boolean;
    resendFromEmail: string;
  };
  accounts: AdminSecurityAccountRow[];
  visitLogs: AdminSecurityVisitRow[];
  trustedDevices: AdminSecurityTrustedDeviceRow[];
}

export const MAX_VISIT_LOGS = 500;
export const MAX_TRUSTED_GOOGLE_DEVICES = 300;
export const ONLINE_WINDOW_MS = 5 * 60 * 1000;
export const OTP_TTL_MS = 10 * 60 * 1000;
export const OTP_MAX_ATTEMPTS = 5;
export const DEFAULT_TRUSTED_GATE_TTL_MS = 365 * 24 * 60 * 60 * 1000;

export function normalizeArabicDigits(raw: string): string {
  return String(raw || "")
    .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660))
    .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
    .trim();
}

export function maskEmail(email: string): string {
  const clean = String(email || "").trim().toLowerCase();
  const atIdx = clean.indexOf("@");
  if (atIdx <= 0 || atIdx === clean.length - 1) return clean ? "***" : "";
  const local = clean.slice(0, atIdx);
  const domain = clean.slice(atIdx + 1);
  if (local.length === 1) return `${local}***@${domain}`;
  if (local.length === 2) return `${local[0]}***@${domain}`;
  return `${local.slice(0, 2)}***${local.slice(-1)}@${domain}`;
}

export function formatDurationArabic(totalSeconds: number): string {
  const secs = Math.max(0, Math.round(Number(totalSeconds) || 0));
  if (secs === 0) return "أقل من دقيقة";
  if (secs < 60) return `${secs} ثانية`;
  const hours = Math.floor(secs / 3600);
  const minutes = Math.floor((secs % 3600) / 60);
  const remSeconds = secs % 60;
  if (hours === 0) {
    return remSeconds > 0 ? `${minutes} دقيقة ${remSeconds} ثانية` : `${minutes} دقيقة`;
  }
  return minutes > 0 ? `${hours} ساعة ${minutes} دقيقة` : `${hours} ساعة`;
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const sa = String(a || "").toLowerCase();
  const sb = String(b || "").toLowerCase();
  let diff = sa.length ^ sb.length;
  const max = Math.max(sa.length, sb.length);
  for (let i = 0; i < max; i += 1) {
    diff |= (i < sa.length ? sa.charCodeAt(i) : 0) ^ (i < sb.length ? sb.charCodeAt(i) : 0);
  }
  return diff === 0;
}

export function randomHexId(prefix: string, byteLength = 9): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return `${prefix}${hex}`;
}

export function generateOpaqueGateToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function hashOtpWithSalt(otp: string, salt: string): Promise<string> {
  const clean = normalizeArabicDigits(otp).replace(/[\s-]+/g, "");
  return computeSha256Hex(`${salt}:${clean}`);
}

export async function verifyOtpWithSalt(
  otp: string,
  salt: string,
  expectedHex: string
): Promise<boolean> {
  const clean = normalizeArabicDigits(otp).replace(/[\s-]+/g, "");
  if (!/^\d{6}$/.test(clean)) return false;
  const actualHex = await hashOtpWithSalt(clean, salt);
  return timingSafeHexEqual(actualHex, expectedHex);
}

export function createVisitEntry(
  existingVisits: unknown,
  params: {
    visitId?: string;
    googleEmail: string;
    googleName?: string;
    empId?: string;
    empName?: string;
    deviceId?: string;
    deviceName?: string;
    userAgent?: string;
    authMethod: "google_gate" | "trusted_device" | "admin_bypass";
    nowMs?: number;
  }
): { visit: VisitLogRecord; nextVisits: VisitLogRecord[] } {
  const nowMs = params.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const visit: VisitLogRecord = {
    visitId: params.visitId || randomHexId("vst_"),
    googleEmail: String(params.googleEmail || "").trim().toLowerCase(),
    googleName: String(params.googleName || "").trim().slice(0, 100),
    empId: String(params.empId || "").trim(),
    empName: String(params.empName || "").trim().slice(0, 100),
    deviceId: String(params.deviceId || "").trim().slice(0, 80),
    deviceName: String(params.deviceName || "متصفح ويب").trim().slice(0, 80),
    userAgent: String(params.userAgent || "").trim().slice(0, 180),
    authMethod: params.authMethod,
    startedAt: nowIso,
    lastSeenAt: nowIso,
    durationSeconds: 0,
    active: true,
  };

  const prev = Array.isArray(existingVisits)
    ? (existingVisits as VisitLogRecord[]).filter((v) => v && typeof v === "object" && v.visitId)
    : [];
  const nextVisits = [visit, ...prev.filter((v) => v.visitId !== visit.visitId)].slice(
    0,
    MAX_VISIT_LOGS
  );
  return { visit, nextVisits };
}

export function updateVisitEntry(
  existingVisits: unknown,
  params: {
    visitId: string;
    nowMs?: number;
    empId?: string;
    empName?: string;
    ended?: boolean;
  }
): { updated?: VisitLogRecord; nextVisits: VisitLogRecord[] } {
  const cleanId = String(params.visitId || "").trim();
  const prev = Array.isArray(existingVisits)
    ? (existingVisits as VisitLogRecord[]).filter((v) => v && typeof v === "object" && v.visitId)
    : [];
  if (!cleanId) return { nextVisits: prev };

  const idx = prev.findIndex((v) => v.visitId === cleanId);
  if (idx < 0) return { nextVisits: prev };

  const nowMs = params.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const current = prev[idx];
  const startedMs = Date.parse(current.startedAt);
  const durationSeconds = Number.isFinite(startedMs)
    ? Math.max(0, Math.round((nowMs - startedMs) / 1000))
    : Math.max(0, Number(current.durationSeconds) || 0);

  const updated: VisitLogRecord = {
    ...current,
    empId: params.empId ? String(params.empId).trim() : current.empId,
    empName: params.empName ? String(params.empName).trim().slice(0, 100) : current.empName,
    lastSeenAt: nowIso,
    durationSeconds,
    active: !params.ended,
    ...(params.ended ? { endedAt: nowIso } : {}),
  };
  if (!params.ended) {
    delete updated.endedAt;
  }

  const nextVisits = prev.map((v, i) => (i === idx ? updated : v));
  return { updated, nextVisits };
}

export function buildAdminSecurityOverview(
  masterState: Record<string, unknown>,
  activeHeartbeatSessions: ActiveHeartbeatLike[] = [],
  options: { nowMs?: number; resendConfigured: boolean; resendFromEmail: string }
): AdminSecurityOverview {
  const nowMs = options.nowMs ?? Date.now();
  const todayStr = new Date(nowMs).toISOString().slice(0, 10);

  const staffRaw = Array.isArray(masterState.staff)
    ? (masterState.staff as Array<Record<string, unknown>>)
    : [];
  const oauthLinks =
    masterState._oauthLinks && typeof masterState._oauthLinks === "object"
      ? (masterState._oauthLinks as Record<string, { empId?: string; email?: string; provider?: string }>)
      : {};
  const staff2fa =
    masterState._staff2fa && typeof masterState._staff2fa === "object"
      ? (masterState._staff2fa as Record<string, Staff2FaProfile>)
      : {};
  const visitsRaw = Array.isArray(masterState._visitLogs)
    ? (masterState._visitLogs as VisitLogRecord[])
    : [];
  const trustedRaw = Array.isArray(masterState._trustedGoogleDevices)
    ? (masterState._trustedGoogleDevices as TrustedGoogleDeviceRecord[])
    : [];

  // Map live heartbeat sessions by emp_id
  const onlineByEmp = new Map<string, ActiveHeartbeatLike>();
  for (const s of activeHeartbeatSessions) {
    if (!s || !s.emp_id) continue;
    const lastMs = Number(s.lastSeenMs) || (s.lastSeenAt ? Date.parse(s.lastSeenAt) : 0);
    if (Number.isFinite(lastMs) && lastMs > 0 && nowMs - lastMs <= ONLINE_WINDOW_MS) {
      onlineByEmp.set(String(s.emp_id).trim(), s);
    }
  }

  // Map linked Google emails from _oauthLinks
  const googleEmailByEmp = new Map<string, string>();
  for (const link of Object.values(oauthLinks)) {
    if (!link || !link.empId || !link.email) continue;
    if (link.provider === "google" || !googleEmailByEmp.has(String(link.empId).trim())) {
      googleEmailByEmp.set(String(link.empId).trim(), String(link.email).trim().toLowerCase());
    }
  }

  // Visit stats per employee aggregated over ALL valid visit logs (before slicing display list)
  const validVisits = visitsRaw.filter((v) => v && typeof v === "object" && v.visitId);
  const visitsByEmp = new Map<string, { count: number; durationSeconds: number; lastEmail: string }>();
  const onlineEmpFromVisits = new Set<string>();
  let visitsToday = 0;
  let activeVisitsNow = 0;

  const visitLogs: AdminSecurityVisitRow[] = [];
  for (let i = 0; i < validVisits.length; i += 1) {
    const v = validVisits[i];
    const lastMs = Date.parse(v.lastSeenAt || v.startedAt);
    const onlineNow = Boolean(v.active && Number.isFinite(lastMs) && nowMs - lastMs <= ONLINE_WINDOW_MS);
    if (String(v.startedAt || "").slice(0, 10) === todayStr) visitsToday += 1;
    if (onlineNow) activeVisitsNow += 1;
    const empKey = String(v.empId || "").trim();
    if (empKey) {
      const cur = visitsByEmp.get(empKey) || { count: 0, durationSeconds: 0, lastEmail: "" };
      cur.count += 1;
      cur.durationSeconds += Math.max(0, Number(v.durationSeconds) || 0);
      if (!cur.lastEmail && v.googleEmail) cur.lastEmail = v.googleEmail;
      visitsByEmp.set(empKey, cur);
      if (onlineNow) onlineEmpFromVisits.add(empKey);
    }
    if (i < 250) {
      visitLogs.push({
        ...v,
        onlineNow,
        durationLabel: formatDurationArabic(v.durationSeconds),
      });
    }
  }

  // Trusted devices (strip tokenHash completely)
  const trustedByEmp = new Map<string, number>();
  const trustedDevices: AdminSecurityTrustedDeviceRow[] = trustedRaw
    .filter((d) => d && typeof d === "object" && d.gateId)
    .map((d) => {
      const empKey = String(d.empId || "").trim();
      if (empKey && !d.revoked && Date.parse(d.expiresAt) > nowMs) {
        trustedByEmp.set(empKey, (trustedByEmp.get(empKey) || 0) + 1);
      }
      return {
        gateId: d.gateId,
        deviceId: d.deviceId,
        deviceName: d.deviceName,
        googleSub: d.googleSub,
        googleEmail: d.googleEmail,
        googleName: d.googleName,
        empId: empKey,
        adminBypass: Boolean(d.adminBypass),
        createdAt: d.createdAt,
        lastSeenAt: d.lastSeenAt,
        expiresAt: d.expiresAt,
        revoked: Boolean(d.revoked),
      };
    });

  // Ensure Admin 32726 appears even if staff array is empty
  const staffMap = new Map<string, Record<string, unknown>>();
  for (const s of staffRaw) {
    const empId = String(s?.emp_id || "").trim();
    if (!empId) continue;
    staffMap.set(empId, s);
  }
  if (!staffMap.has("32726")) {
    staffMap.set("32726", {
      emp_id: "32726",
      name: "Jamal Asiri",
      role: "admin",
      section: "QUALITY",
      phone: "0505610803",
    });
  }

  const accounts: AdminSecurityAccountRow[] = [];
  for (const [empId, s] of staffMap.entries()) {
    const prof = staff2fa[empId];
    const isAdmin = empId === "32726";
    const hb = onlineByEmp.get(empId);
    const vStat = visitsByEmp.get(empId);
    const rawEmail = String(s.email || "").trim();
    const validStaffEmail = rawEmail && rawEmail !== "-" ? rawEmail.toLowerCase() : "";
    const googleEmail =
      prof?.linkedGoogleEmail ||
      googleEmailByEmp.get(empId) ||
      vStat?.lastEmail ||
      validStaffEmail ||
      "";
    const activated = isAdmin ? true : Boolean(prof?.activated);
    const onlineFromVisit = onlineEmpFromVisits.has(empId);

    accounts.push({
      emp_id: empId,
      name: String(s.name || empId),
      role: isAdmin ? "admin" : String(s.role || "staff"),
      section: String(s.section || (isAdmin ? "QUALITY" : "")),
      phone: String(s.phone || ""),
      googleEmail,
      activated,
      activatedAt: prof?.activatedAt || "",
      emailOtpEnabled: Boolean(prof?.emailOtpEnabled),
      totpEnabled: Boolean(prof?.totpEnabled && prof?.totpSecret),
      onlineNow: Boolean(hb || onlineFromVisit),
      lastSeenAt: hb?.lastSeenAt || prof?.lastLoginAt || "",
      lastWorkspace: String(hb?.activeTab || hb?.activeWorkspace || hb?.activeScreen || ""),
      totalVisits: vStat?.count || 0,
      totalDurationSeconds: vStat?.durationSeconds || 0,
      totalDurationLabel: formatDurationArabic(vStat?.durationSeconds || 0),
      trustedDevicesCount: trustedByEmp.get(empId) || 0,
    });
  }

  // Sort: Admin first, then online, then activated, then by name
  accounts.sort((a, b) => {
    if (a.emp_id === "32726") return -1;
    if (b.emp_id === "32726") return 1;
    if (a.onlineNow !== b.onlineNow) return a.onlineNow ? -1 : 1;
    if (a.activated !== b.activated) return a.activated ? -1 : 1;
    return a.name.localeCompare(b.name, "ar");
  });

  const activatedCount = accounts.filter((a) => a.activated).length;
  const onlineCount = accounts.filter((a) => a.onlineNow).length;
  const emailOtpCount = accounts.filter((a) => a.emailOtpEnabled).length;
  const totpCount = accounts.filter((a) => a.totpEnabled).length;
  const trustedDevicesCount = trustedDevices.filter(
    (d) => !d.revoked && Date.parse(d.expiresAt) > nowMs
  ).length;

  return {
    stats: {
      totalStaff: accounts.length,
      activatedCount,
      unactivatedCount: Math.max(0, accounts.length - activatedCount),
      onlineCount,
      emailOtpCount,
      totpCount,
      totalVisits: validVisits.length,
      visitsToday,
      activeVisitsNow,
      trustedDevicesCount,
      resendConfigured: options.resendConfigured,
      resendFromEmail: options.resendFromEmail,
    },
    accounts,
    visitLogs,
    trustedDevices,
  };
}
