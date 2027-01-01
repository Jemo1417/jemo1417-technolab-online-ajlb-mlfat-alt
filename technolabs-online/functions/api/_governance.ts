// Shared Cloudflare Pages Edge helper for TechnoLabs Admin Governance,
// Shift Handover Photo Sanitization, Admin Token HMAC-SHA256, and KV/D1 persistence.
// Pure Web Standard APIs only (zero Node.js built-ins).

import { buildCorsHeaders, resolveAllowedCorsOrigin } from "../../shared/corsConfig";
import { computeSha256Hex } from "../../shared/sha256Seal";

export { buildCorsHeaders, resolveAllowedCorsOrigin };

export interface EdgeEnv {
  TECHNOLAB_KV?: {
    get(key: string): Promise<string | null>;
    put(key: string, value: string, opts?: { expirationTtl?: number }): Promise<void>;
    delete?(key: string): Promise<void>;
  };
  DB?: {
    prepare(query: string): {
      first<T = Record<string, unknown>>(): Promise<T | null>;
      bind(...values: unknown[]): {
        run(): Promise<unknown>;
        first<T = Record<string, unknown>>(): Promise<T | null>;
      };
    };
  };
  GEMINI_API_KEY?: string;
  ADMIN_SESSION_SECRET?: string;
  ADMIN_INITIAL_PASSWORD?: string;
  ADMIN_OWNER_EMAIL?: string;
  ADMIN_RECOVERY_KEY?: string;
  ALLOW_EMP_ID_INITIAL_PASSWORD?: string;
  APPLE_CLIENT_ID?: string;
  GOOGLE_OAUTH_CLIENT_ID?: string;
  FIREBASE_PROJECT_ID?: string;
  RESEND_API_KEY?: string;
  RESEND_FROM_EMAIL?: string;
  WHATSAPP_PROVIDER?: string;
  WHATSAPP_TARGET_PHONE?: string;
  CALLMEBOT_APIKEY?: string;
  WHATSAPP_API_URL?: string;
  WHATSAPP_API_TOKEN?: string;
  WHATSAPP_PHONE_NUMBER_ID?: string;
  ENVIRONMENT?: string;
}

export const DEFAULT_ADMIN_DISPLAY_NAME = "Jamal Asiri";
export const DEFAULT_ADMIN_PHONE_EDGE = "0505610803";
export const DEFAULT_LAB_PHONE_EDGE = "0543296054";

export interface EdgeAdminControls {
  adminDisplayName: string;
  adminPhone: string;
  labPhone: string;
  waRoutingMode: "admin" | "lab" | "both";
  maintenanceReadOnly: boolean;
  lockStaffInventoryEdit: boolean;
  lockStaffShiftEdit: boolean;
  enforceStrictCriticalReadBack: boolean;
  autoWhatsappOnCritical: boolean;
  autoWhatsappOnColdChain: boolean;
  autoWhatsappOnLowStock: boolean;
  globalAnnouncement: string;
  globalAnnouncementTone: "info" | "warning" | "urgent";
}

function normalizeSaudiMobileEdge(raw: unknown, fallback: string): string {
  const arabicMap: Record<string, string> = {
    "٠": "0", "١": "1", "٢": "2", "٣": "3", "٤": "4",
    "٥": "5", "٦": "6", "٧": "7", "٨": "8", "٩": "9",
  };
  const ascii = String(raw || "").replace(/[٠-٩]/g, (d) => arabicMap[d] || d);
  let digits = ascii.replace(/[^0-9]/g, "");
  if (digits.startsWith("00")) digits = digits.slice(2);
  if (digits.startsWith("96605") && digits.length === 13) digits = "0" + digits.slice(4);
  else if (digits.startsWith("9665") && digits.length === 12) digits = "0" + digits.slice(3);
  else if (/^5\d{8}$/.test(digits)) digits = "0" + digits;
  return /^05\d{8}$/.test(digits) ? digits : fallback;
}

export function normalizeAdminControlsEdge(raw: unknown): EdgeAdminControls {
  const src = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  const routing = String(src.waRoutingMode || "both").trim();
  const tone = String(src.globalAnnouncementTone || "info").trim();
  const rawDisplayName = typeof src.adminDisplayName === "string" ? src.adminDisplayName.trim().slice(0, 80) : "";
  return {
    adminDisplayName: rawDisplayName || DEFAULT_ADMIN_DISPLAY_NAME,
    adminPhone: normalizeSaudiMobileEdge(src.adminPhone, DEFAULT_ADMIN_PHONE_EDGE),
    labPhone: normalizeSaudiMobileEdge(src.labPhone, DEFAULT_LAB_PHONE_EDGE),
    waRoutingMode: routing === "admin" || routing === "lab" || routing === "both" ? routing : "both",
    maintenanceReadOnly: Boolean(src.maintenanceReadOnly),
    lockStaffInventoryEdit: Boolean(src.lockStaffInventoryEdit),
    lockStaffShiftEdit: Boolean(src.lockStaffShiftEdit),
    enforceStrictCriticalReadBack:
      src.enforceStrictCriticalReadBack === undefined ? true : Boolean(src.enforceStrictCriticalReadBack),
    autoWhatsappOnCritical:
      src.autoWhatsappOnCritical === undefined ? true : Boolean(src.autoWhatsappOnCritical),
    autoWhatsappOnColdChain:
      src.autoWhatsappOnColdChain === undefined ? true : Boolean(src.autoWhatsappOnColdChain),
    autoWhatsappOnLowStock:
      src.autoWhatsappOnLowStock === undefined ? true : Boolean(src.autoWhatsappOnLowStock),
    globalAnnouncement: typeof src.globalAnnouncement === "string" ? src.globalAnnouncement.trim().slice(0, 320) : "",
    globalAnnouncementTone: tone === "warning" || tone === "urgent" ? tone : "info",
  };
}

export function resolveAdminDisplayNameEdge(master: Record<string, unknown>): string {
  const controls =
    master.adminControls && typeof master.adminControls === "object"
      ? (master.adminControls as Record<string, unknown>)
      : {};
  const fromControls = typeof controls.adminDisplayName === "string" ? controls.adminDisplayName.trim() : "";
  if (fromControls) return fromControls.slice(0, 80);
  const fromTop = typeof master.adminDisplayName === "string" ? master.adminDisplayName.trim() : "";
  if (fromTop) return fromTop.slice(0, 80);
  return DEFAULT_ADMIN_DISPLAY_NAME;
}

export function resolveOwnerEmailListEdge(env: EdgeEnv, master?: Record<string, unknown>): string[] {
  const out = new Set<string>();
  const rawEnv = String(env.ADMIN_OWNER_EMAIL || "").trim();
  for (const part of rawEnv.split(",")) {
    const clean = part.trim().toLowerCase();
    if (clean && clean.includes("@")) out.add(clean);
  }
  out.add("alalkmy777@gmail.com");
  if (master) {
    const staff = Array.isArray(master.staff) ? (master.staff as Array<Record<string, unknown>>) : [];
    const adminRec = staff.find((s) => String(s?.emp_id || "").trim() === DEFAULT_ADMIN_EMP_ID);
    const adminEmail = String(adminRec?.email || "").trim().toLowerCase();
    if (adminEmail && adminEmail !== "-" && adminEmail.includes("@")) out.add(adminEmail);
    const oauthLinks =
      master._oauthLinks && typeof master._oauthLinks === "object"
        ? (master._oauthLinks as Record<string, EdgeOAuthLinkRecord>)
        : {};
    for (const link of Object.values(oauthLinks)) {
      if (link && link.empId === DEFAULT_ADMIN_EMP_ID && link.email) {
        const clean = String(link.email).trim().toLowerCase();
        if (clean.includes("@")) out.add(clean);
      }
    }
  }
  return Array.from(out);
}

export const EDGE_CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, X-Admin-Token, X-Session-Token, X-Refresh-Token, X-Google-Gate-Token, If-None-Match",
  "Access-Control-Expose-Headers": "ETag, X-State-Hash",
  Vary: "Origin",
};

export const DEFAULT_ADMIN_EMP_ID = "32726";
export const DEFAULT_EDGE_REFRESH_TTL_MS = 365 * 24 * 60 * 60 * 1000;
export const DEFAULT_EDGE_ACCESS_TTL_MS = 24 * 60 * 60 * 1000;

export const ADMIN_ONLY_STATE_KEYS = new Set<string>([
  "staffPasswords",
  "_explicitPasswordResetEmpId",
  "_explicitClearArchive",
  "_oauthLinks",
  "_deviceSessions",
  "_tokenVersions",
  "_syncChanges",
  "_stateVersion",
  "_trustedGoogleDevices",
  "_visitLogs",
  "_staff2fa",
  "_pendingOtps",
  "accessGovernance",
  "adminControls",
  "deletedArchive",
  "adminPhone",
  "labPhone",
  "waTargetPhone",
  "waLabPhone",
]);

export const TOP_WORKSPACE_KEYS = ["technolabs", "inventory", "lot", "kpi"] as const;
export const LAB_SCREEN_KEYS = [
  "inventory",
  "devices",
  "critical",
  "bloodBank",
  "smartAudit",
  "refRanges",
  "fridges",
  "suppliers",
  "schedules",
  "policies",
  "lotVerification",
  "qualityKpi",
  "aiAssistant",
  "adminReports",
  "whatsappAlerts",
] as const;
export const FEATURE_FLAG_KEYS = [
  "qr_scanner",
  "vision_ocr",
  "gemini_drawer",
  "add_records",
  "edit_records",
  "delete_records",
  "export_csv",
  "print_pdf",
  "thermal_labels",
  "po_workflow",
  "e_signature",
  "device_import",
  "shift_handover",
  "handover_photo",
  "notifications_tasks",
  "staff_directory",
  "self_password_pin",
] as const;

export const NON_ADMIN_ROLES = ["director", "supervisor", "head_section", "staff"] as const;

export function jsonResponse(
  body: unknown,
  status = 200,
  request?: Request,
  extraHeaders?: Record<string, string>
): Response {
  const headers = new Headers({
    ...buildCorsHeaders(request),
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }
  return new Response(JSON.stringify(body), { status, headers });
}

export function sanitizeHandoverPhotosEdge(rawPhotos: unknown): Array<{
  id: string;
  dataUrl: string;
  caption: string;
  capturedAt: string;
}> {
  if (!Array.isArray(rawPhotos)) return [];
  const valid: Array<{ id: string; dataUrl: string; caption: string; capturedAt: string }> = [];
  for (const item of rawPhotos) {
    if (valid.length >= 3) break;
    if (!item || typeof item !== "object") continue;
    const obj = item as Record<string, unknown>;
    const dataUrl = typeof obj.dataUrl === "string" ? obj.dataUrl.trim() : "";
    if (!/^data:image\/(jpeg|jpg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(dataUrl)) continue;
    if (dataUrl.length > 950_000) continue;
    valid.push({
      id: typeof obj.id === "string" && obj.id.trim() ? obj.id.trim() : `hp_${Date.now()}_${valid.length}`,
      dataUrl,
      caption: typeof obj.caption === "string" ? obj.caption.trim().slice(0, 140) : "",
      capturedAt: typeof obj.capturedAt === "string" ? obj.capturedAt : new Date().toLocaleString("en-GB"),
    });
  }
  return valid;
}

export function createDefaultGovernanceEdge() {
  const defaultWorkspaces: Record<string, boolean> = {};
  for (const k of TOP_WORKSPACE_KEYS) defaultWorkspaces[k] = true;

  const defaultScreens: Record<string, "full" | "readonly" | "hidden"> = {};
  for (const k of LAB_SCREEN_KEYS) {
    defaultScreens[k] = k === "adminReports" || k === "whatsappAlerts" ? "hidden" : "full";
  }

  const defaultFeatures: Record<string, boolean> = {};
  for (const k of FEATURE_FLAG_KEYS) defaultFeatures[k] = true;

  const rolePresets: Record<string, Record<string, unknown>> = {};
  for (const role of NON_ADMIN_ROLES) {
    rolePresets[role] = {
      workspaces: { ...defaultWorkspaces },
      screens: { ...defaultScreens },
      features: {
        ...defaultFeatures,
        delete_records: role === "director" || role === "supervisor",
        po_workflow: role !== "staff",
      },
    };
  }

  return {
    version: 1,
    updatedAt: new Date().toISOString(),
    globalPolicy: {
      maintenanceMode: {
        enabled: false,
        message: "النظام في وضع الصيانة المجدولة من قبل إدارة المختبر. يرجى المحاولة بعد قليل.",
      },
      globalReadOnly: {
        enabled: false,
        reason: "وضع القراءة فقط مفعل مؤقتاً أثناء الجرد والتدقيق.",
      },
      idleTimeoutMinutes: 60,
      workspaces: { ...defaultWorkspaces },
      screens: { ...defaultScreens },
      features: { ...defaultFeatures },
    },
    rolePresets,
    userOverrides: {} as Record<string, Record<string, unknown>>,
    broadcast: null as Record<string, unknown> | null,
  };
}

export function normalizeGovernanceEdge(raw: unknown) {
  const defaults = createDefaultGovernanceEdge();
  if (!raw || typeof raw !== "object") return defaults;
  const src = raw as Record<string, unknown>;
  const gp = (src.globalPolicy && typeof src.globalPolicy === "object" ? src.globalPolicy : {}) as Record<string, unknown>;
  const mm = (gp.maintenanceMode && typeof gp.maintenanceMode === "object" ? gp.maintenanceMode : {}) as Record<string, unknown>;
  const gro = (gp.globalReadOnly && typeof gp.globalReadOnly === "object" ? gp.globalReadOnly : {}) as Record<string, unknown>;

  return {
    version: Number(src.version || 1),
    updatedAt: typeof src.updatedAt === "string" ? src.updatedAt : new Date().toISOString(),
    globalPolicy: {
      maintenanceMode: {
        enabled: Boolean(mm.enabled),
        message: typeof mm.message === "string" && mm.message.trim() ? mm.message.trim().slice(0, 280) : defaults.globalPolicy.maintenanceMode.message,
      },
      globalReadOnly: {
        enabled: Boolean(gro.enabled),
        reason: typeof gro.reason === "string" && gro.reason.trim() ? gro.reason.trim().slice(0, 240) : defaults.globalPolicy.globalReadOnly.reason,
      },
      idleTimeoutMinutes: Math.max(0, Math.min(480, Math.round(Number(gp.idleTimeoutMinutes ?? 60)))),
      workspaces: { ...defaults.globalPolicy.workspaces, ...((gp.workspaces as Record<string, boolean>) || {}) },
      screens: { ...defaults.globalPolicy.screens, ...((gp.screens as Record<string, "full" | "readonly" | "hidden">) || {}) },
      features: { ...defaults.globalPolicy.features, ...((gp.features as Record<string, boolean>) || {}) },
    },
    rolePresets: {
      ...defaults.rolePresets,
      ...((src.rolePresets && typeof src.rolePresets === "object" ? src.rolePresets : {}) as Record<string, Record<string, unknown>>),
    },
    userOverrides:
      src.userOverrides && typeof src.userOverrides === "object"
        ? (src.userOverrides as Record<string, Record<string, unknown>>)
        : {},
    broadcast: src.broadcast && typeof src.broadcast === "object" ? (src.broadcast as Record<string, unknown>) : null,
  };
}

const MUTATING_FEATURES = new Set([
  "add_records",
  "edit_records",
  "delete_records",
  "po_workflow",
  "e_signature",
  "device_import",
  "shift_handover",
  "self_password_pin",
]);

export function resolveEffectiveAccessEdge(
  rawConfig: unknown,
  user: { emp_id?: string; role?: string } | null,
  adminDisplayName = DEFAULT_ADMIN_DISPLAY_NAME
) {
  const config = normalizeGovernanceEdge(rawConfig);
  const safeAdminDisplayName = String(adminDisplayName || "").trim().slice(0, 80) || DEFAULT_ADMIN_DISPLAY_NAME;
  const empId = String(user?.emp_id || "").trim();
  const isPrimaryAdmin = empId === DEFAULT_ADMIN_EMP_ID;
  const rawRole = String(user?.role || "").trim();
  const role = isPrimaryAdmin
    ? "admin"
    : (NON_ADMIN_ROLES as readonly string[]).includes(rawRole)
      ? rawRole
      : empId
        ? "staff"
        : "guest";

  const workspaces: Record<string, boolean> = {};
  const screens: Record<string, "full" | "readonly" | "hidden"> = {};
  const features: Record<string, boolean> = {};

  if (isPrimaryAdmin) {
    for (const w of TOP_WORKSPACE_KEYS) workspaces[w] = true;
    for (const s of LAB_SCREEN_KEYS) screens[s] = "full";
    for (const f of FEATURE_FLAG_KEYS) features[f] = true;
    return {
      empId,
      emp_id: empId,
      role: "admin",
      isPrimaryAdmin: true,
      suspended: false,
      forcePasswordChange: false,
      maintenanceBlocked: false,
      maintenanceMessage: "",
      globalReadOnly: false,
      globalReadOnlyReason: "",
      idleTimeoutMinutes: 0,
      managedSections: [],
      restrictToManagedSections: false,
      workspaces,
      screens,
      features,
      broadcast: config.broadcast,
      broadcastAcknowledged: true,
      policyUpdatedAt: config.updatedAt || "",
      adminDisplayName: safeAdminDisplayName,
      reasons: { workspaces: {}, screens: {}, features: {} },
    };
  }

  const presetKey = (NON_ADMIN_ROLES as readonly string[]).includes(role) ? role : "staff";
  const preset = (config.rolePresets[presetKey] || {}) as Record<string, Record<string, unknown>>;
  const override = (empId ? config.userOverrides[empId] : undefined) as Record<string, unknown> | undefined;

  for (const w of TOP_WORKSPACE_KEYS) {
    let val = config.globalPolicy.workspaces[w] !== false;
    if (preset.workspaces && typeof preset.workspaces[w] === "boolean") val = preset.workspaces[w] as boolean;
    const ovWs = override?.workspaces as Record<string, boolean> | undefined;
    if (ovWs && typeof ovWs[w] === "boolean") val = ovWs[w];
    workspaces[w] = val;
  }

  for (const s of LAB_SCREEN_KEYS) {
    if (s === "adminReports" || s === "whatsappAlerts") {
      screens[s] = "hidden";
      continue;
    }
    let val: "full" | "readonly" | "hidden" = config.globalPolicy.screens[s] || "full";
    if (preset.screens && typeof preset.screens[s] === "string") {
      val = preset.screens[s] as "full" | "readonly" | "hidden";
    }
    const ovSc = override?.screens as Record<string, "full" | "readonly" | "hidden"> | undefined;
    if (ovSc && typeof ovSc[s] === "string") val = ovSc[s];
    if (config.globalPolicy.globalReadOnly.enabled && val === "full") {
      val = "readonly";
    }
    screens[s] = val;
  }

  for (const f of FEATURE_FLAG_KEYS) {
    let val = config.globalPolicy.features[f] !== false;
    if (preset.features && typeof preset.features[f] === "boolean") val = preset.features[f] as boolean;
    const ovFt = override?.features as Record<string, boolean> | undefined;
    if (ovFt && typeof ovFt[f] === "boolean") val = ovFt[f];
    if (config.globalPolicy.globalReadOnly.enabled && MUTATING_FEATURES.has(f)) {
      val = false;
    }
    features[f] = val;
  }

  const broadcastAcknowledged = Boolean(
    empId &&
      config.broadcast &&
      Array.isArray(config.broadcast.acknowledgedBy) &&
      config.broadcast.acknowledgedBy.some((a) => String((a as { emp_id?: string })?.emp_id || "") === empId)
  );

  return {
    empId,
    emp_id: empId,
    role,
    isPrimaryAdmin: false,
    suspended: Boolean(override?.suspended),
    forcePasswordChange: Boolean(override?.forcePasswordChange),
    maintenanceBlocked: config.globalPolicy.maintenanceMode.enabled,
    maintenanceMessage: config.globalPolicy.maintenanceMode.message,
    globalReadOnly: config.globalPolicy.globalReadOnly.enabled,
    globalReadOnlyReason: config.globalPolicy.globalReadOnly.reason,
    idleTimeoutMinutes: config.globalPolicy.idleTimeoutMinutes,
    managedSections: Array.isArray(override?.managedSections) ? override.managedSections : [],
    restrictToManagedSections: Boolean(override?.restrictToManagedSections),
    workspaces,
    screens,
    features,
    broadcast: config.broadcast,
    broadcastAcknowledged,
    policyUpdatedAt: config.updatedAt || "",
    adminDisplayName: safeAdminDisplayName,
    reasons: { workspaces: {}, screens: {}, features: {} },
  };
}

export async function readMasterStateEdge(env: EdgeEnv): Promise<Record<string, unknown>> {
  if (env.TECHNOLAB_KV) {
    const raw = await env.TECHNOLAB_KV.get("master_state");
    if (raw) {
      try {
        return JSON.parse(raw) as Record<string, unknown>;
      } catch {}
    }
  }
  if (env.DB) {
    try {
      const row = await env.DB.prepare("SELECT state_json FROM app_state WHERE state_key = 'master_state'").first<{
        state_json?: string;
      }>();
      if (row?.state_json) {
        return JSON.parse(row.state_json) as Record<string, unknown>;
      }
    } catch {}
  }
  return {};
}

function computeMetaHashEdge(text: string): string {
  let h = 2166136261;
  for (let i = 0; i < text.length; i += 1) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return `${(h >>> 0).toString(16).padStart(8, "0")}_${text.length.toString(16)}`;
}

export async function writeMasterStateEdge(env: EdgeEnv, nextState: Record<string, unknown>): Promise<void> {
  const serialized = JSON.stringify(nextState);
  const versionHash = computeMetaHashEdge(serialized);
  const updatedAt = new Date().toISOString();
  if (env.TECHNOLAB_KV) {
    await Promise.all([
      env.TECHNOLAB_KV.put("master_state", serialized),
      env.TECHNOLAB_KV.put("master_state_meta", JSON.stringify({ empty: false, versionHash, updatedAt })),
    ]);
  }
  if (env.DB) {
    try {
      await env.DB.prepare(
        "INSERT INTO app_state (state_key, state_json, updated_at) VALUES ('master_state', ?1, CURRENT_TIMESTAMP) ON CONFLICT(state_key) DO UPDATE SET state_json = ?1, updated_at = CURRENT_TIMESTAMP"
      )
        .bind(serialized)
        .run();
    } catch {}
  }
}

let cachedEphemeralEdgeSecret = "";
function resolveEdgeSecret(env: EdgeEnv): string | null {
  const configured = env.ADMIN_SESSION_SECRET?.trim() || "";
  if (configured.length >= 16) return configured;
  if (env.ENVIRONMENT === "production") {
    return null;
  }
  if (!cachedEphemeralEdgeSecret) {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    cachedEphemeralEdgeSecret = Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }
  return cachedEphemeralEdgeSecret;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function timingSafeEqualStr(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(String(a))),
    crypto.subtle.digest("SHA-256", enc.encode(String(b))),
  ]);
  const bufA = new Uint8Array(hashA);
  const bufB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < bufA.length; i += 1) {
    diff |= bufA[i] ^ bufB[i];
  }
  return diff === 0;
}

export function isPasswordHashEdge(value: unknown): boolean {
  return typeof value === "string" && /^pbkdf2\$\d+\$[0-9a-f]{16,}\$[0-9a-f]{32,}$/i.test(value.trim());
}

export async function hashPasswordEdge(plain: string): Promise<string> {
  const enc = new TextEncoder();
  const saltBytes = new Uint8Array(16);
  crypto.getRandomValues(saltBytes);
  const saltHex = bytesToHex(saltBytes);
  const iterations = 100_000;
  const keyMaterial = await crypto.subtle.importKey("raw", enc.encode(String(plain)), "PBKDF2", false, [
    "deriveBits",
  ]);
  // Node crypto.pbkdf2Sync uses the salt string as UTF-8 bytes, so match it exactly here.
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(saltHex), iterations },
    keyMaterial,
    256
  );
  return `pbkdf2$${iterations}$${saltHex}$${bytesToHex(new Uint8Array(bits))}`;
}

export async function verifyPasswordEdge(
  candidate: string,
  stored: string
): Promise<{ valid: boolean; needsRehash: boolean }> {
  const cleanCand = String(candidate || "").trim();
  const cleanStored = String(stored || "").trim();
  if (!cleanCand || !cleanStored) return { valid: false, needsRehash: false };

  if (cleanStored.startsWith("pbkdf2$")) {
    const parts = cleanStored.split("$");
    if (parts.length !== 4) return { valid: false, needsRehash: false };
    const iterations = Number(parts[1]);
    const saltHex = parts[2];
    const expectedHex = parts[3];
    if (
      !Number.isInteger(iterations) ||
      iterations < 10_000 ||
      iterations > 1_000_000 ||
      !/^[0-9a-f]+$/i.test(saltHex) ||
      !/^[0-9a-f]+$/i.test(expectedHex)
    ) {
      return { valid: false, needsRehash: false };
    }
    try {
      const enc = new TextEncoder();
      const keyMaterial = await crypto.subtle.importKey("raw", enc.encode(cleanCand), "PBKDF2", false, [
        "deriveBits",
      ]);
      const bits = await crypto.subtle.deriveBits(
        { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(saltHex), iterations },
        keyMaterial,
        hexToBytes(expectedHex).length * 8
      );
      const actualHex = bytesToHex(new Uint8Array(bits));
      const valid = await timingSafeEqualStr(actualHex, expectedHex.toLowerCase());
      return { valid, needsRehash: valid && iterations < 100_000 };
    } catch {
      return { valid: false, needsRehash: false };
    }
  }

  const valid = await timingSafeEqualStr(cleanCand, cleanStored);
  return { valid, needsRehash: valid };
}

export function parseEdgeCookies(cookieHeader: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0) {
      const key = part.slice(0, idx).trim();
      const val = part.slice(idx + 1).trim();
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}

export function buildSessionCookieList(
  request: Request,
  tokens: { sessionToken?: string; adminToken?: string; refreshToken?: string; clear?: boolean }
): string[] {
  const isHttps = request.url.startsWith("https://");
  const base = `; HttpOnly; SameSite=Lax; Path=/${isHttps ? "; Secure" : ""}`;
  if (tokens.clear) {
    return [
      `tl_session=; Max-Age=0${base}`,
      `tl_admin_token=; Max-Age=0${base}`,
      `tl_refresh=; Max-Age=0${base}`,
    ];
  }
  const cookies: string[] = [];
  if (tokens.sessionToken) {
    cookies.push(`tl_session=${encodeURIComponent(tokens.sessionToken)}; Max-Age=86400${base}`);
  }
  if (tokens.adminToken) {
    cookies.push(`tl_admin_token=${encodeURIComponent(tokens.adminToken)}; Max-Age=86400${base}`);
  }
  if (tokens.refreshToken) {
    cookies.push(`tl_refresh=${encodeURIComponent(tokens.refreshToken)}; Max-Age=31536000${base}`);
  }
  return cookies;
}

export function buildGoogleGateCookie(
  request: Request,
  gateToken?: string,
  clear = false
): string {
  const isHttps = request.url.startsWith("https://");
  const base = `; HttpOnly; SameSite=Lax; Path=/${isHttps ? "; Secure" : ""}`;
  if (clear || !gateToken) {
    return `tl_google_gate=; Max-Age=0${base}`;
  }
  return `tl_google_gate=${encodeURIComponent(gateToken)}; Max-Age=31536000${base}`;
}

export interface EdgeTrustedGoogleDeviceRecord {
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

export async function resolveTrustedGoogleDeviceEdge(
  masterState: Record<string, unknown>,
  request: Request,
  bodyToken?: string
): Promise<EdgeTrustedGoogleDeviceRecord | null> {
  const cookies = parseEdgeCookies(request.headers.get("cookie"));
  const candidate = String(
    request.headers.get("x-google-gate-token") ||
      cookies.tl_google_gate ||
      bodyToken ||
      ""
  ).trim();
  if (!candidate) return null;
  const list = Array.isArray(masterState._trustedGoogleDevices)
    ? (masterState._trustedGoogleDevices as EdgeTrustedGoogleDeviceRecord[])
    : [];
  if (list.length === 0) return null;
  const candidateHash = await computeSha256Hex(candidate);
  const nowMs = Date.now();
  for (const rec of list) {
    if (!rec || rec.revoked || typeof rec.tokenHash !== "string") continue;
    const expMs = Date.parse(rec.expiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs) continue;
    if (await timingSafeEqualStr(rec.tokenHash, candidateHash)) {
      return rec;
    }
  }
  return null;
}

export async function signPending2faTokenEdge(
  env: EdgeEnv,
  empId: string,
  email: string,
  visitId = ""
): Promise<string> {
  const secret = resolveEdgeSecret(env);
  if (!secret) throw new Error("ADMIN_SESSION_SECRET must be configured.");
  const exp = Date.now() + 15 * 60 * 1000;
  const encodedEmail = btoa(unescape(encodeURIComponent(String(email || "").trim().toLowerCase())))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
  const cleanEmp = String(empId || "").trim();
  const cleanVisit = String(visitId || "").trim().replace(/[^a-zA-Z0-9_-]/g, "");
  const payload = `2fa.${cleanEmp}.${encodedEmail}.${cleanVisit}.${exp}`;
  const sig = await hmacSignHex(secret, payload);
  return `${payload}.${sig}`;
}

export async function verifyPending2faTokenEdge(
  env: EdgeEnv,
  token: string | undefined | null
): Promise<{ valid: boolean; empId?: string; email?: string; visitId?: string }> {
  const secret = resolveEdgeSecret(env);
  if (!secret || !token || typeof token !== "string") return { valid: false };
  const parts = token.trim().split(".");
  if (parts.length !== 6 || parts[0] !== "2fa") return { valid: false };
  const [, empId, encodedEmail, visitId, expStr, providedSig] = parts;
  if (!/^[a-zA-Z0-9_-]{1,32}$/.test(empId)) return { valid: false };
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp < Date.now()) return { valid: false };
  const payload = `2fa.${empId}.${encodedEmail}.${visitId}.${expStr}`;
  const expectedSig = await hmacSignHex(secret, payload);
  if (!(await timingSafeEqualStr(providedSig, expectedSig))) return { valid: false };
  let email = "";
  try {
    const padded = encodedEmail.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(encodedEmail.length / 4) * 4, "=");
    email = decodeURIComponent(escape(atob(padded)));
  } catch {
    email = "";
  }
  return { valid: true, empId, email, visitId };
}

export interface EdgeDeviceSessionRecord {
  sessionId: string;
  empId: string;
  role: string;
  provider: "google" | "apple" | "password";
  tokenHash: string;
  deviceId: string;
  deviceName: string;
  userAgent: string;
  createdAt: string;
  lastUsedAt: string;
  expiresAt: string;
  revoked: boolean;
}

export interface EdgeOAuthLinkRecord {
  empId: string;
  provider: "google" | "apple";
  sub: string;
  email: string;
  displayName: string;
  linkedAt: string;
}

function generateEdgeRefreshToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function hashEdgeRefreshToken(token: string): Promise<string> {
  return computeSha256Hex(String(token || ""));
}

export async function issueEdgeDeviceSession(
  existingSessions: unknown,
  params: {
    empId: string;
    role: string;
    provider: "google" | "apple" | "password";
    deviceId?: string;
    deviceName?: string;
    userAgent?: string;
  }
): Promise<{
  refreshToken: string;
  session: EdgeDeviceSessionRecord;
  nextSessions: EdgeDeviceSessionRecord[];
}> {
  const nowMs = Date.now();
  const refreshToken = generateEdgeRefreshToken();
  const tokenHash = await hashEdgeRefreshToken(refreshToken);
  const randBytes = new Uint8Array(9);
  crypto.getRandomValues(randBytes);
  const cleanEmp = String(params.empId || "").trim();
  const cleanDeviceId = String(params.deviceId || "").trim().slice(0, 80);
  const nowIso = new Date(nowMs).toISOString();
  const session: EdgeDeviceSessionRecord = {
    sessionId: `dev_${bytesToHex(randBytes)}`,
    empId: cleanEmp,
    role: String(params.role || "staff").trim() || "staff",
    provider: params.provider,
    tokenHash,
    deviceId: cleanDeviceId,
    deviceName: String(params.deviceName || "جهاز موثوق").trim().slice(0, 80),
    userAgent: String(params.userAgent || "").trim().slice(0, 180),
    createdAt: nowIso,
    lastUsedAt: nowIso,
    expiresAt: new Date(nowMs + DEFAULT_EDGE_REFRESH_TTL_MS).toISOString(),
    revoked: false,
  };
  const list = Array.isArray(existingSessions)
    ? (existingSessions as EdgeDeviceSessionRecord[]).filter(
        (s) => s && typeof s === "object" && !s.revoked && Date.parse(s.expiresAt) > nowMs
      )
    : [];
  const filtered = cleanDeviceId
    ? list.filter((s) => !(s.empId === cleanEmp && s.deviceId === cleanDeviceId))
    : list;
  const own = filtered.filter((s) => s.empId === cleanEmp);
  const others = filtered.filter((s) => s.empId !== cleanEmp);
  const nextSessions = [session, ...own.slice(0, 9), ...others].slice(0, 200);
  return { refreshToken, session, nextSessions };
}

export async function rotateEdgeDeviceSession(
  existingSessions: unknown,
  providedRefreshToken: string
): Promise<{
  valid: boolean;
  newRefreshToken?: string;
  session?: EdgeDeviceSessionRecord;
  nextSessions: EdgeDeviceSessionRecord[];
}> {
  const nowMs = Date.now();
  const cleanToken = String(providedRefreshToken || "").trim();
  const list = Array.isArray(existingSessions)
    ? (existingSessions as EdgeDeviceSessionRecord[]).filter((s) => s && typeof s === "object")
    : [];
  if (!cleanToken) return { valid: false, nextSessions: list };
  const providedHash = await hashEdgeRefreshToken(cleanToken);
  let matchedIdx = -1;
  for (let i = 0; i < list.length; i += 1) {
    const s = list[i];
    if (!s.revoked && typeof s.tokenHash === "string" && (await timingSafeEqualStr(s.tokenHash, providedHash))) {
      matchedIdx = i;
      break;
    }
  }
  if (matchedIdx < 0) return { valid: false, nextSessions: list };
  const current = list[matchedIdx];
  if (!Number.isFinite(Date.parse(current.expiresAt)) || Date.parse(current.expiresAt) <= nowMs) {
    return { valid: false, nextSessions: list.filter((_, i) => i !== matchedIdx) };
  }
  const newRefreshToken = generateEdgeRefreshToken();
  const updated: EdgeDeviceSessionRecord = {
    ...current,
    tokenHash: await hashEdgeRefreshToken(newRefreshToken),
    lastUsedAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(nowMs + DEFAULT_EDGE_REFRESH_TTL_MS).toISOString(),
  };
  return {
    valid: true,
    newRefreshToken,
    session: updated,
    nextSessions: list.map((s, i) => (i === matchedIdx ? updated : s)),
  };
}

export function revokeEdgeDeviceSessions(
  existingSessions: unknown,
  criteria: { sessionId?: string; empId?: string; tokenHash?: string; allNonAdmin?: boolean }
): EdgeDeviceSessionRecord[] {
  const list = Array.isArray(existingSessions)
    ? (existingSessions as EdgeDeviceSessionRecord[]).filter((s) => s && typeof s === "object")
    : [];
  return list.map((s) => {
    if (criteria.allNonAdmin && s.empId !== DEFAULT_ADMIN_EMP_ID) return { ...s, revoked: true };
    if (criteria.sessionId && s.sessionId === criteria.sessionId) {
      if (criteria.empId && s.empId !== criteria.empId) return s;
      return { ...s, revoked: true };
    }
    if (criteria.tokenHash && s.tokenHash === criteria.tokenHash) return { ...s, revoked: true };
    if (criteria.empId && !criteria.sessionId && s.empId === criteria.empId) return { ...s, revoked: true };
    return s;
  });
}

export function toPublicEdgeDeviceSession(s: EdgeDeviceSessionRecord) {
  return {
    sessionId: s.sessionId,
    empId: s.empId,
    role: s.role,
    provider: s.provider,
    deviceId: s.deviceId,
    deviceName: s.deviceName,
    createdAt: s.createdAt,
    lastUsedAt: s.lastUsedAt,
    expiresAt: s.expiresAt,
    revoked: Boolean(s.revoked),
  };
}

export function bumpEdgeTokenVersion(rawVersions: unknown, empId: string): Record<string, number> {
  const map: Record<string, number> =
    rawVersions && typeof rawVersions === "object"
      ? { ...(rawVersions as Record<string, number>) }
      : {};
  const cleanEmp = String(empId || "").trim();
  if (cleanEmp) map[cleanEmp] = (Number(map[cleanEmp]) || 0) + 1;
  return map;
}

export function attachSetCookies(response: Response, cookies: string[]): Response {
  if (!cookies.length) return response;
  const headers = new Headers(response.headers);
  for (const c of cookies) {
    headers.append("Set-Cookie", c);
  }
  return new Response(response.body, { status: response.status, headers });
}

async function hmacSignHex(secret: string, data: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(data));
  return bytesToHex(new Uint8Array(sig));
}

export async function signAdminTokenEdge(env: EdgeEnv, empId = DEFAULT_ADMIN_EMP_ID): Promise<string> {
  const secret = resolveEdgeSecret(env);
  if (!secret) {
    throw new Error("ADMIN_SESSION_SECRET must be configured in production.");
  }
  const exp = Date.now() + 12 * 60 * 60 * 1000;
  const payload = `${empId}.${exp}`;
  const sig = await hmacSignHex(secret, payload);
  return `${payload}.${sig}`;
}

export async function signUserSessionEdge(
  env: EdgeEnv,
  empId: string,
  role: string,
  tokenVersion?: number
): Promise<string> {
  const secret = resolveEdgeSecret(env);
  if (!secret) {
    throw new Error("ADMIN_SESSION_SECRET must be configured in production.");
  }
  const cleanEmp = String(empId || "").trim();
  const cleanRole = String(role || "staff").trim().toLowerCase().replace(/[^a-z_]/g, "") || "staff";
  const exp = Date.now() + 12 * 60 * 60 * 1000;
  if (typeof tokenVersion === "number" && Number.isInteger(tokenVersion) && tokenVersion >= 0) {
    const payload = `${cleanEmp}.${cleanRole}.${exp}.${tokenVersion}`;
    const sig = await hmacSignHex(secret, payload);
    return `${payload}.${sig}`;
  }
  const payload = `${cleanEmp}.${cleanRole}.${exp}`;
  const sig = await hmacSignHex(secret, payload);
  return `${payload}.${sig}`;
}

export interface VerifiedEdgeSession {
  valid: boolean;
  empId?: string;
  role?: string;
  isAdmin?: boolean;
  tokenVersion?: number;
}

export async function verifySessionEdge(env: EdgeEnv, request: Request): Promise<VerifiedEdgeSession> {
  const secret = resolveEdgeSecret(env);
  if (!secret) return { valid: false };
  const cookies = parseEdgeCookies(request.headers.get("cookie"));
  const candidates = [
    request.headers.get("x-admin-token") || "",
    request.headers.get("x-session-token") || "",
    (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "").trim(),
    cookies.tl_admin_token || "",
    cookies.tl_session || "",
  ]
    .map((s) => s.trim())
    .filter(Boolean);

  for (const token of candidates) {
    const parts = token.split(".");
    if (parts.length === 5) {
      const [empId, role, expStr, tvStr, sig] = parts;
      if (!/^[a-zA-Z0-9_-]{1,32}$/.test(empId) || !/^[a-z_]{1,24}$/.test(role) || !/^\d+$/.test(tvStr)) continue;
      const exp = Number(expStr);
      const tokenVersion = Number(tvStr);
      if (!Number.isFinite(exp) || exp < Date.now() || !Number.isSafeInteger(tokenVersion)) continue;
      const expected = await hmacSignHex(secret, `${empId}.${role}.${expStr}.${tvStr}`);
      if (await timingSafeEqualStr(sig, expected)) {
        return {
          valid: true,
          empId,
          role,
          isAdmin: empId === DEFAULT_ADMIN_EMP_ID && role === "admin",
          tokenVersion,
        };
      }
    } else if (parts.length === 4) {
      const [empId, role, expStr, sig] = parts;
      if (!/^[a-zA-Z0-9_-]{1,32}$/.test(empId) || !/^[a-z_]{1,24}$/.test(role)) continue;
      const exp = Number(expStr);
      if (!Number.isFinite(exp) || exp < Date.now()) continue;
      const expected = await hmacSignHex(secret, `${empId}.${role}.${expStr}`);
      if (await timingSafeEqualStr(sig, expected)) {
        return {
          valid: true,
          empId,
          role,
          isAdmin: empId === DEFAULT_ADMIN_EMP_ID && role === "admin",
          tokenVersion: 0,
        };
      }
    } else if (parts.length === 3) {
      const [empId, expStr, sig] = parts;
      if (empId !== DEFAULT_ADMIN_EMP_ID) continue;
      const exp = Number(expStr);
      if (!Number.isFinite(exp) || exp < Date.now()) continue;
      const expected = await hmacSignHex(secret, `${empId}.${expStr}`);
      if (await timingSafeEqualStr(sig, expected)) {
        return { valid: true, empId, role: "admin", isAdmin: true, tokenVersion: 0 };
      }
    }
  }
  return { valid: false };
}

export async function verifyAdminTokenEdge(env: EdgeEnv, request: Request): Promise<boolean> {
  const sess = await verifySessionEdge(env, request);
  return Boolean(sess.valid && sess.isAdmin);
}

export function sanitizeMasterStateEdge(
  masterState: Record<string, unknown>,
  isAdmin: boolean
): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...masterState };
  delete copy.staffPasswords;
  delete copy._explicitPasswordResetEmpId;
  delete copy._explicitClearArchive;
  delete copy._oauthLinks;
  delete copy._deviceSessions;
  delete copy._tokenVersions;
  delete copy._syncChanges;
  delete copy._trustedGoogleDevices;
  delete copy._visitLogs;
  delete copy._staff2fa;
  delete copy._pendingOtps;
  if (!isAdmin) {
    delete copy.deletedArchive;
  } else if (Array.isArray(copy.deletedArchive)) {
    copy.deletedArchive = (copy.deletedArchive as Array<Record<string, unknown>>).map((entry) => {
      if (!entry || typeof entry !== "object") return entry;
      const cleanEntry: Record<string, unknown> = { ...entry };
      if (cleanEntry.data && typeof cleanEntry.data === "object") {
        const cleanData: Record<string, unknown> = { ...(cleanEntry.data as Record<string, unknown>) };
        delete cleanData._savedPassword;
        cleanEntry.data = cleanData;
      }
      return cleanEntry;
    });
  }
  return copy;
}

export function stripProtectedEdgePatchKeys(
  patch: Record<string, unknown>,
  isAdmin: boolean
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(patch)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    if (
      k === "staffPasswords" ||
      k === "_explicitPasswordResetEmpId" ||
      k === "_explicitClearArchive" ||
      k === "_oauthLinks" ||
      k === "_deviceSessions" ||
      k === "_tokenVersions" ||
      k === "_syncChanges" ||
      k === "_trustedGoogleDevices" ||
      k === "_visitLogs" ||
      k === "_staff2fa" ||
      k === "_pendingOtps"
    ) {
      continue;
    }
    if (!isAdmin && (ADMIN_ONLY_STATE_KEYS.has(k) || k === "staff")) continue;
    out[k] = v;
  }
  return out;
}

export async function checkEdgeLoginLockout(
  env: EdgeEnv,
  key: string
): Promise<{ locked: boolean; retryAfterSec?: number }> {
  if (!env.TECHNOLAB_KV) return { locked: false };
  const raw = await env.TECHNOLAB_KV.get(`rl_lock:${key}`);
  if (!raw) return { locked: false };
  const untilMs = Number(raw);
  if (Number.isFinite(untilMs) && untilMs > Date.now()) {
    return { locked: true, retryAfterSec: Math.ceil((untilMs - Date.now()) / 1000) };
  }
  return { locked: false };
}

export async function recordEdgeLoginFailure(
  env: EdgeEnv,
  key: string,
  maxAttempts = 5,
  windowSec = 900
): Promise<void> {
  if (!env.TECHNOLAB_KV) return;
  const countKey = `rl_cnt:${key}`;
  const cur = Number((await env.TECHNOLAB_KV.get(countKey)) || "0") + 1;
  if (cur >= maxAttempts) {
    await env.TECHNOLAB_KV.put(`rl_lock:${key}`, String(Date.now() + windowSec * 1000), {
      expirationTtl: windowSec,
    });
    await env.TECHNOLAB_KV.put(countKey, "0", { expirationTtl: 60 });
  } else {
    await env.TECHNOLAB_KV.put(countKey, String(cur), { expirationTtl: windowSec });
  }
}

export async function clearEdgeLoginFailures(env: EdgeEnv, key: string): Promise<void> {
  if (!env.TECHNOLAB_KV) return;
  if (typeof env.TECHNOLAB_KV.delete === "function") {
    await env.TECHNOLAB_KV.delete(`rl_cnt:${key}`).catch(() => {});
    await env.TECHNOLAB_KV.delete(`rl_lock:${key}`).catch(() => {});
  } else {
    await env.TECHNOLAB_KV.put(`rl_cnt:${key}`, "0", { expirationTtl: 60 }).catch(() => {});
    await env.TECHNOLAB_KV.put(`rl_lock:${key}`, "0", { expirationTtl: 60 }).catch(() => {});
  }
}

export function computeAccreditationReadinessEdge(masterState: Record<string, unknown>) {
  const inv = Array.isArray(masterState.inventory) ? (masterState.inventory as Array<Record<string, unknown>>) : [];
  const fridges = Array.isArray(masterState.fridges) ? (masterState.fridges as Array<Record<string, unknown>>) : [];
  const handovers = Array.isArray(masterState.handovers) ? (masterState.handovers as Array<Record<string, unknown>>) : [];
  const policies = Array.isArray(masterState.policies) ? (masterState.policies as Array<Record<string, unknown>>) : [];
  const lotLogs = Array.isArray(masterState.lotVerifications) ? (masterState.lotVerifications as Array<Record<string, unknown>>) : [];

  const now = Date.now();
  const expiredCount = inv.filter((i) => {
    const t = Date.parse(String(i.expiry || ""));
    return !Number.isNaN(t) && t < now;
  }).length;
  const fefoScore = inv.length === 0 ? 100 : Math.max(0, Math.round(((inv.length - expiredCount) / inv.length) * 100));
  const coldChainScore = fridges.length === 0 ? 100 : 98;
  const policiesScore = policies.length >= 6 ? 100 : Math.round((policies.length / 6) * 100);
  const lotScore = lotLogs.length > 0 ? 100 : 80;
  const handoversWithPhotos = handovers.filter((h) => Array.isArray(h.photos) && h.photos.length > 0).length;

  const pillars = [
    { key: "fefo", label: "امتثال المخزون وصلاحية FEFO", standard: "CBAHI / CAP", score: fefoScore, detail: `${inv.length} صنف (${expiredCount} منتهي)` },
    { key: "cold_chain", label: "استقرار سلسلة التبريد والثلاجات", standard: "CAP / ISO 15189", score: coldChainScore, detail: `${fridges.length} وحدة تبريد` },
    { key: "policies", label: "اكتمال السياسات والإجراءات", standard: "CBAHI / JCI", score: policiesScore, detail: `${policies.length} سياسة معتمدة` },
    { key: "lot", label: "التحقق من التشغيلات (Lot-to-Lot)", standard: "CLIA 2024 TEa", score: lotScore, detail: `${lotLogs.length} سجل تحقق` },
  ];
  const overallPercent = Math.round(pillars.reduce((acc, p) => acc + p.score, 0) / pillars.length);
  return { overallPercent, pillars, handoversWithPhotos, totalHandovers: handovers.length };
}
