import crypto from "node:crypto";

export const HASH_PREFIX = "pbkdf2$100000$";
export const PBKDF2_ITERATIONS = 100_000;
export const PBKDF2_KEYLEN = 32;
export const PBKDF2_DIGEST = "sha256";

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

export const DEFAULT_ACCESS_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours (silently refreshed by tl_refresh)
export const DEFAULT_REFRESH_TTL_MS = 365 * 24 * 60 * 60 * 1000; // 365 days sliding window
export const MAX_DEVICE_SESSIONS_TOTAL = 200;
export const MAX_DEVICES_PER_EMPLOYEE = 10;

export interface OAuthLinkRecord {
  empId: string;
  provider: "google" | "apple";
  sub: string;
  email: string;
  displayName: string;
  linkedAt: string;
}

export interface DeviceSessionRecord {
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

export interface PublicDeviceSession {
  sessionId: string;
  empId: string;
  role: string;
  provider: "google" | "apple" | "password";
  deviceId: string;
  deviceName: string;
  createdAt: string;
  lastUsedAt: string;
  expiresAt: string;
  revoked: boolean;
}

const VALID_EMP_ID_RE = /^[a-zA-Z0-9_-]{1,32}$/;
const DEFAULT_ADMIN_EMP_ID = "32726";

let cachedDevSessionSecret = "";

export function isPasswordHash(value: unknown): boolean {
  if (typeof value !== "string") return false;
  return /^pbkdf2\$\d+\$[0-9a-f]{16,}\$[0-9a-f]{32,}$/i.test(value.trim());
}

export function hashPassword(plain: string): string {
  const clean = String(plain || "").trim();
  if (!clean) {
    throw new Error("Password cannot be empty.");
  }
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto
    .pbkdf2Sync(clean, salt, PBKDF2_ITERATIONS, PBKDF2_KEYLEN, PBKDF2_DIGEST)
    .toString("hex");
  return `pbkdf2$${PBKDF2_ITERATIONS}$${salt}$${derived}`;
}

export function timingSafeSha256Equal(a: string, b: string): boolean {
  const hashA = crypto.createHash("sha256").update(String(a), "utf8").digest();
  const hashB = crypto.createHash("sha256").update(String(b), "utf8").digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export function verifyPasswordHash(
  candidate: string,
  stored: string
): { valid: boolean; needsRehash: boolean } {
  const cleanCandidate = String(candidate || "").trim();
  const cleanStored = String(stored || "").trim();
  if (!cleanCandidate || !cleanStored) {
    return { valid: false, needsRehash: false };
  }

  if (cleanStored.startsWith("pbkdf2$")) {
    const parts = cleanStored.split("$");
    if (parts.length !== 4) {
      return { valid: false, needsRehash: false };
    }
    const iterations = Number(parts[1]);
    const salt = parts[2];
    const expectedHex = parts[3];
    if (
      !Number.isInteger(iterations) ||
      iterations < 10_000 ||
      iterations > 1_000_000 ||
      !/^[0-9a-f]+$/i.test(salt) ||
      !/^[0-9a-f]+$/i.test(expectedHex)
    ) {
      return { valid: false, needsRehash: false };
    }
    try {
      const expectedBuf = Buffer.from(expectedHex, "hex");
      const actualBuf = crypto.pbkdf2Sync(
        cleanCandidate,
        salt,
        iterations,
        expectedBuf.length,
        PBKDF2_DIGEST
      );
      if (actualBuf.length !== expectedBuf.length) {
        return { valid: false, needsRehash: false };
      }
      const valid = crypto.timingSafeEqual(actualBuf, expectedBuf);
      return { valid, needsRehash: valid && iterations < PBKDF2_ITERATIONS };
    } catch {
      return { valid: false, needsRehash: false };
    }
  }

  // Legacy plaintext upgrade path (constant-time SHA-256 digest comparison, zero length leak)
  const valid = timingSafeSha256Equal(cleanCandidate, cleanStored);
  return { valid, needsRehash: valid };
}

export function resolveSessionSecret(env: NodeJS.ProcessEnv = process.env): string {
  const configured = env.ADMIN_SESSION_SECRET?.trim() || env.SESSION_SECRET?.trim() || "";
  if (configured.length >= 16) {
    return configured;
  }
  if (env.NODE_ENV === "production") {
    console.error(
      "[SECURITY] ADMIN_SESSION_SECRET is missing or shorter than 16 characters in production."
    );
    throw new Error("ADMIN_SESSION_SECRET must be configured in production.");
  }
  if (!cachedDevSessionSecret) {
    cachedDevSessionSecret = crypto.randomBytes(32).toString("hex");
  }
  return cachedDevSessionSecret;
}

export function createUserSessionToken(
  empId: string,
  role: string,
  secret: string,
  nowMs: number = Date.now(),
  ttlMs: number = 12 * 60 * 60 * 1000,
  tokenVersion?: number
): string {
  const cleanEmp = String(empId || "").trim();
  const cleanRole = String(role || "staff").trim().toLowerCase().replace(/[^a-z_]/g, "") || "staff";
  const exp = nowMs + ttlMs;
  if (typeof tokenVersion === "number" && Number.isInteger(tokenVersion) && tokenVersion >= 0) {
    const payload = `${cleanEmp}.${cleanRole}.${exp}.${tokenVersion}`;
    const sig = crypto.createHmac("sha256", secret).update(payload).digest("hex");
    return `${payload}.${sig}`;
  }
  const payload = `${cleanEmp}.${cleanRole}.${exp}`;
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("hex");
  return `${payload}.${sig}`;
}

export interface VerifiedUserSession {
  valid: boolean;
  empId?: string;
  role?: string;
  isAdmin?: boolean;
  tokenVersion?: number;
}

export function verifyUserSessionToken(
  token: string | undefined | null,
  secret: string,
  nowMs: number = Date.now()
): VerifiedUserSession {
  if (!token || typeof token !== "string" || !secret) {
    return { valid: false };
  }
  const parts = token.trim().split(".");

  // 5-part versioned token: empId.role.exp.tv.sig
  if (parts.length === 5) {
    const [empId, role, expStr, tvStr, providedSig] = parts;
    if (!VALID_EMP_ID_RE.test(empId)) return { valid: false };
    if (!/^[a-z_]{1,24}$/.test(role)) return { valid: false };
    if (!/^\d+$/.test(tvStr)) return { valid: false };
    const exp = Number(expStr);
    const tokenVersion = Number(tvStr);
    if (!Number.isFinite(exp) || exp < nowMs || !Number.isSafeInteger(tokenVersion)) return { valid: false };
    const expectedSig = crypto
      .createHmac("sha256", secret)
      .update(`${empId}.${role}.${expStr}.${tvStr}`)
      .digest("hex");
    if (!timingSafeSha256Equal(providedSig, expectedSig)) {
      return { valid: false };
    }
    const isAdmin = empId === DEFAULT_ADMIN_EMP_ID && role === "admin";
    return { valid: true, empId, role, isAdmin, tokenVersion };
  }

  // 4-part unified token: empId.role.exp.sig
  if (parts.length === 4) {
    const [empId, role, expStr, providedSig] = parts;
    if (!VALID_EMP_ID_RE.test(empId)) return { valid: false };
    if (!/^[a-z_]{1,24}$/.test(role)) return { valid: false };
    const exp = Number(expStr);
    if (!Number.isFinite(exp) || exp < nowMs) return { valid: false };
    const expectedSig = crypto
      .createHmac("sha256", secret)
      .update(`${empId}.${role}.${expStr}`)
      .digest("hex");
    if (!timingSafeSha256Equal(providedSig, expectedSig)) {
      return { valid: false };
    }
    const isAdmin = empId === DEFAULT_ADMIN_EMP_ID && role === "admin";
    return { valid: true, empId, role, isAdmin };
  }

  // 3-part legacy admin token: 32726.exp.sig
  if (parts.length === 3) {
    const [empId, expStr, providedSig] = parts;
    if (empId !== DEFAULT_ADMIN_EMP_ID) return { valid: false };
    const exp = Number(expStr);
    if (!Number.isFinite(exp) || exp < nowMs) return { valid: false };
    const expectedSig = crypto
      .createHmac("sha256", secret)
      .update(`${empId}.${expStr}`)
      .digest("hex");
    if (!timingSafeSha256Equal(providedSig, expectedSig)) {
      return { valid: false };
    }
    return { valid: true, empId, role: "admin", isAdmin: true };
  }

  return { valid: false };
}

interface FailureRecord {
  failures: number[];
  lockedUntilMs: number;
}

export class AuthRateLimiter {
  private failureMap = new Map<string, FailureRecord>();
  private hitMap = new Map<string, { timestamps: number[]; windowMs: number }>();

  isLocked(key: string, nowMs: number = Date.now()): { locked: boolean; retryAfterSec?: number } {
    const rec = this.failureMap.get(key);
    if (!rec) return { locked: false };
    if (rec.lockedUntilMs > nowMs) {
      return {
        locked: true,
        retryAfterSec: Math.ceil((rec.lockedUntilMs - nowMs) / 1000),
      };
    }
    if (rec.lockedUntilMs > 0 && rec.lockedUntilMs <= nowMs) {
      this.failureMap.delete(key);
    }
    return { locked: false };
  }

  checkAndRecordFailure(
    key: string,
    maxAttempts: number = 5,
    windowMs: number = 15 * 60 * 1000,
    nowMs: number = Date.now()
  ): { locked: boolean; remaining: number; retryAfterSec?: number } {
    const currentLock = this.isLocked(key, nowMs);
    if (currentLock.locked) {
      return { locked: true, remaining: 0, retryAfterSec: currentLock.retryAfterSec };
    }
    const cutoff = nowMs - windowMs;
    const existing = this.failureMap.get(key);
    const failures = (existing?.failures || []).filter((ts) => ts > cutoff);
    failures.push(nowMs);
    if (failures.length >= maxAttempts) {
      this.failureMap.set(key, {
        failures: [],
        lockedUntilMs: nowMs + windowMs,
      });
      return {
        locked: true,
        remaining: 0,
        retryAfterSec: Math.ceil(windowMs / 1000),
      };
    }
    this.failureMap.set(key, { failures, lockedUntilMs: 0 });
    if (this.failureMap.size > 5000) {
      for (const [k, rec] of this.failureMap.entries()) {
        if (rec.lockedUntilMs > 0 && rec.lockedUntilMs <= nowMs) {
          this.failureMap.delete(k);
        } else if (rec.lockedUntilMs === 0 && rec.failures.every((ts) => ts <= cutoff)) {
          this.failureMap.delete(k);
        }
      }
    }
    return { locked: false, remaining: maxAttempts - failures.length };
  }

  clearKey(key: string): void {
    this.failureMap.delete(key);
  }

  checkRateLimit(
    key: string,
    maxHits: number,
    windowMs: number,
    nowMs: number = Date.now()
  ): { allowed: boolean; retryAfterSec?: number } {
    const cutoff = nowMs - windowMs;
    const entry = this.hitMap.get(key);
    const timestamps = (entry?.timestamps || []).filter((ts) => ts > cutoff);
    if (timestamps.length >= maxHits) {
      const oldest = timestamps[0];
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - nowMs) / 1000));
      this.hitMap.set(key, { timestamps, windowMs });
      return { allowed: false, retryAfterSec };
    }
    timestamps.push(nowMs);
    this.hitMap.set(key, { timestamps, windowMs });
    if (this.hitMap.size > 5000) {
      for (const [k, rec] of this.hitMap.entries()) {
        const entryCutoff = nowMs - rec.windowMs;
        const fresh = rec.timestamps.filter((ts) => ts > entryCutoff);
        if (fresh.length === 0) this.hitMap.delete(k);
        else this.hitMap.set(k, { timestamps: fresh, windowMs: rec.windowMs });
      }
    }
    return { allowed: true };
  }

  reset(): void {
    this.failureMap.clear();
    this.hitMap.clear();
  }
}

export function sanitizeMasterStateForClient(
  masterState: Record<string, unknown> | null,
  isAdmin: boolean
): Record<string, unknown> | null {
  if (!masterState || typeof masterState !== "object") return masterState;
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

export function stripAdminOnlyPatchKeys(
  patch: Record<string, unknown>,
  isAdmin: boolean
): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(patch)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    if (
      key === "staffPasswords" ||
      key === "_explicitPasswordResetEmpId" ||
      key === "_explicitClearArchive" ||
      key === "_oauthLinks" ||
      key === "_deviceSessions" ||
      key === "_tokenVersions" ||
      key === "_syncChanges" ||
      key === "_trustedGoogleDevices" ||
      key === "_visitLogs" ||
      key === "_staff2fa" ||
      key === "_pendingOtps"
    ) {
      continue;
    }
    if (!isAdmin && (ADMIN_ONLY_STATE_KEYS.has(key) || key === "staff")) {
      continue;
    }
    clean[key] = value;
  }
  return clean;
}

export function generateOpaqueRefreshToken(): string {
  return crypto.randomBytes(32).toString("base64url");
}

export function hashRefreshToken(token: string): string {
  return crypto.createHash("sha256").update(String(token || ""), "utf8").digest("hex");
}

export function issueDeviceSession(
  existingSessions: unknown,
  params: {
    empId: string;
    role: string;
    provider: "google" | "apple" | "password";
    deviceId?: string;
    deviceName?: string;
    userAgent?: string;
    nowMs?: number;
    ttlMs?: number;
  }
): {
  refreshToken: string;
  session: DeviceSessionRecord;
  nextSessions: DeviceSessionRecord[];
} {
  const nowMs = params.nowMs ?? Date.now();
  const ttlMs = params.ttlMs ?? DEFAULT_REFRESH_TTL_MS;
  const refreshToken = generateOpaqueRefreshToken();
  const tokenHash = hashRefreshToken(refreshToken);
  const cleanEmp = String(params.empId || "").trim();
  const cleanDeviceId = String(params.deviceId || "").trim().slice(0, 80);
  const nowIso = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + ttlMs).toISOString();
  const session: DeviceSessionRecord = {
    sessionId: `dev_${crypto.randomBytes(9).toString("hex")}`,
    empId: cleanEmp,
    role: String(params.role || "staff").trim() || "staff",
    provider: params.provider,
    tokenHash,
    deviceId: cleanDeviceId,
    deviceName: String(params.deviceName || "جهاز موثوق").trim().slice(0, 80),
    userAgent: String(params.userAgent || "").trim().slice(0, 180),
    createdAt: nowIso,
    lastUsedAt: nowIso,
    expiresAt,
    revoked: false,
  };

  const list = Array.isArray(existingSessions)
    ? (existingSessions as DeviceSessionRecord[]).filter(
        (s) => s && typeof s === "object" && !s.revoked && Date.parse(s.expiresAt) > nowMs
      )
    : [];

  // Replace previous session for same employee + deviceId so re-login doesn't pile up duplicates
  const filtered = cleanDeviceId
    ? list.filter((s) => !(s.empId === cleanEmp && s.deviceId === cleanDeviceId))
    : list;

  // Enforce max devices per employee (keep newest)
  const own = filtered.filter((s) => s.empId === cleanEmp);
  const others = filtered.filter((s) => s.empId !== cleanEmp);
  const cappedOwn = [session, ...own].slice(0, MAX_DEVICES_PER_EMPLOYEE);
  const nextSessions = [...cappedOwn, ...others].slice(0, MAX_DEVICE_SESSIONS_TOTAL);
  return { refreshToken, session, nextSessions };
}

export function rotateDeviceSession(
  existingSessions: unknown,
  providedRefreshToken: string,
  nowMs: number = Date.now(),
  ttlMs: number = DEFAULT_REFRESH_TTL_MS
): {
  valid: boolean;
  newRefreshToken?: string;
  session?: DeviceSessionRecord;
  nextSessions: DeviceSessionRecord[];
} {
  const cleanToken = String(providedRefreshToken || "").trim();
  const list = Array.isArray(existingSessions)
    ? (existingSessions as DeviceSessionRecord[]).filter((s) => s && typeof s === "object")
    : [];
  if (!cleanToken) return { valid: false, nextSessions: list };

  const providedHash = hashRefreshToken(cleanToken);
  const idx = list.findIndex(
    (s) =>
      !s.revoked &&
      typeof s.tokenHash === "string" &&
      timingSafeSha256Equal(s.tokenHash, providedHash)
  );
  if (idx < 0) return { valid: false, nextSessions: list };

  const current = list[idx];
  const expMs = Date.parse(current.expiresAt);
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    const next = list.filter((_, i) => i !== idx);
    return { valid: false, nextSessions: next };
  }

  const newRefreshToken = generateOpaqueRefreshToken();
  const updated: DeviceSessionRecord = {
    ...current,
    tokenHash: hashRefreshToken(newRefreshToken),
    lastUsedAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(nowMs + ttlMs).toISOString(),
  };
  const nextSessions = list.map((s, i) => (i === idx ? updated : s));
  return { valid: true, newRefreshToken, session: updated, nextSessions };
}

export function revokeDeviceSessions(
  existingSessions: unknown,
  criteria: { sessionId?: string; empId?: string; tokenHash?: string; allNonAdmin?: boolean }
): DeviceSessionRecord[] {
  const list = Array.isArray(existingSessions)
    ? (existingSessions as DeviceSessionRecord[]).filter((s) => s && typeof s === "object")
    : [];
  return list.map((s) => {
    if (criteria.allNonAdmin && s.empId !== DEFAULT_ADMIN_EMP_ID) {
      return { ...s, revoked: true };
    }
    if (criteria.sessionId && s.sessionId === criteria.sessionId) {
      if (criteria.empId && s.empId !== criteria.empId) return s;
      return { ...s, revoked: true };
    }
    if (criteria.tokenHash && s.tokenHash === criteria.tokenHash) {
      return { ...s, revoked: true };
    }
    if (criteria.empId && !criteria.sessionId && s.empId === criteria.empId) {
      return { ...s, revoked: true };
    }
    return s;
  });
}

export function toPublicDeviceSession(s: DeviceSessionRecord): PublicDeviceSession {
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

export function makeOAuthLinkKey(provider: "google" | "apple", sub: string): string {
  return `${provider}:${String(sub || "").trim()}`;
}

export function bumpTokenVersion(rawVersions: unknown, empId: string): Record<string, number> {
  const map: Record<string, number> =
    rawVersions && typeof rawVersions === "object"
      ? { ...(rawVersions as Record<string, number>) }
      : {};
  const cleanEmp = String(empId || "").trim();
  if (cleanEmp) {
    map[cleanEmp] = (Number(map[cleanEmp]) || 0) + 1;
  }
  return map;
}

export function migratePlaintextPasswords(
  passwords: Record<string, unknown> | undefined
): { next: Record<string, string>; migrated: boolean } {
  const next: Record<string, string> = {};
  let migrated = false;
  if (!passwords || typeof passwords !== "object") {
    return { next, migrated };
  }
  for (const [empId, val] of Object.entries(passwords)) {
    if (typeof val !== "string" || !val.trim()) continue;
    const trimmed = val.trim();
    if (isPasswordHash(trimmed)) {
      next[empId] = trimmed;
    } else {
      next[empId] = hashPassword(trimmed);
      migrated = true;
    }
  }
  return { next, migrated };
}
