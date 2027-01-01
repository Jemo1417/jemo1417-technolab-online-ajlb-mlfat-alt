import "dotenv/config";
import express from "express";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";
import { runMultiTurnLabChat, runTechnoLabGemini } from "./server/gemini.ts";
import { getStoredDatabaseVersion, readStoredDatabase, saveMasterState } from "./server/stateStore.ts";
import { dispatchLabEmailNotification, getEmailDispatchLogs } from "./server/emailDispatcher.ts";
import {
  broadcastGovernanceEvent,
  broadcastSyncUpdate,
  createSnapshot,
  deleteSnapshot,
  getSyncMetrics,
  listActiveSessions,
  listSnapshots,
  recordSessionHeartbeat,
  registerSyncStreamClient,
  restoreSnapshot,
  restoreSnapshotPartial,
  revokeUserSessions,
  unregisterSyncStreamClient,
} from "./server/snapshotStore.ts";
import {
  computeAccreditationReadiness,
  createDefaultAccessGovernance,
  normalizeAccessGovernance,
  resolveEffectiveUserAccess,
  sanitizeHandoverPhotos,
} from "./server/accessGovernance.ts";
import crypto from "node:crypto";
import {
  DEFAULT_ADMIN_EMP_ID,
  DEFAULT_ADMIN_PHONE,
  DEFAULT_LAB_PHONE,
  DEFAULT_ROLE_PERMISSIONS,
  VALID_STAFF_ROLES,
  createAdminSessionToken,
  normalizeAdminControls,
  normalizeStaffPermissionsUpdate,
  restoreDeletedArchiveRecord,
  resolveBootstrapAdminPassword,
  verifyAdminPassword,
  verifyAdminSessionToken,
  type StaffMemberRecord,
  type StaffRole,
} from "./server/adminTurboCore.ts";
import {
  AuthRateLimiter,
  bumpTokenVersion,
  createUserSessionToken,
  hashPassword,
  hashRefreshToken,
  isPasswordHash,
  issueDeviceSession,
  makeOAuthLinkKey,
  migratePlaintextPasswords,
  resolveSessionSecret,
  revokeDeviceSessions,
  rotateDeviceSession,
  sanitizeMasterStateForClient,
  stripAdminOnlyPatchKeys,
  timingSafeSha256Equal,
  toPublicDeviceSession,
  verifyPasswordHash,
  verifyUserSessionToken,
  type DeviceSessionRecord,
  type OAuthLinkRecord,
  type VerifiedUserSession,
} from "./server/authSecurity.ts";
import { verifyOAuthIdToken } from "./shared/oauthVerifier.ts";
import { computeSha256Hex } from "./shared/sha256Seal.ts";
import {
  buildOtpAuthUri,
  generateBackupCodes,
  generateNumericOtp,
  generateTotpSecret,
  verifyTotpCode,
} from "./shared/totp.ts";
import {
  buildEmailOtpHtml,
  DEFAULT_RESEND_FROM,
  sendResendEmail,
} from "./shared/resendMailer.ts";
import {
  buildAdminSecurityOverview,
  createVisitEntry,
  DEFAULT_TRUSTED_GATE_TTL_MS,
  generateOpaqueGateToken,
  hashOtpWithSalt,
  maskEmail,
  MAX_TRUSTED_GOOGLE_DEVICES,
  OTP_MAX_ATTEMPTS as SECURITY_OTP_MAX_ATTEMPTS,
  OTP_TTL_MS as SECURITY_OTP_TTL_MS,
  randomHexId,
  updateVisitEntry,
  verifyOtpWithSalt,
  type PendingOtpRecord,
  type Staff2FaProfile,
  type TrustedGoogleDeviceRecord,
} from "./shared/securityAnalytics.ts";
import { createApiV2Router } from "./server/apiV2.ts";
import firebaseConfig from "./firebase-applet-config.json" with { type: "json" };
import {
  AdminRecoveryStore,
  DEFAULT_OWNER_ADMIN_EMAIL,
  OTP_TTL_MS,
  maskEmailAddress,
  maskSaudiPhone,
  validateNewAdminPassword,
  verifyAdminOwnerEmail,
  verifyAdminPhoneMatch,
  type AdminRecoveryMethod,
} from "./server/adminPasswordRecovery.ts";
import { adminAuth } from "./src/lib/firebase-admin.ts";
import { InvalidDomainError, verifyTechnolabsDomain } from "./server/domainVerify.ts";
import {
  getWhatsAppGatewayStatus,
  getWhatsAppLogs,
  normalizeWhatsAppPhone,
  retryWhatsAppNotification,
  sendWhatsAppNotification,
} from "./server/whatsappNotifier.ts";
import {
  auditCloudflareZonesAndRegistrar,
  cleanupPlaceholderDnsRecords,
  deleteCloudflareDnsRecord,
  deployDistToCloudflarePages,
  diagnoseCloudflareSslStrict,
  enforceCloudflareSslStrictOnly,
  enforceCloudflareStrictSslAndDomain,
  getCloudflareStatus,
  provisionCloudflareStorageAndBindings,
  triggerCloudflareActivationCheck,
} from "./server/cloudflare.ts";
import {
  getGithubAuthUrlHandler,
  getGithubRepoDetailsHandler,
  getGithubStatusHandler,
  githubCallbackHandler,
  logoutGithubHandler,
  parseCookies,
} from "./server/githubAuth.ts";
import { buildCleanProjectZip } from "./server/projectBundle.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function getCliArg(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && process.argv[idx + 1] && !process.argv[idx + 1].startsWith("--")) {
    return process.argv[idx + 1];
  }
  const prefix = `${flag}=`;
  const matched = process.argv.find((arg) => arg.startsWith(prefix));
  return matched ? matched.slice(prefix.length) : undefined;
}

const isProduction = process.env.NODE_ENV === "production";

function resolvePort(): number {
  const cliPort = Number(getCliArg("--port"));
  if (Number.isFinite(cliPort) && cliPort > 0) return cliPort;

  const envPort = Number(process.env.PORT);
  const nginxPort = Number(process.env.NGINX_PORT);
  const defaultAppPort = Number(process.env.DEFAULT_APP_PORT || 3000);
  if (Number.isFinite(envPort) && envPort > 0) {
    if (!isProduction && Number.isFinite(nginxPort) && envPort === nginxPort) {
      return defaultAppPort;
    }
    return envPort;
  }
  return defaultAppPort;
}

const PORT = resolvePort();
const HOST = getCliArg("--host") || "0.0.0.0";

async function startServer() {
  const app = express();
  app.disable("x-powered-by");

  const defaultCsp = [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' https://apis.google.com https://accounts.google.com https://appleid.cdn-apple.com https://maps.googleapis.com https://cdnjs.cloudflare.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com",
    "font-src 'self' data: https://fonts.gstatic.com https://cdnjs.cloudflare.com",
    "img-src 'self' data: blob: https:",
    "connect-src 'self' https://*.googleapis.com https://*.firebaseio.com https://firestore.googleapis.com https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://appleid.apple.com https://oauth2.googleapis.com https://api.github.com",
    "frame-src 'self' https://accounts.google.com https://appleid.apple.com https://*.firebaseapp.com",
    "frame-ancestors 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self' https://appleid.apple.com",
  ].join("; ");

  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "SAMEORIGIN");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("Permissions-Policy", "camera=(self), microphone=(self), geolocation=(self)");
    res.setHeader("Content-Security-Policy", defaultCsp);
    if (isProduction) {
      res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
    }
    if (req.path.startsWith("/api/")) {
      res.setHeader("Cache-Control", "no-store");
    }
    return next();
  });

  // Smaller default JSON body limit globally; larger limit only on state/restore endpoints
  const largeJsonParser = express.json({ limit: "12mb" });
  const defaultJsonParser = express.json({ limit: "4mb" });
  app.use((req, res, next) => {
    if (
      req.path === "/api/worker" ||
      req.path === "/api/worker/delta" ||
      req.path === "/api/admin/restore-json"
    ) {
      return largeJsonParser(req, res, next);
    }
    return defaultJsonParser(req, res, next);
  });

  // Non-blocking gzip compression for HTML/JS/CSS/JSON (>1KB), bypassing SSE streams
  app.use((req, res, next) => {
    const acceptEnc = String(req.headers["accept-encoding"] || "");
    if (!/\bgzip\b/i.test(acceptEnc) || req.path === "/api/sync/stream") {
      return next();
    }
    const origJson = res.json.bind(res);
    res.json = ((body: unknown) => {
      if (res.headersSent || res.getHeader("Content-Encoding")) {
        return origJson(body);
      }
      const serialized = JSON.stringify(body);
      const raw = Buffer.from(serialized === undefined ? "null" : serialized, "utf8");
      if (raw.length < 1024) {
        return origJson(body);
      }
      zlib.gzip(raw, { level: 4 }, (err, gz) => {
        if (res.headersSent) return;
        if (err) {
          res.setHeader("Content-Type", "application/json; charset=utf-8");
          res.setHeader("Content-Length", String(raw.length));
          res.end(raw);
          return;
        }
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.setHeader("Content-Encoding", "gzip");
        res.setHeader("Vary", "Accept-Encoding");
        res.setHeader("Content-Length", String(gz.length));
        res.end(gz);
      });
      return res;
    }) as typeof res.json;

    const origSendFile = res.sendFile.bind(res);
    res.sendFile = ((filePath: string, options?: unknown, cb?: unknown) => {
      const ext = path.extname(String(filePath || "")).toLowerCase();
      const compressible = ext === ".html" || ext === ".js" || ext === ".css" || ext === ".json" || ext === ".svg";
      if (!compressible || res.headersSent || res.getHeader("Content-Encoding")) {
        return (origSendFile as (...a: unknown[]) => unknown)(filePath, options, cb);
      }
      fs.stat(filePath, (statErr, stat) => {
        if (statErr || !stat || stat.size < 1024 || stat.size > 5 * 1024 * 1024) {
          return (origSendFile as (...a: unknown[]) => unknown)(filePath, options, cb);
        }
        const etag = `W/"${stat.size.toString(16)}-${Math.floor(stat.mtimeMs).toString(16)}"`;
        res.setHeader("ETag", etag);
        const inm = String(req.headers["if-none-match"] || "");
        if (inm && inm === etag) {
          return res.status(304).end();
        }
        const mimeMap: Record<string, string> = {
          ".html": "text/html; charset=utf-8",
          ".js": "application/javascript; charset=utf-8",
          ".css": "text/css; charset=utf-8",
          ".json": "application/json; charset=utf-8",
          ".svg": "image/svg+xml",
        };
        fs.readFile(filePath, (readErr, raw) => {
          if (readErr || res.headersSent) {
            return (origSendFile as (...a: unknown[]) => unknown)(filePath, options, cb);
          }
          zlib.gzip(raw, { level: 5 }, (gzErr, gz) => {
            if (res.headersSent) return;
            res.setHeader("Content-Type", mimeMap[ext] || "application/octet-stream");
            if (gzErr) {
              res.setHeader("Content-Length", String(raw.length));
              res.end(raw);
              return;
            }
            res.setHeader("Content-Encoding", "gzip");
            res.setHeader("Vary", "Accept-Encoding");
            res.setHeader("Content-Length", String(gz.length));
            res.end(gz);
          });
        });
      });
      return res;
    }) as typeof res.sendFile;

    return next();
  });

  // Security & Auth Primitives (session tokens, cookies, rate limiter)
  const ADMIN_TOKEN_SECRET = resolveSessionSecret(process.env);
  const authRateLimiter = new AuthRateLimiter();

  type AuthedRequest = express.Request & {
    authSession?: { empId: string; role: string; isAdmin: boolean };
  };

  const getClientIp = (req: express.Request): string => {
    const fwd = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
    return fwd || req.socket.remoteAddress || "unknown";
  };

  const isSecureRequest = (req: express.Request): boolean =>
    isProduction || req.secure || String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https";

  const setSessionCookies = (
    res: express.Response,
    req: express.Request,
    tokens: { sessionToken?: string; adminToken?: string; refreshToken?: string }
  ) => {
    const baseOpts = {
      httpOnly: true,
      sameSite: "lax" as const,
      secure: isSecureRequest(req),
      path: "/",
    };
    if (tokens.sessionToken) {
      res.cookie("tl_session", tokens.sessionToken, { ...baseOpts, maxAge: 24 * 60 * 60 * 1000 });
    }
    if (tokens.adminToken) {
      res.cookie("tl_admin_token", tokens.adminToken, { ...baseOpts, maxAge: 24 * 60 * 60 * 1000 });
    }
    if (tokens.refreshToken) {
      res.cookie("tl_refresh", tokens.refreshToken, { ...baseOpts, maxAge: 365 * 24 * 60 * 60 * 1000 });
    }
  };

  const setGoogleGateCookie = (res: express.Response, req: express.Request, gateToken: string) => {
    res.cookie("tl_google_gate", gateToken, {
      httpOnly: true,
      sameSite: "lax" as const,
      secure: isSecureRequest(req),
      path: "/",
      maxAge: 365 * 24 * 60 * 60 * 1000,
    });
  };

  const clearGoogleGateCookie = (res: express.Response, req: express.Request) => {
    res.clearCookie("tl_google_gate", {
      httpOnly: true,
      sameSite: "lax" as const,
      secure: isSecureRequest(req),
      path: "/",
    });
  };

  const resolveTrustedGoogleDeviceExpress = async (
    masterState: Record<string, unknown>,
    req: express.Request,
    bodyToken?: string
  ): Promise<TrustedGoogleDeviceRecord | null> => {
    const cookies = parseCookies(req.headers.cookie);
    const headerTok = typeof req.headers["x-google-gate-token"] === "string" ? req.headers["x-google-gate-token"] : "";
    const candidate = String(headerTok || cookies.tl_google_gate || bodyToken || "").trim();
    if (!candidate) return null;
    const list = Array.isArray(masterState._trustedGoogleDevices)
      ? (masterState._trustedGoogleDevices as TrustedGoogleDeviceRecord[])
      : [];
    const candidateHash = await computeSha256Hex(candidate);
    const nowMs = Date.now();
    for (const rec of list) {
      if (!rec || rec.revoked || typeof rec.tokenHash !== "string") continue;
      if (Date.parse(rec.expiresAt) <= nowMs) continue;
      if (rec.tokenHash === candidateHash) return rec;
    }
    return null;
  };

  const signPending2faTokenExpress = (empId: string, email: string, visitId = ""): string => {
    const exp = Date.now() + 15 * 60 * 1000;
    const encEmail = Buffer.from(String(email || "").trim().toLowerCase(), "utf8").toString("base64url");
    const cleanEmp = String(empId || "").trim();
    const cleanVisit = String(visitId || "").trim().replace(/[^a-zA-Z0-9_-]/g, "");
    const payload = `2fa.${cleanEmp}.${encEmail}.${cleanVisit}.${exp}`;
    const sig = crypto.createHmac("sha256", ADMIN_TOKEN_SECRET).update(payload).digest("hex");
    return `${payload}.${sig}`;
  };

  const verifyPending2faTokenExpress = (
    token: string | undefined | null
  ): { valid: boolean; empId?: string; email?: string; visitId?: string } => {
    if (!token || typeof token !== "string") return { valid: false };
    const parts = token.trim().split(".");
    if (parts.length !== 6 || parts[0] !== "2fa") return { valid: false };
    const [, empId, encEmail, visitId, expStr, sig] = parts;
    const exp = Number(expStr);
    if (!Number.isFinite(exp) || exp < Date.now()) return { valid: false };
    const payload = `2fa.${empId}.${encEmail}.${visitId}.${expStr}`;
    const expected = crypto.createHmac("sha256", ADMIN_TOKEN_SECRET).update(payload).digest("hex");
    if (!timingSafeSha256Equal(sig, expected)) return { valid: false };
    let email = "";
    try {
      email = Buffer.from(encEmail, "base64url").toString("utf8");
    } catch {}
    return { valid: true, empId, email, visitId };
  };

  const resendFromEmail = String(process.env.RESEND_FROM_EMAIL || DEFAULT_RESEND_FROM).trim() || DEFAULT_RESEND_FROM;
  const resendConfigured = Boolean(String(process.env.RESEND_API_KEY || "").trim());
  const defaultOwnerEmail = String(process.env.ADMIN_OWNER_EMAIL || DEFAULT_OWNER_ADMIN_EMAIL).trim().toLowerCase();

  const resolveStaffEmailExpress = (
    master: Record<string, unknown>,
    empId: string,
    fallbackGateEmail = ""
  ): string => {
    if (fallbackGateEmail.trim()) return fallbackGateEmail.trim().toLowerCase();
    const profiles = (master._staff2fa && typeof master._staff2fa === "object" ? master._staff2fa : {}) as Record<string, Staff2FaProfile>;
    if (profiles[empId]?.linkedGoogleEmail) return String(profiles[empId].linkedGoogleEmail).trim().toLowerCase();
    const oauthLinks = (master._oauthLinks && typeof master._oauthLinks === "object" ? master._oauthLinks : {}) as Record<string, OAuthLinkRecord>;
    for (const l of Object.values(oauthLinks)) {
      if (l?.empId === empId && l.email) return String(l.email).trim().toLowerCase();
    }
    const staffList = Array.isArray(master.staff) ? (master.staff as StaffMemberRecord[]) : [];
    const m = staffList.find((s) => String(s.emp_id || "").trim() === empId);
    const raw = String((m as Record<string, unknown> | undefined)?.email || "").trim().toLowerCase();
    if (raw && raw !== "-" && raw.includes("@")) return raw;
    if (empId === DEFAULT_ADMIN_EMP_ID) return defaultOwnerEmail;
    return "";
  };

  const findStaffByIdentifierExpress = (
    master: Record<string, unknown>,
    rawIdentifier: string
  ): { empId: string; member?: Record<string, unknown>; email: string } | null => {
    const clean = String(rawIdentifier || "").trim();
    if (!clean) return null;
    const lower = clean.toLowerCase();
    const staffList = Array.isArray(master.staff) ? (master.staff as Array<Record<string, unknown>>) : [];
    const profiles = (master._staff2fa && typeof master._staff2fa === "object" ? master._staff2fa : {}) as Record<string, Staff2FaProfile>;
    const oauthLinks = (master._oauthLinks && typeof master._oauthLinks === "object" ? master._oauthLinks : {}) as Record<string, OAuthLinkRecord>;
    if (!lower.includes("@")) {
      const m = staffList.find((s) => String(s.emp_id || "").trim() === clean);
      if (m || clean === DEFAULT_ADMIN_EMP_ID) return { empId: clean, member: m, email: resolveStaffEmailExpress(master, clean) };
      return null;
    }
    for (const [empId, p] of Object.entries(profiles)) {
      if (String(p?.linkedGoogleEmail || "").trim().toLowerCase() === lower) {
        return { empId, member: staffList.find((s) => String(s.emp_id || "").trim() === empId), email: lower };
      }
    }
    for (const l of Object.values(oauthLinks)) {
      if (l?.empId && String(l.email || "").trim().toLowerCase() === lower) {
        return { empId: l.empId, member: staffList.find((s) => String(s.emp_id || "").trim() === l.empId), email: lower };
      }
    }
    const sm = staffList.find((s) => String(s.email || "").trim().toLowerCase() === lower && s.email !== "-");
    if (sm?.emp_id) return { empId: String(sm.emp_id).trim(), member: sm, email: lower };
    const devices = Array.isArray(master._trustedGoogleDevices) ? (master._trustedGoogleDevices as TrustedGoogleDeviceRecord[]) : [];
    const dm = devices.find((d) => d?.empId && String(d.googleEmail || "").trim().toLowerCase() === lower);
    if (dm?.empId) return { empId: dm.empId, member: staffList.find((s) => String(s.emp_id || "").trim() === dm.empId), email: lower };
    return null;
  };

  const clearSessionCookies = (res: express.Response, req: express.Request) => {
    const baseOpts = {
      httpOnly: true,
      sameSite: "lax" as const,
      secure: isSecureRequest(req),
      path: "/",
    };
    res.clearCookie("tl_session", baseOpts);
    res.clearCookie("tl_admin_token", baseOpts);
    res.clearCookie("tl_refresh", baseOpts);
  };

  const extractSession = (req: express.Request): VerifiedUserSession => {
    const cookies = parseCookies(req.headers.cookie);
    const adminHeader = typeof req.headers["x-admin-token"] === "string" ? req.headers["x-admin-token"].trim() : "";
    const sessionHeader = typeof req.headers["x-session-token"] === "string" ? req.headers["x-session-token"].trim() : "";
    const bearerHeader =
      typeof req.headers.authorization === "string" && req.headers.authorization.startsWith("Bearer ")
        ? req.headers.authorization.slice(7).trim()
        : "";

    const candidates = [
      adminHeader,
      sessionHeader,
      bearerHeader,
      cookies.tl_admin_token || "",
      cookies.tl_session || "",
    ].filter(Boolean);

    for (const token of candidates) {
      const verified = verifyUserSessionToken(token, ADMIN_TOKEN_SECRET);
      if (verified.valid) return verified;
    }
    return { valid: false };
  };

  const extractAdminSession = (req: express.Request): boolean => {
    const cookies = parseCookies(req.headers.cookie);
    const candidates = [
      typeof req.headers["x-admin-token"] === "string" ? req.headers["x-admin-token"].trim() : "",
      typeof req.headers.authorization === "string" && req.headers.authorization.startsWith("Bearer ")
        ? req.headers.authorization.slice(7).trim()
        : "",
      cookies.tl_admin_token || "",
      cookies.tl_session || "",
    ].filter(Boolean);

    for (const token of candidates) {
      const legacy = verifyAdminSessionToken(token, ADMIN_TOKEN_SECRET);
      if (legacy.valid) return true;
      const unified = verifyUserSessionToken(token, ADMIN_TOKEN_SECRET);
      if (unified.valid && unified.isAdmin) return true;
    }
    return false;
  };

  const getCurrentTokenVersion = (master: Record<string, unknown>, empId: string): number => {
    const map = master._tokenVersions && typeof master._tokenVersions === "object"
      ? (master._tokenVersions as Record<string, unknown>)
      : {};
    const v = Number(map[empId] || 0);
    return Number.isFinite(v) && v >= 0 ? Math.trunc(v) : 0;
  };

  const issueSessionTokenForUser = (empId: string, role: string, master: Record<string, unknown>): string => {
    return createUserSessionToken(empId, role, ADMIN_TOKEN_SECRET, Date.now(), 12 * 60 * 60 * 1000, getCurrentTokenVersion(master, empId));
  };

  const isSessionStillValidInState = (verified: VerifiedUserSession): { ok: boolean; reason?: string; status?: number } => {
    if (!verified.valid || !verified.empId) return { ok: false, reason: "يجب تسجيل الدخول أولاً للوصول إلى هذا المورد.", status: 401 };
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    const currentTv = getCurrentTokenVersion(master, verified.empId);
    if ((verified.tokenVersion ?? 0) < currentTv) {
      return { ok: false, reason: "انتهت صلاحية الجلسة أو تم تسجيل الخروج منها. يرجى تسجيل الدخول مجدداً.", status: 401 };
    }
    if (!verified.isAdmin && verified.empId !== DEFAULT_ADMIN_EMP_ID) {
      const staffList = Array.isArray(master.staff) ? (master.staff as StaffMemberRecord[]) : [];
      if (staffList.length > 0 && !staffList.some((s) => String(s?.emp_id || "").trim() === verified.empId)) {
        return { ok: false, reason: "لم يعد هذا الحساب نشطاً في النظام.", status: 401 };
      }
      const eff = resolveEffectiveUserAccess(master.accessGovernance, {
        emp_id: verified.empId,
        role: verified.role,
      });
      if (eff.suspended) {
        return { ok: false, reason: "حسابك موقوف مؤقتاً بواسطة الأدمن.", status: 403 };
      }
    }
    return { ok: true };
  };

  const requireSession: express.RequestHandler = (req, res, next) => {
    const session = extractSession(req);
    if (!session.valid || !session.empId) {
      return res.status(401).json({
        success: false,
        error: "يجب تسجيل الدخول أولاً للوصول إلى هذا المورد.",
      });
    }
    const stateCheck = isSessionStillValidInState(session);
    if (!stateCheck.ok) {
      return res.status(stateCheck.status || 401).json({
        success: false,
        error: stateCheck.reason || "انتهت صلاحية الجلسة.",
      });
    }
    (req as AuthedRequest).authSession = {
      empId: session.empId,
      role: session.role || "staff",
      isAdmin: Boolean(session.isAdmin),
    };
    return next();
  };

  const requireJamalAdmin: express.RequestHandler = (req, res, next) => {
    if (!extractAdminSession(req)) {
      return res.status(403).json({
        success: false,
        error: "صلاحية مرفوضة: لوحة التحكم الإدارية مخصصة لحساب الأدمن (32726) فقط.",
      });
    }
    (req as AuthedRequest).authSession = {
      empId: DEFAULT_ADMIN_EMP_ID,
      role: "admin",
      isAdmin: true,
    };
    return next();
  };

  // Boot-time password migration (plaintext -> PBKDF2-SHA256) & optional ADMIN_INITIAL_PASSWORD bootstrap
  try {
    const bootDb = readStoredDatabase();
    if (bootDb.master_state) {
      const rawPwds =
        bootDb.master_state.staffPasswords && typeof bootDb.master_state.staffPasswords === "object"
          ? (bootDb.master_state.staffPasswords as Record<string, unknown>)
          : {};
      const { next: hashedPwds, migrated } = migratePlaintextPasswords(rawPwds);
      let needsBootSave = migrated;

      if (!hashedPwds[DEFAULT_ADMIN_EMP_ID]) {
        const bootstrapPwd = resolveBootstrapAdminPassword(process.env);
        if (bootstrapPwd) {
          hashedPwds[DEFAULT_ADMIN_EMP_ID] = hashPassword(bootstrapPwd);
          needsBootSave = true;
        }
      }
      const nextControls = normalizeAdminControls(bootDb.master_state.adminControls);
      if (!bootDb.master_state.adminControls || bootDb.master_state.labPhone !== nextControls.labPhone) {
        needsBootSave = true;
      }
      if (needsBootSave) {
        saveMasterState(
          {
            ...bootDb.master_state,
            staffPasswords: hashedPwds,
            adminPhone: nextControls.adminPhone,
            labPhone: nextControls.labPhone,
            waTargetPhone: normalizeWhatsAppPhone(
              String(bootDb.master_state.waTargetPhone || nextControls.adminPhone)
            ),
            waLabPhone: normalizeWhatsAppPhone(nextControls.labPhone),
            adminControls: nextControls,
          },
          { trustedAdmin: true }
        );
      }
    }
  } catch {
    // Non-fatal boot migration
  }

  // Unified Staff & Admin Authentication Routes
  app.post("/api/auth/login", async (req, res) => {
    const empId = String(req.body?.emp_id || "").trim();
    const password = String(req.body?.password || "").trim();
    const rateKey = `login:${getClientIp(req)}:${empId || "empty"}`;

    const lock = authRateLimiter.isLocked(rateKey);
    if (lock.locked) {
      return res.status(429).json({
        success: false,
        retryAfterSec: lock.retryAfterSec,
        error: "تم إيقاف محاولات الدخول مؤقتاً بسبب محاولات متكررة غير صحيحة. يرجى المحاولة لاحقاً.",
      });
    }

    if (!empId || !password) {
      return res.status(400).json({
        success: false,
        error: "يرجى إدخال الرقم الوظيفي وكلمة المرور.",
      });
    }

    const db = readStoredDatabase();
    const masterState = (db.master_state || {}) as Record<string, unknown>;
    const staffList = Array.isArray(masterState.staff)
      ? (masterState.staff as StaffMemberRecord[])
      : [];
    const matched = staffList.find((s) => String(s.emp_id || "").trim() === empId);

    if (empId === DEFAULT_ADMIN_EMP_ID) {
      if (!verifyAdminPassword(masterState, empId, password, process.env)) {
        authRateLimiter.checkAndRecordFailure(rateKey, 5, 15 * 60 * 1000);
        return res.status(401).json({
          success: false,
          error: "بيانات الدخول غير صحيحة.",
        });
      }
      // Auto-upgrade legacy plaintext admin password to PBKDF2
      const savedPwds =
        masterState.staffPasswords && typeof masterState.staffPasswords === "object"
          ? { ...(masterState.staffPasswords as Record<string, string>) }
          : {};
      if (db.master_state && !isPasswordHash(savedPwds[empId])) {
        savedPwds[empId] = hashPassword(password);
        saveMasterState({ ...masterState, staffPasswords: savedPwds }, { trustedAdmin: true });
      }
      authRateLimiter.clearKey(rateKey);
      const rememberDevice = req.body?.rememberDevice !== false;
      const issued = rememberDevice
        ? issueDeviceSession(masterState._deviceSessions, {
            empId: DEFAULT_ADMIN_EMP_ID,
            role: "admin",
            provider: "password",
            deviceId: typeof req.body?.deviceId === "string" ? req.body.deviceId : undefined,
            deviceName: typeof req.body?.deviceName === "string" ? req.body.deviceName : undefined,
            userAgent: String(req.headers["user-agent"] || ""),
          })
        : null;
      if (issued) {
        saveMasterState(
          { ...masterState, staffPasswords: savedPwds, _deviceSessions: issued.nextSessions },
          { trustedAdmin: true }
        );
      }
      const sessionToken = issueSessionTokenForUser(DEFAULT_ADMIN_EMP_ID, "admin", masterState);
      const adminToken = createAdminSessionToken(DEFAULT_ADMIN_EMP_ID, ADMIN_TOKEN_SECRET);
      setSessionCookies(res, req, {
        sessionToken,
        adminToken,
        refreshToken: issued?.refreshToken,
      });
      const controls = normalizeAdminControls(masterState.adminControls);
      return res.json({
        success: true,
        token: sessionToken,
        adminToken,
        ...(issued ? { refreshToken: issued.refreshToken, deviceSessionId: issued.session.sessionId, expiresAt: issued.session.expiresAt } : {}),
        emp_id: DEFAULT_ADMIN_EMP_ID,
        controls,
        mustChangePassword: false,
        user: {
          emp_id: DEFAULT_ADMIN_EMP_ID,
          name: matched?.name || "Jamal Asiri",
          role: "admin",
          section: matched?.section || "QUALITY",
          permissions: Array.isArray(matched?.permissions) ? matched.permissions : DEFAULT_ROLE_PERMISSIONS.admin,
        },
      });
    }

    if (!matched) {
      authRateLimiter.checkAndRecordFailure(rateKey, 5, 15 * 60 * 1000);
      return res.status(401).json({
        success: false,
        error: "بيانات الدخول غير صحيحة.",
      });
    }

    const savedPwds =
      masterState.staffPasswords && typeof masterState.staffPasswords === "object"
        ? { ...(masterState.staffPasswords as Record<string, string>) }
        : {};
    const storedPwd = savedPwds[empId];
    let authenticated = false;
    let mustChangePassword = false;

    if (typeof storedPwd === "string" && storedPwd.trim().length > 0) {
      const check = verifyPasswordHash(password, storedPwd);
      authenticated = check.valid;
      if (check.valid && check.needsRehash && db.master_state) {
        savedPwds[empId] = hashPassword(password);
        saveMasterState({ ...masterState, staffPasswords: savedPwds }, { trustedAdmin: true });
      }
    } else if (process.env.ALLOW_EMP_ID_INITIAL_PASSWORD !== "false") {
      // Transitional first-login compatibility for staff without a custom password yet
      const initCheck = verifyPasswordHash(password, empId);
      authenticated = initCheck.valid;
      mustChangePassword = initCheck.valid;
    }

    if (!authenticated) {
      authRateLimiter.checkAndRecordFailure(rateKey, 5, 15 * 60 * 1000);
      return res.status(401).json({
        success: false,
        error: "بيانات الدخول غير صحيحة.",
      });
    }

    const effective = resolveEffectiveUserAccess(masterState.accessGovernance, {
      emp_id: empId,
      role: matched.role || "staff",
      section: matched.section || "",
    });
    if (effective.suspended) {
      return res.status(403).json({
        success: false,
        error: "تم إيقاف هذا الحساب مؤقتاً بواسطة مدير النظام.",
      });
    }
    if (effective.maintenanceBlocked) {
      return res.status(503).json({
        success: false,
        error: effective.maintenanceMessage,
      });
    }

    authRateLimiter.clearKey(rateKey);
    const resolvedRole = matched.role && matched.role !== "admin" ? matched.role : "staff";
    const rememberDevice = req.body?.rememberDevice !== false;
    const gateDevice = await resolveTrustedGoogleDeviceExpress(
      masterState,
      req,
      typeof req.body?.gateToken === "string" ? req.body.gateToken : undefined
    );
    const activeVisitId = String(req.body?.visitId || "").trim();
    const profiles: Record<string, Staff2FaProfile> =
      masterState._staff2fa && typeof masterState._staff2fa === "object"
        ? { ...(masterState._staff2fa as Record<string, Staff2FaProfile>) }
        : {};
    const existingProf: Staff2FaProfile = profiles[empId] || {
      empId,
      activated: false,
      emailOtpEnabled: false,
      totpEnabled: false,
    };
    const linkedEmail = resolveStaffEmailExpress(masterState, empId, gateDevice?.googleEmail || "");
    profiles[empId] = {
      ...existingProf,
      ...(linkedEmail ? { linkedGoogleEmail: linkedEmail } : {}),
      lastLoginAt: new Date().toISOString(),
      ...(activeVisitId ? { lastVisitId: activeVisitId } : {}),
    };
    const nextStaff =
      linkedEmail && (!(matched as unknown as Record<string, unknown>).email || (matched as unknown as Record<string, unknown>).email === "-")
        ? staffList.map((s) => (String(s.emp_id || "").trim() === empId ? { ...s, email: linkedEmail } : s))
        : staffList;
    const nextTrusted =
      gateDevice && Array.isArray(masterState._trustedGoogleDevices)
        ? (masterState._trustedGoogleDevices as TrustedGoogleDeviceRecord[]).map((d) =>
            d.gateId === gateDevice.gateId ? { ...d, empId, lastSeenAt: new Date().toISOString() } : d
          )
        : masterState._trustedGoogleDevices;
    let nextVisits = masterState._visitLogs;
    if (activeVisitId) {
      const upd = updateVisitEntry(masterState._visitLogs, {
        visitId: activeVisitId,
        empId,
        empName: matched.name,
      });
      if (upd.updated) nextVisits = upd.nextVisits;
    }

    if (!profiles[empId].activated) {
      saveMasterState(
        {
          ...masterState,
          staffPasswords: savedPwds,
          staff: nextStaff,
          _staff2fa: profiles,
          _trustedGoogleDevices: nextTrusted,
          _visitLogs: nextVisits,
        },
        { trustedAdmin: true }
      );
      const pending2faToken = signPending2faTokenExpress(empId, linkedEmail, activeVisitId);
      return res.json({
        success: false,
        requires2faActivation: true,
        pending2faToken,
        emp_id: empId,
        name: matched.name,
        maskedEmail: maskEmail(linkedEmail),
        hasEmail: Boolean(linkedEmail),
        totpEnabled: Boolean(profiles[empId].totpEnabled && profiles[empId].totpSecret),
        resendConfigured,
      });
    }

    const issued = rememberDevice
      ? issueDeviceSession(masterState._deviceSessions, {
          empId,
          role: resolvedRole,
          provider: "password",
          deviceId: typeof req.body?.deviceId === "string" ? req.body.deviceId : undefined,
          deviceName: typeof req.body?.deviceName === "string" ? req.body.deviceName : undefined,
          userAgent: String(req.headers["user-agent"] || ""),
        })
      : null;
    saveMasterState(
      {
        ...masterState,
        staffPasswords: savedPwds,
        staff: nextStaff,
        _staff2fa: profiles,
        _trustedGoogleDevices: nextTrusted,
        _visitLogs: nextVisits,
        ...(issued ? { _deviceSessions: issued.nextSessions } : {}),
      },
      { trustedAdmin: true }
    );
    const sessionToken = issueSessionTokenForUser(empId, resolvedRole, masterState);
    setSessionCookies(res, req, { sessionToken, refreshToken: issued?.refreshToken });
    return res.json({
      success: true,
      token: sessionToken,
      ...(issued ? { refreshToken: issued.refreshToken, deviceSessionId: issued.session.sessionId, expiresAt: issued.session.expiresAt } : {}),
      emp_id: empId,
      mustChangePassword: mustChangePassword || effective.forcePasswordChange,
      activated: true,
      linkedGoogleEmail: linkedEmail,
      emailOtpEnabled: Boolean(profiles[empId].emailOtpEnabled),
      totpEnabled: Boolean(profiles[empId].totpEnabled && profiles[empId].totpSecret),
      user: {
        emp_id: empId,
        name: matched.name,
        role: resolvedRole,
        section: matched.section || "",
        permissions: Array.isArray(matched.permissions) ? matched.permissions : [],
      },
    });
  });

  // One-Time Apple / Google Sign-In + Persistent 365-Day Mobile Device Session
  const handleOAuthLogin = async (req: express.Request, res: express.Response) => {
    const rateKey = `oauth:${getClientIp(req)}`;
    const lock = authRateLimiter.isLocked(rateKey);
    if (lock.locked) {
      return res.status(429).json({
        success: false,
        retryAfterSec: lock.retryAfterSec,
        error: "تم إيقاف محاولات الدخول مؤقتاً.",
      });
    }

    const idToken = String(req.body?.idToken || "").trim();
    const expectedProvider =
      req.body?.provider === "apple" || req.body?.provider === "google"
        ? req.body.provider
        : undefined;

    if (!idToken) {
      return res.status(400).json({ success: false, error: "رمز التحقق من Apple أو Google مفقود." });
    }

    const identity = await verifyOAuthIdToken(idToken, {
      expectedProvider,
      firebaseProjectId: process.env.FIREBASE_PROJECT_ID || firebaseConfig.projectId,
      googleClientIds: [process.env.GOOGLE_OAUTH_CLIENT_ID || "", firebaseConfig.oAuthClientId].filter(Boolean),
      appleClientIds: [process.env.APPLE_CLIENT_ID || ""].filter(Boolean),
    });

    if (!identity.valid || !identity.provider || !identity.sub) {
      authRateLimiter.checkAndRecordFailure(rateKey, 10, 10 * 60 * 1000);
      return res.status(401).json({
        success: false,
        error: "تعذر التحقق من هوية Apple أو Google. يرجى المحاولة مرة أخرى.",
      });
    }

    const db = readStoredDatabase();
    const masterState = (db.master_state || {}) as Record<string, unknown>;
    const staffList = Array.isArray(masterState.staff) ? (masterState.staff as StaffMemberRecord[]) : [];
    const oauthLinks: Record<string, OAuthLinkRecord> =
      masterState._oauthLinks && typeof masterState._oauthLinks === "object"
        ? { ...(masterState._oauthLinks as Record<string, OAuthLinkRecord>) }
        : {};
    const linkKey = makeOAuthLinkKey(identity.provider, identity.sub);

    let resolvedEmpId = oauthLinks[linkKey]?.empId || "";
    let linkedNow = false;

    if (!resolvedEmpId && identity.email && identity.emailVerified) {
      const ownerEmail = (process.env.ADMIN_OWNER_EMAIL || "").trim().toLowerCase();
      if (ownerEmail && identity.email === ownerEmail) {
        resolvedEmpId = DEFAULT_ADMIN_EMP_ID;
      } else {
        const emailMatch = staffList.find(
          (s) => String(s.email || "").trim().toLowerCase() === identity.email && s.email !== "-"
        );
        if (emailMatch?.emp_id) resolvedEmpId = String(emailMatch.emp_id).trim();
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

    if (!resolvedEmpId) {
      const linkEmpId = String(req.body?.linkEmpId || "").trim();
      const linkPassword = String(req.body?.linkPassword || "").trim();
      if (!linkEmpId || !linkPassword) {
        return res.json({
          success: false,
          needsAccountLink: true,
          provider: identity.provider,
          email: identity.email || "",
          displayName: identity.name || "",
        });
      }
      let credsOk = false;
      const savedPwds =
        masterState.staffPasswords && typeof masterState.staffPasswords === "object"
          ? (masterState.staffPasswords as Record<string, string>)
          : {};
      if (linkEmpId === DEFAULT_ADMIN_EMP_ID) {
        credsOk = verifyAdminPassword(masterState, linkEmpId, linkPassword, process.env);
      } else {
        const member = staffList.find((s) => String(s.emp_id || "").trim() === linkEmpId);
        if (member) {
          const stored = savedPwds[linkEmpId];
          if (typeof stored === "string" && stored.trim()) {
            credsOk = verifyPasswordHash(linkPassword, stored).valid;
          } else if (process.env.ALLOW_EMP_ID_INITIAL_PASSWORD !== "false") {
            credsOk = verifyPasswordHash(linkPassword, linkEmpId).valid;
          }
        }
      }
      if (!credsOk) {
        authRateLimiter.checkAndRecordFailure(`link:${getClientIp(req)}:${linkEmpId}`, 5, 15 * 60 * 1000);
        return res.status(401).json({
          success: false,
          error: "الرقم الوظيفي أو كلمة المرور غير صحيحة لربط الحساب.",
        });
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
    const role = isAdmin ? "admin" : matched?.role && matched.role !== "admin" ? matched.role : "staff";

    if (!isAdmin) {
      const eff = resolveEffectiveUserAccess(masterState.accessGovernance, {
        emp_id: resolvedEmpId,
        role,
        section: matched?.section || "",
      });
      if (eff.suspended) {
        return res.status(403).json({ success: false, error: "تم إيقاف هذا الحساب مؤقتاً بواسطة مدير النظام." });
      }
      if (eff.maintenanceBlocked) {
        return res.status(503).json({ success: false, error: eff.maintenanceMessage });
      }
    }

    const issued = issueDeviceSession(masterState._deviceSessions, {
      empId: resolvedEmpId,
      role,
      provider: identity.provider,
      deviceId: typeof req.body?.deviceId === "string" ? req.body.deviceId : undefined,
      deviceName: typeof req.body?.deviceName === "string" ? req.body.deviceName : undefined,
      userAgent: String(req.headers["user-agent"] || ""),
    });
    saveMasterState(
      {
        ...masterState,
        _deviceSessions: issued.nextSessions,
        ...(linkedNow ? { _oauthLinks: oauthLinks } : {}),
      },
      { trustedAdmin: true }
    );
    authRateLimiter.clearKey(rateKey);

    const sessionToken = issueSessionTokenForUser(resolvedEmpId, role, masterState);
    const adminToken = isAdmin ? createAdminSessionToken(DEFAULT_ADMIN_EMP_ID, ADMIN_TOKEN_SECRET) : undefined;
    setSessionCookies(res, req, { sessionToken, adminToken, refreshToken: issued.refreshToken });

    return res.json({
      success: true,
      token: sessionToken,
      ...(adminToken ? { adminToken } : {}),
      refreshToken: issued.refreshToken,
      deviceSessionId: issued.session.sessionId,
      expiresAt: issued.session.expiresAt,
      provider: identity.provider,
      linkedNow,
      emp_id: resolvedEmpId,
      user: {
        emp_id: resolvedEmpId,
        name: matched?.name || (isAdmin ? "Jamal Asiri" : resolvedEmpId),
        role,
        section: matched?.section || (isAdmin ? "QUALITY" : ""),
        permissions: Array.isArray(matched?.permissions)
          ? matched.permissions
          : isAdmin
            ? DEFAULT_ROLE_PERMISSIONS.admin
            : [],
      },
    });
  };

  const handleRefreshSession = (req: express.Request, res: express.Response) => {
    const cookies = parseCookies(req.headers.cookie);
    const provided = String(
      cookies.tl_refresh || req.headers["x-refresh-token"] || req.body?.refreshToken || ""
    ).trim();
    if (!provided) {
      clearSessionCookies(res, req);
      return res.status(401).json({ success: false, error: "لا توجد جلسة محفوظة لهذا الجهاز." });
    }
    const db = readStoredDatabase();
    const masterState = (db.master_state || {}) as Record<string, unknown>;
    const rotated = rotateDeviceSession(masterState._deviceSessions, provided);
    if (!rotated.valid || !rotated.session || !rotated.newRefreshToken) {
      clearSessionCookies(res, req);
      return res.status(401).json({ success: false, error: "انتهت الجلسة المحفوظة أو تم إلغاؤها." });
    }
    const empId = rotated.session.empId;
    const isAdmin = empId === DEFAULT_ADMIN_EMP_ID;
    const staffList = Array.isArray(masterState.staff) ? (masterState.staff as StaffMemberRecord[]) : [];
    const matched = staffList.find((s) => String(s.emp_id || "").trim() === empId);
    const role = isAdmin ? "admin" : matched?.role && matched.role !== "admin" ? matched.role : rotated.session.role || "staff";

    if (!isAdmin) {
      const eff = resolveEffectiveUserAccess(masterState.accessGovernance, {
        emp_id: empId,
        role,
        section: matched?.section || "",
      });
      if (eff.suspended) {
        clearSessionCookies(res, req);
        return res.status(403).json({ success: false, error: "تم إيقاف هذا الحساب مؤقتاً بواسطة مدير النظام." });
      }
      if (eff.maintenanceBlocked) {
        return res.status(503).json({ success: false, error: eff.maintenanceMessage });
      }
    }

    saveMasterState({ ...masterState, _deviceSessions: rotated.nextSessions }, { trustedAdmin: true });

    const sessionToken = issueSessionTokenForUser(empId, role, masterState);
    const adminToken = isAdmin ? createAdminSessionToken(DEFAULT_ADMIN_EMP_ID, ADMIN_TOKEN_SECRET) : undefined;
    setSessionCookies(res, req, { sessionToken, adminToken, refreshToken: rotated.newRefreshToken });

    return res.json({
      success: true,
      token: sessionToken,
      ...(adminToken ? { adminToken } : {}),
      refreshToken: rotated.newRefreshToken,
      deviceSessionId: rotated.session.sessionId,
      expiresAt: rotated.session.expiresAt,
      provider: rotated.session.provider,
      emp_id: empId,
      user: {
        emp_id: empId,
        name: matched?.name || (isAdmin ? "Jamal Asiri" : empId),
        role,
        section: matched?.section || (isAdmin ? "QUALITY" : ""),
        permissions: Array.isArray(matched?.permissions)
          ? matched.permissions
          : isAdmin
            ? DEFAULT_ROLE_PERMISSIONS.admin
            : [],
      },
    });
  };

  app.post("/api/auth/oauth", handleOAuthLogin);
  app.post("/api/auth/refresh", handleRefreshSession);

  const handleListDevices: express.RequestHandler = (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const db = readStoredDatabase();
    const masterState = (db.master_state || {}) as Record<string, unknown>;
    const rawDevices = (Array.isArray(masterState._deviceSessions) ? masterState._deviceSessions : []) as DeviceSessionRecord[];
    const devices = rawDevices
      .filter((d) => d && d.empId === sess.empId && !d.revoked)
      .map(toPublicDeviceSession);
    const rawLinks =
      masterState._oauthLinks && typeof masterState._oauthLinks === "object"
        ? (masterState._oauthLinks as Record<string, OAuthLinkRecord>)
        : {};
    const linkedProviders = Object.values(rawLinks)
      .filter((l) => l && l.empId === sess.empId)
      .map((l) => ({ provider: l.provider, email: l.email, linkedAt: l.linkedAt }));
    return res.json({ success: true, devices, linkedProviders });
  };

  const handleRevokeDevice: express.RequestHandler = (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const sessionId = String(req.params.sessionId || "").trim();
    const db = readStoredDatabase();
    const masterState = (db.master_state || {}) as Record<string, unknown>;
    const nextSessions = revokeDeviceSessions(masterState._deviceSessions, {
      sessionId,
      empId: sess.empId,
    });
    saveMasterState({ ...masterState, _deviceSessions: nextSessions }, { trustedAdmin: true });
    return res.json({ success: true, revokedSessionId: sessionId });
  };

  const handleLogout: express.RequestHandler = (req, res) => {
    const cookies = parseCookies(req.headers.cookie);
    const provided = String(
      cookies.tl_refresh || req.headers["x-refresh-token"] || req.body?.refreshToken || ""
    ).trim();
    if (provided) {
      const db = readStoredDatabase();
      if (db.master_state) {
        const nextSessions = revokeDeviceSessions(db.master_state._deviceSessions, {
          tokenHash: hashRefreshToken(provided),
        });
        saveMasterState({ ...db.master_state, _deviceSessions: nextSessions }, { trustedAdmin: true });
      }
    }
    clearSessionCookies(res, req);
    return res.json({ success: true });
  };

  app.get("/api/auth/devices", requireSession, handleListDevices);
  app.delete("/api/auth/devices/:sessionId", requireSession, handleRevokeDevice);
  app.post("/api/auth/logout", handleLogout);

  app.get("/api/auth/me", requireSession, (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    const controls = normalizeAdminControls(master.adminControls);
    const staffList = Array.isArray(master.staff) ? (master.staff as StaffMemberRecord[]) : [];
    const matched = staffList.find((s) => String(s.emp_id || "").trim() === sess.empId);
    const isAdmin = Boolean(sess.isAdmin || sess.empId === DEFAULT_ADMIN_EMP_ID);
    const role = isAdmin ? "admin" : matched?.role || sess.role || "staff";
    const userName = isAdmin
      ? controls.adminDisplayName
      : String(matched?.name || sess.empId);
    const token = issueSessionTokenForUser(sess.empId, role, master);
    const adminToken = isAdmin
      ? createAdminSessionToken(DEFAULT_ADMIN_EMP_ID, ADMIN_TOKEN_SECRET)
      : undefined;
    setSessionCookies(res, req, { sessionToken: token, adminToken });
    return res.json({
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
    });
  });

  app.post("/api/auth/change-password", requireSession, (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const currentPassword = String(req.body?.currentPassword || "").trim();
    const newPassword = String(req.body?.newPassword || "").trim();
    const confirmPassword = String(req.body?.confirmPassword || "").trim();
    const minLen = sess.isAdmin ? 10 : 8;

    if (newPassword.length < minLen) {
      return res.status(400).json({
        success: false,
        error: `يجب أن تتكون كلمة المرور الجديدة من ${minLen} خانات على الأقل.`,
      });
    }
    if (newPassword !== confirmPassword) {
      return res.status(400).json({
        success: false,
        error: "كلمة المرور الجديدة وتأكيدها غير متطابقتين.",
      });
    }

    const db = readStoredDatabase();
    if (!db.master_state) {
      return res.status(400).json({ success: false, error: "لا توجد قاعدة بيانات محملة بعد." });
    }
    const existingPwds =
      db.master_state.staffPasswords && typeof db.master_state.staffPasswords === "object"
        ? { ...(db.master_state.staffPasswords as Record<string, string>) }
        : {};

    let currentValid = false;
    if (sess.empId === DEFAULT_ADMIN_EMP_ID) {
      currentValid = verifyAdminPassword(db.master_state, sess.empId, currentPassword, process.env);
    } else if (existingPwds[sess.empId]) {
      currentValid = verifyPasswordHash(currentPassword, existingPwds[sess.empId]).valid;
    } else if (process.env.ALLOW_EMP_ID_INITIAL_PASSWORD !== "false") {
      currentValid = verifyPasswordHash(currentPassword, sess.empId).valid;
    }

    if (!currentValid) {
      return res.status(401).json({
        success: false,
        error: "كلمة المرور الحالية غير صحيحة.",
      });
    }

    existingPwds[sess.empId] = hashPassword(newPassword);
    const nextTokenVersions = bumpTokenVersion(db.master_state._tokenVersions, sess.empId);
    const nextDeviceSessions = revokeDeviceSessions(db.master_state._deviceSessions, { empId: sess.empId });
    const existingLogs = Array.isArray(db.master_state.auditLogs) ? db.master_state.auditLogs : [];
    const saved = saveMasterState(
      {
        ...db.master_state,
        staffPasswords: existingPwds,
        _tokenVersions: nextTokenVersions,
        _deviceSessions: nextDeviceSessions,
        auditLogs: [
          {
            user: sess.empId,
            action: `تحديث كلمة المرور للمستخدم (${sess.empId}) بنجاح`,
            time: new Date().toLocaleString("en-GB"),
          },
          ...existingLogs.slice(0, 299),
        ],
      },
      { trustedAdmin: true }
    );
    broadcastSyncUpdate({
      versionHash: saved.versionHash || "",
      updatedAt: saved.updatedAt,
      reason: "password_updated",
    });
    return res.json({ success: true, versionHash: saved.versionHash });
  });

  // 1. TechnoLabs Worker Bridge (/api/worker) - Authenticated ETag + non-blocking gzip sync
  const cachedWorkerPayloads = new Map<string, { hash: string; raw: Buffer; gz: Buffer }>();

  app.get("/api/worker", requireSession, (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    res.setHeader("Cache-Control", "no-store");
    if (req.query.meta === "1") {
      return res.json(getStoredDatabaseVersion());
    }
    const db = readStoredDatabase();
    if (db.master_state) {
      const hash = db.versionHash || "";
      const cacheScope = sess.isAdmin ? "admin" : "staff";
      const scopedHash = hash ? `${hash}-${cacheScope}` : "";
      if (scopedHash) {
        const etag = `"${scopedHash}"`;
        const unscopedEtag = `"${hash}"`;
        res.setHeader("ETag", etag);
        res.setHeader("X-State-Hash", hash);
        const ifNoneMatch = (req.headers["if-none-match"] || "").replace(/^W\//, "").trim();
        if (ifNoneMatch && (ifNoneMatch === etag || ifNoneMatch === unscopedEtag)) {
          return res.status(304).end();
        }
      }
      const existingCached = cachedWorkerPayloads.get(cacheScope);
      if (!existingCached || existingCached.hash !== scopedHash || !scopedHash) {
        const sanitized = sanitizeMasterStateForClient(db.master_state, sess.isAdmin);
        const raw = Buffer.from(JSON.stringify(sanitized), "utf8");
        const gz = raw.length >= 1024 ? zlib.gzipSync(raw, { level: 4 }) : raw;
        cachedWorkerPayloads.set(cacheScope, { hash: scopedHash, raw, gz });
      }
      const activePayload = cachedWorkerPayloads.get(cacheScope)!;
      const acceptEnc = String(req.headers["accept-encoding"] || "");
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.setHeader("Vary", "Accept-Encoding");
      if (/\bgzip\b/i.test(acceptEnc) && activePayload.raw.length >= 1024) {
        res.setHeader("Content-Encoding", "gzip");
        res.setHeader("Content-Length", String(activePayload.gz.length));
        return res.end(activePayload.gz);
      }
      res.setHeader("Content-Length", String(activePayload.raw.length));
      return res.end(activePayload.raw);
    }
    return res.json({ empty: true, version: "v3.5 Pro + AI Autopilot" });
  });

  app.get("/api/worker/version", requireSession, (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    return res.json(getStoredDatabaseVersion());
  });

  // Real-time Server-Sent Events stream (authenticated via HttpOnly cookie or token)
  app.get("/api/sync/stream", requireSession, (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const clientId = registerSyncStreamClient(res, {
      emp_id: sess.empId,
      name: typeof req.query.name === "string" ? req.query.name.slice(0, 80) : undefined,
      role: sess.role,
      section: typeof req.query.section === "string" ? req.query.section.slice(0, 60) : undefined,
      activeScreen: typeof req.query.screen === "string" ? req.query.screen.slice(0, 40) : undefined,
      userAgent: typeof req.headers["user-agent"] === "string" ? req.headers["user-agent"] : "",
    });
    if (clientId < 0) return;
    req.on("close", () => {
      unregisterSyncStreamClient(clientId);
    });
  });

  app.get("/api/sync/metrics", requireJamalAdmin, (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    return res.json(getSyncMetrics());
  });

  // Live session heartbeat (identity strictly derived from verified session)
  app.post("/api/sessions/heartbeat", requireSession, (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const body = req.body || {};
    const session = recordSessionHeartbeat({
      sessionId: typeof body.sessionId === "string" ? body.sessionId.slice(0, 80) : undefined,
      emp_id: sess.empId,
      name: typeof body.name === "string" ? body.name.slice(0, 80) : undefined,
      role: sess.role,
      section: typeof body.section === "string" ? body.section.slice(0, 60) : undefined,
      activeScreen: typeof body.activeScreen === "string" ? body.activeScreen.slice(0, 40) : undefined,
      userAgent: typeof req.headers["user-agent"] === "string" ? req.headers["user-agent"] : "",
    });
    return res.json({ success: true, session });
  });

  // Effective Server-Authoritative Governance Resolution (NEVER trusts ?role= query param)
  app.get("/api/governance/effective", (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const verified = extractSession(req);
    const db = readStoredDatabase();
    const controls = normalizeAdminControls(db.master_state?.adminControls);
    const adminDisplayName = controls.adminDisplayName;
    if (!verified.valid || !verified.empId) {
      const guestEffective = resolveEffectiveUserAccess(
        db.master_state?.accessGovernance,
        null,
        adminDisplayName
      );
      return res.json({ success: true, effective: guestEffective });
    }
    const staffList = Array.isArray(db.master_state?.staff)
      ? (db.master_state?.staff as StaffMemberRecord[])
      : [];
    const matched = staffList.find((s) => String(s.emp_id || "").trim() === verified.empId);
    const effective = resolveEffectiveUserAccess(
      db.master_state?.accessGovernance,
      {
        emp_id: verified.empId,
        role: matched?.role || verified.role || "staff",
        section: matched?.section || "",
      },
      adminDisplayName
    );
    return res.json({ success: true, effective });
  });

  // Staff broadcast read acknowledgement (identity strictly derived from session)
  app.post("/api/broadcast/ack", requireSession, (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const empId = sess.empId;
    const db = readStoredDatabase();
    if (!db.master_state) return res.status(400).json({ success: false, error: "لا توجد قاعدة بيانات." });
    const staffList = Array.isArray(db.master_state.staff)
      ? (db.master_state.staff as StaffMemberRecord[])
      : [];
    const matched = staffList.find((s) => String(s.emp_id || "").trim() === empId);
    const name = matched?.name || String(req.body?.name || empId).trim().slice(0, 80);

    const gov = normalizeAccessGovernance(db.master_state.accessGovernance);
    if (!gov.broadcast) return res.json({ success: true, acknowledged: true });
    if (!gov.broadcast.acknowledgedBy.some((a) => a.emp_id === empId)) {
      gov.broadcast.acknowledgedBy.unshift({
        emp_id: empId,
        name: name || empId,
        at: new Date().toLocaleString("en-GB"),
      });
      gov.updatedAt = new Date().toISOString();
      const existingLogs = Array.isArray(db.master_state.auditLogs) ? db.master_state.auditLogs : [];
      const saved = saveMasterState(
        {
          ...db.master_state,
          accessGovernance: gov,
          auditLogs: [
            {
              user: `${name || empId} (${empId})`,
              action: `تأكيد قراءة تعميم الأدمن: "${gov.broadcast.message.slice(0, 60)}"`,
              time: new Date().toLocaleString("en-GB"),
            },
            ...existingLogs.slice(0, 299),
          ],
        },
        { trustedAdmin: true }
      );
      broadcastGovernanceEvent("broadcast_updated", {
        broadcast: gov.broadcast,
        versionHash: saved.versionHash || "",
      });
    }
    return res.json({ success: true, broadcast: gov.broadcast });
  });

  // Strict Jamal Admin (32726) authentication endpoint with rate limiting & lockout
  app.post("/api/admin/auth", (req, res) => {
    const empId = String(req.body?.emp_id || "").trim();
    const password = String(req.body?.password || "").trim();
    const rateKey = `admin_auth:${getClientIp(req)}`;
    const lock = authRateLimiter.isLocked(rateKey);
    if (lock.locked) {
      return res.status(429).json({
        success: false,
        retryAfterSec: lock.retryAfterSec,
        error: "تم قفل محاولات دخول الأدمن مؤقتاً بسبب تكرار الخطأ. يرجى المحاولة لاحقاً.",
      });
    }
    const db = readStoredDatabase();
    if (!verifyAdminPassword(db.master_state, empId, password, process.env)) {
      authRateLimiter.checkAndRecordFailure(rateKey, 5, 15 * 60 * 1000);
      return res.status(401).json({
        success: false,
        error: "بيانات الدخول الإدارية غير صحيحة. هذه الصفحة مخصصة لمدير النظام فقط (32726).",
      });
    }
    // Upgrade legacy plaintext password on successful login
    if (db.master_state) {
      const savedPwds =
        db.master_state.staffPasswords && typeof db.master_state.staffPasswords === "object"
          ? { ...(db.master_state.staffPasswords as Record<string, string>) }
          : {};
      if (!isPasswordHash(savedPwds[DEFAULT_ADMIN_EMP_ID])) {
        savedPwds[DEFAULT_ADMIN_EMP_ID] = hashPassword(password);
        saveMasterState({ ...db.master_state, staffPasswords: savedPwds }, { trustedAdmin: true });
      }
    }
    authRateLimiter.clearKey(rateKey);
    const token = createAdminSessionToken(DEFAULT_ADMIN_EMP_ID, ADMIN_TOKEN_SECRET);
    const sessionToken = createUserSessionToken(DEFAULT_ADMIN_EMP_ID, "admin", ADMIN_TOKEN_SECRET);
    setSessionCookies(res, req, { sessionToken, adminToken: token });
    const controls = normalizeAdminControls(db.master_state?.adminControls);
    return res.json({
      success: true,
      token,
      sessionToken,
      emp_id: DEFAULT_ADMIN_EMP_ID,
      controls,
    });
  });

  // Admin (32726) Self-Service Password Recovery Store & Endpoints
  const adminRecoveryStore = new AdminRecoveryStore();

  app.get("/api/admin/password-recovery/status", (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const db = readStoredDatabase();
    const controls = normalizeAdminControls(db.master_state?.adminControls);
    const ownerEmail = (process.env.ADMIN_OWNER_EMAIL || DEFAULT_OWNER_ADMIN_EMAIL).trim().toLowerCase();
    const waStatus = getWhatsAppGatewayStatus(process.env, controls.adminPhone);
    const recoveryKeyConfigured = String(process.env.ADMIN_RECOVERY_KEY || "").trim().length >= 6;
    return res.json({
      success: true,
      adminEmpId: DEFAULT_ADMIN_EMP_ID,
      googleOwnerEnabled: true,
      maskedOwnerEmail: maskEmailAddress(ownerEmail),
      whatsappGatewayConfigured: waStatus.configured,
      whatsappProviderLabel: waStatus.providerLabel,
      maskedAdminPhone: maskSaudiPhone(controls.adminPhone),
      recoveryKeyConfigured,
    });
  });

  app.post("/api/admin/password-recovery/request", async (req, res) => {
    const reqIp = getClientIp(req);
    const recRate = authRateLimiter.checkRateLimit(`admin_rec_req:${reqIp}`, 8, 15 * 60 * 1000);
    if (!recRate.allowed) {
      return res.status(429).json({
        success: false,
        retryAfterSec: recRate.retryAfterSec,
        error: "تم تجاوز الحد المسموح لمحاولات استرداد كلمة المرور. يرجى الانتظار قليلاً.",
      });
    }
    const empId = String(req.body?.emp_id || "").trim();
    const adminPhone = String(req.body?.adminPhone || "").trim();

    if (empId !== DEFAULT_ADMIN_EMP_ID) {
      return res.status(400).json({
        success: false,
        error: "الاسترداد الذاتي عبر النظام مخصص لحساب مدير النظام (32726) فقط. لاستعادة حساب موظف يرجى التواصل مع الأدمن.",
      });
    }

    const db = readStoredDatabase();
    const controls = normalizeAdminControls(db.master_state?.adminControls);
    if (!verifyAdminPhoneMatch(adminPhone, controls.adminPhone)) {
      return res.status(403).json({
        success: false,
        error: "رقم الجوال المدخل لا يطابق رقم جوال الأدمن المعتمد في النظام.",
      });
    }

    const waStatus = getWhatsAppGatewayStatus(process.env, controls.adminPhone);
    if (!waStatus.configured) {
      return res.status(400).json({
        success: false,
        code: "WHATSAPP_GATEWAY_NOT_CONFIGURED",
        error:
          "بوابة الإرسال التلقائي لواتساب غير مفعّلة على الخادم حالياً. استخدم خيار «التحقق بحساب Google المالك» للاسترداد الفوري أو اضبط ADMIN_RECOVERY_KEY في إعدادات الخادم.",
      });
    }

    const issued = adminRecoveryStore.issueOtpChallenge(empId);
    if (!issued.ok) {
      return res.status(429).json({
        success: false,
        retryAfterSec: issued.retryAfterSec,
        error: issued.error,
      });
    }

    try {
      const targetPhone = normalizeWhatsAppPhone(controls.adminPhone);
      const delivery = await sendWhatsAppNotification(
        "SYSTEM",
        "رمز استرداد كلمة مرور الأدمن (TechnoLab)",
        `رمز التحقق لمرة واحدة (OTP) لإعادة تعيين كلمة مرور حساب الأدمن (32726): *${issued.otp}*\nصالح لمدة 10 دقائق فقط. لا تشارك هذا الرمز مع أي شخص.`,
        targetPhone,
        { redactLog: true }
      );

      if (!delivery || delivery.status !== "SENT") {
        adminRecoveryStore.clearActiveOtp();
        return res.status(502).json({
          success: false,
          error:
            "تعذر تسليم رمز التحقق عبر بوابة واتساب حالياً. يرجى استخدام خيار «التحقق بحساب Google المالك» للاسترداد الفوري.",
        });
      }

      return res.json({
        success: true,
        delivery: "whatsapp_gateway",
        maskedPhone: maskSaudiPhone(controls.adminPhone),
        expiresInSeconds: Math.floor(OTP_TTL_MS / 1000),
        message: `تم إرسال رمز تحقق مكون من 6 أرقام إلى جوال الأدمن المسجل (${maskSaudiPhone(controls.adminPhone)}).`,
      });
    } catch {
      adminRecoveryStore.clearActiveOtp();
      return res.status(502).json({
        success: false,
        error: "حدث خطأ أثناء إرسال رمز التحقق عبر واتساب. يرجى استخدام التحقق بحساب Google المالك.",
      });
    }
  });

  app.post("/api/admin/password-recovery/verify", async (req, res) => {
    const empId = String(req.body?.emp_id || "").trim();
    const method = String(req.body?.method || "").trim() as AdminRecoveryMethod;
    const newPassword = String(req.body?.newPassword || "");
    const confirmPassword = String(req.body?.confirmPassword || "");

    if (empId !== DEFAULT_ADMIN_EMP_ID) {
      return res.status(403).json({
        success: false,
        error: "إعادة تعيين كلمة مرور الأدمن محصورة بالرقم الوظيفي (32726) فقط.",
      });
    }

    const pwdCheck = validateNewAdminPassword(newPassword, confirmPassword);
    if (!pwdCheck.valid || !pwdCheck.cleaned) {
      return res.status(400).json({
        success: false,
        error: pwdCheck.error || "كلمة المرور الجديدة غير صالحة.",
      });
    }

    let methodAuditLabel = "";
    if (method === "google_owner") {
      const idToken = String(req.body?.firebaseIdToken || "").trim();
      if (!idToken) {
        return res.status(400).json({
          success: false,
          error: "يرجى إتمام التحقق عبر حساب Google المالك أولاً.",
        });
      }
      try {
        const decoded = await adminAuth.verifyIdToken(idToken, true);
        const expectedOwnerEmail = (process.env.ADMIN_OWNER_EMAIL || DEFAULT_OWNER_ADMIN_EMAIL)
          .trim()
          .toLowerCase();
        if (!verifyAdminOwnerEmail(decoded.email, Boolean(decoded.email_verified), expectedOwnerEmail)) {
          return res.status(403).json({
            success: false,
            error: `حساب Google المُستخدم (${maskEmailAddress(decoded.email || "")}) لا يطابق بريد مالك النظام المعتمد (${maskEmailAddress(expectedOwnerEmail)}).`,
          });
        }
        methodAuditLabel = `حساب Google المالك (${maskEmailAddress(decoded.email || expectedOwnerEmail)})`;
      } catch {
        return res.status(401).json({
          success: false,
          error: "تعذر التحقق من جلسة Google. يرجى إعادة النقر على زر التحقق بحساب Google والمحاولة مجدداً.",
        });
      }
    } else if (method === "whatsapp_otp") {
      const otpCode = String(req.body?.otpCode || "").trim();
      const otpCheck = adminRecoveryStore.verifyAndConsumeOtp(empId, otpCode);
      if (!otpCheck.ok) {
        return res.status(401).json({
          success: false,
          error: otpCheck.error,
        });
      }
      methodAuditLabel = "رمز تحقق OTP عبر واتساب الأدمن";
    } else if (method === "recovery_key") {
      const recoveryKey = String(req.body?.recoveryKey || "").trim();
      const keyCheck = adminRecoveryStore.verifyRecoveryKeyWithLockout(
        recoveryKey,
        process.env.ADMIN_RECOVERY_KEY
      );
      if (!keyCheck.ok) {
        return res.status(401).json({
          success: false,
          error: keyCheck.error,
        });
      }
      methodAuditLabel = "مفتاح الاسترداد السري (ADMIN_RECOVERY_KEY)";
    } else {
      return res.status(400).json({
        success: false,
        error: "طريقة الاسترداد المختارة غير مدعومة.",
      });
    }

    const db = readStoredDatabase();
    const baseState = db.master_state && typeof db.master_state === "object" ? db.master_state : {};
    const existingPwds =
      baseState.staffPasswords && typeof baseState.staffPasswords === "object"
        ? { ...(baseState.staffPasswords as Record<string, string>) }
        : {};
    existingPwds[DEFAULT_ADMIN_EMP_ID] = hashPassword(pwdCheck.cleaned);

    const existingLogs = Array.isArray(baseState.auditLogs)
      ? (baseState.auditLogs as Array<Record<string, unknown>>)
      : [];
    const nextTokenVersions = bumpTokenVersion(baseState._tokenVersions, DEFAULT_ADMIN_EMP_ID);
    const nextDeviceSessions = revokeDeviceSessions(baseState._deviceSessions, { empId: DEFAULT_ADMIN_EMP_ID });
    const saved = saveMasterState(
      {
        ...baseState,
        staffPasswords: existingPwds,
        _tokenVersions: nextTokenVersions,
        _deviceSessions: nextDeviceSessions,
        auditLogs: [
          {
            user: `Jamal Asiri (${DEFAULT_ADMIN_EMP_ID}) [RECOVERY]`,
            action: `إعادة تعيين كلمة مرور الأدمن عبر ${methodAuditLabel}`,
            time: new Date().toLocaleString("en-GB"),
          },
          ...existingLogs.slice(0, 299),
        ],
      },
      { trustedAdmin: true }
    );

    broadcastSyncUpdate({
      versionHash: saved.versionHash || "",
      updatedAt: saved.updatedAt || new Date().toISOString(),
      reason: "admin_password_recovered",
    });

    const token = createAdminSessionToken(DEFAULT_ADMIN_EMP_ID, ADMIN_TOKEN_SECRET);
    const sessionToken = issueSessionTokenForUser(DEFAULT_ADMIN_EMP_ID, "admin", saved.master_state || {});
    setSessionCookies(res, req, { sessionToken, adminToken: token });
    const controls = normalizeAdminControls(saved.master_state?.adminControls);
    return res.json({
      success: true,
      token,
      sessionToken,
      emp_id: DEFAULT_ADMIN_EMP_ID,
      controls,
      message: "تم التحقق من هويتك وتعيين كلمة المرور الجديدة لحساب الأدمن (32726) بنجاح.",
    });
  });

  app.post("/api/sync/broadcast", requireJamalAdmin, (_req, res) => {
    const db = readStoredDatabase();
    const delivered = broadcastSyncUpdate({
      versionHash: db.versionHash || "",
      updatedAt: db.updatedAt || new Date().toISOString(),
      reason: "admin_manual_broadcast",
    });
    return res.json({
      success: true,
      delivered,
      metrics: getSyncMetrics(),
    });
  });

  // Admin God-Mode System Controls, Contacts (0505610803 / 0543296054), Locks & Global Broadcast
  app.get("/api/admin/controls", requireJamalAdmin, (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const db = readStoredDatabase();
    const controls = normalizeAdminControls(db.master_state?.adminControls);
    return res.json({
      success: true,
      controls,
      deletedArchive: Array.isArray(db.master_state?.deletedArchive) ? db.master_state.deletedArchive : [],
    });
  });

  app.post("/api/admin/controls", requireJamalAdmin, (req, res) => {
    const started = Date.now();
    const db = readStoredDatabase();
    if (!db.master_state) {
      return res.status(400).json({ success: false, error: "لا توجد قاعدة بيانات محملة بعد." });
    }
    const nextControls = normalizeAdminControls({
      ...(db.master_state.adminControls && typeof db.master_state.adminControls === "object"
        ? (db.master_state.adminControls as Record<string, unknown>)
        : {}),
      ...(req.body && typeof req.body === "object" ? (req.body as Record<string, unknown>) : {}),
    });

    const waAdmin = normalizeWhatsAppPhone(nextControls.adminPhone, "966505610803");
    const waLab = normalizeWhatsAppPhone(nextControls.labPhone, "966543296054");
    const primaryTarget = nextControls.waRoutingMode === "lab" ? waLab : waAdmin;

    const currentStaff = Array.isArray(db.master_state.staff)
      ? (db.master_state.staff as StaffMemberRecord[])
      : [];
    const nextStaff = currentStaff.map((s) =>
      String(s.emp_id).trim() === DEFAULT_ADMIN_EMP_ID
        ? { ...s, name: nextControls.adminDisplayName, phone: nextControls.adminPhone }
        : s
    );

    const existingLogs = Array.isArray(db.master_state.auditLogs) ? db.master_state.auditLogs : [];
    const nextLogs = [
      {
        user: `${nextControls.adminDisplayName} (32726) [ADMIN]`,
        action: `تحديث إعدادات التواصل والاسم العام (${nextControls.adminDisplayName} · الأدمن: ${nextControls.adminPhone} · المختبر: ${nextControls.labPhone})`,
        time: new Date().toLocaleString("en-GB"),
      },
      ...existingLogs.slice(0, 299),
    ];

    const saved = saveMasterState(
      {
        ...db.master_state,
        staff: nextStaff,
        adminDisplayName: nextControls.adminDisplayName,
        adminPhone: nextControls.adminPhone,
        labPhone: nextControls.labPhone,
        waTargetPhone: primaryTarget,
        waLabPhone: waLab,
        adminControls: nextControls,
        auditLogs: nextLogs,
      },
      { trustedAdmin: true }
    );

    broadcastSyncUpdate({
      versionHash: saved.versionHash || "",
      updatedAt: saved.updatedAt,
      reason: "admin_controls_update",
      pushLatencyMs: Date.now() - started,
    });

    return res.json({
      success: true,
      controls: nextControls,
      versionHash: saved.versionHash,
      updatedAt: saved.updatedAt,
    });
  });

  // Admin Direct Password Control (Own Admin password or any staff member)
  app.post("/api/admin/change-password", requireJamalAdmin, (req, res) => {
    const started = Date.now();
    const targetEmpId = String(req.body?.emp_id || DEFAULT_ADMIN_EMP_ID).trim();
    const newPassword = String(req.body?.newPassword || "").trim();
    const minLen = targetEmpId === DEFAULT_ADMIN_EMP_ID ? 10 : 8;
    if (newPassword.length < minLen) {
      return res.status(400).json({
        success: false,
        error: `يجب أن تتكون كلمة المرور الجديدة من ${minLen} خانات على الأقل.`,
      });
    }
    const db = readStoredDatabase();
    if (!db.master_state) {
      return res.status(400).json({ success: false, error: "لا توجد قاعدة بيانات محملة بعد." });
    }
    const existingPwds =
      db.master_state.staffPasswords && typeof db.master_state.staffPasswords === "object"
        ? { ...(db.master_state.staffPasswords as Record<string, string>) }
        : {};
    existingPwds[targetEmpId] = hashPassword(newPassword);

    const existingLogs = Array.isArray(db.master_state.auditLogs) ? db.master_state.auditLogs : [];
    const nextLogs = [
      {
        user: "Jamal Asiri (32726) [ADMIN]",
        action:
          targetEmpId === DEFAULT_ADMIN_EMP_ID
            ? "تحديث كلمة مرور حساب الأدمن الرئيسي (32726)"
            : `تعيين كلمة مرور جديدة للموظف (${targetEmpId}) بواسطة الأدمن`,
        time: new Date().toLocaleString("en-GB"),
      },
      ...existingLogs.slice(0, 299),
    ];

    const nextTokenVersions = bumpTokenVersion(db.master_state._tokenVersions, targetEmpId);
    const nextDeviceSessions = revokeDeviceSessions(db.master_state._deviceSessions, { empId: targetEmpId });
    const saved = saveMasterState(
      {
        ...db.master_state,
        staffPasswords: existingPwds,
        _tokenVersions: nextTokenVersions,
        _deviceSessions: nextDeviceSessions,
        auditLogs: nextLogs,
      },
      { trustedAdmin: true }
    );
    broadcastSyncUpdate({
      versionHash: saved.versionHash || "",
      updatedAt: saved.updatedAt,
      reason: "admin_password_update",
      pushLatencyMs: Date.now() - started,
    });

    return res.json({
      success: true,
      emp_id: targetEmpId,
      versionHash: saved.versionHash,
    });
  });

  // Admin Dual WhatsApp Dispatch (Admin Mobile 0505610803, Lab Mobile 0543296054, or Both)
  app.post("/api/admin/whatsapp/dispatch", requireJamalAdmin, async (req, res) => {
    const db = readStoredDatabase();
    const controls = normalizeAdminControls(db.master_state?.adminControls);
    const target = String(req.body?.target || controls.waRoutingMode || "both");
    const title = String(req.body?.title || "تنبيه إداري من TechnoLabs Pro").trim();
    const message = String(
      req.body?.message ||
        `رسالة مباشرة من لوحة تحكم الإدارة (${controls.adminDisplayName} - 32726)\nجوال الأدمن: ${controls.adminPhone}\nجوال المختبر: ${controls.labPhone}`
    ).trim();

    const phones: Array<{ label: string; phone: string }> = [];
    if (target === "admin" || target === "both") {
      phones.push({ label: "جوال الأدمن", phone: controls.adminPhone });
    }
    if (target === "lab" || target === "both") {
      phones.push({ label: "جوال المختبر", phone: controls.labPhone });
    }
    if (phones.length === 0) {
      phones.push({ label: "جوال الأدمن", phone: DEFAULT_ADMIN_PHONE });
    }

    const results = [];
    for (const entry of phones) {
      const log = await sendWhatsAppNotification("SYSTEM", title, message, entry.phone);
      results.push({ label: entry.label, phone: entry.phone, log });
    }
    return res.json({ success: true, results });
  });

  // Admin Deleted Archive Recovery Vault
  app.post("/api/admin/archive/restore", requireJamalAdmin, (req, res) => {
    const started = Date.now();
    const archiveId = String(req.body?.archiveId || "").trim();
    const db = readStoredDatabase();
    if (!db.master_state || !archiveId) {
      return res.status(400).json({ success: false, error: "معرف السجل المؤرشف مطلوب." });
    }
    const result = restoreDeletedArchiveRecord(db.master_state, archiveId);
    if (!result.restored) {
      return res.status(404).json({ success: false, error: "السجل غير موجود في أرشيف المحذوفات." });
    }
    const existingLogs = Array.isArray(result.nextState.auditLogs) ? result.nextState.auditLogs : [];
    const saved = saveMasterState(
      {
        ...result.nextState,
        _explicitClearArchive: true,
        auditLogs: [
          {
            user: "Jamal Asiri (32726) [ADMIN]",
            action: `استرجاع سجل محذوف من أرشيف الأدمن: ${result.title || archiveId}`,
            time: new Date().toLocaleString("en-GB"),
          },
          ...existingLogs.slice(0, 299),
        ],
      },
      { trustedAdmin: true }
    );
    broadcastSyncUpdate({
      versionHash: saved.versionHash || "",
      updatedAt: saved.updatedAt,
      reason: "admin_archive_restore",
      pushLatencyMs: Date.now() - started,
    });
    return res.json({
      success: true,
      restoredTitle: result.title,
      deletedArchive: saved.master_state?.deletedArchive || [],
      versionHash: saved.versionHash,
    });
  });

  // Admin Snapshot Vault & Point-in-Time Recovery API
  app.get("/api/admin/snapshots", requireJamalAdmin, (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    return res.json({ snapshots: listSnapshots() });
  });

  app.post("/api/admin/snapshots", requireJamalAdmin, (req, res) => {
    try {
      const label = typeof req.body?.label === "string" ? req.body.label : "";
      const createdBy = typeof req.body?.createdBy === "string" ? req.body.createdBy : "Jamal Asiri (32726)";
      const snapshot = createSnapshot(label, createdBy);
      return res.json({ success: true, snapshot, snapshots: listSnapshots() });
    } catch (err) {
      return res.status(400).json({
        success: false,
        error: err instanceof Error ? err.message : "Failed to create snapshot",
      });
    }
  });

  app.post("/api/admin/snapshots/:id/restore", requireJamalAdmin, (req, res) => {
    try {
      const result = restoreSnapshot(req.params.id);
      return res.json({ success: true, ...result });
    } catch (err) {
      return res.status(404).json({
        success: false,
        error: err instanceof Error ? err.message : "Snapshot restore failed",
      });
    }
  });

  app.post("/api/admin/snapshots/:id/restore-partial", requireJamalAdmin, (req, res) => {
    try {
      const sections = Array.isArray(req.body?.sections) ? (req.body.sections as string[]) : [];
      const result = restoreSnapshotPartial(req.params.id, sections);
      return res.json({ success: true, ...result });
    } catch (err) {
      return res.status(400).json({
        success: false,
        error: err instanceof Error ? err.message : "Partial snapshot restore failed",
      });
    }
  });

  app.delete("/api/admin/snapshots/:id", requireJamalAdmin, (req, res) => {
    const deleted = deleteSnapshot(req.params.id);
    if (!deleted) {
      return res.status(404).json({ success: false, error: "Snapshot not found" });
    }
    return res.json({ success: true, snapshots: listSnapshots() });
  });

  // Admin Master Access Governance (Full Screen, Workspace, Feature Flags, Role Presets & Per-User Overrides)
  app.get("/api/admin/governance", requireJamalAdmin, (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const db = readStoredDatabase();
    const governance = normalizeAccessGovernance(db.master_state?.accessGovernance);
    const readiness = computeAccreditationReadiness(db.master_state);
    return res.json({
      success: true,
      governance,
      sessions: listActiveSessions(),
      readiness,
    });
  });

  app.post("/api/admin/governance", requireJamalAdmin, (req, res) => {
    const started = Date.now();
    const db = readStoredDatabase();
    if (!db.master_state) {
      return res.status(400).json({ success: false, error: "لا توجد قاعدة بيانات محملة بعد." });
    }
    const incoming = req.body?.governance || req.body || {};
    const nextGovernance = normalizeAccessGovernance({
      ...incoming,
      version: Number(incoming.version || 1) + 1,
      updatedAt: new Date().toISOString(),
    });

    // Keep legacy adminControls maintenanceReadOnly in sync with governance globalReadOnly
    const existingControls = normalizeAdminControls(db.master_state.adminControls);
    const syncedControls = {
      ...existingControls,
      maintenanceReadOnly: nextGovernance.globalPolicy.globalReadOnly.enabled,
    };

    const existingLogs = Array.isArray(db.master_state.auditLogs) ? db.master_state.auditLogs : [];
    const saved = saveMasterState(
      {
        ...db.master_state,
        adminControls: syncedControls,
        accessGovernance: nextGovernance,
        auditLogs: [
          {
            user: "Jamal Asiri (32726) [ADMIN]",
            action: "تحديث منظومة التحكم الشامل في شاشات وخواص المستخدمين وبثها لحظياً",
            time: new Date().toLocaleString("en-GB"),
          },
          ...existingLogs.slice(0, 299),
        ],
      },
      { trustedAdmin: true }
    );

    const delivered = broadcastGovernanceEvent("policy_updated", {
      versionHash: saved.versionHash || "",
      updatedAt: nextGovernance.updatedAt,
      reason: "admin_governance_update",
    });
    broadcastSyncUpdate({
      versionHash: saved.versionHash || "",
      updatedAt: saved.updatedAt,
      reason: "admin_governance_update",
      pushLatencyMs: Date.now() - started,
    });

    return res.json({
      success: true,
      governance: nextGovernance,
      delivered,
      versionHash: saved.versionHash,
    });
  });

  app.post("/api/admin/governance/reset", requireJamalAdmin, (_req, res) => {
    const db = readStoredDatabase();
    if (!db.master_state) {
      return res.status(400).json({ success: false, error: "لا توجد قاعدة بيانات محملة بعد." });
    }
    const defaults = createDefaultAccessGovernance();
    const existingLogs = Array.isArray(db.master_state.auditLogs) ? db.master_state.auditLogs : [];
    const saved = saveMasterState(
      {
        ...db.master_state,
        accessGovernance: defaults,
        auditLogs: [
          {
            user: "Jamal Asiri (32726) [ADMIN]",
            action: "استعادة الإعدادات الافتراضية الآمنة لمنظومة الشاشات والخواص",
            time: new Date().toLocaleString("en-GB"),
          },
          ...existingLogs.slice(0, 299),
        ],
      },
      { trustedAdmin: true }
    );
    const delivered = broadcastGovernanceEvent("policy_updated", {
      versionHash: saved.versionHash || "",
      updatedAt: defaults.updatedAt,
      reason: "admin_governance_reset",
    });
    return res.json({ success: true, governance: defaults, delivered });
  });

  // Admin Live Broadcast Banner with optional mandatory read acknowledgement
  app.post("/api/admin/broadcast", requireJamalAdmin, (req, res) => {
    const db = readStoredDatabase();
    if (!db.master_state) {
      return res.status(400).json({ success: false, error: "لا توجد قاعدة بيانات محملة بعد." });
    }
    const gov = normalizeAccessGovernance(db.master_state.accessGovernance);
    const msg = typeof req.body?.message === "string" ? req.body.message.trim().slice(0, 400) : "";
    const tone = req.body?.tone === "warning" || req.body?.tone === "urgent" ? req.body.tone : "info";
    const requireAck = Boolean(req.body?.requireAck);

    const existingControls = normalizeAdminControls(db.master_state.adminControls);
    gov.broadcast = msg
      ? {
          id: `bc_${Date.now()}`,
          message: msg,
          tone,
          requireAck,
          createdAt: new Date().toISOString(),
          createdBy: `${existingControls.adminDisplayName} (32726)`,
          acknowledgedBy: [],
        }
      : null;
    gov.updatedAt = new Date().toISOString();

    const syncedControls = {
      ...existingControls,
      globalAnnouncement: msg,
      globalAnnouncementTone: tone as "info" | "warning" | "urgent",
    };

    const existingLogs = Array.isArray(db.master_state.auditLogs) ? db.master_state.auditLogs : [];
    const saved = saveMasterState(
      {
        ...db.master_state,
        adminControls: syncedControls,
        accessGovernance: gov,
        auditLogs: [
          {
            user: "Jamal Asiri (32726) [ADMIN]",
            action: msg ? `إرسال بث إداري عاجل للمستخدمين: "${msg.slice(0, 70)}"` : "إزالة شريط البث الإداري",
            time: new Date().toLocaleString("en-GB"),
          },
          ...existingLogs.slice(0, 299),
        ],
      },
      { trustedAdmin: true }
    );

    const delivered = broadcastGovernanceEvent("broadcast_updated", {
      broadcast: gov.broadcast,
      versionHash: saved.versionHash || "",
    });
    broadcastSyncUpdate({
      versionHash: saved.versionHash || "",
      updatedAt: saved.updatedAt,
      reason: "admin_broadcast",
    });

    return res.json({ success: true, broadcast: gov.broadcast, delivered });
  });

  // Pre-App Google Gate, Visit Duration Tracking, Dual-2FA & Recovery Routes (Express Parity)
  app.get("/api/auth/gate/status", async (req, res) => {
    const startVisit = req.query.startVisit === "1";
    const existingVisitId = String(req.query.visitId || "").trim();
    const sess = extractSession(req);
    if (sess.valid && sess.isAdmin) {
      return res.json({
        success: true,
        allowed: true,
        adminBypass: true,
        trustedDevice: true,
        googleEmail: defaultOwnerEmail,
        googleName: "Jamal Asiri (Admin)",
        empId: DEFAULT_ADMIN_EMP_ID,
        visitId: existingVisitId,
      });
    }
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    const gate = await resolveTrustedGoogleDeviceExpress(master, req);
    if (!gate) return res.json({ success: true, allowed: false, trustedDevice: false });

    let visitId = existingVisitId;
    if (startVisit && !existingVisitId) {
      const created = createVisitEntry(master._visitLogs, {
        googleEmail: gate.googleEmail,
        googleName: gate.googleName,
        empId: sess.valid && sess.empId ? sess.empId : gate.empId || "",
        deviceId: gate.deviceId,
        deviceName: gate.deviceName,
        userAgent: String(req.headers["user-agent"] || ""),
        authMethod: gate.adminBypass ? "admin_bypass" : "trusted_device",
      });
      visitId = created.visit.visitId;
      saveMasterState({ ...master, _visitLogs: created.nextVisits }, { trustedAdmin: true });
    }
    return res.json({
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
    });
  });

  app.post("/api/auth/gate/google", async (req, res) => {
    const idToken = String(req.body?.idToken || "").trim();
    if (!idToken) return res.status(400).json({ success: false, error: "رمز التحقق من Google مفقود." });
    const identity = await verifyOAuthIdToken(idToken, {
      expectedProvider: "google",
      firebaseProjectId: process.env.FIREBASE_PROJECT_ID || firebaseConfig.projectId,
      googleClientIds: [process.env.GOOGLE_OAUTH_CLIENT_ID || "", firebaseConfig.oAuthClientId].filter(Boolean),
    });
    if (!identity.valid || !identity.sub || !identity.email) {
      return res.status(401).json({ success: false, error: "تعذر التحقق من حساب Google." });
    }
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    const gateToken = generateOpaqueGateToken();
    const tokenHash = await computeSha256Hex(gateToken);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const deviceId = String(req.body?.deviceId || "").trim().slice(0, 80);
    const deviceName = String(req.body?.deviceName || "متصفح ويب").trim().slice(0, 80);
    const controls = normalizeAdminControls(master.adminControls);
    const ownerEmails = new Set<string>(
      String(process.env.ADMIN_OWNER_EMAIL || defaultOwnerEmail)
        .split(",")
        .map((e) => e.trim().toLowerCase())
        .filter((e) => e && e.includes("@"))
    );
    ownerEmails.add(defaultOwnerEmail.toLowerCase());
    if (Array.isArray(master.staff)) {
      const adminStaff = (master.staff as StaffMemberRecord[]).find(
        (s) => String(s?.emp_id || "").trim() === DEFAULT_ADMIN_EMP_ID
      );
      const adminEmail = String(adminStaff?.email || "").trim().toLowerCase();
      if (adminEmail && adminEmail !== "-" && adminEmail.includes("@")) ownerEmails.add(adminEmail);
    }
    if (master._oauthLinks && typeof master._oauthLinks === "object") {
      for (const link of Object.values(master._oauthLinks as Record<string, { empId?: string; email?: string }>)) {
        if (link?.empId === DEFAULT_ADMIN_EMP_ID && link.email) {
          const clean = String(link.email).trim().toLowerCase();
          if (clean.includes("@")) ownerEmails.add(clean);
        }
      }
    }
    const isOwnerAdmin = Boolean(
      identity.emailVerified && ownerEmails.has(String(identity.email).trim().toLowerCase())
    );
    const matched = findStaffByIdentifierExpress(master, identity.email);
    const matchedEmpId = isOwnerAdmin ? DEFAULT_ADMIN_EMP_ID : matched?.empId || "";

    const gateRecord: TrustedGoogleDeviceRecord = {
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
    const prev = Array.isArray(master._trustedGoogleDevices)
      ? (master._trustedGoogleDevices as TrustedGoogleDeviceRecord[]).filter((d) => d && !d.revoked)
      : [];
    const createdVisit = createVisitEntry(master._visitLogs, {
      googleEmail: identity.email,
      googleName: identity.name || identity.email,
      empId: matchedEmpId,
      empName: String(matched?.member?.name || (isOwnerAdmin ? controls.adminDisplayName : "")),
      deviceId,
      deviceName,
      userAgent: String(req.headers["user-agent"] || ""),
      authMethod: isOwnerAdmin ? "admin_bypass" : "google_gate",
      nowMs,
    });
    let nextState: Record<string, unknown> = {
      ...master,
      _trustedGoogleDevices: [gateRecord, ...prev].slice(0, MAX_TRUSTED_GOOGLE_DEVICES),
      _visitLogs: createdVisit.nextVisits,
    };
    let adminSessionExtras: Record<string, unknown> = {};
    if (isOwnerAdmin) {
      const issued = issueDeviceSession(master._deviceSessions, {
        empId: DEFAULT_ADMIN_EMP_ID,
        role: "admin",
        provider: "google",
        deviceId,
        deviceName,
        userAgent: String(req.headers["user-agent"] || ""),
      });
      nextState = { ...nextState, _deviceSessions: issued.nextSessions };
      const sessionToken = issueSessionTokenForUser(DEFAULT_ADMIN_EMP_ID, "admin", master);
      const adminToken = createAdminSessionToken(DEFAULT_ADMIN_EMP_ID, ADMIN_TOKEN_SECRET);
      setSessionCookies(res, req, { sessionToken, adminToken, refreshToken: issued.refreshToken });
      adminSessionExtras = {
        token: sessionToken,
        adminToken,
        refreshToken: issued.refreshToken,
        emp_id: DEFAULT_ADMIN_EMP_ID,
        user: {
          emp_id: DEFAULT_ADMIN_EMP_ID,
          name: controls.adminDisplayName,
          role: "admin",
          section: "QUALITY",
          permissions: [],
        },
      };
    }
    saveMasterState(nextState, { trustedAdmin: true });
    setGoogleGateCookie(res, req, gateToken);
    return res.json({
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
    });
  });

  app.post("/api/auth/gate/admin-bypass", async (req, res) => {
    const rateKey = `gate_admin:${getClientIp(req)}`;
    const lock = authRateLimiter.isLocked(rateKey);
    if (lock.locked) return res.status(429).json({ success: false, error: "تم قفل المحاولات مؤقتاً." });
    const password = String(req.body?.password || "").trim();
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    if (!verifyAdminPassword(master, DEFAULT_ADMIN_EMP_ID, password, process.env)) {
      authRateLimiter.checkAndRecordFailure(rateKey, 5, 15 * 60 * 1000);
      return res.status(401).json({ success: false, error: "كلمة مرور مدير النظام غير صحيحة." });
    }
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const gateToken = generateOpaqueGateToken();
    const tokenHash = await computeSha256Hex(gateToken);
    const deviceId = String(req.body?.deviceId || "").trim().slice(0, 80);
    const deviceName = String(req.body?.deviceName || "جهاز مدير النظام").trim().slice(0, 80);
    const gateRecord: TrustedGoogleDeviceRecord = {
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
    const prev = Array.isArray(master._trustedGoogleDevices)
      ? (master._trustedGoogleDevices as TrustedGoogleDeviceRecord[]).filter((d) => d && !d.revoked)
      : [];
    const createdVisit = createVisitEntry(master._visitLogs, {
      googleEmail: defaultOwnerEmail,
      googleName: "Jamal Asiri (Admin)",
      empId: DEFAULT_ADMIN_EMP_ID,
      empName: "Jamal Asiri",
      deviceId,
      deviceName,
      userAgent: String(req.headers["user-agent"] || ""),
      authMethod: "admin_bypass",
      nowMs,
    });
    const issued = issueDeviceSession(master._deviceSessions, {
      empId: DEFAULT_ADMIN_EMP_ID,
      role: "admin",
      provider: "password",
      deviceId,
      deviceName,
      userAgent: String(req.headers["user-agent"] || ""),
    });
    saveMasterState(
      {
        ...master,
        _trustedGoogleDevices: [gateRecord, ...prev].slice(0, MAX_TRUSTED_GOOGLE_DEVICES),
        _visitLogs: createdVisit.nextVisits,
        _deviceSessions: issued.nextSessions,
      },
      { trustedAdmin: true }
    );
    const sessionToken = createUserSessionToken(DEFAULT_ADMIN_EMP_ID, "admin", ADMIN_TOKEN_SECRET);
    const adminToken = createAdminSessionToken(DEFAULT_ADMIN_EMP_ID, ADMIN_TOKEN_SECRET);
    setSessionCookies(res, req, { sessionToken, adminToken, refreshToken: issued.refreshToken });
    setGoogleGateCookie(res, req, gateToken);
    authRateLimiter.clearKey(rateKey);
    return res.json({
      success: true,
      allowed: true,
      adminBypass: true,
      gateToken,
      gateId: gateRecord.gateId,
      visitId: createdVisit.visit.visitId,
      googleEmail: defaultOwnerEmail,
      googleName: "Jamal Asiri (Admin)",
      token: sessionToken,
      adminToken,
      refreshToken: issued.refreshToken,
      emp_id: DEFAULT_ADMIN_EMP_ID,
      user: { emp_id: DEFAULT_ADMIN_EMP_ID, name: "Jamal Asiri", role: "admin", section: "QUALITY", permissions: [] },
    });
  });

  app.post("/api/auth/gate/logout", async (req, res) => {
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    const gate = await resolveTrustedGoogleDeviceExpress(master, req, typeof req.body?.gateToken === "string" ? req.body.gateToken : undefined);
    const visitId = String(req.body?.visitId || "").trim();
    let changed = false;
    let nextDevices = master._trustedGoogleDevices;
    let nextVisits = master._visitLogs;
    if (gate && Array.isArray(master._trustedGoogleDevices)) {
      nextDevices = (master._trustedGoogleDevices as TrustedGoogleDeviceRecord[]).map((d) =>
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
      saveMasterState({ ...master, _trustedGoogleDevices: nextDevices, _visitLogs: nextVisits }, { trustedAdmin: true });
    }
    clearGoogleGateCookie(res, req);
    return res.json({ success: true });
  });

  app.post("/api/sessions/visit-ping", async (req, res) => {
    const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    if (!req.headers["x-session-token"] && typeof body.sessionToken === "string" && body.sessionToken.trim()) {
      req.headers["x-session-token"] = body.sessionToken.trim();
    }
    const sess = extractSession(req);
    const gate = await resolveTrustedGoogleDeviceExpress(master, req, typeof body.gateToken === "string" ? body.gateToken : undefined);
    if (!sess.valid && !gate) return res.status(401).json({ success: false, error: "غير مصرح." });

    const visitId = String(body.visitId || "").trim();
    const ended = Boolean(body.ended);
    let durationSeconds = 0;
    if (visitId) {
      const upd = updateVisitEntry(master._visitLogs, {
        visitId,
        empId: sess.valid && sess.empId ? sess.empId : undefined,
        empName: sess.valid && sess.empId ? String(body.emp_name || body.name || sess.empId) : undefined,
        ended,
      });
      if (upd.updated) {
        durationSeconds = upd.updated.durationSeconds;
        saveMasterState({ ...master, _visitLogs: upd.nextVisits }, { trustedAdmin: true });
      }
    }
    if (sess.valid && sess.empId && !ended) {
      recordSessionHeartbeat({
        emp_id: sess.empId,
        name: String(body.emp_name || body.name || sess.empId),
        role: sess.role || "staff",
        activeScreen: String(body.activeTab || body.activeWorkspace || "inventory"),
        userAgent: String(req.headers["user-agent"] || ""),
      });
    }
    return res.json({ success: true, visitId, durationSeconds, active: !ended });
  });

  const resolve2faActorExpress = (req: express.Request, body: Record<string, unknown>) => {
    const pendingTok = String(body.pending2faToken || req.headers["x-2fa-token"] || "").trim();
    if (pendingTok) {
      const v = verifyPending2faTokenExpress(pendingTok);
      if (v.valid && v.empId) return { empId: v.empId, email: v.email || "", visitId: v.visitId || "", isPending: true };
    }
    const sess = extractSession(req);
    if (sess.valid && sess.empId) return { empId: sess.empId, email: "", visitId: String(body.visitId || ""), isPending: false };
    return null;
  };

  app.post("/api/auth/2fa/send-email-otp", async (req, res) => {
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      const actor = resolve2faActorExpress(req, body);
      if (!actor) return res.status(401).json({ success: false, error: "يجب التحقق من كلمة المرور أولاً." });
      const otpSendRate = authRateLimiter.checkRateLimit(`2fa_email_send:${getClientIp(req)}:${actor.empId}`, 5, 10 * 60 * 1000);
      if (!otpSendRate.allowed) {
        return res.status(429).json({ success: false, retryAfterSec: otpSendRate.retryAfterSec, error: "يرجى الانتظار قبل إعادة إرسال رمز التحقق." });
      }
      const db = readStoredDatabase();
      const master = (db.master_state || {}) as Record<string, unknown>;
      const targetEmail = resolveStaffEmailExpress(master, actor.empId, actor.email);
      if (!targetEmail) return res.status(400).json({ success: false, error: "لا يوجد بريد إلكتروني مرتبط بالحساب." });
      const otpCode = generateNumericOtp(6);
      const salt = randomHexId("s_", 8);
      const hashHex = await hashOtpWithSalt(otpCode, salt);
      const nowMs = Date.now();
      const rec: PendingOtpRecord = {
        id: randomHexId("otp_"),
        purpose: "first_login",
        empId: actor.empId,
        email: targetEmail,
        salt,
        hashHex,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + SECURITY_OTP_TTL_MS,
        attempts: 0,
        maxAttempts: SECURITY_OTP_MAX_ATTEMPTS,
      };
      const prevOtps = Array.isArray(master._pendingOtps)
        ? (master._pendingOtps as PendingOtpRecord[]).filter((o) => o && o.expiresAtMs > nowMs && !(o.empId === actor.empId && o.purpose === "first_login"))
        : [];
      saveMasterState({ ...master, _pendingOtps: [rec, ...prevOtps].slice(0, 200) }, { trustedAdmin: true });
      const mail = buildEmailOtpHtml({ recipientName: actor.empId, empId: actor.empId, otpCode, purpose: "first_login", expiresMinutes: 10 });
      const sr = await sendResendEmail({ apiKey: process.env.RESEND_API_KEY, from: resendFromEmail, to: targetEmail, subject: mail.subject, html: mail.html });
      return res.json({ success: true, sent: sr.sent, resendConfigured: sr.configured, maskedEmail: maskEmail(targetEmail), expiresInSec: 600 });
    } catch (err) {
      return res.status(500).json({ success: false, error: err instanceof Error ? err.message : "خطأ أثناء إرسال رمز التحقق." });
    }
  });

  app.post("/api/auth/2fa/totp/setup", (req, res) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const actor = resolve2faActorExpress(req, body);
    if (!actor) return res.status(401).json({ success: false, error: "يجب التحقق من كلمة المرور أولاً." });
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    const profiles = (master._staff2fa && typeof master._staff2fa === "object" ? { ...master._staff2fa } : {}) as Record<string, Staff2FaProfile>;
    const secret = generateTotpSecret(20);
    const email = resolveStaffEmailExpress(master, actor.empId, actor.email);
    const issuer = "TechnoLabs — مستشفى الحياة";
    const accountLabel = email ? `${actor.empId} (${email})` : actor.empId;
    profiles[actor.empId] = {
      ...(profiles[actor.empId] || { empId: actor.empId, activated: false, emailOtpEnabled: false, totpEnabled: false }),
      pendingTotpSecret: secret,
      ...(email ? { linkedGoogleEmail: email } : {}),
    };
    saveMasterState({ ...master, _staff2fa: profiles }, { trustedAdmin: true });
    return res.json({ success: true, secret, otpauthUri: buildOtpAuthUri({ issuer, accountLabel, secret }), issuer, accountLabel });
  });

  app.post("/api/auth/2fa/verify-activation", async (req, res) => {
    try {
    const body = (req.body || {}) as Record<string, unknown>;
    const actor = resolve2faActorExpress(req, body);
    if (!actor) return res.status(401).json({ success: false, error: "انتهت مهلة التفعيل." });
    const verifyLockKey = `2fa_verify:${getClientIp(req)}:${actor.empId}`;
    const lock = authRateLimiter.isLocked(verifyLockKey);
    if (lock.locked) {
      return res.status(429).json({ success: false, retryAfterSec: lock.retryAfterSec, error: "تم إيقاف التحقق مؤقتاً بسبب محاولات متكررة خاطئة." });
    }
    const methodType = body.method === "totp" ? "totp" : "email_otp";
    const code = String(body.code || "").trim();
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    const profiles = (master._staff2fa && typeof master._staff2fa === "object" ? { ...master._staff2fa } : {}) as Record<string, Staff2FaProfile>;
    const prof: Staff2FaProfile = profiles[actor.empId] || { empId: actor.empId, activated: false, emailOtpEnabled: false, totpEnabled: false };
    let backupCodes: string[] | undefined;
    let nextOtps = master._pendingOtps;
    const nowIso = new Date().toISOString();

    if (methodType === "email_otp") {
      const list = Array.isArray(master._pendingOtps) ? [...(master._pendingOtps as PendingOtpRecord[])] : [];
      const idx = list.findIndex((o) => o && o.empId === actor.empId && o.purpose === "first_login");
      if (idx < 0 || list[idx].expiresAtMs < Date.now()) {
        return res.status(401).json({ success: false, error: "رمز التحقق غير صحيح أو منتهي الصلاحية." });
      }
      if ((list[idx].attempts || 0) >= (list[idx].maxAttempts || SECURITY_OTP_MAX_ATTEMPTS)) {
        list.splice(idx, 1);
        saveMasterState({ ...master, _pendingOtps: list }, { trustedAdmin: true });
        return res.status(429).json({ success: false, error: "تم استنفاد عدد المحاولات. يرجى طلب رمز جديد." });
      }
      if (!(await verifyOtpWithSalt(code, list[idx].salt, list[idx].hashHex))) {
        list[idx] = { ...list[idx], attempts: (list[idx].attempts || 0) + 1 };
        if (list[idx].attempts >= (list[idx].maxAttempts || SECURITY_OTP_MAX_ATTEMPTS)) {
          list.splice(idx, 1);
        }
        saveMasterState({ ...master, _pendingOtps: list }, { trustedAdmin: true });
        authRateLimiter.checkAndRecordFailure(verifyLockKey, 5, 15 * 60 * 1000);
        return res.status(401).json({ success: false, error: "رمز التحقق غير صحيح أو منتهي الصلاحية." });
      }
      list.splice(idx, 1);
      nextOtps = list;
      prof.emailOtpEnabled = true;
    } else {
      const secret = prof.pendingTotpSecret || prof.totpSecret || "";
      if (!secret || !(await verifyTotpCode(secret, code, Date.now(), 1))) {
        authRateLimiter.checkAndRecordFailure(verifyLockKey, 5, 15 * 60 * 1000);
        return res.status(401).json({ success: false, error: "رمز تطبيق المصادقة غير صحيح." });
      }
      backupCodes = generateBackupCodes(8);
      const hashes: string[] = [];
      for (const bc of backupCodes) hashes.push(await computeSha256Hex(bc));
      prof.totpSecret = secret;
      delete prof.pendingTotpSecret;
      prof.totpEnabled = true;
      prof.totpEnrolledAt = nowIso;
      prof.backupCodeHashes = hashes;
    }
    authRateLimiter.clearKey(verifyLockKey);
    prof.activated = true;
    prof.activatedAt = prof.activatedAt || nowIso;
    profiles[actor.empId] = prof;

    if (actor.isPending) {
      const staffList = Array.isArray(master.staff) ? (master.staff as StaffMemberRecord[]) : [];
      const matched = staffList.find((s) => String(s.emp_id || "").trim() === actor.empId);
      const role = matched?.role && matched.role !== "admin" ? matched.role : "staff";
      const issued = issueDeviceSession(master._deviceSessions, {
        empId: actor.empId,
        role,
        provider: "password",
        deviceId: typeof body.deviceId === "string" ? body.deviceId : undefined,
        deviceName: typeof body.deviceName === "string" ? body.deviceName : undefined,
        userAgent: String(req.headers["user-agent"] || ""),
      });
      saveMasterState({ ...master, _staff2fa: profiles, _pendingOtps: nextOtps, _deviceSessions: issued.nextSessions }, { trustedAdmin: true });
      const sessionToken = issueSessionTokenForUser(actor.empId, role, master);
      setSessionCookies(res, req, { sessionToken, refreshToken: issued.refreshToken });
      return res.json({
        success: true,
        activatedNow: true,
        activated: true,
        token: sessionToken,
        refreshToken: issued.refreshToken,
        emp_id: actor.empId,
        emailOtpEnabled: prof.emailOtpEnabled,
        totpEnabled: prof.totpEnabled,
        ...(backupCodes ? { backupCodes } : {}),
        user: { emp_id: actor.empId, name: matched?.name || actor.empId, role, section: matched?.section || "", permissions: matched?.permissions || [] },
      });
    }
    saveMasterState({ ...master, _staff2fa: profiles, _pendingOtps: nextOtps }, { trustedAdmin: true });
    return res.json({ success: true, activated: true, emailOtpEnabled: prof.emailOtpEnabled, totpEnabled: prof.totpEnabled, ...(backupCodes ? { backupCodes } : {}) });
    } catch (err) {
      return res.status(500).json({ success: false, error: err instanceof Error ? err.message : "خطأ أثناء التحقق." });
    }
  });

  app.post("/api/auth/recovery/request", async (req, res) => {
    try {
      const identifier = String(req.body?.identifier || "").trim();
      const recReqRate = authRateLimiter.checkRateLimit(`staff_rec_req:${getClientIp(req)}`, 5, 10 * 60 * 1000);
      if (!recReqRate.allowed) {
        return res.status(429).json({ success: false, retryAfterSec: recReqRate.retryAfterSec, error: "يرجى الانتظار قبل إعادة طلب رمز الاستعادة." });
      }
      const db = readStoredDatabase();
      const master = (db.master_state || {}) as Record<string, unknown>;
      const found = findStaffByIdentifierExpress(master, identifier);
      if (!found) return res.status(404).json({ success: false, error: "لم يتم العثور على الحساب." });
      if (found.empId === DEFAULT_ADMIN_EMP_ID) return res.status(400).json({ success: false, error: "استعادة حساب الأدمن تتم من لوحة الأدمن." });
      const perEmpRate = authRateLimiter.checkRateLimit(`staff_rec_emp:${found.empId}`, 3, 10 * 60 * 1000);
      if (!perEmpRate.allowed) {
        return res.status(429).json({ success: false, retryAfterSec: perEmpRate.retryAfterSec, error: "تم إرسال رمز استعادة لهذا الحساب مؤخراً. يرجى الانتظار قبل إعادة المحاولة." });
      }
      const profiles = (master._staff2fa && typeof master._staff2fa === "object" ? master._staff2fa : {}) as Record<string, Staff2FaProfile>;
      const hasTotp = Boolean(profiles[found.empId]?.totpEnabled && profiles[found.empId]?.totpSecret);
      let sent = false;
      if (found.email) {
        const otpCode = generateNumericOtp(6);
        const salt = randomHexId("rs_", 8);
        const hashHex = await hashOtpWithSalt(otpCode, salt);
        const nowMs = Date.now();
        const rec: PendingOtpRecord = {
          id: randomHexId("otpr_"),
          purpose: "password_reset",
          empId: found.empId,
          email: found.email,
          salt,
          hashHex,
          createdAtMs: nowMs,
          expiresAtMs: nowMs + SECURITY_OTP_TTL_MS,
          attempts: 0,
          maxAttempts: SECURITY_OTP_MAX_ATTEMPTS,
        };
        const prev = Array.isArray(master._pendingOtps) ? (master._pendingOtps as PendingOtpRecord[]).filter((o) => o && o.expiresAtMs > nowMs && !(o.empId === found.empId && o.purpose === "password_reset")) : [];
        saveMasterState({ ...master, _pendingOtps: [rec, ...prev].slice(0, 200) }, { trustedAdmin: true });
        const mail = buildEmailOtpHtml({ recipientName: String(found.member?.name || found.empId), empId: found.empId, otpCode, purpose: "password_reset", expiresMinutes: 10 });
        const sr = await sendResendEmail({ apiKey: process.env.RESEND_API_KEY, from: resendFromEmail, to: found.email, subject: mail.subject, html: mail.html });
        sent = sr.sent;
      }
      return res.json({ success: true, sent, resendConfigured, maskedEmail: maskEmail(found.email), hasEmail: Boolean(found.email), hasTotp, emp_id_hint_sent: sent });
    } catch (err) {
      return res.status(500).json({ success: false, error: err instanceof Error ? err.message : "خطأ أثناء طلب استعادة الحساب." });
    }
  });

  app.post("/api/auth/recovery/confirm", async (req, res) => {
    try {
      const identifier = String(req.body?.identifier || "").trim();
      const methodType = req.body?.method === "totp" ? "totp" : "email_otp";
      const code = String(req.body?.code || "").trim();
      const newPassword = String(req.body?.newPassword || "").trim();
      const confirmPassword = String(req.body?.confirmPassword || "").trim();
      if (newPassword.length < 8 || newPassword !== confirmPassword) {
        return res.status(400).json({ success: false, error: "تحقق من كلمة المرور الجديدة (8 خانات وتطابق التأكيد)." });
      }
      const db = readStoredDatabase();
      const master = (db.master_state || {}) as Record<string, unknown>;
      const found = findStaffByIdentifierExpress(master, identifier);
      if (!found || found.empId === DEFAULT_ADMIN_EMP_ID) return res.status(404).json({ success: false, error: "الحساب غير موجود." });
      const recConfirmLockKey = `staff_rec_confirm:${getClientIp(req)}:${found.empId}`;
      const lock = authRateLimiter.isLocked(recConfirmLockKey);
      if (lock.locked) {
        return res.status(429).json({ success: false, retryAfterSec: lock.retryAfterSec, error: "تم إيقاف محاولات الاستعادة مؤقتاً بسبب محاولات خاطئة متكررة." });
      }
      const profiles = (master._staff2fa && typeof master._staff2fa === "object" ? { ...master._staff2fa } : {}) as Record<string, Staff2FaProfile>;
      const prof: Staff2FaProfile = profiles[found.empId] || { empId: found.empId, activated: false, emailOtpEnabled: false, totpEnabled: false };
      let nextOtps = master._pendingOtps;
      if (methodType === "email_otp") {
        const list = Array.isArray(master._pendingOtps) ? [...(master._pendingOtps as PendingOtpRecord[])] : [];
        const idx = list.findIndex((o) => o && o.empId === found.empId && o.purpose === "password_reset");
        if (idx < 0 || list[idx].expiresAtMs < Date.now()) {
          return res.status(401).json({ success: false, error: "رمز التحقق غير صحيح أو منتهي." });
        }
        if ((list[idx].attempts || 0) >= (list[idx].maxAttempts || SECURITY_OTP_MAX_ATTEMPTS)) {
          list.splice(idx, 1);
          saveMasterState({ ...master, _pendingOtps: list }, { trustedAdmin: true });
          return res.status(429).json({ success: false, error: "تم استنفاد عدد المحاولات. يرجى طلب رمز جديد." });
        }
        if (!(await verifyOtpWithSalt(code, list[idx].salt, list[idx].hashHex))) {
          list[idx] = { ...list[idx], attempts: (list[idx].attempts || 0) + 1 };
          if (list[idx].attempts >= (list[idx].maxAttempts || SECURITY_OTP_MAX_ATTEMPTS)) {
            list.splice(idx, 1);
          }
          saveMasterState({ ...master, _pendingOtps: list }, { trustedAdmin: true });
          authRateLimiter.checkAndRecordFailure(recConfirmLockKey, 5, 15 * 60 * 1000);
          return res.status(401).json({ success: false, error: "رمز التحقق غير صحيح أو منتهي." });
        }
        list.splice(idx, 1);
        nextOtps = list;
        prof.emailOtpEnabled = true;
      } else {
        if (!prof.totpEnabled || !prof.totpSecret || !(await verifyTotpCode(prof.totpSecret, code, Date.now(), 1))) {
          authRateLimiter.checkAndRecordFailure(recConfirmLockKey, 5, 15 * 60 * 1000);
          return res.status(401).json({ success: false, error: "رمز تطبيق المصادقة غير صحيح." });
        }
      }
      authRateLimiter.clearKey(recConfirmLockKey);
      const savedPwds = (master.staffPasswords && typeof master.staffPasswords === "object" ? { ...master.staffPasswords } : {}) as Record<string, string>;
      savedPwds[found.empId] = hashPassword(newPassword);
      prof.activated = true;
      prof.activatedAt = prof.activatedAt || new Date().toISOString();
      profiles[found.empId] = prof;
      saveMasterState(
        {
          ...master,
          staffPasswords: savedPwds,
          _staff2fa: profiles,
          _pendingOtps: nextOtps,
          _tokenVersions: bumpTokenVersion(master._tokenVersions, found.empId),
          _deviceSessions: revokeDeviceSessions(master._deviceSessions, { empId: found.empId }),
        },
        { trustedAdmin: true }
      );
      return res.json({ success: true, emp_id: found.empId, message: `تم تحديث كلمة المرور بنجاح. رقمك الوظيفي هو (${found.empId}).` });
    } catch (err) {
      return res.status(500).json({ success: false, error: err instanceof Error ? err.message : "خطأ أثناء تأكيد استعادة الحساب." });
    }
  });

  // Admin Live Sessions Inspector & Remote Force Logout
  app.get("/api/admin/sessions", requireJamalAdmin, (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    return res.json({ success: true, sessions: listActiveSessions() });
  });

  app.post("/api/admin/sessions/revoke", requireJamalAdmin, (req, res) => {
    const targetEmpId = String(req.body?.emp_id || "").trim();
    const reason = String(req.body?.reason || "تم إنهاء الجلسة بواسطة مدير النظام (Jamal Asiri)").trim();
    if (!targetEmpId || targetEmpId === DEFAULT_ADMIN_EMP_ID) {
      return res.status(400).json({ success: false, error: "لا يمكن إنهاء جلسة الأدمن الرئيسي (32726)." });
    }
    const delivered = revokeUserSessions(targetEmpId, reason);
    const db = readStoredDatabase();
    if (db.master_state) {
      const existingLogs = Array.isArray(db.master_state.auditLogs) ? db.master_state.auditLogs : [];
      const revokeAll = targetEmpId === "ALL_NON_ADMIN" || targetEmpId === "ALL";
      const nextDeviceSessions = revokeDeviceSessions(db.master_state._deviceSessions, {
        ...(revokeAll ? { allNonAdmin: true } : { empId: targetEmpId }),
      });
      let nextTokenVersions = db.master_state._tokenVersions;
      if (revokeAll) {
        const staffList = Array.isArray(db.master_state.staff) ? (db.master_state.staff as StaffMemberRecord[]) : [];
        for (const s of staffList) {
          const eid = String(s?.emp_id || "").trim();
          if (eid && eid !== DEFAULT_ADMIN_EMP_ID) {
            nextTokenVersions = bumpTokenVersion(nextTokenVersions, eid);
          }
        }
      } else {
        nextTokenVersions = bumpTokenVersion(nextTokenVersions, targetEmpId);
      }
      saveMasterState(
        {
          ...db.master_state,
          _deviceSessions: nextDeviceSessions,
          _tokenVersions: nextTokenVersions,
          auditLogs: [
            {
              user: "Jamal Asiri (32726) [ADMIN]",
              action:
                targetEmpId === "ALL_NON_ADMIN"
                  ? "إنهاء جميع جلسات المستخدمين النشطة عن بُعد (عدا الأدمن)"
                  : `إنهاء جلسة الموظف (${targetEmpId}) عن بُعد بواسطة الأدمن`,
              time: new Date().toLocaleString("en-GB"),
            },
            ...existingLogs.slice(0, 299),
          ],
        },
        { trustedAdmin: true }
      );
    }
    return res.json({ success: true, delivered, sessions: listActiveSessions() });
  });

  app.get("/api/admin/security/overview", requireJamalAdmin, (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const db = readStoredDatabase();
    const overview = buildAdminSecurityOverview((db.master_state || {}) as Record<string, unknown>, listActiveSessions(), {
      resendConfigured,
      resendFromEmail,
    });
    return res.json({ success: true, ...overview });
  });

  app.post("/api/admin/security/action", requireJamalAdmin, async (req, res) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const action = String(body.action || "").trim();
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    const profiles = (master._staff2fa && typeof master._staff2fa === "object" ? { ...master._staff2fa } : {}) as Record<string, Staff2FaProfile>;

    if (action === "reset_password_direct") {
      const empId = String(body.emp_id || "").trim();
      const newPassword = String(body.newPassword || "").trim();
      if (!empId || newPassword.length < 6) return res.status(400).json({ success: false, error: "الرقم الوظيفي وكلمة مرور 6 خانات فأكثر مطلوبان." });
      const savedPwds = (master.staffPasswords && typeof master.staffPasswords === "object" ? { ...master.staffPasswords } : {}) as Record<string, string>;
      savedPwds[empId] = hashPassword(newPassword);
      saveMasterState(
        {
          ...master,
          staffPasswords: savedPwds,
          _deviceSessions: empId === DEFAULT_ADMIN_EMP_ID ? master._deviceSessions : revokeDeviceSessions(master._deviceSessions, { empId }),
        },
        { trustedAdmin: true }
      );
      return res.json({ success: true, emp_id: empId, message: `تم تحديث كلمة مرور الموظف (${empId}) بنجاح.` });
    }
    if (action === "send_reset_email") {
      const empId = String(body.emp_id || "").trim();
      const email = resolveStaffEmailExpress(master, empId);
      if (!empId || !email) return res.status(400).json({ success: false, error: "لا يوجد بريد إلكتروني مرتبط بهذا الموظف." });
      const otpCode = generateNumericOtp(6);
      const salt = randomHexId("ar_", 8);
      const hashHex = await hashOtpWithSalt(otpCode, salt);
      const nowMs = Date.now();
      const rec: PendingOtpRecord = {
        id: randomHexId("otpa_"),
        purpose: "password_reset",
        empId,
        email,
        salt,
        hashHex,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + SECURITY_OTP_TTL_MS,
        attempts: 0,
        maxAttempts: SECURITY_OTP_MAX_ATTEMPTS,
      };
      const prev = Array.isArray(master._pendingOtps) ? (master._pendingOtps as PendingOtpRecord[]).filter((o) => o && o.expiresAtMs > nowMs && !(o.empId === empId && o.purpose === "password_reset")) : [];
      saveMasterState({ ...master, _pendingOtps: [rec, ...prev].slice(0, 200) }, { trustedAdmin: true });
      const mail = buildEmailOtpHtml({ recipientName: empId, empId, otpCode, purpose: "password_reset", expiresMinutes: 10 });
      const sr = await sendResendEmail({ apiKey: process.env.RESEND_API_KEY, from: resendFromEmail, to: email, subject: mail.subject, html: mail.html });
      return res.status(sr.sent ? 200 : 400).json({ success: sr.sent, ...sr });
    }
    if (action === "toggle_activated") {
      const empId = String(body.emp_id || "").trim();
      const activated = Boolean(body.activated);
      const prev = profiles[empId] || { empId, activated: false, emailOtpEnabled: false, totpEnabled: false };
      profiles[empId] = { ...prev, activated, ...(activated ? { activatedAt: prev.activatedAt || new Date().toISOString() } : {}) };
      saveMasterState({ ...master, _staff2fa: profiles }, { trustedAdmin: true });
      return res.json({ success: true, emp_id: empId, activated });
    }
    if (action === "reset_2fa") {
      const empId = String(body.emp_id || "").trim();
      const prev = profiles[empId] || { empId, activated: false, emailOtpEnabled: false, totpEnabled: false };
      profiles[empId] = { empId, activated: false, emailOtpEnabled: false, totpEnabled: false, linkedGoogleEmail: prev.linkedGoogleEmail };
      saveMasterState({ ...master, _staff2fa: profiles }, { trustedAdmin: true });
      return res.json({ success: true, emp_id: empId, message: "تم تصفير التحقق الثنائي بنجاح." });
    }
    if (action === "revoke_google_device") {
      const gateId = String(body.gateId || "").trim();
      const empId = String(body.emp_id || "").trim();
      const list = Array.isArray(master._trustedGoogleDevices) ? (master._trustedGoogleDevices as TrustedGoogleDeviceRecord[]) : [];
      const next = list.map((d) => {
        if ((gateId && d.gateId === gateId) || (empId && d.empId === empId && !d.adminBypass)) return { ...d, revoked: true };
        return d;
      });
      saveMasterState({ ...master, _trustedGoogleDevices: next }, { trustedAdmin: true });
      return res.json({ success: true, message: "تم إلغاء توثيق الجهاز." });
    }
    if (action === "test_resend_email") {
      const recipientEmail = String(body.recipientEmail || defaultOwnerEmail).trim();
      const mail = buildEmailOtpHtml({ recipientName: "Jamal Asiri (Admin)", empId: DEFAULT_ADMIN_EMP_ID, purpose: "test" });
      const sr = await sendResendEmail({ apiKey: process.env.RESEND_API_KEY, from: resendFromEmail, to: recipientEmail, subject: mail.subject, html: mail.html });
      return res.status(sr.sent ? 200 : 400).json({ success: sr.sent, ...sr });
    }
    return res.status(400).json({ success: false, error: `Unknown security action: ${action}` });
  });

  // Package 6: Gemini Executive Brief for Admin
  app.post("/api/admin/ai-executive-brief", requireJamalAdmin, async (_req, res) => {
    const db = readStoredDatabase();
    const readiness = computeAccreditationReadiness(db.master_state);
    const inv = Array.isArray(db.master_state?.inventory) ? (db.master_state?.inventory as Array<Record<string, unknown>>) : [];
    const handovers = Array.isArray(db.master_state?.handovers) ? (db.master_state?.handovers as Array<Record<string, unknown>>) : [];
    const prompt = [
      "أعد موجزاً تنفيذياً سريرياً وإدارياً مختصراً باللغة العربية لمدير المختبر (الأدمن جمال عسيري) بناءً على هذه الأرقام الحية فقط:",
      `- جاهزية الاعتماد الكلية: ${readiness.overallPercent}%`,
      ...readiness.pillars.map((p) => `- ${p.label} (${p.standard}): ${p.score}% (${p.detail})`),
      `- عدد الأصناف بالمخزون: ${inv.length}`,
      `- عدد تسليمات الشفت المسجلة: ${handovers.length} (منها ${readiness.handoversWithPhotos} موثقة بالصور)`,
      handovers.length > 0 ? `- آخر تسليم شفت: ${String(handovers[0].user || "")}: ${String(handovers[0].text || "")}` : "",
      "أعطني 4 نقاط مركزة: (1) أبرز خطر تشغيلي اليوم، (2) توصية لتقليل هدر الكواشف، (3) توصية رفع جاهزية CAP/CBAHI، (4) خلاصة تسليم الشفتات.",
    ]
      .filter(Boolean)
      .join("\n");

    try {
      const result = await runTechnoLabGemini({
        action: "chat",
        promptText: prompt,
        liveContext: { readiness, staffCount: Array.isArray(db.master_state?.staff) ? db.master_state?.staff.length : 0 },
      });
      return res.json({ success: true, brief: result.reply || "", model: result.model || "gemini-4-hydrogen", readiness });
    } catch (err) {
      return res.status(500).json({
        success: false,
        error: err instanceof Error ? err.message : "تعذر توليد الموجز التنفيذي عبر Gemini حالياً.",
        readiness,
      });
    }
  });

  // Package 4: Lightweight Delta Patch Sync endpoint (Authenticated + protected-key stripped)
  app.post("/api/worker/delta", requireSession, (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const started = Date.now();
    const { patch } = req.body || {};
    if (!patch || typeof patch !== "object" || Array.isArray(patch)) {
      return res.status(400).json({ success: false, error: "Invalid delta patch" });
    }
    const db = readStoredDatabase();
    const current = (db.master_state || {}) as Record<string, unknown>;
    const actor = sess.empId;
    if (!sess.isAdmin) {
      const effective = resolveEffectiveUserAccess(current.accessGovernance, { emp_id: actor, role: sess.role });
      if (effective.maintenanceBlocked || effective.suspended || effective.globalReadOnly) {
        return res.status(403).json({
          success: false,
          error: effective.maintenanceBlocked
            ? effective.maintenanceMessage
            : effective.suspended
              ? "حسابك موقوف مؤقتاً بواسطة الأدمن."
              : effective.globalReadOnlyReason,
        });
      }
    }

    const sanitizedPatch = stripAdminOnlyPatchKeys(patch as Record<string, unknown>, sess.isAdmin);
    if (Array.isArray(sanitizedPatch.handovers)) {
      sanitizedPatch.handovers = (sanitizedPatch.handovers as Array<Record<string, unknown>>).map((h) => ({
        ...h,
        photos: sanitizeHandoverPhotos(h.photos),
      }));
    }

    const saved = saveMasterState(
      {
        ...current,
        ...sanitizedPatch,
      },
      { trustedAdmin: sess.isAdmin }
    );
    const pushLatencyMs = Date.now() - started;
    if (!saved.unchanged) {
      broadcastSyncUpdate({
        versionHash: saved.versionHash || "",
        updatedAt: saved.updatedAt,
        reason: "delta_sync",
        pushLatencyMs,
        patch: sanitizedPatch,
      });
    }
    return res.json({
      success: true,
      saved: !saved.unchanged,
      versionHash: saved.versionHash,
      updatedAt: saved.updatedAt,
      latencyMs: pushLatencyMs,
    });
  });

  // Admin Fast Targeted Staff & RBAC Permissions Update (Full CRUD + Password + Archive)
  app.post("/api/admin/staff-permissions", requireJamalAdmin, (req, res) => {
    const started = Date.now();
    const body = req.body || {};
    const db = readStoredDatabase();
    if (!db.master_state || !Array.isArray(db.master_state.staff)) {
      return res.status(400).json({ success: false, error: "لا توجد قاعدة بيانات موظفين محملة بعد." });
    }

    const currentStaff = db.master_state.staff as StaffMemberRecord[];
    let nextStaff = currentStaff;
    let nextArchive = Array.isArray(db.master_state.deletedArchive)
      ? [...(db.master_state.deletedArchive as Array<Record<string, unknown>>)]
      : [];
    const nextPasswords =
      db.master_state.staffPasswords && typeof db.master_state.staffPasswords === "object"
        ? { ...(db.master_state.staffPasswords as Record<string, string>) }
        : {};
    let auditMsg = "";
    const extraFlags: Record<string, unknown> = {};

    if (body.action === "add_staff") {
      const empId = String(body.emp_id || "").trim();
      const name = String(body.name || "").trim();
      if (!empId || !name) {
        return res.status(400).json({ success: false, error: "الرقم الوظيفي والاسم مطلوبان." });
      }
      if (currentStaff.some((s) => String(s.emp_id).trim() === empId)) {
        return res.status(409).json({ success: false, error: "الرقم الوظيفي مسجل مسبقاً." });
      }
      const resolvedRole: StaffRole = (VALID_STAFF_ROLES as readonly string[]).includes(body.role)
        ? (body.role as StaffRole)
        : "staff";
      const newMember: StaffMemberRecord = {
        id: Date.now(),
        emp_id: empId,
        name,
        phone: String(body.phone || "").trim(),
        hiring: new Date().toISOString().slice(0, 10),
        email: "-",
        section: String(body.section || "CORE LAB").trim(),
        role: resolvedRole,
        permissions: Array.isArray(body.permissions)
          ? body.permissions
          : [...DEFAULT_ROLE_PERMISSIONS[resolvedRole]],
      };
      nextStaff = [...currentStaff, newMember];
      auditMsg = `إضافة موظف جديد من مركز الإدارة: ${name} (${empId}) بصلاحية ${newMember.role}`;
    } else if (body.action === "delete_staff") {
      const empId = String(body.emp_id || "").trim();
      if (!empId || empId === DEFAULT_ADMIN_EMP_ID) {
        return res.status(400).json({ success: false, error: "لا يمكن حذف حساب الأدمن الرئيسي (32726)." });
      }
      const target = currentStaff.find((s) => String(s.emp_id).trim() === empId);
      if (!target) {
        return res.status(404).json({ success: false, error: "الموظف غير موجود." });
      }
      nextArchive.unshift({
        archiveId: `DEL_${Date.now()}_${Math.floor(Math.random() * 10000)}`,
        category: "staff",
        categoryLabel: "بيانات موظف",
        title: `${target.name} (${target.emp_id}) — ${target.section || "LAB"}`,
        data: { ...target, _savedPassword: nextPasswords[empId] || "" },
        deletedBy: "Jamal Asiri (32726) [ADMIN]",
        deletedByEmpId: DEFAULT_ADMIN_EMP_ID,
        deletedAt: new Date().toLocaleString("en-GB"),
        deletedIso: new Date().toISOString(),
      });
      nextStaff = currentStaff.filter((s) => String(s.emp_id).trim() !== empId);
      extraFlags._explicitPasswordResetEmpId = empId;
      delete nextPasswords[empId];
      extraFlags._deviceSessions = revokeDeviceSessions(db.master_state._deviceSessions, { empId });
      extraFlags._tokenVersions = bumpTokenVersion(db.master_state._tokenVersions, empId);
      if (Array.isArray(db.master_state._trustedGoogleDevices)) {
        extraFlags._trustedGoogleDevices = (db.master_state._trustedGoogleDevices as TrustedGoogleDeviceRecord[]).map((d) =>
          d && d.empId === empId ? { ...d, revoked: true } : d
        );
      }
      if (db.master_state._oauthLinks && typeof db.master_state._oauthLinks === "object") {
        const nextLinks: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(db.master_state._oauthLinks as Record<string, OAuthLinkRecord>)) {
          if (v && v.empId !== empId) nextLinks[k] = v;
        }
        extraFlags._oauthLinks = nextLinks;
      }
      auditMsg = `أرشفة وحذف الموظف ${target.name} (${empId}) من مركز الأدمن`;
    } else if (body.action === "reset_password") {
      const empId = String(body.emp_id || "").trim();
      if (!empId) return res.status(400).json({ success: false, error: "الرقم الوظيفي مطلوب." });
      if (empId === DEFAULT_ADMIN_EMP_ID) {
        return res.status(400).json({
          success: false,
          error: "لا يتم إعادة تعيين كلمة مرور الأدمن إلى قيمة افتراضية. استخدم تغيير كلمة المرور أو الاسترداد الآمن.",
        });
      }
      extraFlags._explicitPasswordResetEmpId = empId;
      delete nextPasswords[empId];
      auditMsg = `إعادة تعيين كلمة مرور الموظف (${empId}) بواسطة الأدمن`;
    } else if (body.action === "set_password") {
      const empId = String(body.emp_id || "").trim();
      const customPassword = String(body.password || "").trim();
      const minLen = empId === DEFAULT_ADMIN_EMP_ID ? 10 : 8;
      if (!empId || customPassword.length < minLen) {
        return res.status(400).json({
          success: false,
          error: `الرقم الوظيفي وكلمة مرور (${minLen} خانات فأكثر) مطلوبان.`,
        });
      }
      nextPasswords[empId] = hashPassword(customPassword);
      auditMsg = `تعيين كلمة مرور مخصصة للموظف (${empId}) بواسطة الأدمن`;
    } else {
      const empId = String(body.emp_id || "").trim();
      if (!empId) return res.status(400).json({ success: false, error: "الرقم الوظيفي مطلوب." });
      nextStaff = normalizeStaffPermissionsUpdate(currentStaff, empId, {
        role: body.role,
        permissions: body.permissions,
        section: body.section,
        phone: body.phone,
        name: body.name,
      });
      auditMsg = `تحديث صلاحيات وبيانات الموظف (${empId}) من مركز الإدارة`;
    }

    const existingLogs = Array.isArray(db.master_state.auditLogs) ? db.master_state.auditLogs : [];
    const nextLogs = [
      {
        user: "Jamal Asiri (32726) [ADMIN]",
        action: auditMsg,
        time: new Date().toLocaleString("en-GB"),
      },
      ...existingLogs.slice(0, 299),
    ];

    const saved = saveMasterState(
      {
        ...db.master_state,
        ...extraFlags,
        staff: nextStaff,
        staffPasswords: nextPasswords,
        deletedArchive: nextArchive,
        auditLogs: nextLogs,
      },
      { trustedAdmin: true }
    );
    broadcastSyncUpdate({
      versionHash: saved.versionHash || "",
      updatedAt: saved.updatedAt,
      reason: "admin_rbac_update",
      pushLatencyMs: Date.now() - started,
    });

    return res.json({
      success: true,
      staff: nextStaff,
      deletedArchive: nextArchive,
      versionHash: saved.versionHash,
      updatedAt: saved.updatedAt,
    });
  });

  // Restore full JSON backup (e.g., from Google Drive backup file)
  app.post("/api/admin/restore-json", requireJamalAdmin, (req, res) => {
    const started = Date.now();
    const candidate = req.body?.masterState;
    if (!candidate || typeof candidate !== "object" || !Array.isArray(candidate.staff)) {
      return res.status(400).json({ success: false, error: "ملف النسخة الاحتياطية غير صالح (يجب أن يحتوي على بيانات النظام)." });
    }
    try {
      createSnapshot("نسخة أمان تلقائية قبل الاستعادة من Google Drive", "System Safety Guard");
    } catch {}
    const migrated = migratePlaintextPasswords(
      candidate.staffPasswords && typeof candidate.staffPasswords === "object"
        ? (candidate.staffPasswords as Record<string, unknown>)
        : undefined
    );
    const saved = saveMasterState(
      {
        ...(candidate as Record<string, unknown>),
        staffPasswords: migrated.next,
      },
      { trustedAdmin: true }
    );
    broadcastSyncUpdate({
      versionHash: saved.versionHash || "",
      updatedAt: saved.updatedAt,
      reason: "drive_json_restore",
      pushLatencyMs: Date.now() - started,
    });
    return res.json({
      success: true,
      versionHash: saved.versionHash,
      updatedAt: saved.updatedAt,
    });
  });

  app.post("/api/worker", requireSession, async (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const started = Date.now();
    const payload = req.body || {};
    if (payload.action === "ai_analyze") {
      const aiLimit = authRateLimiter.checkRateLimit(`ai:${sess.empId}`, 30, 10 * 60 * 1000);
      if (!aiLimit.allowed) {
        return res.status(429).json({
          error: "AI rate limit exceeded",
          retryAfterSec: aiLimit.retryAfterSec,
          reply: "تم تجاوز الحد المؤقت لطلبات الذكاء الاصطناعي. يرجى المحاولة بعد قليل.",
        });
      }
      try {
        const result = await runTechnoLabGemini(payload);
        return res.json(result);
      } catch (err) {
        return res.status(500).json({
          error: err instanceof Error ? err.message : "Gemini AI request failed",
          reply:
            "تعذر الاتصال بمحرك Gemini AI حالياً؛ يمكنك متابعة استخدام الأوامر المحلية داخل النظام.",
        });
      }
    }

    if (payload && Array.isArray(payload.staff)) {
      const existingDb = readStoredDatabase();
      const actorEmp = sess.empId;

      if (existingDb.master_state && !sess.isAdmin) {
        const eff = resolveEffectiveUserAccess(existingDb.master_state.accessGovernance, {
          emp_id: actorEmp,
          role: sess.role,
        });
        if (eff.maintenanceBlocked || eff.suspended || eff.globalReadOnly) {
          return res.status(403).json({
            success: false,
            error: eff.maintenanceBlocked
              ? eff.maintenanceMessage
              : eff.suspended
                ? "تم تجميد حسابك مؤقتاً من قِبل مدير النظام."
                : eff.globalReadOnlyReason,
          });
        }
      }

      // Sanitize handover photos cleanly before persisting
      const safePayload = stripAdminOnlyPatchKeys(payload as Record<string, unknown>, sess.isAdmin);
      if (Array.isArray(safePayload.handovers)) {
        safePayload.handovers = (safePayload.handovers as Array<Record<string, unknown>>).map((h) => ({
          ...h,
          photos: sanitizeHandoverPhotos(h.photos),
        }));
      }

      const saved = saveMasterState(safePayload, { trustedAdmin: false });
      const pushLatencyMs = Date.now() - started;
      if (!saved.unchanged) {
        broadcastSyncUpdate({
          versionHash: saved.versionHash || "",
          updatedAt: saved.updatedAt,
          reason: "client_sync",
          pushLatencyMs,
        });
      }
      if (!saved.unchanged && process.env.WHATSAPP_NOTIFY_ON_SYNC === "true") {
        // Optional background sync WhatsApp notification (disabled by default to avoid noise)
        const targetPhone =
          typeof existingDb.master_state?.waTargetPhone === "string"
            ? existingDb.master_state.waTargetPhone
            : process.env.WHATSAPP_TARGET_PHONE || "";
        if (targetPhone) {
          void sendWhatsAppNotification(
            "SYSTEM",
            "تحديث شامل في النظام (System Sync)",
            `تم حفظ وتحديث قاعدة بيانات المختبر بنجاح.\nالجداول المتزامنة: ${Object.keys(saved.tables).join(", ")}`,
            targetPhone
          ).catch(() => {});
        }
      }
      return res.json({
        success: true,
        saved: !saved.unchanged,
        unchanged: Boolean(saved.unchanged),
        updatedAt: saved.updatedAt,
        versionHash: saved.versionHash,
        latencyMs: pushLatencyMs,
        tablesSynced: Object.keys(saved.tables),
        version: "v3.5 Pro + AI Autopilot",
      });
    }

    if (payload && payload.action === "send_whatsapp_alert") {
      const waLimit = authRateLimiter.checkRateLimit(`wa:${sess.empId}`, 20, 10 * 60 * 1000);
      if (!waLimit.allowed) {
        return res.status(429).json({
          success: false,
          retryAfterSec: waLimit.retryAfterSec,
          error: "تم تجاوز الحد المؤقت لإرسال تنبيهات واتساب.",
        });
      }
      const phoneList: string[] = Array.isArray(payload.recipients) && payload.recipients.length > 0
        ? Array.from(new Set(payload.recipients.slice(0, 10).map((p: unknown) => String(p || "").trim()).filter(Boolean)))
        : [String(payload.phone || process.env.WHATSAPP_TARGET_PHONE || "966505610803")];
      const logs = [];
      for (const targetPhone of phoneList) {
        const entry = await sendWhatsAppNotification(
          payload.category || "SYSTEM",
          payload.title || "تنبيه مختبر المعرفة",
          payload.message || "إشعار مباشر من النظام",
          targetPhone
        );
        if (entry) logs.push(entry);
      }
      const log = logs[0];
      return res.json({
        success: logs.some((l) => l.status !== "FAILED"),
        delivered: logs.some((l) => l.status === "SENT"),
        gateway: getWhatsAppGatewayStatus(),
        log,
        logs,
      });
    }

    return res.json({ success: true, saved: false, version: "v3.5 Pro + AI Autopilot" });
  });

  app.post("/api/inventory/sync-queue", requireSession, async (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const { items } = req.body || {};
    if (!Array.isArray(items)) {
      return res.status(400).json({ error: "Invalid items array" });
    }
    const currentDb = readStoredDatabase();
    const currentMaster = currentDb.master_state || {};
    if (!sess.isAdmin) {
      const eff = resolveEffectiveUserAccess(currentMaster.accessGovernance, {
        emp_id: sess.empId,
        role: sess.role,
      });
      if (eff.maintenanceBlocked || eff.suspended || eff.globalReadOnly) {
        return res.status(403).json({
          success: false,
          error: eff.maintenanceBlocked
            ? eff.maintenanceMessage
            : eff.suspended
              ? "حسابك موقوف مؤقتاً بواسطة الأدمن."
              : eff.globalReadOnlyReason,
        });
      }
    }
    let inventory = Array.isArray(currentMaster.inventory) ? [...(currentMaster.inventory as Array<any>)] : [];

    for (const action of items) {
      if (action.type === "ADJUST_QUANTITY") {
        const { id, delta } = action.payload || {};
        const numericDelta = Number(delta);
        if (!Number.isFinite(numericDelta)) continue;
        inventory = inventory.map((item: any) => {
          if (String(item.id) === String(id)) {
            const packSize = Math.max(1, Number(item.pack_size || 1));
            const currentQty = (Number(item.lab_boxes || 0) * packSize) + Number(item.lab_carts || 0);
            const nextQty = Math.max(0, currentQty + numericDelta);
            return {
              ...item,
              lab_boxes: Math.floor(nextQty / packSize),
              lab_carts: nextQty % packSize,
              updated_at: new Date().toISOString(),
            };
          }
          return item;
        });
      } else if (action.type === "ADD_REAGENT") {
        const newItem = action.payload || {};
        if (newItem.id && newItem.name) {
          const entry = {
            id: newItem.id,
            name: newItem.name,
            company: newItem.supplier || newItem.company || "—",
            barcode: newItem.barcode || newItem.lotNumber || newItem.lot || "",
            category: newItem.category || "Biochemistry",
            lot: newItem.lotNumber || newItem.lot || "",
            expiry: newItem.expiryDate || newItem.expiry || "",
            pack_size: Number(newItem.pack_size || 1),
            lab_boxes: newItem.quantity ?? 5,
            lab_carts: 0,
            wh_boxes: 0,
            wh_carts: 0,
            updated_at: new Date().toISOString(),
          };
          const existingIdx = inventory.findIndex((item: any) => String(item.id) === String(newItem.id));
          if (existingIdx >= 0) {
            inventory[existingIdx] = { ...inventory[existingIdx], ...entry };
          } else {
            inventory.unshift(entry);
          }
        }
      }
    }

    const nextMaster = { ...currentMaster, inventory };
    const saved = saveMasterState(nextMaster, { trustedAdmin: false });
    if (!saved.unchanged) {
      broadcastSyncUpdate({
        versionHash: saved.versionHash || "",
        updatedAt: saved.updatedAt,
        reason: "inventory_queue_flush",
        patch: { inventory },
      });
    }
    return res.json({
      success: true,
      flushedCount: items.length,
      updatedAt: saved.updatedAt,
      versionHash: saved.versionHash,
    });
  });

  // WhatsApp endpoints
  const resolveConfiguredTargetPhone = (explicitPhone?: string) => {
    if (explicitPhone && String(explicitPhone).trim()) {
      return String(explicitPhone).trim();
    }
    const db = readStoredDatabase();
    const stateObj = db.master_state as Record<string, unknown> | undefined;
    const savedPhone = typeof stateObj?.waTargetPhone === "string" ? stateObj.waTargetPhone.trim() : "";
    return savedPhone || process.env.WHATSAPP_TARGET_PHONE || "966505610803";
  };

  app.get("/api/whatsapp/status", requireSession, (_req, res) => {
    return res.json({
      gateway: getWhatsAppGatewayStatus(process.env, resolveConfiguredTargetPhone()),
    });
  });

  app.get("/api/whatsapp/logs", requireJamalAdmin, (_req, res) => {
    const logs = getWhatsAppLogs();
    return res.json({
      logs,
      gateway: getWhatsAppGatewayStatus(process.env, resolveConfiguredTargetPhone()),
    });
  });

  app.post("/api/whatsapp/target-phone", requireJamalAdmin, (req, res) => {
    const rawPhone = String(req.body?.phone || "").trim();
    const normalized = getWhatsAppGatewayStatus(process.env, rawPhone).targetPhone;
    const db = readStoredDatabase();
    if (db.master_state && typeof db.master_state === "object") {
      saveMasterState(
        { ...(db.master_state as Record<string, unknown>), waTargetPhone: normalized },
        { trustedAdmin: true }
      );
    }
    return res.json({
      success: true,
      targetPhone: normalized,
      gateway: getWhatsAppGatewayStatus(process.env, normalized),
    });
  });

  app.post("/api/whatsapp/send", requireSession, async (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const waLimit = authRateLimiter.checkRateLimit(`wa:${sess.empId}`, 20, 10 * 60 * 1000);
    if (!waLimit.allowed) {
      return res.status(429).json({
        success: false,
        retryAfterSec: waLimit.retryAfterSec,
        error: "تم تجاوز الحد المؤقت لإرسال تنبيهات واتساب.",
      });
    }
    const { category, title, message, phone, recipients } = req.body || {};
    const phoneList: string[] = Array.isArray(recipients) && recipients.length > 0
      ? Array.from(new Set(recipients.slice(0, 10).map((p: unknown) => String(p || "").trim()).filter(Boolean)))
      : [resolveConfiguredTargetPhone(phone)];
    const logs = [];
    for (const targetPhone of phoneList) {
      const entry = await sendWhatsAppNotification(
        category || "SYSTEM",
        title || "تنبيه إداري",
        message || "إشعار من نظام TechnoLabs",
        targetPhone
      );
      if (entry) logs.push(entry);
    }
    const log = logs[0];
    const primaryTarget = phoneList[0] || resolveConfiguredTargetPhone(phone);
    return res.json({
      success: logs.some((l) => l.status !== "FAILED"),
      delivered: logs.some((l) => l.status === "SENT"),
      gateway: getWhatsAppGatewayStatus(process.env, primaryTarget),
      log,
      logs,
    });
  });

  app.post("/api/whatsapp/retry/:id", requireJamalAdmin, async (req, res) => {
    const log = await retryWhatsAppNotification(req.params.id);
    if (!log) {
      return res.status(404).json({ success: false, error: "Log entry not found" });
    }
    return res.json({
      success: log.status !== "FAILED",
      delivered: log.status === "SENT",
      gateway: getWhatsAppGatewayStatus(process.env, resolveConfiguredTargetPhone()),
      log,
    });
  });

  app.post("/api/email/dispatch", requireSession, async (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const emailLimit = authRateLimiter.checkRateLimit(`email:${sess.empId}`, 20, 10 * 60 * 1000);
    if (!emailLimit.allowed) {
      return res.status(429).json({
        success: false,
        retryAfterSec: emailLimit.retryAfterSec,
        error: "تم تجاوز الحد المؤقت لإرسال رسائل البريد.",
      });
    }
    try {
      const payload = req.body || {};
      const result = dispatchLabEmailNotification(payload);
      return res.json({ success: true, result });
    } catch (err) {
      return res.status(500).json({ success: false, error: err instanceof Error ? err.message : "Email dispatch failed" });
    }
  });

  app.get("/api/email/logs", requireJamalAdmin, (_req, res) => {
    const logs = getEmailDispatchLogs();
    return res.json({ success: true, logs });
  });

  // 1b. Multi-Turn Role-Based Gemini Chatbot (/api/chat)
  app.post("/api/chat", requireSession, async (req, res) => {
    const sess = (req as AuthedRequest).authSession!;
    const aiLimit = authRateLimiter.checkRateLimit(`chat:${sess.empId}`, 30, 10 * 60 * 1000);
    if (!aiLimit.allowed) {
      return res.status(429).json({
        error: "AI rate limit exceeded",
        retryAfterSec: aiLimit.retryAfterSec,
        reply: "تم تجاوز الحد المؤقت لطلبات المساعد الذكي. يرجى المحاولة بعد قليل.",
      });
    }
    const body = req.body || {};
    let liveContext = typeof body.liveContext === "string" ? body.liveContext : "";

    if (!liveContext && body.chatRole === "devops" && sess.isAdmin) {
      try {
        const [cf, domain] = await Promise.all([
          getCloudflareStatus(),
          verifyTechnolabsDomain("technolabs.online"),
        ]);
        liveContext = JSON.stringify({
          zoneStatus: cf.zone?.status || "unknown",
          sslMode: cf.zone?.sslMode || "unknown",
          requiredNameservers: cf.zone?.nameServers || [],
          publicNameservers: domain.hosts.apex.nameservers,
          pagesProject: cf.pagesProject?.subdomain || null,
          httpEdgeStatus: domain.hosts.apex.http.status,
        });
      } catch {
        // Optional enrichment
      }
    }

    try {
      const result = await runMultiTurnLabChat({
        message: body.message,
        history: Array.isArray(body.history) ? body.history : [],
        chatRole: body.chatRole,
        modelPreference: body.modelPreference,
        liveContext,
      });
      return res.json(result);
    } catch (err) {
      return res.status(500).json({
        error: err instanceof Error ? err.message : "Chat request failed",
        reply: "تعذر تنفيذ المحادثة حالياً؛ يمكنك المتابعة باستخدام الأوامر المحلية المجانية.",
        model: "local-rules-v1",
        source: "local_fallback",
        chatRole: body.chatRole || "quality",
      });
    }
  });

  // Expose D1 relational table summary for DevOps / Quality verification
  app.get("/api/worker/tables", requireSession, (_req, res) => {
    const db = readStoredDatabase();
    return res.json({
      updatedAt: db.updatedAt || null,
      counts: {
        staff: db.tables.staff.length,
        inventory: db.tables.inventory.length,
        devices: db.tables.devices.length,
        lot_verifications: db.tables.lot_verifications.length,
        cap_tea_analytes: db.tables.cap_tea_analytes.length,
        audit_logs: db.tables.audit_logs.length,
        lab_kpis: db.tables.lab_kpis.length,
        capa_logs: db.tables.capa_logs.length,
      },
    });
  });

  // 2. GitHub Popup OAuth & Repository Routes (Admin-only except OAuth callback)
  app.get("/api/auth/github/url", requireJamalAdmin, getGithubAuthUrlHandler);
  app.get(["/auth/callback", "/auth/callback/"], githubCallbackHandler);
  app.get("/api/github/status", requireJamalAdmin, getGithubStatusHandler);
  app.get("/api/github/repo/:owner/:repo", requireJamalAdmin, getGithubRepoDetailsHandler);
  app.post("/api/github/logout", requireJamalAdmin, logoutGithubHandler);

  // 3. Live Domain DNS & SSL/TLS Verification + Cloudflare Zone/Pages API (Admin-only)
  app.get("/api/domain/verify", requireJamalAdmin, async (req, res) => {
    const domain = typeof req.query.domain === "string" ? req.query.domain : "technolabs.online";
    try {
      const result = await verifyTechnolabsDomain(domain);
      return res.json(result);
    } catch (err) {
      const status = err instanceof InvalidDomainError ? 400 : 500;
      return res.status(status).json({
        error: err instanceof Error ? err.message : "Domain probe failed",
      });
    }
  });

  app.get("/api/cloudflare/status", requireJamalAdmin, async (req, res) => {
    const project = typeof req.query.project === "string" ? req.query.project : undefined;
    const status = await getCloudflareStatus(project);
    return res.json(status);
  });

  app.post("/api/cloudflare/configure", requireJamalAdmin, async (req, res) => {
    const projectName =
      typeof req.body?.projectName === "string" ? req.body.projectName : undefined;
    const result = await enforceCloudflareStrictSslAndDomain(projectName);
    return res.status(result.ok ? 200 : 400).json(result);
  });

  app.post("/api/cloudflare/cleanup-dns", requireJamalAdmin, async (_req, res) => {
    const result = await cleanupPlaceholderDnsRecords();
    return res.status(result.ok ? 200 : 400).json(result);
  });

  app.delete("/api/cloudflare/dns/:recordId", requireJamalAdmin, async (req, res) => {
    const result = await deleteCloudflareDnsRecord(req.params.recordId);
    return res.status(result.ok ? 200 : 400).json(result);
  });

  app.post("/api/cloudflare/provision-storage", requireJamalAdmin, async (req, res) => {
    const projectName =
      typeof req.body?.projectName === "string" ? req.body.projectName : undefined;
    const result = await provisionCloudflareStorageAndBindings(projectName);
    return res.status(result.ok ? 200 : 400).json(result);
  });

  app.post("/api/cloudflare/deploy", requireJamalAdmin, async (req, res) => {
    const projectName =
      typeof req.body?.projectName === "string" ? req.body.projectName : undefined;
    const result = await deployDistToCloudflarePages(projectName);
    return res.status(result.ok ? 200 : 400).json(result);
  });

  app.post("/api/cloudflare/activation-check", requireJamalAdmin, async (_req, res) => {
    const result = await triggerCloudflareActivationCheck();
    return res.status(result.ok ? 200 : 400).json(result);
  });

  app.get("/api/cloudflare/zones-audit", requireJamalAdmin, async (req, res) => {
    const domain =
      typeof req.query.domain === "string" && req.query.domain.trim()
        ? req.query.domain.trim()
        : "technolabs.online";
    const result = await auditCloudflareZonesAndRegistrar(domain);
    return res.status(result.ok ? 200 : 400).json(result);
  });

  app.get("/api/cloudflare/ssl-diagnostic", requireJamalAdmin, async (req, res) => {
    const domain =
      typeof req.query.domain === "string" && req.query.domain.trim()
        ? req.query.domain.trim()
        : "technolabs.online";
    const result = await diagnoseCloudflareSslStrict(domain);
    return res.status(result.ok ? 200 : 400).json(result);
  });

  app.post("/api/cloudflare/ssl-enforce", requireJamalAdmin, async (req, res) => {
    const domain =
      typeof req.body?.domain === "string" && req.body.domain.trim()
        ? req.body.domain.trim()
        : "technolabs.online";
    const result = await enforceCloudflareSslStrictOnly(domain);
    return res.status(result.ok ? 200 : 400).json(result);
  });

  // 3b. Unified API v2 router (/api/v2/*)
  app.use(
    "/api/v2",
    createApiV2Router({
      requireSession,
      handleOAuthLogin,
      handleRefreshSession,
      handleLogout,
      handleListDevices,
      handleRevokeDevice,
      broadcastSyncUpdate,
    })
  );

  // 4. Healthcheck & Deployment Artifacts Inspector (reads actual repository configs)
  app.get("/api/health", (_req, res) => {
    return res.json({
      ok: true,
      service: "technolabs-online",
      domain: process.env.CUSTOM_DOMAIN || "technolabs.online",
      runtime: "node-express",
      version: "TechnoLabs v3.5 Pro / v2.5 Pro",
      bindings: {
        kv: true,
        d1: true,
        gemini: Boolean(process.env.GEMINI_API_KEY?.trim()),
        cloudflare: Boolean(process.env.CLOUDFLARE_API_TOKEN?.trim()),
        github: Boolean(process.env.GITHUB_CLIENT_ID?.trim() && process.env.GITHUB_CLIENT_SECRET?.trim()),
      },
      timestamp: new Date().toISOString(),
    });
  });

  app.get("/api/devops/artifacts", requireJamalAdmin, (_req, res) => {
    const readSafe = (relPath: string) => {
      try {
        return fs.readFileSync(path.resolve(__dirname, relPath), "utf8");
      } catch {
        return "";
      }
    };
    return res.json({
      artifacts: [
        {
          id: "workflow",
          name: ".github/workflows/deploy-cloudflare.yml",
          label: "GitHub Auto-Deploy",
          content: readSafe(".github/workflows/deploy-cloudflare.yml"),
        },
        {
          id: "ci",
          name: ".github/workflows/ci.yml",
          label: "GitHub CI & PR Preview",
          content: readSafe(".github/workflows/ci.yml"),
        },
        {
          id: "wrangler",
          name: "wrangler.toml",
          label: "Cloudflare Pages & D1/KV",
          content: readSafe("wrangler.toml"),
        },
        {
          id: "cfDns",
          name: "scripts/configure-cloudflare-dns.mjs",
          label: "Cloudflare DNS & SSL Sync",
          content: readSafe("scripts/configure-cloudflare-dns.mjs"),
        },
        {
          id: "schema",
          name: "schema.sql",
          label: "Cloudflare D1 SQL Schema",
          content: readSafe("schema.sql"),
        },
        {
          id: "pagesFn",
          name: "functions/api/worker.ts",
          label: "Pages Functions (/api/*)",
          content: readSafe("functions/api/worker.ts"),
        },
        {
          id: "standaloneWorker",
          name: "worker.js",
          label: "Standalone Worker",
          content: readSafe("worker.js"),
        },
        {
          id: "headers",
          name: "public/_headers",
          label: "Edge Security Headers",
          content: readSafe("public/_headers"),
        },
        {
          id: "redirects",
          name: "public/_redirects",
          label: "Pages Redirects",
          content: readSafe("public/_redirects"),
        },
        {
          id: "routes",
          name: "public/_routes.json",
          label: "Pages Routes (/api/*)",
          content: readSafe("public/_routes.json"),
        },
        {
          id: "nodeVersion",
          name: ".node-version",
          label: "Node.js Pin (22)",
          content: readSafe(".node-version"),
        },
        {
          id: "deployGuide",
          name: "CLOUDFLARE_DEPLOYMENT.md",
          label: "Deployment & DNS Guide",
          content: readSafe("CLOUDFLARE_DEPLOYMENT.md"),
        },
        {
          id: "cname",
          name: "public/CNAME",
          label: "Custom Domain CNAME",
          content: readSafe("public/CNAME"),
        },
      ],
    });
  });

  app.get("/api/devops/export-manifest", requireJamalAdmin, (req, res) => {
    try {
      const origin = `${req.protocol}://${req.get("host") || "technolabs.online"}`;
      const { summary } = buildCleanProjectZip(__dirname, {
        liveAppUrl: origin.includes("localhost")
          ? "https://ais-pre-adp5cgtv5ppg2ssuckwbz2-458682603893.europe-west3.run.app"
          : origin,
        customDomainUrl: "https://technolabs.online",
      });
      return res.json({
        ok: true,
        archiveName: `TechnoLabs_App_Package_${new Date().toISOString().slice(0, 10)}.zip`,
        fileCount: summary.fileCount,
        rawBytes: summary.rawBytes,
        zipBytes: summary.zipBytes,
        excludedCount: summary.excludedCount,
        excludedRules: [".env*", ".data/", "data/", "node_modules/", "dist/", ".git/", ".playwright-cli/"],
        samplePaths: summary.includedPaths.slice(0, 30),
      });
    } catch (err) {
      return res.status(500).json({
        ok: false,
        error: err instanceof Error ? err.message : "Failed to inspect project archive manifest",
      });
    }
  });

  app.get("/api/devops/export-zip", requireJamalAdmin, (req, res) => {
    try {
      const origin = `${req.protocol}://${req.get("host") || "technolabs.online"}`;
      const { zipBuffer, summary } = buildCleanProjectZip(__dirname, {
        liveAppUrl: origin.includes("localhost")
          ? "https://ais-pre-adp5cgtv5ppg2ssuckwbz2-458682603893.europe-west3.run.app"
          : origin,
        customDomainUrl: "https://technolabs.online",
      });
      const stamp = new Date().toISOString().slice(0, 10);
      const fileName = `TechnoLabs_App_Package_${stamp}.zip`;
      res.setHeader("Content-Type", "application/zip");
      res.setHeader("Content-Disposition", `attachment; filename="${fileName}"`);
      res.setHeader("Content-Length", String(zipBuffer.length));
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("X-Bundle-Files", String(summary.fileCount));
      res.setHeader("X-Bundle-Excluded", String(summary.excludedCount));
      return res.send(zipBuffer);
    } catch (err) {
      return res.status(500).json({
        ok: false,
        error: err instanceof Error ? err.message : "Failed to build application ZIP bundle",
      });
    }
  });

  // 5. Ensure /technolabs, /lot, and /kpi serve their lab PWA HTML with gzip + ETag revalidation
  app.get(["/technolabs", "/technolabs/", "/technolabs/index.html"], (_req, res) => {
    const filePath = isProduction
      ? path.resolve(__dirname, "dist", "technolabs", "index.html")
      : path.resolve(__dirname, "public", "technolabs", "index.html");
    res.setHeader("Cache-Control", "no-cache");
    return res.sendFile(filePath);
  });

  app.get(["/lot", "/lot/"], (_req, res) => {
    const filePath = isProduction
      ? path.resolve(__dirname, "dist", "technolabs", "lot_verification_app_v2.5.html")
      : path.resolve(__dirname, "public", "technolabs", "lot_verification_app_v2.5.html");
    res.setHeader("Cache-Control", "no-cache");
    return res.sendFile(filePath);
  });

  app.get(["/kpi", "/kpi/"], (_req, res) => {
    const filePath = isProduction
      ? path.resolve(__dirname, "dist", "technolabs", "lab_quality_kpi_system_v3.5.html")
      : path.resolve(__dirname, "public", "technolabs", "lab_quality_kpi_system_v3.5.html");
    res.setHeader("Cache-Control", "no-cache");
    return res.sendFile(filePath);
  });

  // Fast gzipped delivery + short browser caching for static /technolabs JS/CSS helper assets
  app.get("/technolabs/:asset", (req, res, next) => {
    const asset = String(req.params.asset || "");
    if (!asset || asset === "sw.js" || asset.includes("..") || !/\.(js|css|html)$/i.test(asset)) {
      return next();
    }
    const baseDir = isProduction
      ? path.resolve(__dirname, "dist", "technolabs")
      : path.resolve(__dirname, "public", "technolabs");
    const fullPath = path.resolve(baseDir, asset);
    if (!fullPath.startsWith(baseDir + path.sep) || !fs.existsSync(fullPath)) {
      return next();
    }
    res.setHeader(
      "Cache-Control",
      asset.endsWith(".html") ? "no-cache" : "public, max-age=300, stale-while-revalidate=3600"
    );
    return res.sendFile(fullPath);
  });

  app.get("/technolabs/sw.js", (_req, res) => {
    const swPath = isProduction
      ? path.resolve(__dirname, "dist", "technolabs", "sw.js")
      : path.resolve(__dirname, "public", "technolabs", "sw.js");
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
    res.setHeader("Content-Type", "application/javascript; charset=utf-8");
    return res.sendFile(swPath);
  });

  // 6. Vite Middleware (Dev) or Static Assets (Prod)
  if (!isProduction) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false, ws: false },
      appType: "spa",
    });
    app.get("/@vite/client", async (_req, res, next) => {
      try {
        const result = await vite.transformRequest("/@vite/client");
        if (!result) return next();
        const patched = result.code.replace(
          /const createWebSocketModuleRunnerTransport = \(options\) => \{[\s\S]*?return \{\s*async connect[\s\S]*?send\(data\) \{\s*ws\.send\(JSON\.stringify\(data\)\);\s*\}\s*\};\s*\};/,
          "const createWebSocketModuleRunnerTransport = () => ({ async connect() {}, disconnect() {}, send() {} });"
        );
        res.setHeader("Content-Type", "application/javascript; charset=utf-8");
        return res.send(patched);
      } catch {
        return next();
      }
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  }

  app.listen(PORT, HOST, () => {
    console.log(`TechnoLabs server running on http://${HOST}:${PORT}`);
  });
}

startServer();
