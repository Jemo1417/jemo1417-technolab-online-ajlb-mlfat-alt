import test from "node:test";
import assert from "node:assert/strict";
import {
  base32Decode,
  base32Encode,
  buildOtpAuthUri,
  generateBackupCodes,
  generateNumericOtp,
  generateTotpCode,
  generateTotpSecret,
  verifyTotpCode,
} from "../shared/totp.ts";
import {
  buildEmailOtpHtml,
  DEFAULT_RESEND_FROM,
  sendResendEmail,
} from "../shared/resendMailer.ts";
import {
  buildAdminSecurityOverview,
  createVisitEntry,
  formatDurationArabic,
  hashOtpWithSalt,
  maskEmail,
  updateVisitEntry,
  verifyOtpWithSalt,
} from "../shared/securityAnalytics.ts";
import {
  sanitizeMasterStateForClient,
  stripAdminOnlyPatchKeys,
} from "./authSecurity.ts";

test("RFC 6238 TOTP base32 round-trip and known SHA-1 test vector", async () => {
  const bytes = new TextEncoder().encode("12345678901234567890");
  const secret = base32Encode(bytes);
  assert.equal(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
  assert.deepEqual(base32Decode(secret), bytes);

  // RFC 6238 Appendix B: T = 59s -> counter = 1 -> 8-digit 94287082 -> 6-digit 287082
  const code = await generateTotpCode(secret, 59_000, 30, 6);
  assert.equal(code, "287082");

  // Verify exact window + ±30s skew + Arabic-Indic digits
  assert.equal(await verifyTotpCode(secret, "287082", 59_000, 1), true);
  assert.equal(await verifyTotpCode(secret, "٢٨٧٠٨٢", 59_000, 1), true);
  assert.equal(await verifyTotpCode(secret, "287082", 89_000, 1), true);
  assert.equal(await verifyTotpCode(secret, "287082", 180_000, 1), false);
  assert.equal(await verifyTotpCode(secret, "000000", 59_000, 1), false);
});

test("generateTotpSecret, buildOtpAuthUri, generateBackupCodes, and generateNumericOtp", () => {
  const secret = generateTotpSecret(20);
  assert.equal(secret.length, 32);

  const uri = buildOtpAuthUri({
    issuer: "TechnoLabs — مستشفى الحياة",
    accountLabel: "44001 (user@gmail.com)",
    secret,
  });
  assert.ok(uri.startsWith("otpauth://totp/"));
  assert.ok(uri.includes(`secret=${secret}`));
  assert.ok(uri.includes("digits=6"));
  assert.ok(uri.includes("period=30"));

  const backups = generateBackupCodes(8);
  assert.equal(backups.length, 8);
  for (const code of backups) {
    assert.match(code, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  }

  const otp = generateNumericOtp(6);
  assert.match(otp, /^\d{6}$/);
});

test("Resend mailer builds safe RTL HTML with Employee ID and handles unconfigured/configured fetch", async () => {
  const mail = buildEmailOtpHtml({
    recipientName: "<script>alert(1)</script>أحمد",
    empId: "44001",
    otpCode: "123456",
    purpose: "password_reset",
    expiresMinutes: 10,
  });
  assert.ok(mail.subject.includes("44001"));
  assert.ok(mail.html.includes("44001"));
  assert.ok(mail.html.includes("123456"));
  assert.equal(mail.html.includes("<script>"), false);
  assert.ok(mail.html.includes("&lt;script&gt;"));

  const uncfg = await sendResendEmail({
    apiKey: "",
    to: "emp@example.com",
    subject: mail.subject,
    html: mail.html,
  });
  assert.equal(uncfg.sent, false);
  assert.equal(uncfg.configured, false);
  assert.equal(uncfg.error, "RESEND_API_KEY_NOT_CONFIGURED");

  let capturedUrl = "";
  let capturedAuth = "";
  let capturedBody: Record<string, unknown> = {};
  const mockFetch = (async (url: string | URL | Request, init?: RequestInit) => {
    capturedUrl = String(url);
    capturedAuth = (init?.headers as Record<string, string>)?.Authorization || "";
    capturedBody = JSON.parse(String(init?.body || "{}")) as Record<string, unknown>;
    return new Response(JSON.stringify({ id: "re_msg_123" }), { status: 200 });
  }) as typeof fetch;

  const sent = await sendResendEmail({
    apiKey: "re_test_key_123",
    to: "Emp@Example.com",
    subject: mail.subject,
    html: mail.html,
    fetchFn: mockFetch,
  });
  assert.equal(sent.sent, true);
  assert.equal(sent.configured, true);
  assert.equal(sent.messageId, "re_msg_123");
  assert.equal(capturedUrl, "https://api.resend.com/emails");
  assert.equal(capturedAuth, "Bearer re_test_key_123");
  assert.equal(capturedBody.from, DEFAULT_RESEND_FROM);
  assert.deepEqual(capturedBody.to, ["emp@example.com"]);
});

test("Visit duration tracking, OTP salt hashing, masking, and Admin Security Overview leakage protection", async () => {
  assert.equal(maskEmail("alalkmy777@gmail.com"), "al***7@gmail.com");
  assert.equal(formatDurationArabic(0), "أقل من دقيقة");
  assert.equal(formatDurationArabic(45), "45 ثانية");
  assert.equal(formatDurationArabic(185), "3 دقيقة 5 ثانية");
  assert.equal(formatDurationArabic(3720), "1 ساعة 2 دقيقة");

  const hash = await hashOtpWithSalt("654321", "salt_abc");
  assert.equal(await verifyOtpWithSalt("٦٥٤٣٢١", "salt_abc", hash), true);
  assert.equal(await verifyOtpWithSalt("111111", "salt_abc", hash), false);

  const t0 = Date.parse("2027-01-01T10:00:00.000Z");
  const t1 = Date.parse("2027-01-01T10:15:30.000Z");
  const created = createVisitEntry([], {
    visitId: "vst_test_1",
    googleEmail: "sara@gmail.com",
    googleName: "Sara",
    deviceId: "dev_1",
    deviceName: "iPhone",
    authMethod: "google_gate",
    nowMs: t0,
  });
  assert.equal(created.visit.durationSeconds, 0);

  const updated = updateVisitEntry(created.nextVisits, {
    visitId: "vst_test_1",
    empId: "44002",
    empName: "سارة علي",
    nowMs: t1,
  });
  assert.equal(updated.updated?.durationSeconds, 930);
  assert.equal(updated.updated?.empId, "44002");

  const master = {
    staff: [
      { emp_id: "32726", name: "Jamal Asiri", role: "admin", section: "QUALITY" },
      { emp_id: "44002", name: "سارة علي", role: "staff", section: "HEMATOLOGY" },
      { emp_id: "44003", name: "خالد عمر", role: "staff", section: "CHEMISTRY" },
    ],
    _staff2fa: {
      "44002": {
        empId: "44002",
        activated: true,
        activatedAt: new Date(t0).toISOString(),
        emailOtpEnabled: true,
        totpEnabled: true,
        totpSecret: "TOP_SECRET_BASE32_KEY",
        backupCodeHashes: ["secret_hash_1"],
        linkedGoogleEmail: "sara@gmail.com",
      },
    },
    _trustedGoogleDevices: [
      {
        gateId: "gt_1",
        deviceId: "dev_1",
        deviceName: "iPhone",
        googleSub: "sub_1",
        googleEmail: "sara@gmail.com",
        googleName: "Sara",
        tokenHash: "SUPER_SECRET_TOKEN_HASH",
        empId: "44002",
        createdAt: new Date(t0).toISOString(),
        lastSeenAt: new Date(t1).toISOString(),
        expiresAt: new Date(t1 + 86_400_000).toISOString(),
        revoked: false,
      },
    ],
    _visitLogs: updated.nextVisits,
  };

  const overview = buildAdminSecurityOverview(
    master,
    [{ emp_id: "44002", lastSeenMs: t1, activeTab: "inventory" }],
    { nowMs: t1 + 10_000, resendConfigured: true, resendFromEmail: DEFAULT_RESEND_FROM }
  );

  assert.equal(overview.stats.totalStaff, 3);
  assert.equal(overview.stats.activatedCount, 2); // Admin + Sara
  assert.equal(overview.stats.unactivatedCount, 1); // Khaled
  assert.equal(overview.stats.onlineCount, 1); // Sara
  assert.equal(overview.stats.emailOtpCount, 1);
  assert.equal(overview.stats.totpCount, 1);
  assert.equal(overview.stats.resendConfigured, true);

  const rawJson = JSON.stringify(overview);
  assert.equal(rawJson.includes("TOP_SECRET_BASE32_KEY"), false);
  assert.equal(rawJson.includes("secret_hash_1"), false);
  assert.equal(rawJson.includes("SUPER_SECRET_TOKEN_HASH"), false);
});

test("sanitizeMasterStateForClient and stripAdminOnlyPatchKeys protect v4.1 security state keys", () => {
  const state = {
    inventory: [],
    _trustedGoogleDevices: [{ gateId: "gt_1" }],
    _visitLogs: [{ visitId: "vst_1" }],
    _staff2fa: { "44002": { totpSecret: "SECRET" } },
    _pendingOtps: [{ id: "otp_1" }],
  };
  const sanitizedStaff = sanitizeMasterStateForClient(state, false)!;
  const sanitizedAdmin = sanitizeMasterStateForClient(state, true)!;
  for (const key of ["_trustedGoogleDevices", "_visitLogs", "_staff2fa", "_pendingOtps"]) {
    assert.equal(key in sanitizedStaff, false);
    assert.equal(key in sanitizedAdmin, false);
  }
  const stripped = stripAdminOnlyPatchKeys(state, true);
  for (const key of ["_trustedGoogleDevices", "_visitLogs", "_staff2fa", "_pendingOtps"]) {
    assert.equal(key in stripped, false);
  }
});

test("updateVisitEntry reactivates a visit when pinged again after pagehide ended=true", () => {
  const t0 = Date.parse("2026-06-01T10:00:00.000Z");
  const created = createVisitEntry([], {
    visitId: "vst_reactivate_1",
    googleEmail: "sara@gmail.com",
    googleName: "Sara",
    empId: "44002",
    authMethod: "google_gate",
    nowMs: t0,
  });
  const ended = updateVisitEntry(created.nextVisits, {
    visitId: "vst_reactivate_1",
    nowMs: t0 + 120_000,
    ended: true,
  });
  assert.equal(ended.updated?.active, false);
  assert.ok(ended.updated?.endedAt);

  const resumed = updateVisitEntry(ended.nextVisits, {
    visitId: "vst_reactivate_1",
    nowMs: t0 + 180_000,
    ended: false,
  });
  assert.equal(resumed.updated?.active, true);
  assert.equal(resumed.updated?.endedAt, undefined);
  assert.equal(resumed.updated?.durationSeconds, 180);
});

test("buildAdminSecurityOverview aggregates visits beyond index 250 and recognizes Express lastSeenAt/activeScreen heartbeats", () => {
  const nowMs = Date.parse("2027-01-02T12:00:00.000Z");
  const visits = Array.from({ length: 300 }, (_, i) => ({
    visitId: `v_${i}`,
    googleEmail: "sara@gmail.com",
    googleName: "Sara",
    empId: i === 299 ? "44099" : "44002",
    empName: i === 299 ? "Late Visitor" : "Sara",
    deviceId: "d1",
    deviceName: "Phone",
    userAgent: "UA",
    authMethod: "google_gate" as const,
    startedAt: new Date(nowMs - 60_000).toISOString(),
    lastSeenAt: new Date(nowMs - 10_000).toISOString(),
    durationSeconds: 10,
    active: true,
  }));

  const overview = buildAdminSecurityOverview(
    {
      staff: [
        { emp_id: "32726", name: "Jamal", role: "admin" },
        { emp_id: "44002", name: "Sara", role: "staff" },
        { emp_id: "44099", name: "Late Visitor", role: "staff" },
      ],
      _visitLogs: visits,
    },
    [
      {
        emp_id: "44002",
        lastSeenAt: new Date(nowMs - 30_000).toISOString(),
        activeScreen: "cold_chain",
      },
    ],
    { nowMs, resendConfigured: false, resendFromEmail: DEFAULT_RESEND_FROM }
  );

  assert.equal(overview.visitLogs.length, 250);
  assert.equal(overview.stats.totalVisits, 300);
  assert.equal(overview.stats.visitsToday, 300);
  const late = overview.accounts.find((a) => a.emp_id === "44099")!;
  assert.equal(late.totalVisits, 1);
  assert.equal(late.totalDurationSeconds, 10);
  const sara = overview.accounts.find((a) => a.emp_id === "44002")!;
  assert.equal(sara.onlineNow, true);
  assert.equal(sara.lastWorkspace, "cold_chain");
});
