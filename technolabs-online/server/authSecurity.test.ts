import test from "node:test";
import assert from "node:assert/strict";
import {
  AuthRateLimiter,
  DEFAULT_REFRESH_TTL_MS,
  MAX_DEVICES_PER_EMPLOYEE,
  createUserSessionToken,
  hashPassword,
  hashRefreshToken,
  isPasswordHash,
  issueDeviceSession,
  migratePlaintextPasswords,
  revokeDeviceSessions,
  rotateDeviceSession,
  sanitizeMasterStateForClient,
  stripAdminOnlyPatchKeys,
  verifyPasswordHash,
  verifyUserSessionToken,
} from "./authSecurity";

test("hashPassword creates PBKDF2-SHA256 hash and verifyPasswordHash validates & flags legacy plaintext", () => {
  const hashed = hashPassword("StrongLabPass#2026");
  assert.equal(isPasswordHash(hashed), true);
  assert.equal(hashed.includes("StrongLabPass#2026"), false);

  assert.deepEqual(verifyPasswordHash("StrongLabPass#2026", hashed), {
    valid: true,
    needsRehash: false,
  });
  assert.deepEqual(verifyPasswordHash("WrongPassword", hashed), {
    valid: false,
    needsRehash: false,
  });

  // Legacy plaintext upgrade path
  assert.deepEqual(verifyPasswordHash("Legacy1234", "Legacy1234"), {
    valid: true,
    needsRehash: true,
  });
  assert.deepEqual(verifyPasswordHash("Wrong", "Legacy1234"), {
    valid: false,
    needsRehash: false,
  });
});

test("migratePlaintextPasswords hashes plaintext entries without double-hashing existing hashes", () => {
  const alreadyHashed = hashPassword("AlreadyStrong#1");
  const { next, migrated } = migratePlaintextPasswords({
    "32726": "OldPlain#1",
    "30129": alreadyHashed,
  });
  assert.equal(migrated, true);
  assert.equal(isPasswordHash(next["32726"]), true);
  assert.equal(next["30129"], alreadyHashed);
  assert.equal(verifyPasswordHash("OldPlain#1", next["32726"]).valid, true);
});

test("createUserSessionToken and verifyUserSessionToken enforce role, admin flag, expiry, and tampering", () => {
  const secret = "unit-test-session-secret-0123456789";
  const now = 1_700_000_000_000;

  const staffTok = createUserSessionToken("30129", "staff", secret, now, 60_000);
  assert.deepEqual(verifyUserSessionToken(staffTok, secret, now + 1000), {
    valid: true,
    empId: "30129",
    role: "staff",
    isAdmin: false,
  });
  assert.deepEqual(verifyUserSessionToken(staffTok, secret, now + 120_000), { valid: false });
  assert.deepEqual(verifyUserSessionToken(staffTok + "a", secret, now + 1000), { valid: false });

  const adminTok = createUserSessionToken("32726", "admin", secret, now, 60_000);
  assert.deepEqual(verifyUserSessionToken(adminTok, secret, now + 1000), {
    valid: true,
    empId: "32726",
    role: "admin",
    isAdmin: true,
  });
});

test("AuthRateLimiter locks out after repeated failures and enforces request rate limits", () => {
  const limiter = new AuthRateLimiter();
  const base = 1_700_000_000_000;
  for (let i = 0; i < 4; i++) {
    const res = limiter.checkAndRecordFailure("k1", 5, 60_000, base + i * 100);
    assert.equal(res.locked, false);
  }
  const fifth = limiter.checkAndRecordFailure("k1", 5, 60_000, base + 500);
  assert.equal(fifth.locked, true);
  assert.equal(limiter.isLocked("k1", base + 1000).locked, true);
  assert.equal(limiter.isLocked("k1", base + 61_000).locked, false);

  assert.equal(limiter.checkRateLimit("ai:u1", 2, 10_000, base).allowed, true);
  assert.equal(limiter.checkRateLimit("ai:u1", 2, 10_000, base + 100).allowed, true);
  assert.equal(limiter.checkRateLimit("ai:u1", 2, 10_000, base + 200).allowed, false);
  assert.equal(limiter.checkRateLimit("ai:u1", 2, 10_000, base + 11_000).allowed, true);
});

test("sanitizeMasterStateForClient and stripAdminOnlyPatchKeys remove passwords and restricted keys", () => {
  const state = {
    inventory: [{ id: 1, name: "Glucose" }],
    staffPasswords: { "32726": "secret-hash" },
    deletedArchive: [{ archiveId: "A1", data: { emp_id: "1001", _savedPassword: "pw" } }],
  };
  const staffView = sanitizeMasterStateForClient(state, false)!;
  assert.equal("staffPasswords" in staffView, false);
  assert.equal("deletedArchive" in staffView, false);

  const adminView = sanitizeMasterStateForClient(state, true)!;
  assert.equal("staffPasswords" in adminView, false);
  const arch = adminView.deletedArchive as Array<{ data: Record<string, unknown> }>;
  assert.equal("_savedPassword" in arch[0].data, false);

  const patched = stripAdminOnlyPatchKeys(
    {
      inventory: [],
      staffPasswords: { "32726": "hijack" },
      accessGovernance: {},
      adminControls: {},
      staff: [],
      _explicitPasswordResetEmpId: "32726",
    },
    false
  );
  assert.deepEqual(Object.keys(patched), ["inventory"]);
});

test("sanitizeMasterStateForClient and stripAdminOnlyPatchKeys strip v2 OAuth & device session secrets", () => {
  const state = {
    inventory: [],
    _oauthLinks: { "apple:sub1": { empId: "32726" } },
    _deviceSessions: [{ sessionId: "dev_1", tokenHash: "abc" }],
    _tokenVersions: { "32726": 2 },
    _syncChanges: [{ cursor: 1 }],
  };
  const adminView = sanitizeMasterStateForClient(state, true)!;
  assert.equal("_oauthLinks" in adminView, false);
  assert.equal("_deviceSessions" in adminView, false);
  assert.equal("_tokenVersions" in adminView, false);
  assert.equal("_syncChanges" in adminView, false);

  const patched = stripAdminOnlyPatchKeys(state, true);
  assert.deepEqual(Object.keys(patched), ["inventory"]);
});

test("issueDeviceSession, rotateDeviceSession, and revokeDeviceSessions enforce 365-day sliding rotation & admin protection", () => {
  const now = Date.parse("2026-12-01T00:00:00.000Z");

  // 1. Issue session with 365-day TTL
  const issued1 = issueDeviceSession([], {
    empId: "30129",
    role: "staff",
    provider: "apple",
    deviceId: "iphone-1",
    deviceName: "iPhone • تطبيق PWA",
    nowMs: now,
  });
  assert.ok(issued1.refreshToken.length >= 32);
  assert.equal(Date.parse(issued1.session.expiresAt) - now, DEFAULT_REFRESH_TTL_MS);
  assert.equal(issued1.session.tokenHash, hashRefreshToken(issued1.refreshToken));

  // 2. Replacing same employee+deviceId avoids duplicate entries
  const issuedReplaced = issueDeviceSession(issued1.nextSessions, {
    empId: "30129",
    role: "staff",
    provider: "apple",
    deviceId: "iphone-1",
    deviceName: "iPhone • تطبيق PWA",
    nowMs: now + 5000,
  });
  assert.equal(issuedReplaced.nextSessions.length, 1);

  // 3. Per-employee device cap enforced
  let list = issuedReplaced.nextSessions;
  for (let i = 0; i < MAX_DEVICES_PER_EMPLOYEE + 3; i += 1) {
    list = issueDeviceSession(list, {
      empId: "30129",
      role: "staff",
      provider: "google",
      deviceId: `dev-${i}`,
      nowMs: now + 10_000 + i,
    }).nextSessions;
  }
  assert.equal(list.filter((s) => s.empId === "30129").length, MAX_DEVICES_PER_EMPLOYEE);

  // 4. Add admin session and test rotation
  const adminIssued = issueDeviceSession(list, {
    empId: "32726",
    role: "admin",
    provider: "apple",
    deviceId: "admin-iphone",
    nowMs: now + 20_000,
  });
  const rotated = rotateDeviceSession(adminIssued.nextSessions, adminIssued.refreshToken, now + 86_400_000);
  assert.equal(rotated.valid, true);
  assert.ok(rotated.newRefreshToken && rotated.newRefreshToken !== adminIssued.refreshToken);
  // Old refresh token is rejected immediately after rotation
  const reused = rotateDeviceSession(rotated.nextSessions, adminIssued.refreshToken, now + 86_401_000);
  assert.equal(reused.valid, false);
  // Expired refresh token rejected
  const expired = rotateDeviceSession(
    rotated.nextSessions,
    rotated.newRefreshToken!,
    now + DEFAULT_REFRESH_TTL_MS + 86_400_000 + 1000
  );
  assert.equal(expired.valid, false);

  // 5. allNonAdmin revoke preserves primary admin 32726
  const afterRevokeAll = revokeDeviceSessions(rotated.nextSessions, { allNonAdmin: true });
  assert.equal(
    afterRevokeAll.filter((s) => s.empId === "30129" && !s.revoked).length,
    0
  );
  assert.equal(
    afterRevokeAll.filter((s) => s.empId === "32726" && !s.revoked).length,
    1
  );

  // 6. Single-device revoke requires matching empId
  const adminSid = afterRevokeAll.find((s) => s.empId === "32726")!.sessionId;
  const wrongOwner = revokeDeviceSessions(afterRevokeAll, { sessionId: adminSid, empId: "30129" });
  assert.equal(wrongOwner.find((s) => s.sessionId === adminSid)!.revoked, false);
  const rightOwner = revokeDeviceSessions(afterRevokeAll, { sessionId: adminSid, empId: "32726" });
  assert.equal(rightOwner.find((s) => s.sessionId === adminSid)!.revoked, true);
});

test("hashPassword trims whitespace consistently, 5-part tokenVersion works, and AuthRateLimiter preserves multi-window entries", () => {
  const hashed = hashPassword("  TrimmedPass#1  ");
  assert.equal(verifyPasswordHash("TrimmedPass#1", hashed).valid, true);
  assert.equal(verifyPasswordHash("  TrimmedPass#1  ", hashed).valid, true);

  const secret = "unit-test-session-secret-0123456789";
  const now = 1_700_000_000_000;
  const vTok = createUserSessionToken("44001", "staff", secret, now, 60_000, 3);
  assert.equal(vTok.split(".").length, 5);
  assert.deepEqual(verifyUserSessionToken(vTok, secret, now + 1000), {
    valid: true,
    empId: "44001",
    role: "staff",
    isAdmin: false,
    tokenVersion: 3,
  });
  assert.deepEqual(verifyUserSessionToken(vTok + "x", secret, now + 1000), { valid: false });

  // Multi-window eviction must not prematurely wipe a long-window rate limit key
  const limiter = new AuthRateLimiter();
  assert.equal(limiter.checkRateLimit("long:key", 1, 600_000, now).allowed, true);
  assert.equal(limiter.checkRateLimit("long:key", 1, 600_000, now + 100).allowed, false);
  for (let i = 0; i < 5010; i += 1) {
    limiter.checkRateLimit(`short:${i}`, 5, 1_000, now + 5_000);
  }
  assert.equal(limiter.checkRateLimit("long:key", 1, 600_000, now + 6_000).allowed, false);
});
