import test from "node:test";
import assert from "node:assert/strict";
import {
  AuthRateLimiter,
  createUserSessionToken,
  hashPassword,
  isPasswordHash,
  migratePlaintextPasswords,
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
