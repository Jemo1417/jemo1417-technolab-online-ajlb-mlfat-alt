import test from "node:test";
import assert from "node:assert/strict";
import {
  clearPersistentSession,
  getSessionAuthHeaders,
  logoutPersistentSession,
  readStoredRefreshToken,
  savePersistentSession,
} from "./authHeaders";
import {
  requestEmployeeRecovery,
  sendFirstLoginEmailOtp,
  setupTotp2fa,
  verify2faActivation,
} from "./googleGate";

function createMemoryStorage(): Storage {
  const map = new Map<string, string>();
  return {
    get length() {
      return map.size;
    },
    clear() {
      map.clear();
    },
    getItem(key: string) {
      return map.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null;
    },
    removeItem(key: string) {
      map.delete(key);
    },
    setItem(key: string, value: string) {
      map.set(key, String(value));
    },
  };
}

function withMockWindow(fn: () => void | Promise<void>) {
  const prevWindow = (globalThis as Record<string, unknown>).window;
  const prevFetch = globalThis.fetch;
  const localStorage = createMemoryStorage();
  const sessionStorage = createMemoryStorage();
  (globalThis as Record<string, unknown>).window = {
    localStorage,
    sessionStorage,
    location: { origin: "https://technolabs.online" },
    navigator: { userAgent: "UnitTest" },
  };
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      globalThis.fetch = prevFetch;
      if (prevWindow === undefined) delete (globalThis as Record<string, unknown>).window;
      else (globalThis as Record<string, unknown>).window = prevWindow;
    });
}

test("savePersistentSession isolates refreshTokens across different employees and recovers from corrupt JSON", async () => {
  await withMockWindow(() => {
    savePersistentSession({
      emp_id: "44001",
      token: "tok_a",
      refreshToken: "ref_user_a",
      deviceSessionId: "dev_a",
      user: { emp_id: "44001", name: "User A", role: "staff" },
    });
    assert.equal(readStoredRefreshToken(), "ref_user_a");
    assert.equal(getSessionAuthHeaders()["x-session-token"], "tok_a");

    // Switching to User B WITHOUT a refreshToken must clear User A's refreshToken
    savePersistentSession({
      emp_id: "44002",
      token: "tok_b",
      user: { emp_id: "44002", name: "User B", role: "staff" },
    });
    assert.equal(readStoredRefreshToken(), "");
    assert.equal(getSessionAuthHeaders()["x-session-token"], "tok_b");

    // Corrupted JSON in PERSISTENT_SESSION_KEY must not prevent saving a new refreshToken
    (globalThis as { window: Window }).window.localStorage.setItem(
      "technolab_persistent_session_v2",
      "{bad-json"
    );
    savePersistentSession({
      emp_id: "44002",
      token: "tok_b2",
      refreshToken: "ref_user_b2",
      deviceSessionId: "dev_b2",
      user: { emp_id: "44002", name: "User B", role: "staff" },
    });
    assert.equal(readStoredRefreshToken(), "ref_user_b2");

    clearPersistentSession();
    assert.equal(readStoredRefreshToken(), "");
  });
});

test("logoutPersistentSession calls /api/auth/logout and clears local tokens even on network failure", async () => {
  await withMockWindow(async () => {
    savePersistentSession({
      emp_id: "44001",
      token: "tok_1",
      refreshToken: "ref_1",
      user: { emp_id: "44001", name: "User", role: "staff" },
    });
    globalThis.fetch = (async () => {
      throw new Error("Offline");
    }) as typeof fetch;

    await logoutPersistentSession();
    assert.equal(readStoredRefreshToken(), "");
    assert.equal(getSessionAuthHeaders()["x-session-token"], undefined);
  });
});

test("googleGate 2FA and recovery helpers catch network failures gracefully instead of throwing", async () => {
  await withMockWindow(async () => {
    globalThis.fetch = (async () => {
      throw new TypeError("Failed to fetch");
    }) as typeof fetch;

    const r1 = await sendFirstLoginEmailOtp();
    assert.equal(r1.success, false);
    assert.ok(r1.error);

    const r2 = await setupTotp2fa();
    assert.equal(r2.success, false);
    assert.ok(r2.error);

    const r3 = await verify2faActivation({ method: "email_otp", code: "123456" });
    assert.equal(r3.success, false);
    assert.ok(r3.error);

    const r4 = await requestEmployeeRecovery("44001");
    assert.equal(r4.success, false);
    assert.ok(r4.error);
  });
});
