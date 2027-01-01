const SESSION_TOKEN_KEY = "technolab_session_token_v1";
const ADMIN_TOKEN_KEY = "technolab_admin_token_v1";
const AUTH_SESSION_KEY = "technolab_auth_session_v1";
const PERSISTENT_SESSION_KEY = "technolab_persistent_session_v2";
const DEVICE_ID_KEY = "technolab_device_id_v1";

export interface ActiveAuthSnapshot {
  authenticated: boolean;
  emp_id: string;
  name: string;
  role: string;
  isJamalAdmin: boolean;
  provider?: "google" | "apple" | "password";
}

export interface PersistentSessionPayload {
  token?: string;
  adminToken?: string;
  refreshToken?: string;
  deviceSessionId?: string;
  expiresAt?: string;
  provider?: "google" | "apple" | "password";
  emp_id: string;
  user?: {
    emp_id?: string;
    name?: string;
    role?: string;
    section?: string;
    permissions?: string[];
  };
}

function getStorageSafe(kind: "local" | "session"): Storage | null {
  try {
    return kind === "local" ? window.localStorage : window.sessionStorage;
  } catch {
    return null;
  }
}

export function getOrCreateDeviceId(): string {
  const ls = getStorageSafe("local");
  try {
    const existing = ls?.getItem(DEVICE_ID_KEY);
    if (existing && existing.length >= 8) return existing;
    const rand =
      typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `dev_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
    ls?.setItem(DEVICE_ID_KEY, rand);
    return rand;
  } catch {
    return "device_web";
  }
}

export function detectFriendlyDeviceName(): string {
  try {
    const ua = navigator.userAgent || "";
    const isStandalone =
      (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches) ||
      Boolean((navigator as { standalone?: boolean }).standalone);
    const suffix = isStandalone ? " • تطبيق PWA" : "";
    if (/iPhone/i.test(ua)) return `iPhone${suffix}`;
    if (/iPad/i.test(ua)) return `iPad${suffix}`;
    if (/Android/i.test(ua)) return `Android${suffix}`;
    if (/Macintosh|Mac OS/i.test(ua)) return `Mac${suffix}`;
    if (/Windows/i.test(ua)) return `Windows${suffix}`;
    return `متصفح الويب${suffix}`;
  } catch {
    return "جهاز محمول";
  }
}

export function readStoredSessionToken(): string {
  return (
    getStorageSafe("session")?.getItem(SESSION_TOKEN_KEY) ||
    getStorageSafe("local")?.getItem(SESSION_TOKEN_KEY) ||
    ""
  );
}

export function readStoredAdminToken(): string {
  return (
    getStorageSafe("session")?.getItem(ADMIN_TOKEN_KEY) ||
    getStorageSafe("local")?.getItem(ADMIN_TOKEN_KEY) ||
    ""
  );
}

export function readStoredRefreshToken(): string {
  try {
    const raw = getStorageSafe("local")?.getItem(PERSISTENT_SESSION_KEY);
    if (!raw) return "";
    const parsed = JSON.parse(raw) as { refreshToken?: string };
    return typeof parsed.refreshToken === "string" ? parsed.refreshToken : "";
  } catch {
    return "";
  }
}

export function readStoredAuthSnapshot(): ActiveAuthSnapshot {
  const empty: ActiveAuthSnapshot = {
    authenticated: false,
    emp_id: "",
    name: "",
    role: "guest",
    isJamalAdmin: false,
  };
  try {
    const raw =
      getStorageSafe("session")?.getItem(AUTH_SESSION_KEY) ||
      getStorageSafe("local")?.getItem(AUTH_SESSION_KEY);
    if (!raw) return empty;
    const parsed = JSON.parse(raw) as {
      emp_id?: string;
      name?: string;
      role?: string;
      provider?: "google" | "apple" | "password";
    };
    const empId = String(parsed?.emp_id || "").trim();
    if (!empId) return empty;
    return {
      authenticated: true,
      emp_id: empId,
      name: String(parsed?.name || "").trim(),
      role: String(parsed?.role || (empId === "32726" ? "admin" : "staff")).trim(),
      isJamalAdmin: empId === "32726",
      provider: parsed.provider,
    };
  } catch {
    return empty;
  }
}

export function savePersistentSession(payload: PersistentSessionPayload): ActiveAuthSnapshot {
  const empId = String(payload.user?.emp_id || payload.emp_id || "").trim();
  const isJamalAdmin = empId === "32726";
  const role = String(payload.user?.role || (isJamalAdmin ? "admin" : "staff")).trim();
  const name = String(payload.user?.name || empId).trim();
  const provider = payload.provider || "password";
  const sessionSnapshot = {
    emp_id: empId,
    name,
    role,
    provider,
    authenticatedAt: Date.now(),
  };

  const ss = getStorageSafe("session");
  const ls = getStorageSafe("local");

  try {
    const serialized = JSON.stringify(sessionSnapshot);
    ss?.setItem(AUTH_SESSION_KEY, serialized);
    ls?.setItem(AUTH_SESSION_KEY, serialized);
    if (payload.token) {
      ss?.setItem(SESSION_TOKEN_KEY, payload.token);
      ls?.setItem(SESSION_TOKEN_KEY, payload.token);
    }
    if (isJamalAdmin && payload.adminToken) {
      ss?.setItem(ADMIN_TOKEN_KEY, payload.adminToken);
      ls?.setItem(ADMIN_TOKEN_KEY, payload.adminToken);
    } else if (!isJamalAdmin) {
      ss?.removeItem(ADMIN_TOKEN_KEY);
      ls?.removeItem(ADMIN_TOKEN_KEY);
    }
    if (payload.refreshToken || payload.deviceSessionId) {
      let prev: Record<string, unknown> = {};
      try {
        const prevRaw = ls?.getItem(PERSISTENT_SESSION_KEY);
        if (prevRaw) {
          const parsed = JSON.parse(prevRaw) as Record<string, unknown>;
          if (parsed && typeof parsed === "object" && String(parsed.emp_id || "") === empId) {
            prev = parsed;
          }
        }
      } catch {
        prev = {};
      }
      ls?.setItem(
        PERSISTENT_SESSION_KEY,
        JSON.stringify({
          ...prev,
          refreshToken: payload.refreshToken || prev.refreshToken || "",
          deviceSessionId: payload.deviceSessionId || prev.deviceSessionId || "",
          expiresAt: payload.expiresAt || prev.expiresAt || "",
          provider,
          emp_id: empId,
        })
      );
    } else {
      // Clear stale refresh token belonging to a different employee
      try {
        const prevRaw = ls?.getItem(PERSISTENT_SESSION_KEY);
        if (prevRaw) {
          const parsed = JSON.parse(prevRaw) as Record<string, unknown>;
          if (parsed && String(parsed.emp_id || "") !== empId) {
            ls?.removeItem(PERSISTENT_SESSION_KEY);
          }
        }
      } catch {
        ls?.removeItem(PERSISTENT_SESSION_KEY);
      }
    }
  } catch {
    // Non-fatal storage error (e.g., private browsing quota)
  }

  return {
    authenticated: Boolean(empId),
    emp_id: empId,
    name,
    role,
    isJamalAdmin,
    provider,
  };
}

export function clearPersistentSession(): void {
  const ss = getStorageSafe("session");
  const ls = getStorageSafe("local");
  try {
    for (const key of [SESSION_TOKEN_KEY, ADMIN_TOKEN_KEY, AUTH_SESSION_KEY]) {
      ss?.removeItem(key);
      ls?.removeItem(key);
    }
    ls?.removeItem(PERSISTENT_SESSION_KEY);
  } catch {
    // Non-fatal
  }
}

export function getSessionAuthHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const sessionToken = readStoredSessionToken();
  const adminToken = readStoredAdminToken();
  return {
    ...extra,
    ...(sessionToken ? { "x-session-token": sessionToken } : {}),
    ...(adminToken ? { "x-admin-token": adminToken } : {}),
  };
}

export function getAdminAuthHeaders(extra: Record<string, string> = {}): Record<string, string> {
  const adminToken = readStoredAdminToken();
  return {
    ...extra,
    ...(adminToken ? { "x-admin-token": adminToken } : {}),
  };
}

export async function restoreOrRefreshSession(): Promise<{
  restored: boolean;
  snapshot: ActiveAuthSnapshot;
  token: string;
  adminToken: string;
}> {
  const storedSnapshot = readStoredAuthSnapshot();
  const storedToken = readStoredSessionToken();
  const storedAdminToken = readStoredAdminToken();
  const storedRefresh = readStoredRefreshToken();

  // Fast path: verify existing access token/cookie via /api/auth/me
  try {
    const meRes = await fetch("/api/auth/me", {
      method: "GET",
      credentials: "include",
      cache: "no-store",
      headers: getSessionAuthHeaders(),
    });
    if (meRes.ok) {
      const meData = (await meRes.json().catch(() => ({}))) as {
        authenticated?: boolean;
        emp_id?: string;
        role?: string;
        isAdmin?: boolean;
        token?: string;
        adminToken?: string;
        user?: {
          emp_id?: string;
          name?: string;
          role?: string;
          section?: string;
          permissions?: string[];
        };
      };
      if (meData.authenticated && meData.emp_id) {
        const isAdmin = Boolean(meData.isAdmin || meData.emp_id === "32726");
        const resolvedName =
          meData.user?.name ||
          (storedSnapshot.emp_id === meData.emp_id && storedSnapshot.name
            ? storedSnapshot.name
            : meData.emp_id);
        const resolvedRole = meData.user?.role || meData.role || storedSnapshot.role || (isAdmin ? "admin" : "staff");
        const freshToken = meData.token || storedToken;
        const freshAdminToken = isAdmin ? meData.adminToken || storedAdminToken : "";
        const snapshot = savePersistentSession({
          emp_id: meData.emp_id,
          token: freshToken,
          adminToken: freshAdminToken || undefined,
          provider: storedSnapshot.provider || "password",
          user: {
            emp_id: meData.emp_id,
            name: resolvedName,
            role: resolvedRole,
            section: meData.user?.section,
            permissions: meData.user?.permissions,
          },
        });
        return {
          restored: true,
          snapshot,
          token: freshToken,
          adminToken: freshAdminToken,
        };
      }
    }
  } catch {
    // Offline fallback below
    if (storedSnapshot.authenticated && storedToken) {
      return {
        restored: true,
        snapshot: storedSnapshot,
        token: storedToken,
        adminToken: storedSnapshot.isJamalAdmin ? storedAdminToken : "",
      };
    }
  }

  // Silent refresh path: use HttpOnly tl_refresh cookie or stored rotating refreshToken
  try {
    const refRes = await fetch("/api/auth/refresh", {
      method: "POST",
      credentials: "include",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        ...(storedRefresh ? { "x-refresh-token": storedRefresh } : {}),
      },
      body: JSON.stringify(storedRefresh ? { refreshToken: storedRefresh } : {}),
    });
    if (refRes.ok) {
      const data = (await refRes.json()) as PersistentSessionPayload & { success?: boolean };
      if (data.success && data.emp_id) {
        const snapshot = savePersistentSession(data);
        return {
          restored: true,
          snapshot,
          token: data.token || "",
          adminToken: snapshot.isJamalAdmin ? data.adminToken || "" : "",
        };
      }
    } else if (refRes.status === 401 || refRes.status === 403) {
      clearPersistentSession();
    }
  } catch {
    if (storedSnapshot.authenticated) {
      return {
        restored: true,
        snapshot: storedSnapshot,
        token: storedToken,
        adminToken: storedSnapshot.isJamalAdmin ? storedAdminToken : "",
      };
    }
  }

  return {
    restored: false,
    snapshot: { authenticated: false, emp_id: "", name: "", role: "guest", isJamalAdmin: false },
    token: "",
    adminToken: "",
  };
}

export async function logoutPersistentSession(): Promise<void> {
  const refreshToken = readStoredRefreshToken();
  try {
    await fetch("/api/auth/logout", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(refreshToken ? { refreshToken } : {}),
    });
  } catch {
    // Best-effort server revocation
  }
  clearPersistentSession();
}
