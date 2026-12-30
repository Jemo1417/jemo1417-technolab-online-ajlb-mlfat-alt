const SESSION_TOKEN_KEY = "technolab_session_token_v1";
const ADMIN_TOKEN_KEY = "technolab_admin_token_v1";

export function readStoredSessionToken(): string {
  try {
    return window.sessionStorage.getItem(SESSION_TOKEN_KEY) || "";
  } catch {
    return "";
  }
}

export function readStoredAdminToken(): string {
  try {
    return window.sessionStorage.getItem(ADMIN_TOKEN_KEY) || "";
  } catch {
    return "";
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
