import {
  browserLocalPersistence,
  getRedirectResult,
  GoogleAuthProvider,
  OAuthProvider,
  setPersistence,
  signInWithPopup,
  signInWithRedirect,
} from "firebase/auth";
import { firebaseAuth } from "./googleDrive";
import {
  detectFriendlyDeviceName,
  getOrCreateDeviceId,
  savePersistentSession,
  type ActiveAuthSnapshot,
  type PersistentSessionPayload,
} from "./authHeaders";
import { getGoogleGateHeaders } from "./googleGate";

export type EmployeeOAuthProvider = "google" | "apple";

export interface OAuthExchangeResult {
  success: boolean;
  redirecting?: boolean;
  needsAccountLink?: boolean;
  requires2faActivation?: boolean;
  pending2faToken?: string;
  emp_id?: string;
  name?: string;
  maskedEmail?: string;
  hasEmail?: boolean;
  totpEnabled?: boolean;
  resendConfigured?: boolean;
  provider?: EmployeeOAuthProvider | "password";
  idToken?: string;
  email?: string;
  displayName?: string;
  snapshot?: ActiveAuthSnapshot;
  token?: string;
  adminToken?: string;
  linkedNow?: boolean;
  error?: string;
}

const PENDING_PROVIDER_KEY = "technolab_pending_oauth_provider_v1";

function isPopupFallbackError(err: unknown): boolean {
  const code = (err as { code?: string })?.code || "";
  return (
    code === "auth/popup-blocked" ||
    code === "auth/operation-not-supported-in-this-environment" ||
    code === "auth/cancelled-popup-request"
  );
}

function buildMinimalProvider(provider: EmployeeOAuthProvider) {
  if (provider === "apple") {
    const apple = new OAuthProvider("apple.com");
    apple.addScope("email");
    apple.addScope("name");
    return apple;
  }
  // Minimal scopes only (Incremental Authorization: NEVER request Drive scopes at employee login)
  const google = new GoogleAuthProvider();
  google.addScope("email");
  google.addScope("profile");
  google.setCustomParameters({ prompt: "select_account" });
  return google;
}

export async function exchangeOAuthForPersistentSession(params: {
  idToken: string;
  provider: EmployeeOAuthProvider;
  linkEmpId?: string;
  linkPassword?: string;
}): Promise<OAuthExchangeResult> {
  try {
    const res = await fetch("/api/auth/oauth", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        idToken: params.idToken,
        provider: params.provider,
        deviceId: getOrCreateDeviceId(),
        deviceName: detectFriendlyDeviceName(),
        ...(params.linkEmpId ? { linkEmpId: params.linkEmpId } : {}),
        ...(params.linkPassword ? { linkPassword: params.linkPassword } : {}),
      }),
    });
    const data = (await res.json().catch(() => ({}))) as PersistentSessionPayload & {
      success?: boolean;
      needsAccountLink?: boolean;
      email?: string;
      displayName?: string;
      linkedNow?: boolean;
      error?: string;
    };

    if (data.needsAccountLink) {
      return {
        success: false,
        needsAccountLink: true,
        provider: params.provider,
        idToken: params.idToken,
        email: data.email || "",
        displayName: data.displayName || "",
      };
    }

    if (!res.ok || !data.success || !data.emp_id) {
      return {
        success: false,
        provider: params.provider,
        error: data.error || "تعذر إتمام تسجيل الدخول عبر Apple / Google.",
      };
    }

    const snapshot = savePersistentSession({
      ...data,
      provider: params.provider,
    });
    return {
      success: true,
      provider: params.provider,
      snapshot,
      token: data.token || "",
      adminToken: snapshot.isJamalAdmin ? data.adminToken || "" : "",
      linkedNow: Boolean(data.linkedNow),
    };
  } catch {
    return {
      success: false,
      provider: params.provider,
      error: "تعذر الاتصال بالخادم لإكمال تسجيل الدخول.",
    };
  }
}

export async function startEmployeeOAuthSignIn(
  provider: EmployeeOAuthProvider
): Promise<OAuthExchangeResult> {
  await setPersistence(firebaseAuth, browserLocalPersistence).catch(() => {});
  const authProvider = buildMinimalProvider(provider);

  try {
    const result = await signInWithPopup(firebaseAuth, authProvider);
    const idToken = await result.user.getIdToken(true);
    return await exchangeOAuthForPersistentSession({ idToken, provider });
  } catch (err) {
    if (isPopupFallbackError(err)) {
      try {
        window.sessionStorage.setItem(PENDING_PROVIDER_KEY, provider);
      } catch {
        // Ignore storage error
      }
      await signInWithRedirect(firebaseAuth, authProvider);
      return { success: false, redirecting: true, provider };
    }
    const code = (err as { code?: string })?.code || "";
    if (code === "auth/popup-closed-by-user") {
      return { success: false, provider, error: "تم إلغاء نافذة تسجيل الدخول." };
    }
    return {
      success: false,
      provider,
      error:
        err instanceof Error
          ? err.message
          : "تعذر فتح تسجيل الدخول عبر Apple / Google. تأكد من تفعيل المزود في إعدادات Firebase.",
    };
  }
}

export async function consumePendingOAuthRedirect(): Promise<OAuthExchangeResult | null> {
  try {
    const result = await getRedirectResult(firebaseAuth);
    if (!result || !result.user) return null;
    let provider: EmployeeOAuthProvider = "google";
    try {
      const saved = window.sessionStorage.getItem(PENDING_PROVIDER_KEY);
      window.sessionStorage.removeItem(PENDING_PROVIDER_KEY);
      if (saved === "apple" || saved === "google") {
        provider = saved;
      } else if (result.providerId === "apple.com") {
        provider = "apple";
      }
    } catch {
      if (result.providerId === "apple.com") provider = "apple";
    }
    const idToken = await result.user.getIdToken(true);
    return await exchangeOAuthForPersistentSession({ idToken, provider });
  } catch {
    return null;
  }
}

export async function signInEmployeeWithPassword(
  empId: string,
  password: string,
  visitId?: string
): Promise<OAuthExchangeResult> {
  try {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      credentials: "include",
      headers: getGoogleGateHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        emp_id: empId.trim(),
        password: password.trim(),
        rememberDevice: true,
        deviceId: getOrCreateDeviceId(),
        deviceName: detectFriendlyDeviceName(),
        ...(visitId ? { visitId } : {}),
      }),
    });
    const data = (await res.json().catch(() => ({}))) as PersistentSessionPayload & {
      success?: boolean;
      requires2faActivation?: boolean;
      pending2faToken?: string;
      name?: string;
      maskedEmail?: string;
      hasEmail?: boolean;
      totpEnabled?: boolean;
      resendConfigured?: boolean;
      error?: string;
    };
    if (data.requires2faActivation && data.pending2faToken) {
      return {
        success: false,
        requires2faActivation: true,
        pending2faToken: data.pending2faToken,
        emp_id: data.emp_id || empId.trim(),
        name: data.name || empId.trim(),
        maskedEmail: data.maskedEmail || "",
        hasEmail: Boolean(data.hasEmail),
        totpEnabled: Boolean(data.totpEnabled),
        resendConfigured: Boolean(data.resendConfigured),
      };
    }
    if (!res.ok || !data.success || !data.emp_id) {
      return {
        success: false,
        error: data.error || "بيانات الدخول غير صحيحة.",
      };
    }
    const snapshot = savePersistentSession({ ...data, provider: "password" });
    return {
      success: true,
      provider: "password",
      snapshot,
      token: data.token || "",
      adminToken: snapshot.isJamalAdmin ? data.adminToken || "" : "",
    };
  } catch {
    return { success: false, error: "تعذر الاتصال بالخادم." };
  }
}
