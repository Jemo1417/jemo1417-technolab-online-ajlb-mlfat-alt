import React, { useState } from "react";
import { CheckCircle2, KeyRound, Loader2, ShieldCheck, Smartphone, X } from "lucide-react";
import {
  exchangeOAuthForPersistentSession,
  signInEmployeeWithPassword,
  startEmployeeOAuthSignIn,
  type EmployeeOAuthProvider,
  type OAuthExchangeResult,
} from "../lib/employeeAuth";

interface EmployeeAuthModalProps {
  open: boolean;
  onClose: () => void;
  onAuthenticated: (result: OAuthExchangeResult) => void;
  initialPendingLink?: OAuthExchangeResult | null;
}

export function EmployeeAuthModal({
  open,
  onClose,
  onAuthenticated,
  initialPendingLink = null,
}: EmployeeAuthModalProps) {
  const [mode, setMode] = useState<"sso" | "password">("sso");
  const [loadingProvider, setLoadingProvider] = useState<string | null>(null);
  const [error, setError] = useState<string>("");
  const [pendingLink, setPendingLink] = useState<OAuthExchangeResult | null>(initialPendingLink);
  const [empId, setEmpId] = useState<string>("");
  const [password, setPassword] = useState<string>("");

  React.useEffect(() => {
    if (initialPendingLink?.needsAccountLink) {
      setPendingLink(initialPendingLink);
    }
  }, [initialPendingLink]);

  if (!open) return null;

  const handleSso = async (provider: EmployeeOAuthProvider) => {
    setError("");
    setLoadingProvider(provider);
    const result = await startEmployeeOAuthSignIn(provider);
    setLoadingProvider(null);
    if (result.redirecting) return;
    if (result.needsAccountLink) {
      setPendingLink(result);
      return;
    }
    if (!result.success) {
      setError(result.error || "تعذر إتمام تسجيل الدخول.");
      return;
    }
    setPendingLink(null);
    onAuthenticated(result);
    onClose();
  };

  const handleLinkSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingLink?.idToken || (pendingLink.provider !== "apple" && pendingLink.provider !== "google")) return;
    setError("");
    setLoadingProvider("link");
    const result = await exchangeOAuthForPersistentSession({
      idToken: pendingLink.idToken,
      provider: pendingLink.provider,
      linkEmpId: empId.trim(),
      linkPassword: password.trim(),
    });
    setLoadingProvider(null);
    if (!result.success) {
      setError(result.error || "الرقم الوظيفي أو كلمة المرور غير صحيحة.");
      return;
    }
    setPendingLink(null);
    setEmpId("");
    setPassword("");
    onAuthenticated(result);
    onClose();
  };

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setLoadingProvider("password");
    const result = await signInEmployeeWithPassword(empId, password);
    setLoadingProvider(null);
    if (!result.success) {
      setError(result.error || "بيانات الدخول غير صحيحة.");
      return;
    }
    setEmpId("");
    setPassword("");
    onAuthenticated(result);
    onClose();
  };

  return (
    <div
      dir="rtl"
      className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-sm flex items-end sm:items-center justify-center p-0 sm:p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="employee-auth-title"
    >
      <div className="w-full sm:max-w-md bg-white dark:bg-slate-900 rounded-t-3xl sm:rounded-3xl shadow-2xl border border-slate-200 dark:border-slate-700 overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-100 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <div className="w-10 h-10 rounded-2xl bg-sky-50 dark:bg-sky-900/40 text-sky-600 dark:text-sky-400 flex items-center justify-center">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <h2 id="employee-auth-title" className="text-base font-black text-slate-900 dark:text-white">
                {pendingLink ? "ربط حسابك مرة واحدة" : "دخول الموظفين السريع"}
              </h2>
              <p className="text-[11px] font-bold text-slate-500 dark:text-slate-400">
                TechnoLabs v4.0 • مستشفى الحياة أبها
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="إغلاق"
            className="w-9 h-9 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-500 hover:text-slate-800 dark:hover:text-white flex items-center justify-center cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          <div className="p-3 rounded-2xl bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 flex items-start gap-2.5">
            <Smartphone className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
            <p className="text-xs font-bold text-emerald-900 dark:text-emerald-200 leading-relaxed">
              سجّل دخولك مرة واحدة بـ Apple أو Google — تُحفظ جلستك تلقائياً على جوالك لمدة سنة (تُجدّد تلقائياً) ولن تحتاج لإعادة تسجيل الدخول مرة أخرى.
            </p>
          </div>

          {error && (
            <div className="p-3 rounded-xl bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-800 text-xs font-bold text-rose-700 dark:text-rose-300 text-center">
              {error}
            </div>
          )}

          {pendingLink ? (
            <form onSubmit={handleLinkSubmit} className="space-y-3">
              <div className="p-3 rounded-xl bg-sky-50 dark:bg-sky-950/40 border border-sky-200 dark:border-sky-800 text-xs font-semibold text-sky-900 dark:text-sky-200">
                <div className="flex items-center gap-1.5 font-black mb-1">
                  <CheckCircle2 className="w-4 h-4 text-sky-600" />
                  <span>
                    تم التحقق من حساب {pendingLink.provider === "apple" ? "Apple" : "Google"}
                  </span>
                </div>
                {pendingLink.email && (
                  <div className="font-mono text-[11px]" dir="ltr">
                    {pendingLink.email}
                  </div>
                )}
                <p className="mt-1 text-[11px] opacity-90">
                  أدخل رقمك الوظيفي وكلمة المرور هذه المرة فقط لربط حسابك بشكل دائم.
                </p>
              </div>
              <div>
                <label className="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">
                  الرقم الوظيفي
                </label>
                <input
                  type="text"
                  required
                  value={empId}
                  onChange={(e) => setEmpId(e.target.value)}
                  placeholder="مثال: 32726"
                  dir="ltr"
                  className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 text-center text-base font-bold text-slate-900 dark:text-white"
                />
              </div>
              <div>
                <label className="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">
                  كلمة المرور
                </label>
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="كلمة مرور النظام"
                  dir="ltr"
                  className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 text-center text-base font-bold text-slate-900 dark:text-white"
                />
              </div>
              <div className="flex gap-2">
                <button
                  type="submit"
                  disabled={loadingProvider === "link"}
                  className="flex-1 h-11 rounded-xl bg-sky-600 hover:bg-sky-700 text-white text-sm font-black flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60"
                >
                  {loadingProvider === "link" && <Loader2 className="w-4 h-4 animate-spin" />}
                  <span>ربط الحساب وحفظ الجلسة</span>
                </button>
                <button
                  type="button"
                  onClick={() => setPendingLink(null)}
                  className="px-4 h-11 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 text-xs font-bold cursor-pointer"
                >
                  إلغاء
                </button>
              </div>
            </form>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-1 p-1 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs font-black">
                <button
                  type="button"
                  onClick={() => {
                    setMode("sso");
                    setError("");
                  }}
                  className={`py-2 rounded-lg transition cursor-pointer ${
                    mode === "sso"
                      ? "bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs"
                      : "text-slate-500 dark:text-slate-400"
                  }`}
                >
                  Apple / Google
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode("password");
                    setError("");
                  }}
                  className={`py-2 rounded-lg transition cursor-pointer ${
                    mode === "password"
                      ? "bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs"
                      : "text-slate-500 dark:text-slate-400"
                  }`}
                >
                  الرقم الوظيفي
                </button>
              </div>

              {mode === "sso" ? (
                <div className="space-y-2.5">
                  <button
                    type="button"
                    disabled={loadingProvider !== null}
                    onClick={() => void handleSso("apple")}
                    className="w-full h-12 rounded-2xl bg-black hover:bg-slate-900 dark:bg-white dark:hover:bg-slate-100 text-white dark:text-black text-sm font-black flex items-center justify-center gap-2.5 shadow-sm transition cursor-pointer disabled:opacity-60"
                  >
                    {loadingProvider === "apple" ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <svg className="w-5 h-5 fill-current" viewBox="0 0 24 24" aria-hidden="true">
                        <path d="M16.365 1.43c0 1.14-.493 2.27-1.177 3.08-.744.9-1.99 1.57-2.987 1.57-.12 0-.23-.02-.3-.03-.01-.06-.04-.22-.04-.39 0-1.15.572-2.27 1.206-2.98.804-.94 2.142-1.64 3.248-1.68.03.13.05.28.05.43zm4.565 15.71c-.03.07-.463 1.58-1.518 3.12-.945 1.34-1.94 2.71-3.43 2.71-1.517 0-1.9-.88-3.63-.88-1.698 0-2.302.91-3.67.91-1.377 0-2.332-1.26-3.428-2.8-1.287-1.82-2.323-4.63-2.323-7.28 0-4.28 2.797-6.55 5.552-6.55 1.448 0 2.675.95 3.6.95.865 0 2.222-1.01 3.902-1.01.613 0 2.886.06 4.374 2.19-.13.09-2.383 1.37-2.383 4.19 0 3.26 2.854 4.42 2.955 4.45z" />
                      </svg>
                    )}
                    <span>المتابعة عبر Apple</span>
                  </button>

                  <button
                    type="button"
                    disabled={loadingProvider !== null}
                    onClick={() => void handleSso("google")}
                    className="w-full h-12 rounded-2xl bg-white hover:bg-slate-50 border border-slate-300 text-slate-900 text-sm font-black flex items-center justify-center gap-2.5 shadow-sm transition cursor-pointer disabled:opacity-60"
                  >
                    {loadingProvider === "google" ? (
                      <Loader2 className="w-4 h-4 animate-spin text-sky-600" />
                    ) : (
                      <svg className="w-4 h-4" viewBox="0 0 48 48" aria-hidden="true">
                        <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
                        <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
                        <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
                        <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
                      </svg>
                    )}
                    <span>المتابعة عبر Google</span>
                  </button>
                </div>
              ) : (
                <form onSubmit={handlePasswordSubmit} className="space-y-3">
                  <div>
                    <label className="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">
                      الرقم الوظيفي
                    </label>
                    <input
                      type="text"
                      required
                      value={empId}
                      onChange={(e) => setEmpId(e.target.value)}
                      placeholder="أدخل رقمك الوظيفي"
                      dir="ltr"
                      autoComplete="username"
                      className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 text-center text-base font-bold text-slate-900 dark:text-white"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">
                      كلمة المرور
                    </label>
                    <input
                      type="password"
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="كلمة المرور"
                      dir="ltr"
                      autoComplete="current-password"
                      className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 text-center text-base font-bold text-slate-900 dark:text-white"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={loadingProvider === "password"}
                    className="w-full h-11 rounded-xl bg-sky-600 hover:bg-sky-700 text-white text-sm font-black flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60"
                  >
                    {loadingProvider === "password" ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <KeyRound className="w-4 h-4" />
                    )}
                    <span>دخول وحفظ الجلسة على هذا الجهاز</span>
                  </button>
                </form>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
