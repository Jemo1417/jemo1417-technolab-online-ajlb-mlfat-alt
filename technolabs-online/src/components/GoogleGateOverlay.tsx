import React, { useState } from "react";
import { ChevronDown, ChevronUp, Loader2, Lock, ShieldCheck, Smartphone } from "lucide-react";
import { startGoogleGateSignIn, submitAdminGateBypass, type GateCheckResult } from "../lib/googleGate";

interface GoogleGateOverlayProps {
  onAllowed: (result: GateCheckResult) => void;
}

export function GoogleGateOverlay({ onAllowed }: GoogleGateOverlayProps) {
  const [loadingGoogle, setLoadingGoogle] = useState(false);
  const [showAdminBypass, setShowAdminBypass] = useState(false);
  const [adminPassword, setAdminPassword] = useState("");
  const [loadingAdmin, setLoadingAdmin] = useState(false);
  const [error, setError] = useState("");

  const handleGoogleSignIn = async () => {
    setError("");
    setLoadingGoogle(true);
    const res = await startGoogleGateSignIn();
    setLoadingGoogle(false);
    if (res.redirecting) return;
    if (!res.allowed) {
      setError(res.error || "تعذر إتمام تسجيل الدخول عبر Google.");
      return;
    }
    onAllowed(res);
  };

  const handleAdminBypass = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adminPassword.trim()) return;
    setError("");
    setLoadingAdmin(true);
    const res = await submitAdminGateBypass(adminPassword);
    setLoadingAdmin(false);
    if (!res.allowed) {
      setError(res.error || "كلمة مرور مدير النظام غير صحيحة.");
      return;
    }
    setAdminPassword("");
    onAllowed(res);
  };

  return (
    <div
      dir="rtl"
      className="fixed inset-0 z-[100] bg-gradient-to-br from-slate-950 via-slate-900 to-sky-950 text-white flex items-center justify-center p-4 overflow-y-auto"
    >
      <div className="w-full max-w-md bg-white/95 dark:bg-slate-900/95 text-slate-900 dark:text-slate-100 rounded-3xl shadow-2xl border border-slate-200/80 dark:border-slate-700/80 overflow-hidden backdrop-blur-md">
        <div className="bg-gradient-to-l from-sky-700 to-slate-900 px-6 py-7 text-white text-center space-y-3">
          <div className="flex items-center justify-center gap-3">
            <img
              src="/technolabs/technolab-logo.png"
              alt="TechnoLab Logo"
              className="w-14 h-14 rounded-2xl object-cover border-2 border-white/30 shadow-lg"
            />
          </div>
          <div>
            <h1 className="text-xl font-black tracking-tight">تسجيل الدخول — TechnoLabs</h1>
            <p className="text-xs text-sky-100/90 mt-1 font-semibold">
              مستشفى الحياة أبها • نظام المختبر وبنك الدم
            </p>
          </div>
        </div>

        <div className="p-6 space-y-5">
          {/* Step indicators */}
          <div className="grid grid-cols-2 gap-2 text-[11px] font-bold">
            <div className="flex items-center gap-2 rounded-xl bg-sky-50 dark:bg-sky-950/60 border border-sky-200 dark:border-sky-800 px-3 py-2 text-sky-900 dark:text-sky-200">
              <span className="w-5 h-5 rounded-full bg-sky-600 text-white flex items-center justify-center text-[10px] font-black shrink-0">
                1
              </span>
              <span>توثيق Google وحفظ الجهاز</span>
            </div>
            <div className="flex items-center gap-2 rounded-xl bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 px-3 py-2 text-slate-500 dark:text-slate-400">
              <span className="w-5 h-5 rounded-full bg-slate-300 dark:bg-slate-700 text-slate-700 dark:text-slate-300 flex items-center justify-center text-[10px] font-black shrink-0">
                2
              </span>
              <span>الرقم الوظيفي + 2FA</span>
            </div>
          </div>

          <div className="p-3.5 rounded-2xl bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 flex items-start gap-2.5">
            <Smartphone className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
            <p className="text-xs font-semibold text-emerald-900 dark:text-emerald-200 leading-relaxed">
              سجّل دخولك بحساب <strong>Google</strong> مرة واحدة فقط لتأمين حسابك ومزامنة بياناتك. سيتم{" "}
              <strong>حفظ هذا الجهاز</strong> تلقائياً ولن يُطلب منك تسجيل الدخول بالإيميل مرة أخرى.
            </p>
          </div>

          {error && (
            <div
              role="alert"
              className="p-3 rounded-xl bg-rose-50 dark:bg-rose-950/50 border border-rose-200 dark:border-rose-800 text-xs font-bold text-rose-700 dark:text-rose-300 text-center"
            >
              {error}
            </div>
          )}

          <button
            type="button"
            onClick={() => void handleGoogleSignIn()}
            disabled={loadingGoogle || loadingAdmin}
            className="w-full h-12 rounded-2xl bg-white hover:bg-slate-50 active:bg-slate-100 border-2 border-slate-300 text-slate-900 text-sm font-black flex items-center justify-center gap-3 shadow-sm transition cursor-pointer disabled:opacity-60"
          >
            {loadingGoogle ? (
              <Loader2 className="w-5 h-5 animate-spin text-sky-600" />
            ) : (
              <svg className="w-5 h-5 shrink-0" viewBox="0 0 48 48" aria-hidden="true">
                <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
                <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
                <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
                <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
              </svg>
            )}
            <span>{loadingGoogle ? "جاري التحقق من Google..." : "المتابعة عبر حساب Google للدخول"}</span>
          </button>

          <div className="flex items-center justify-center gap-1.5 text-[11px] font-semibold text-slate-500 dark:text-slate-400">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-600" />
            <span>تسجيل دخول آمن • حفظ الجهاز تلقائياً • تحقق ثنائي 2FA</span>
          </div>

          {/* Collapsible Admin Bypass */}
          <div className="pt-3 border-t border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={() => setShowAdminBypass((v) => !v)}
              className="w-full flex items-center justify-between text-xs font-bold text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white py-1 cursor-pointer"
            >
              <span className="flex items-center gap-1.5">
                <Lock className="w-3.5 h-3.5 text-amber-600" />
                <span>دخول مدير النظام (تجاوز البوابة — 32726)</span>
              </span>
              {showAdminBypass ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
            </button>

            {showAdminBypass && (
              <form onSubmit={handleAdminBypass} className="mt-3 space-y-2.5">
                <input
                  type="password"
                  required
                  value={adminPassword}
                  onChange={(e) => setAdminPassword(e.target.value)}
                  placeholder="كلمة مرور الأدمن (32726)"
                  dir="ltr"
                  className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 px-3 text-center text-sm font-bold text-slate-900 dark:text-white"
                />
                <button
                  type="submit"
                  disabled={loadingAdmin}
                  className="w-full h-10 rounded-xl bg-slate-900 dark:bg-amber-600 hover:bg-slate-800 dark:hover:bg-amber-500 text-white text-xs font-black flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60"
                >
                  {loadingAdmin && <Loader2 className="w-4 h-4 animate-spin" />}
                  <span>دخول الأدمن المباشر وتجاوز البوابة</span>
                </button>
              </form>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
