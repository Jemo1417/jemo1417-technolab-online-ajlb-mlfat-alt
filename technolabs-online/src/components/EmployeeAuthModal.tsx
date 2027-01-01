import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Copy,
  KeyRound,
  Loader2,
  Mail,
  QrCode,
  ShieldCheck,
  Smartphone,
  X,
} from "lucide-react";
import {
  exchangeOAuthForPersistentSession,
  signInEmployeeWithPassword,
  startEmployeeOAuthSignIn,
  type EmployeeOAuthProvider,
  type OAuthExchangeResult,
} from "../lib/employeeAuth";
import {
  confirmEmployeeRecovery,
  requestEmployeeRecovery,
  sendFirstLoginEmailOtp,
  setupTotp2fa,
  verify2faActivation,
} from "../lib/googleGate";
import { renderOtpAuthQrSvg } from "../lib/qrSvg";

interface EmployeeAuthModalProps {
  open: boolean;
  onClose: () => void;
  onAuthenticated: (result: OAuthExchangeResult) => void;
  initialPendingLink?: OAuthExchangeResult | null;
  googleGateEmail?: string;
  googleGateName?: string;
  visitId?: string;
  mandatory?: boolean;
  onSwitchGoogleAccount?: () => void;
}

type ModalView = "login" | "first_2fa" | "backup_codes" | "recovery_req" | "recovery_confirm";

export function EmployeeAuthModal({
  open,
  onClose,
  onAuthenticated,
  initialPendingLink = null,
  googleGateEmail = "",
  googleGateName = "",
  visitId = "",
  mandatory = false,
  onSwitchGoogleAccount,
}: EmployeeAuthModalProps) {
  const [view, setView] = useState<ModalView>("login");
  const [mode, setMode] = useState<"password" | "sso">(googleGateEmail ? "password" : "sso");
  const [loadingProvider, setLoadingProvider] = useState<string | null>(null);
  const [error, setError] = useState<string>("");
  const [infoMsg, setInfoMsg] = useState<string>("");
  const [pendingLink, setPendingLink] = useState<OAuthExchangeResult | null>(initialPendingLink);

  // Login credentials
  const [empId, setEmpId] = useState<string>("");
  const [password, setPassword] = useState<string>("");

  // First-login 2FA activation state
  const [pending2fa, setPending2fa] = useState<OAuthExchangeResult | null>(null);
  const [twoFaTab, setTwoFaTab] = useState<"email_otp" | "totp">("email_otp");
  const [otpCode, setOtpCode] = useState<string>("");
  const [emailOtpSent, setEmailOtpSent] = useState<boolean>(false);
  const [totpSecret, setTotpSecret] = useState<string>("");
  const [totpSvg, setTotpSvg] = useState<string>("");
  const [backupCodes, setBackupCodes] = useState<string[]>([]);
  const [completed2faResult, setCompleted2faResult] = useState<OAuthExchangeResult | null>(null);

  // Password & Username recovery state
  const [recIdentifier, setRecIdentifier] = useState<string>(googleGateEmail || "");
  const [recMethod, setRecMethod] = useState<"email_otp" | "totp">("email_otp");
  const [recHasTotp, setRecHasTotp] = useState<boolean>(false);
  const [recMaskedEmail, setRecMaskedEmail] = useState<string>("");
  const [recCode, setRecCode] = useState<string>("");
  const [recNewPwd, setRecNewPwd] = useState<string>("");
  const [recConfirmPwd, setRecConfirmPwd] = useState<string>("");

  useEffect(() => {
    if (initialPendingLink?.needsAccountLink) {
      setPendingLink(initialPendingLink);
    }
  }, [initialPendingLink]);

  useEffect(() => {
    if (googleGateEmail && !recIdentifier) {
      setRecIdentifier(googleGateEmail);
    }
  }, [googleGateEmail, recIdentifier]);

  if (!open) return null;

  const handleSso = async (provider: EmployeeOAuthProvider) => {
    setError("");
    setInfoMsg("");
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
    setInfoMsg("");
    setLoadingProvider("password");
    const result = await signInEmployeeWithPassword(empId, password, visitId);
    setLoadingProvider(null);
    if (result.requires2faActivation && result.pending2faToken) {
      setPending2fa(result);
      setTwoFaTab(result.hasEmail && result.resendConfigured ? "email_otp" : "totp");
      setOtpCode("");
      setEmailOtpSent(false);
      setTotpSecret("");
      setTotpSvg("");
      setView("first_2fa");
      return;
    }
    if (!result.success) {
      setError(result.error || "بيانات الدخول غير صحيحة.");
      return;
    }
    setEmpId("");
    setPassword("");
    onAuthenticated(result);
    onClose();
  };

  const handleSendFirstEmailOtp = async () => {
    if (!pending2fa?.pending2faToken) return;
    setError("");
    setInfoMsg("");
    setLoadingProvider("send_otp");
    const res = await sendFirstLoginEmailOtp(pending2fa.pending2faToken);
    setLoadingProvider(null);
    if (!res.success) {
      setError(res.error || "تعذر إرسال رمز التحقق.");
      return;
    }
    if (res.sent) {
      setEmailOtpSent(true);
      setInfoMsg(`تم إرسال كود التحقق (6 أرقام) إلى ${res.maskedEmail || "بريدك الإلكتروني"}.`);
    } else {
      setInfoMsg(res.warning || "مفتاح Resend غير مضبوط بعد — يمكنك التفعيل عبر تطبيق المصادقة Google Authenticator.");
    }
  };

  const handleSetupTotp = async () => {
    if (!pending2fa?.pending2faToken) return;
    setError("");
    setInfoMsg("");
    setLoadingProvider("setup_totp");
    const res = await setupTotp2fa(pending2fa.pending2faToken);
    setLoadingProvider(null);
    if (!res.success || !res.secret || !res.otpauthUri) {
      setError(res.error || "تعذر إعداد تطبيق المصادقة.");
      return;
    }
    setTotpSecret(res.secret);
    setTotpSvg(renderOtpAuthQrSvg(res.otpauthUri, 180));
  };

  const handleVerifyFirst2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pending2fa?.pending2faToken || !otpCode.trim()) return;
    setError("");
    setLoadingProvider("verify_2fa");
    const res = await verify2faActivation({
      method: twoFaTab,
      code: otpCode.trim(),
      pending2faToken: pending2fa.pending2faToken,
      visitId,
    });
    setLoadingProvider(null);
    if (!res.success || !res.snapshot) {
      setError(res.error || "رمز التحقق غير صحيح.");
      return;
    }
    const authRes: OAuthExchangeResult = {
      success: true,
      provider: "password",
      snapshot: res.snapshot,
      token: res.token,
      adminToken: res.adminToken,
    };
    if (Array.isArray(res.backupCodes) && res.backupCodes.length > 0) {
      setBackupCodes(res.backupCodes);
      setCompleted2faResult(authRes);
      setView("backup_codes");
      return;
    }
    onAuthenticated(authRes);
    onClose();
  };

  const handleRecoveryRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setInfoMsg("");
    setLoadingProvider("rec_req");
    const res = await requestEmployeeRecovery(recIdentifier);
    setLoadingProvider(null);
    if (!res.success) {
      setError(res.error || "تعذر العثور على الحساب.");
      return;
    }
    setRecHasTotp(Boolean(res.hasTotp));
    setRecMaskedEmail(res.maskedEmail || "");
    setRecMethod(res.sent ? "email_otp" : res.hasTotp ? "totp" : "email_otp");
    setInfoMsg(
      res.sent
        ? `تم إرسال الرقم الوظيفي (اسم المستخدم) وكود إعادة الضبط إلى ${res.maskedEmail}.`
        : res.warning || "يمكنك إتمام الاستعادة عبر تطبيق Google Authenticator إن كان مفعلاً."
    );
    setView("recovery_confirm");
  };

  const handleRecoveryConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setLoadingProvider("rec_confirm");
    const res = await confirmEmployeeRecovery({
      identifier: recIdentifier,
      method: recMethod,
      code: recCode.trim(),
      newPassword: recNewPwd,
      confirmPassword: recConfirmPwd,
    });
    setLoadingProvider(null);
    if (!res.success) {
      setError(res.error || "تعذر إعادة ضبط كلمة المرور.");
      return;
    }
    if (res.emp_id) setEmpId(res.emp_id);
    setPassword("");
    setRecCode("");
    setRecNewPwd("");
    setRecConfirmPwd("");
    setInfoMsg(res.message || "تم تحديث كلمة المرور بنجاح. سجّل دخولك الآن.");
    setView("login");
    setMode("password");
  };

  const copyText = (text: string) => {
    try {
      void navigator.clipboard.writeText(text);
    } catch {}
  };

  return (
    <div
      dir="rtl"
      className="fixed inset-0 z-50 bg-slate-950/65 backdrop-blur-sm flex items-end sm:items-center justify-center p-0 sm:p-4 overflow-y-auto"
      role="dialog"
      aria-modal="true"
      aria-labelledby="employee-auth-title"
    >
      <div className="w-full sm:max-w-md bg-white dark:bg-slate-900 rounded-t-3xl sm:rounded-3xl shadow-2xl border border-slate-200 dark:border-slate-700 overflow-hidden my-auto">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-100 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <div className="w-10 h-10 rounded-2xl bg-sky-50 dark:bg-sky-900/40 text-sky-600 dark:text-sky-400 flex items-center justify-center">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <h2 id="employee-auth-title" className="text-base font-black text-slate-900 dark:text-white">
                {view === "first_2fa"
                  ? "تفعيل التحقق الثنائي (2FA) لأول مرة"
                  : view === "backup_codes"
                    ? "رموز الطوارئ الاحتياطية"
                    : view === "recovery_req" || view === "recovery_confirm"
                      ? "استعادة كلمة المرور والرقم الوظيفي"
                      : pendingLink
                        ? "ربط حسابك مرة واحدة"
                        : "دخول الموظفين بالرقم الوظيفي"}
              </h2>
              <p className="text-[11px] font-bold text-slate-500 dark:text-slate-400">
                TechnoLabs v4.1 • مستشفى الحياة أبها
              </p>
            </div>
          </div>
          {!mandatory && (
            <button
              type="button"
              onClick={onClose}
              aria-label="إغلاق"
              className="w-9 h-9 rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-500 hover:text-slate-800 dark:hover:text-white flex items-center justify-center cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>

        <div className="p-5 space-y-4">
          {googleGateEmail && (
            <div className="px-3 py-2 rounded-xl bg-sky-50 dark:bg-sky-950/40 border border-sky-200 dark:border-sky-800 flex items-center justify-between gap-2 text-xs">
              <div className="min-w-0">
                <div className="text-[10px] font-bold text-sky-700 dark:text-sky-300">
                  تم التحقق وحفظ الجهاز عبر Google
                </div>
                <div className="font-mono font-bold text-slate-900 dark:text-white truncate" dir="ltr">
                  {googleGateEmail}
                </div>
                {googleGateName && (
                  <div className="text-[10px] text-slate-500 truncate">{googleGateName}</div>
                )}
              </div>
              {onSwitchGoogleAccount && (
                <button
                  type="button"
                  onClick={onSwitchGoogleAccount}
                  className="text-[11px] font-bold text-sky-700 dark:text-sky-300 hover:underline shrink-0 cursor-pointer"
                >
                  تبديل
                </button>
              )}
            </div>
          )}

          {infoMsg && (
            <div className="p-3 rounded-xl bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 text-xs font-bold text-emerald-800 dark:text-emerald-200 text-center">
              {infoMsg}
            </div>
          )}

          {error && (
            <div className="p-3 rounded-xl bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-800 text-xs font-bold text-rose-700 dark:text-rose-300 text-center">
              {error}
            </div>
          )}

          {/* VIEW: First-login Dual 2FA Activation */}
          {view === "first_2fa" && pending2fa && (
            <div className="space-y-4">
              <p className="text-xs font-semibold text-slate-600 dark:text-slate-300 leading-relaxed">
                مرحباً <strong>{pending2fa.name}</strong> ({pending2fa.emp_id}) — لحماية حسابك، فعّل التحقق الثنائي بأحد الخيارين المجانيين:
              </p>
              <div className="grid grid-cols-2 gap-1 p-1 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs font-black">
                <button
                  type="button"
                  onClick={() => {
                    setTwoFaTab("email_otp");
                    setError("");
                  }}
                  className={`py-2 rounded-lg flex items-center justify-center gap-1 cursor-pointer ${
                    twoFaTab === "email_otp"
                      ? "bg-white dark:bg-slate-900 text-sky-700 dark:text-sky-300 shadow-xs"
                      : "text-slate-500"
                  }`}
                >
                  <Mail className="w-3.5 h-3.5" />
                  <span>كود الإيميل</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setTwoFaTab("totp");
                    setError("");
                    if (!totpSecret) void handleSetupTotp();
                  }}
                  className={`py-2 rounded-lg flex items-center justify-center gap-1 cursor-pointer ${
                    twoFaTab === "totp"
                      ? "bg-white dark:bg-slate-900 text-sky-700 dark:text-sky-300 shadow-xs"
                      : "text-slate-500"
                  }`}
                >
                  <QrCode className="w-3.5 h-3.5" />
                  <span>تطبيق المصادقة</span>
                </button>
              </div>

              {twoFaTab === "email_otp" ? (
                <div className="space-y-2.5 text-center">
                  <div className="text-xs text-slate-600 dark:text-slate-300">
                    سيصل رمز من 6 أرقام إلى:{" "}
                    <span className="font-mono font-bold" dir="ltr">
                      {pending2fa.maskedEmail || "غير مرتبط"}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleSendFirstEmailOtp()}
                    disabled={loadingProvider === "send_otp"}
                    className="w-full h-10 rounded-xl bg-slate-900 dark:bg-sky-700 text-white text-xs font-black flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60"
                  >
                    {loadingProvider === "send_otp" && <Loader2 className="w-4 h-4 animate-spin" />}
                    <span>{emailOtpSent ? "إعادة إرسال الرمز للإيميل" : "إرسال كود التفعيل إلى إيميلي"}</span>
                  </button>
                </div>
              ) : (
                <div className="space-y-2.5 text-center">
                  <p className="text-[11px] font-semibold text-slate-600 dark:text-slate-300">
                    امسح الباركود بتطبيق <strong>Google Authenticator</strong> أو <strong>Apple Passwords</strong>:
                  </p>
                  {totpSvg && (
                    <div
                      className="mx-auto w-[180px] h-[180px] p-1 rounded-xl border border-slate-200 bg-white flex items-center justify-center"
                      dangerouslySetInnerHTML={{ __html: totpSvg }}
                    />
                  )}
                  {totpSecret && (
                    <div className="flex items-center justify-center gap-2 bg-slate-100 dark:bg-slate-800 rounded-xl px-3 py-2">
                      <span className="font-mono text-[11px] font-bold tracking-wider break-all" dir="ltr">
                        {totpSecret}
                      </span>
                      <button
                        type="button"
                        onClick={() => copyText(totpSecret)}
                        className="text-sky-600 hover:text-sky-800 cursor-pointer shrink-0"
                        title="نسخ المفتاح"
                      >
                        <Copy className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  )}
                  {!totpSecret && (
                    <button
                      type="button"
                      onClick={() => void handleSetupTotp()}
                      className="px-4 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs font-bold cursor-pointer"
                    >
                      توليد باركود المصادقة
                    </button>
                  )}
                </div>
              )}

              <form onSubmit={handleVerifyFirst2fa} className="space-y-3">
                <input
                  type="text"
                  inputMode="numeric"
                  required
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value)}
                  placeholder="أدخل الرمز المكون من 6 أرقام"
                  dir="ltr"
                  maxLength={8}
                  className="w-full h-12 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 text-center text-lg font-mono font-black tracking-widest text-slate-900 dark:text-white"
                />
                <button
                  type="submit"
                  disabled={loadingProvider === "verify_2fa"}
                  className="w-full h-11 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-sm font-black flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60"
                >
                  {loadingProvider === "verify_2fa" && <Loader2 className="w-4 h-4 animate-spin" />}
                  <span>تفعيل الحساب والدخول للنظام</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setView("login");
                    setError("");
                    setInfoMsg("");
                  }}
                  className="w-full text-xs font-bold text-slate-500 hover:text-slate-800 cursor-pointer"
                >
                  رجوع لتسجيل الدخول
                </button>
              </form>
            </div>
          )}

          {/* VIEW: Backup Codes */}
          {view === "backup_codes" && (
            <div className="space-y-4">
              <p className="text-xs font-bold text-amber-800 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800 rounded-xl p-3">
                احتفظ بهذه الرموز الاحتياطية في مكان آمن — تُستخدم لاستعادة حسابك عند فقدان تطبيق المصادقة.
              </p>
              <div className="grid grid-cols-2 gap-2 font-mono text-xs font-black text-center" dir="ltr">
                {backupCodes.map((c) => (
                  <div key={c} className="p-2 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
                    {c}
                  </div>
                ))}
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => {
                    copyText(backupCodes.join("\n"));
                    setInfoMsg("تم نسخ الرموز الاحتياطية.");
                  }}
                  className="px-4 h-11 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs font-bold flex items-center gap-1.5 cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                  <span>نسخ الكل</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    if (completed2faResult) onAuthenticated(completed2faResult);
                    onClose();
                  }}
                  className="flex-1 h-11 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-sm font-black cursor-pointer"
                >
                  حفظت الرموز — متابعة الدخول
                </button>
              </div>
            </div>
          )}

          {/* VIEW: Recovery Request */}
          {view === "recovery_req" && (
            <form onSubmit={handleRecoveryRequest} className="space-y-3">
              <p className="text-xs font-semibold text-slate-600 dark:text-slate-300 leading-relaxed">
                أدخل بريد <strong>Google</strong> المرتبط بحسابك أو رقمك الوظيفي — سيصلك إيميل يحتوي على{" "}
                <strong>الرقم الوظيفي (اسم المستخدم)</strong> و<strong>كود إعادة ضبط كلمة المرور</strong>.
              </p>
              <input
                type="text"
                required
                value={recIdentifier}
                onChange={(e) => setRecIdentifier(e.target.value)}
                placeholder="email@gmail.com أو الرقم الوظيفي"
                dir="ltr"
                className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 text-center text-sm font-bold text-slate-900 dark:text-white"
              />
              <button
                type="submit"
                disabled={loadingProvider === "rec_req"}
                className="w-full h-11 rounded-xl bg-sky-600 hover:bg-sky-700 text-white text-sm font-black flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60"
              >
                {loadingProvider === "rec_req" && <Loader2 className="w-4 h-4 animate-spin" />}
                <span>إرسال الرقم الوظيفي وكود إعادة الضبط</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setView("login");
                  setError("");
                  setInfoMsg("");
                }}
                className="w-full text-xs font-bold text-slate-500 hover:text-slate-800 cursor-pointer"
              >
                رجوع لتسجيل الدخول
              </button>
            </form>
          )}

          {/* VIEW: Recovery Confirm */}
          {view === "recovery_confirm" && (
            <form onSubmit={handleRecoveryConfirm} className="space-y-3">
              <div className="grid grid-cols-2 gap-1 p-1 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs font-black">
                <button
                  type="button"
                  onClick={() => setRecMethod("email_otp")}
                  className={`py-2 rounded-lg cursor-pointer ${
                    recMethod === "email_otp" ? "bg-white dark:bg-slate-900 text-sky-700 shadow-xs" : "text-slate-500"
                  }`}
                >
                  كود الإيميل {recMaskedEmail ? "✓" : ""}
                </button>
                <button
                  type="button"
                  disabled={!recHasTotp}
                  onClick={() => setRecMethod("totp")}
                  className={`py-2 rounded-lg cursor-pointer disabled:opacity-40 ${
                    recMethod === "totp" ? "bg-white dark:bg-slate-900 text-sky-700 shadow-xs" : "text-slate-500"
                  }`}
                >
                  تطبيق المصادقة
                </button>
              </div>
              <input
                type="text"
                inputMode="numeric"
                required
                value={recCode}
                onChange={(e) => setRecCode(e.target.value)}
                placeholder="رمز التحقق (6 أرقام)"
                dir="ltr"
                className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 text-center text-base font-mono font-black tracking-widest"
              />
              <input
                type="password"
                required
                minLength={8}
                value={recNewPwd}
                onChange={(e) => setRecNewPwd(e.target.value)}
                placeholder="كلمة المرور الجديدة (8 خانات فأكثر)"
                dir="ltr"
                className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 text-center text-sm font-bold"
              />
              <input
                type="password"
                required
                minLength={8}
                value={recConfirmPwd}
                onChange={(e) => setRecConfirmPwd(e.target.value)}
                placeholder="تأكيد كلمة المرور الجديدة"
                dir="ltr"
                className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 text-center text-sm font-bold"
              />
              <button
                type="submit"
                disabled={loadingProvider === "rec_confirm"}
                className="w-full h-11 rounded-xl bg-emerald-600 hover:bg-emerald-700 text-white text-sm font-black flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60"
              >
                {loadingProvider === "rec_confirm" && <Loader2 className="w-4 h-4 animate-spin" />}
                <span>تأكيد وحفظ كلمة المرور الجديدة</span>
              </button>
              <button
                type="button"
                onClick={() => setView("login")}
                className="w-full text-xs font-bold text-slate-500 hover:text-slate-800 cursor-pointer"
              >
                رجوع لتسجيل الدخول
              </button>
            </form>
          )}

          {/* VIEW: Standard Login / OAuth Link */}
          {view === "login" && (
            <>
              {!googleGateEmail && (
                <div className="p-3 rounded-2xl bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 flex items-start gap-2.5">
                  <Smartphone className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                  <p className="text-xs font-bold text-emerald-900 dark:text-emerald-200 leading-relaxed">
                    تُحفظ جلستك تلقائياً على جهازك لمدة سنة (تُجدّد تلقائياً) ولن تحتاج لإعادة تسجيل الدخول مرة أخرى.
                  </p>
                </div>
              )}

              {pendingLink ? (
                <form onSubmit={handleLinkSubmit} className="space-y-3">
                  <div className="p-3 rounded-xl bg-sky-50 dark:bg-sky-950/40 border border-sky-200 dark:border-sky-800 text-xs font-semibold text-sky-900 dark:text-sky-200">
                    <div className="flex items-center gap-1.5 font-black mb-1">
                      <CheckCircle2 className="w-4 h-4 text-sky-600" />
                      <span>تم التحقق من حساب {pendingLink.provider === "apple" ? "Apple" : "Google"}</span>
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
                  <input
                    type="text"
                    required
                    value={empId}
                    onChange={(e) => setEmpId(e.target.value)}
                    placeholder="الرقم الوظيفي (مثال: 32726)"
                    dir="ltr"
                    className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 text-center text-base font-bold text-slate-900 dark:text-white"
                  />
                  <input
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="كلمة مرور النظام"
                    dir="ltr"
                    className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3 text-center text-base font-bold text-slate-900 dark:text-white"
                  />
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
                  </div>

                  {mode === "sso" ? (
                    <div className="space-y-2.5">
                      <button
                        type="button"
                        disabled={loadingProvider !== null}
                        onClick={() => void handleSso("apple")}
                        className="w-full h-12 rounded-2xl bg-black hover:bg-slate-900 dark:bg-white dark:hover:bg-slate-100 text-white dark:text-black text-sm font-black flex items-center justify-center gap-2.5 shadow-sm transition cursor-pointer disabled:opacity-60"
                      >
                        {loadingProvider === "apple" ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
                        <span>المتابعة عبر Apple</span>
                      </button>

                      <button
                        type="button"
                        disabled={loadingProvider !== null}
                        onClick={() => void handleSso("google")}
                        className="w-full h-12 rounded-2xl bg-white hover:bg-slate-50 border border-slate-300 text-slate-900 text-sm font-black flex items-center justify-center gap-2.5 shadow-sm transition cursor-pointer disabled:opacity-60"
                      >
                        {loadingProvider === "google" ? <Loader2 className="w-4 h-4 animate-spin text-sky-600" /> : null}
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

                      <div className="pt-1 text-center">
                        <button
                          type="button"
                          onClick={() => {
                            setError("");
                            setInfoMsg("");
                            setView("recovery_req");
                          }}
                          className="text-xs font-bold text-sky-700 dark:text-sky-400 hover:underline cursor-pointer"
                        >
                          نسيت كلمة المرور أو الرقم الوظيفي؟
                        </button>
                      </div>
                    </form>
                  )}
                </>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
