import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  CheckCircle2,
  Clock,
  KeyRound,
  Loader2,
  Mail,
  RefreshCw,
  Search,
  Shield,
  ShieldCheck,
  Smartphone,
  Trash2,
  UserCheck,
  Users,
  X,
} from "lucide-react";
import type { AdminSecurityOverview } from "../../shared/securityAnalytics";

interface AdminSecurityVisitsPanelProps {
  adminToken: string;
  onAuthExpired?: () => void;
  onShowBanner?: (msg: string, tone?: "success" | "error" | "info") => void;
}

type SubTab = "accounts" | "visits" | "devices" | "resend";

export function AdminSecurityVisitsPanel({
  adminToken,
  onAuthExpired,
  onShowBanner,
}: AdminSecurityVisitsPanelProps) {
  const [subTab, setSubTab] = useState<SubTab>("accounts");
  const [data, setData] = useState<AdminSecurityOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyKey, setBusyKey] = useState<string>("");
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [accountFilter, setAccountFilter] = useState<"all" | "online" | "activated" | "unactivated">("all");
  const [visitFilter, setVisitFilter] = useState<"all" | "online" | "today">("all");

  // Direct password reset modal state
  const [resetTarget, setResetTarget] = useState<{ emp_id: string; name: string; email: string } | null>(null);
  const [newPassword, setNewPassword] = useState("");
  const [notifyEmail, setNotifyEmail] = useState(true);

  // Resend test email state
  const [testEmail, setTestEmail] = useState("alalkmy777@gmail.com");
  const [testStatus, setTestStatus] = useState<{ ok: boolean; msg: string } | null>(null);

  const authHeaders = useCallback(
    (json = false): Record<string, string> => ({
      ...(json ? { "Content-Type": "application/json" } : {}),
      ...(adminToken ? { "x-admin-token": adminToken } : {}),
    }),
    [adminToken]
  );

  const fetchOverview = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    setError("");
    try {
      const res = await fetch("/api/admin/security/overview", {
        method: "GET",
        credentials: "include",
        cache: "no-store",
        headers: authHeaders(false),
      });
      if (res.status === 401 || res.status === 403) {
        onAuthExpired?.();
        return;
      }
      const json = (await res.json().catch(() => ({}))) as AdminSecurityOverview & {
        success?: boolean;
        error?: string;
      };
      if (!res.ok || !json.success) {
        setError(json.error || "تعذر تحميل بيانات الأمان والزيارات.");
        return;
      }
      setData({
        stats: json.stats,
        accounts: json.accounts || [],
        visitLogs: json.visitLogs || [],
        trustedDevices: json.trustedDevices || [],
      });
    } catch {
      setError("تعذر الاتصال بالخادم.");
    } finally {
      if (!silent) setLoading(false);
    }
  }, [authHeaders, onAuthExpired]);

  useEffect(() => {
    void fetchOverview(false);
    const timer = window.setInterval(() => {
      void fetchOverview(true);
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [fetchOverview]);

  const runAction = async (
    key: string,
    payload: Record<string, unknown>,
    successMsg: string
  ): Promise<boolean> => {
    setBusyKey(key);
    try {
      const res = await fetch("/api/admin/security/action", {
        method: "POST",
        credentials: "include",
        headers: authHeaders(true),
        body: JSON.stringify(payload),
      });
      if (res.status === 401 || res.status === 403) {
        onAuthExpired?.();
        return false;
      }
      const json = (await res.json().catch(() => ({}))) as {
        success?: boolean;
        message?: string;
        error?: string;
        sent?: boolean;
      };
      if (!res.ok || !json.success) {
        onShowBanner?.(json.error || "تعذر تنفيذ الإجراء.", "error");
        return false;
      }
      onShowBanner?.(json.message || successMsg, "success");
      await fetchOverview(true);
      return true;
    } catch {
      onShowBanner?.("تعذر الاتصال بالخادم.", "error");
      return false;
    } finally {
      setBusyKey("");
    }
  };

  const handleDirectPasswordReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetTarget || newPassword.trim().length < 6) {
      onShowBanner?.("كلمة المرور يجب أن لا تقل عن 6 خانات.", "error");
      return;
    }
    const ok = await runAction(
      `pwd_${resetTarget.emp_id}`,
      {
        action: "reset_password_direct",
        emp_id: resetTarget.emp_id,
        newPassword: newPassword.trim(),
        notifyEmail,
      },
      `تم تغيير كلمة مرور الموظف (${resetTarget.emp_id}) بنجاح.`
    );
    if (ok) {
      setResetTarget(null);
      setNewPassword("");
    }
  };

  const handleTestResend = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyKey("test_resend");
    setTestStatus(null);
    try {
      const res = await fetch("/api/admin/security/action", {
        method: "POST",
        credentials: "include",
        headers: authHeaders(true),
        body: JSON.stringify({ action: "test_resend_email", recipientEmail: testEmail.trim() }),
      });
      if (res.status === 401 || res.status === 403) {
        onAuthExpired?.();
        return;
      }
      const json = (await res.json().catch(() => ({}))) as {
        sent?: boolean;
        configured?: boolean;
        messageId?: string;
        error?: string;
      };
      if (json.sent) {
        setTestStatus({
          ok: true,
          msg: `تم الإرسال بنجاح من noreply@technolabs.online! (معرّف الرسالة: ${json.messageId || "OK"})`,
        });
        await fetchOverview(true);
      } else {
        setTestStatus({
          ok: false,
          msg: !json.configured
            ? "مفتاح RESEND_API_KEY غير مضاف بعد في Cloudflare Pages. اتبع الخطوات بالأسفل لإضافته."
            : `فشل الإرسال: ${json.error || "خطأ غير معروف"}`,
        });
      }
    } catch {
      setTestStatus({ ok: false, msg: "تعذر الاتصال بالخادم." });
    } finally {
      setBusyKey("");
    }
  };

  const filteredAccounts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (data?.accounts || []).filter((a) => {
      if (accountFilter === "online" && !a.onlineNow) return false;
      if (accountFilter === "activated" && !a.activated) return false;
      if (accountFilter === "unactivated" && a.activated) return false;
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        a.emp_id.toLowerCase().includes(q) ||
        a.googleEmail.toLowerCase().includes(q) ||
        a.section.toLowerCase().includes(q)
      );
    });
  }, [data, search, accountFilter]);

  const filteredVisits = useMemo(() => {
    const q = search.trim().toLowerCase();
    const today = new Date().toISOString().slice(0, 10);
    return (data?.visitLogs || []).filter((v) => {
      if (visitFilter === "online" && !v.onlineNow) return false;
      if (visitFilter === "today" && !String(v.startedAt || "").startsWith(today)) return false;
      if (!q) return true;
      return (
        v.googleEmail.toLowerCase().includes(q) ||
        v.empId.toLowerCase().includes(q) ||
        v.empName.toLowerCase().includes(q) ||
        v.deviceName.toLowerCase().includes(q)
      );
    });
  }, [data, search, visitFilter]);

  const stats = data?.stats;

  return (
    <div dir="rtl" className="space-y-5">
      {/* Header Row */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-lg font-black text-slate-900 dark:text-white flex items-center gap-2">
            <Shield className="w-5 h-5 text-sky-600" />
            <span>مركز الأمان والزيارات والتحقق الثنائي (2FA)</span>
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            متابعة إيميل Google + الرقم الوظيفي + مدة كل زيارة + الحسابات المفعّلة والنشطة + تجاوز الأدمن الكامل
          </p>
        </div>
        <button
          type="button"
          onClick={() => void fetchOverview(false)}
          disabled={loading}
          className="inline-flex items-center justify-center gap-2 px-3.5 py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 text-xs font-bold text-slate-700 dark:text-slate-200 hover:bg-slate-50 cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          <span>تحديث الآن</span>
        </button>
      </div>

      {error && (
        <div className="p-3 rounded-xl bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-800 text-xs font-bold text-rose-700 dark:text-rose-300">
          {error}
        </div>
      )}

      {/* Top KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="p-4 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs font-bold text-slate-500 dark:text-slate-400 mb-1">
            <span>الحسابات المفعّلة (2FA)</span>
            <UserCheck className="w-4 h-4 text-emerald-600" />
          </div>
          <div className="text-2xl font-black text-slate-900 dark:text-white tabular-nums">
            {stats?.activatedCount ?? "—"} <span className="text-sm font-bold text-slate-400">/ {stats?.totalStaff ?? "—"}</span>
          </div>
          <div className="text-[11px] font-semibold text-slate-500 mt-1">
            إيميل: {stats?.emailOtpCount ?? 0} • تطبيق مصادقة: {stats?.totpCount ?? 0}
          </div>
        </div>

        <div className="p-4 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs font-bold text-slate-500 dark:text-slate-400 mb-1">
            <span>الحسابات النشطة الآن</span>
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 animate-pulse" />
          </div>
          <div className="text-2xl font-black text-emerald-700 dark:text-emerald-400 tabular-nums">
            {stats?.onlineCount ?? "—"}
          </div>
          <div className="text-[11px] font-semibold text-slate-500 mt-1">
            أجهزة Google المحفوظة: {stats?.trustedDevicesCount ?? 0}
          </div>
        </div>

        <div className="p-4 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs font-bold text-slate-500 dark:text-slate-400 mb-1">
            <span>سجل الزيارات</span>
            <Clock className="w-4 h-4 text-sky-600" />
          </div>
          <div className="text-2xl font-black text-slate-900 dark:text-white tabular-nums">
            {stats?.visitsToday ?? "—"} <span className="text-xs font-bold text-slate-400">اليوم</span>
          </div>
          <div className="text-[11px] font-semibold text-slate-500 mt-1">
            الإجمالي: {stats?.totalVisits ?? 0} • نشط الآن: {stats?.activeVisitsNow ?? 0}
          </div>
        </div>

        <div className="p-4 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs font-bold text-slate-500 dark:text-slate-400 mb-1">
            <span>بريد Resend (3,000/شهر)</span>
            <Mail className={`w-4 h-4 ${stats?.resendConfigured ? "text-emerald-600" : "text-amber-500"}`} />
          </div>
          <div className={`text-sm font-black mt-1 ${stats?.resendConfigured ? "text-emerald-700 dark:text-emerald-400" : "text-amber-700 dark:text-amber-400"}`}>
            {stats?.resendConfigured ? "متصل وجاهز ✓" : "بانتظار مفتاح API"}
          </div>
          <div className="text-[10px] font-mono text-slate-500 mt-1 truncate" dir="ltr">
            noreply@technolabs.online
          </div>
        </div>
      </div>

      {/* Sub-tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-1.5 bg-slate-100 dark:bg-slate-800/80 p-1 rounded-2xl">
          {[
            { id: "accounts" as const, label: "الموظفون والحسابات", icon: <Users className="w-3.5 h-3.5" /> },
            { id: "visits" as const, label: "سجل الزيارات والمدة", icon: <Clock className="w-3.5 h-3.5" /> },
            { id: "devices" as const, label: "أجهزة Google المحفوظة", icon: <Smartphone className="w-3.5 h-3.5" /> },
            { id: "resend" as const, label: "إعداد noreply (Resend)", icon: <Mail className="w-3.5 h-3.5" /> },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setSubTab(tab.id)}
              className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-extrabold cursor-pointer transition ${
                subTab === tab.id
                  ? "bg-white dark:bg-slate-900 text-sky-700 dark:text-sky-300 shadow-xs"
                  : "text-slate-600 dark:text-slate-400 hover:text-slate-900"
              }`}
            >
              {tab.icon}
              <span>{tab.label}</span>
            </button>
          ))}
        </div>

        {(subTab === "accounts" || subTab === "visits") && (
          <div className="relative flex-1 sm:max-w-xs">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute right-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="بحث بالإيميل، الرقم الوظيفي، الاسم..."
              className="w-full h-9 pr-9 pl-3 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-semibold text-slate-900 dark:text-white"
            />
          </div>
        )}
      </div>

      {/* Sub-tab 1: Accounts */}
      {subTab === "accounts" && (
        <div className="space-y-3">
          <div className="flex flex-wrap gap-1.5 text-[11px] font-bold">
            {[
              { id: "all" as const, label: "الكل" },
              { id: "online" as const, label: "نشط الآن" },
              { id: "activated" as const, label: "مفعّل (2FA)" },
              { id: "unactivated" as const, label: "غير مفعّل" },
            ].map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setAccountFilter(f.id)}
                className={`px-3 py-1 rounded-full border cursor-pointer ${
                  accountFilter === f.id
                    ? "bg-sky-600 text-white border-sky-600"
                    : "bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700"
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>

          <div className="overflow-x-auto rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
            <table className="w-full text-xs text-right">
              <thead className="bg-slate-50 dark:bg-slate-800/80 text-slate-600 dark:text-slate-300 font-extrabold border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-3 py-3">الموظف والرقم الوظيفي</th>
                  <th className="px-3 py-3">إيميل Google المرتبط</th>
                  <th className="px-3 py-3">الحالة / التفعيل</th>
                  <th className="px-3 py-3">2FA</th>
                  <th className="px-3 py-3">الزيارات / المدة</th>
                  <th className="px-3 py-3">إجراءات الأدمن</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {filteredAccounts.map((acc) => (
                  <tr key={acc.emp_id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="px-3 py-3">
                      <div className="font-black text-slate-900 dark:text-white flex items-center gap-1.5">
                        {acc.onlineNow && <span className="w-2 h-2 rounded-full bg-emerald-500" title="نشط الآن" />}
                        <span>{acc.name}</span>
                      </div>
                      <div className="font-mono text-[11px] text-sky-700 dark:text-sky-400" dir="ltr">
                        ID: {acc.emp_id} {acc.section ? `• ${acc.section}` : ""}
                      </div>
                    </td>
                    <td className="px-3 py-3 font-mono text-[11px] text-slate-700 dark:text-slate-300" dir="ltr">
                      {acc.googleEmail || <span className="text-slate-400 font-sans">لم يُربط بعد</span>}
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap gap-1">
                        {acc.onlineNow && (
                          <span className="px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300 text-[10px] font-black">
                            نشط الآن
                          </span>
                        )}
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-black ${
                            acc.activated
                              ? "bg-sky-100 text-sky-800 dark:bg-sky-950/60 dark:text-sky-300"
                              : "bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-300"
                          }`}
                        >
                          {acc.activated ? "مفعّل ✓" : "بانتظار 2FA"}
                        </span>
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap gap-1 text-[10px] font-bold">
                        {acc.emailOtpEnabled && (
                          <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                            Email
                          </span>
                        )}
                        {acc.totpEnabled && (
                          <span className="px-1.5 py-0.5 rounded bg-indigo-100 dark:bg-indigo-950/60 text-indigo-700 dark:text-indigo-300">
                            TOTP
                          </span>
                        )}
                        {!acc.emailOtpEnabled && !acc.totpEnabled && (
                          <span className="text-slate-400">—</span>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-3">
                      <div className="font-bold text-slate-800 dark:text-slate-200">{acc.totalVisits} زيارة</div>
                      <div className="text-[10px] text-slate-500">{acc.totalDurationLabel}</div>
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex flex-wrap gap-1">
                        <button
                          type="button"
                          onClick={() => {
                            setResetTarget({ emp_id: acc.emp_id, name: acc.name, email: acc.googleEmail });
                            setNewPassword("");
                          }}
                          className="px-2 py-1 rounded-lg bg-sky-50 dark:bg-sky-950/60 text-sky-700 dark:text-sky-300 border border-sky-200 dark:border-sky-800 text-[10px] font-black flex items-center gap-1 cursor-pointer"
                          title="إعادة ضبط كلمة المرور فوراً"
                        >
                          <KeyRound className="w-3 h-3" />
                          <span>كلمة مرور</span>
                        </button>

                        {acc.googleEmail && acc.emp_id !== "32726" && (
                          <button
                            type="button"
                            disabled={busyKey === `mail_${acc.emp_id}`}
                            onClick={() =>
                              void runAction(
                                `mail_${acc.emp_id}`,
                                { action: "send_reset_email", emp_id: acc.emp_id },
                                `تم إرسال رمز إعادة الضبط إلى ${acc.googleEmail}`
                              )
                            }
                            className="px-2 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 text-[10px] font-bold flex items-center gap-1 cursor-pointer"
                            title="إرسال إيميل استعادة"
                          >
                            <Mail className="w-3 h-3" />
                            <span>إيميل</span>
                          </button>
                        )}

                        {acc.emp_id !== "32726" && (
                          <>
                            <button
                              type="button"
                              disabled={busyKey === `act_${acc.emp_id}`}
                              onClick={() =>
                                void runAction(
                                  `act_${acc.emp_id}`,
                                  { action: "toggle_activated", emp_id: acc.emp_id, activated: !acc.activated },
                                  acc.activated ? "تم إلغاء تفعيل الحساب." : "تم تفعيل الحساب يدوياً."
                                )
                              }
                              className="px-2 py-1 rounded-lg bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800 text-[10px] font-bold cursor-pointer"
                            >
                              {acc.activated ? "إلغاء التفعيل" : "تفعيل"}
                            </button>
                            <button
                              type="button"
                              disabled={busyKey === `r2fa_${acc.emp_id}`}
                              onClick={() =>
                                void runAction(
                                  `r2fa_${acc.emp_id}`,
                                  { action: "reset_2fa", emp_id: acc.emp_id },
                                  "تم تصفير 2FA للموظف."
                                )
                              }
                              className="px-2 py-1 rounded-lg bg-amber-50 dark:bg-amber-950/50 text-amber-700 dark:text-amber-300 border border-amber-200 dark:border-amber-800 text-[10px] font-bold cursor-pointer"
                              title="تصفير التحقق الثنائي"
                            >
                              تصفير 2FA
                            </button>
                            {acc.trustedDevicesCount > 0 && (
                              <button
                                type="button"
                                disabled={busyKey === `rev_${acc.emp_id}`}
                                onClick={() =>
                                  void runAction(
                                    `rev_${acc.emp_id}`,
                                    { action: "revoke_google_device", emp_id: acc.emp_id },
                                    "تم إلغاء أجهزة Google الموثوقة لهذا الموظف."
                                  )
                                }
                                className="px-2 py-1 rounded-lg bg-rose-50 dark:bg-rose-950/50 text-rose-700 dark:text-rose-300 border border-rose-200 dark:border-rose-800 text-[10px] font-bold cursor-pointer"
                              >
                                طرد ({acc.trustedDevicesCount})
                              </button>
                            )}
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
                {filteredAccounts.length === 0 && (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                      لا توجد نتائج مطابقة للبحث.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Sub-tab 2: Visit Logs & Duration */}
      {subTab === "visits" && (
        <div className="space-y-3">
          <div className="flex flex-wrap gap-1.5 text-[11px] font-bold">
            {[
              { id: "all" as const, label: "جميع الزيارات" },
              { id: "today" as const, label: "زيارات اليوم" },
              { id: "online" as const, label: "نشطة الآن" },
            ].map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setVisitFilter(f.id)}
                className={`px-3 py-1 rounded-full border cursor-pointer ${
                  visitFilter === f.id
                    ? "bg-sky-600 text-white border-sky-600"
                    : "bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700"
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>

          <div className="overflow-x-auto rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
            <table className="w-full text-xs text-right">
              <thead className="bg-slate-50 dark:bg-slate-800/80 text-slate-600 dark:text-slate-300 font-extrabold border-b border-slate-200 dark:border-slate-800">
                <tr>
                  <th className="px-3 py-3">إيميل Google</th>
                  <th className="px-3 py-3">الموظف والرقم الوظيفي</th>
                  <th className="px-3 py-3">الجهاز والطريقة</th>
                  <th className="px-3 py-3">وقت الدخول</th>
                  <th className="px-3 py-3">مدة الزيارة</th>
                  <th className="px-3 py-3">الحالة</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {filteredVisits.map((v) => (
                  <tr key={v.visitId} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="px-3 py-3 font-mono text-[11px]" dir="ltr">
                      {v.googleEmail || "—"}
                    </td>
                    <td className="px-3 py-3">
                      <div className="font-bold text-slate-900 dark:text-white">{v.empName || v.googleName || "زائر بوابة"}</div>
                      {v.empId && (
                        <div className="font-mono text-[10px] text-sky-700 dark:text-sky-400" dir="ltr">
                          ID: {v.empId}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-3">
                      <div className="font-semibold text-slate-700 dark:text-slate-300">{v.deviceName}</div>
                      <div className="text-[10px] text-slate-400">
                        {v.authMethod === "admin_bypass"
                          ? "تجاوز الأدمن"
                          : v.authMethod === "trusted_device"
                            ? "جهاز محفوظ"
                            : "دخول Google جديد"}
                      </div>
                    </td>
                    <td className="px-3 py-3 text-[11px] font-mono text-slate-600 dark:text-slate-400" dir="ltr">
                      {v.startedAt ? new Date(v.startedAt).toLocaleString("en-GB") : "—"}
                    </td>
                    <td className="px-3 py-3 font-black text-sky-700 dark:text-sky-300">{v.durationLabel}</td>
                    <td className="px-3 py-3">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-black ${
                          v.onlineNow
                            ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300"
                            : "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400"
                        }`}
                      >
                        {v.onlineNow ? "نشط الآن" : "منتهية"}
                      </span>
                    </td>
                  </tr>
                ))}
                {filteredVisits.length === 0 && (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                      لا توجد زيارات مسجلة بعد.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Sub-tab 3: Trusted Google Devices */}
      {subTab === "devices" && (
        <div className="overflow-x-auto rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <table className="w-full text-xs text-right">
            <thead className="bg-slate-50 dark:bg-slate-800/80 text-slate-600 dark:text-slate-300 font-extrabold border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="px-3 py-3">إيميل Google</th>
                <th className="px-3 py-3">الرقم الوظيفي</th>
                <th className="px-3 py-3">اسم الجهاز</th>
                <th className="px-3 py-3">آخر نشاط</th>
                <th className="px-3 py-3">الحالة</th>
                <th className="px-3 py-3">إجراء</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {(data?.trustedDevices || []).map((d) => (
                <tr key={d.gateId}>
                  <td className="px-3 py-3 font-mono text-[11px]" dir="ltr">
                    {d.googleEmail}
                  </td>
                  <td className="px-3 py-3 font-mono text-[11px]" dir="ltr">
                    {d.empId || "—"}
                  </td>
                  <td className="px-3 py-3 font-semibold">{d.deviceName}</td>
                  <td className="px-3 py-3 font-mono text-[11px] text-slate-500" dir="ltr">
                    {d.lastSeenAt ? new Date(d.lastSeenAt).toLocaleString("en-GB") : "—"}
                  </td>
                  <td className="px-3 py-3">
                    <span
                      className={`px-2 py-0.5 rounded-full text-[10px] font-black ${
                        d.revoked
                          ? "bg-rose-100 text-rose-700"
                          : "bg-emerald-100 text-emerald-700"
                      }`}
                    >
                      {d.revoked ? "ملغي" : d.adminBypass ? "أدمن موثوق" : "محفوظ"}
                    </span>
                  </td>
                  <td className="px-3 py-3">
                    {!d.revoked && (
                      <button
                        type="button"
                        disabled={busyKey === `dev_${d.gateId}`}
                        onClick={() =>
                          void runAction(
                            `dev_${d.gateId}`,
                            { action: "revoke_google_device", gateId: d.gateId },
                            "تم إلغاء توثيق الجهاز — سيُطلب منه الدخول عبر Google مجدداً."
                          )
                        }
                        className="px-2.5 py-1 rounded-lg bg-rose-50 dark:bg-rose-950/60 text-rose-700 dark:text-rose-300 border border-rose-200 dark:border-rose-800 text-[10px] font-bold flex items-center gap-1 cursor-pointer"
                      >
                        <Trash2 className="w-3 h-3" />
                        <span>إلغاء التوثيق</span>
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {(data?.trustedDevices || []).length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                    لا توجد أجهزة موثوقة مسجلة بعد.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Sub-tab 4: Resend Free 3,000 Emails/Month Setup & Live Test */}
      {subTab === "resend" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3 text-xs leading-relaxed">
            <h3 className="text-sm font-black text-slate-900 dark:text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-600" />
              <span>خطوات تفعيل بريد noreply@technolabs.online مجاناً (3,000 إيميل/شهر)</span>
            </h3>
            <ol className="list-decimal list-inside space-y-2 text-slate-700 dark:text-slate-300 font-semibold">
              <li>
                افتح موقع{" "}
                <a
                  href="https://resend.com/signup"
                  target="_blank"
                  rel="noreferrer"
                  className="text-sky-600 underline font-mono"
                >
                  resend.com/signup
                </a>{" "}
                وأنشئ حساباً مجانياً (لا يحتاج بطاقة بنكية).
              </li>
              <li>
                من القائمة الجانبية اضغط <strong>Domains → Add Domain</strong> وأدخل{" "}
                <span className="font-mono font-black">technolabs.online</span>.
              </li>
              <li>
                أضف سجلات DNS (SPF / DKIM) التي يعرضها لك Resend داخل{" "}
                <strong>Cloudflare Dashboard → technolabs.online → DNS → Records</strong> (مع إغلاق السحابة البرتقالية DNS only) ثم اضغط <strong>Verify</strong>.
              </li>
              <li>
                من قائمة Resend اضغط <strong>API Keys → Create API Key</strong> (بصلاحية Sending access) وانسخ المفتاح الذي يبدأ بـ{" "}
                <span className="font-mono">re_</span>.
              </li>
              <li>
                في لوحة Cloudflare Pages اضغط{" "}
                <strong>technolabs-online → Settings → Environment variables</strong> وأضف متغيراً سرياً (Encrypt) باسم{" "}
                <span className="font-mono font-black">RESEND_API_KEY</span> وضع القيمة ثم أعد النشر.
              </li>
            </ol>
          </div>

          <form
            onSubmit={handleTestResend}
            className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4"
          >
            <h3 className="text-sm font-black text-slate-900 dark:text-white flex items-center gap-2">
              <Mail className="w-4 h-4 text-sky-600" />
              <span>اختبار إرسال إيميل حقيقي الآن</span>
            </h3>
            <div>
              <label className="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">
                البريد الإلكتروني المستلم للاختبار
              </label>
              <input
                type="email"
                required
                dir="ltr"
                value={testEmail}
                onChange={(e) => setTestEmail(e.target.value)}
                className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 px-3 text-sm font-mono text-slate-900 dark:text-white"
              />
            </div>
            <button
              type="submit"
              disabled={busyKey === "test_resend"}
              className="w-full h-11 rounded-xl bg-sky-600 hover:bg-sky-700 text-white text-xs font-black flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60"
            >
              {busyKey === "test_resend" ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <CheckCircle2 className="w-4 h-4" />
              )}
              <span>إرسال رسالة اختبار من noreply@technolabs.online</span>
            </button>
            {testStatus && (
              <div
                className={`p-3 rounded-xl border text-xs font-bold ${
                  testStatus.ok
                    ? "bg-emerald-50 border-emerald-200 text-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-300"
                    : "bg-amber-50 border-amber-200 text-amber-800 dark:bg-amber-950/40 dark:text-amber-300"
                }`}
              >
                {testStatus.msg}
              </div>
            )}
          </form>
        </div>
      )}

      {/* Direct Password Reset Modal */}
      {resetTarget && (
        <div
          dir="rtl"
          className="fixed inset-0 z-50 bg-slate-950/60 backdrop-blur-sm flex items-center justify-center p-4"
        >
          <form
            onSubmit={handleDirectPasswordReset}
            className="w-full max-w-sm bg-white dark:bg-slate-900 rounded-2xl border border-slate-200 dark:border-slate-700 p-5 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-black text-slate-900 dark:text-white">
                تغيير كلمة مرور: {resetTarget.name}
              </h3>
              <button
                type="button"
                onClick={() => setResetTarget(null)}
                className="text-slate-400 hover:text-slate-700 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="text-xs font-mono text-sky-700 dark:text-sky-400" dir="ltr">
              Employee ID: {resetTarget.emp_id}
            </div>
            <div>
              <label className="block text-xs font-bold text-slate-700 dark:text-slate-300 mb-1">
                كلمة المرور الجديدة (6 خانات على الأقل)
              </label>
              <input
                type="text"
                required
                minLength={6}
                dir="ltr"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="مثال: Lab#2027"
                className="w-full h-11 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 px-3 text-center text-sm font-mono font-bold text-slate-900 dark:text-white"
              />
            </div>
            {resetTarget.email && (
              <label className="flex items-center gap-2 text-xs font-semibold text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={notifyEmail}
                  onChange={(e) => setNotifyEmail(e.target.checked)}
                />
                <span>إرسال إشعار للموظف على ({resetTarget.email})</span>
              </label>
            )}
            <div className="flex gap-2">
              <button
                type="submit"
                disabled={busyKey === `pwd_${resetTarget.emp_id}`}
                className="flex-1 h-10 rounded-xl bg-sky-600 hover:bg-sky-700 text-white text-xs font-black cursor-pointer disabled:opacity-60"
              >
                حفظ كلمة المرور الجديدة
              </button>
              <button
                type="button"
                onClick={() => setResetTarget(null)}
                className="px-4 h-10 rounded-xl bg-slate-100 dark:bg-slate-800 text-xs font-bold cursor-pointer"
              >
                إلغاء
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
