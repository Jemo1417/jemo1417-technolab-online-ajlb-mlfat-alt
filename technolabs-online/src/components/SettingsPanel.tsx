import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Eye,
  LogOut,
  Moon,
  ShieldCheck,
  Smartphone,
  Sun,
  Trash2,
  Volume2,
  VolumeX,
  Sliders,
  Palette,
  RefreshCw,
  Sparkles,
} from "lucide-react";
import { getSessionAuthHeaders, logoutPersistentSession, readStoredAuthSnapshot } from "../lib/authHeaders";
import { startEmployeeOAuthSignIn, type EmployeeOAuthProvider } from "../lib/employeeAuth";
import { sendFirstLoginEmailOtp, setupTotp2fa, verify2faActivation } from "../lib/googleGate";
import { renderOtpAuthQrSvg } from "../lib/qrSvg";
import {
  THEME_CHANGE_EVENT,
  applyThemeToDocument,
  dispatchThemeChange,
  normalizeThemeMode,
  persistThemeMode,
  resolveInitialTheme,
} from "../lib/themePreference";

export interface UserPreferences {
  fontSize: "normal" | "large" | "compact";
  audioAlerts: boolean;
  themeAccent: "sky" | "emerald" | "indigo";
  syncMode: "realtime" | "10s" | "30s" | "manual";
  highContrast: boolean;
  darkMode: boolean;
}

const STORAGE_KEY = "technolabs_user_preferences_v1";

export function loadUserPreferences(): UserPreferences {
  const activeDark = resolveInitialTheme() === "dark";
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      return {
        fontSize: parsed.fontSize || "normal",
        audioAlerts: typeof parsed.audioAlerts === "boolean" ? parsed.audioAlerts : true,
        themeAccent: parsed.themeAccent || "sky",
        syncMode: parsed.syncMode || "realtime",
        highContrast: Boolean(parsed.highContrast),
        darkMode: activeDark,
      };
    }
  } catch {}
  return {
    fontSize: "normal",
    audioAlerts: true,
    themeAccent: "sky",
    syncMode: "realtime",
    highContrast: false,
    darkMode: activeDark,
  };
}

export function saveUserPreferences(prefs: UserPreferences) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
    applyUserPreferencesToDOM(prefs);
    const nextMode = prefs.darkMode ? "dark" : "light";
    persistThemeMode(nextMode);
    applyThemeToDocument(nextMode);
    dispatchThemeChange(nextMode);
  } catch {}
}

export function applyUserPreferencesToDOM(prefs: UserPreferences) {
  const root = document.documentElement;
  // Font size
  root.classList.remove("text-size-normal", "text-size-large", "text-size-compact");
  root.classList.add(`text-size-${prefs.fontSize}`);

  if (prefs.fontSize === "large") {
    root.style.setProperty("--app-font-scale", "1.12");
  } else if (prefs.fontSize === "compact") {
    root.style.setProperty("--app-font-scale", "0.92");
  } else {
    root.style.setProperty("--app-font-scale", "1.0");
  }

  // High contrast
  if (prefs.highContrast) {
    root.classList.add("high-contrast-mode");
  } else {
    root.classList.remove("high-contrast-mode");
  }
}

export const SettingsPanel: React.FC = () => {
  const [prefs, setPrefs] = useState<UserPreferences>(loadUserPreferences);
  const [savedToast, setSavedToast] = useState(false);

  useEffect(() => {
    applyUserPreferencesToDOM(prefs);
  }, [prefs]);

  useEffect(() => {
    const onGlobalThemeChange = (event: Event) => {
      const detail = (event as CustomEvent<{ theme?: unknown }>).detail;
      const normalized = normalizeThemeMode(detail?.theme);
      if (normalized) {
        setPrefs((prev) =>
          prev.darkMode === (normalized === "dark") ? prev : { ...prev, darkMode: normalized === "dark" }
        );
      }
    };
    window.addEventListener(THEME_CHANGE_EVENT, onGlobalThemeChange);
    return () => window.removeEventListener(THEME_CHANGE_EVENT, onGlobalThemeChange);
  }, []);

  const handleToggleDarkMode = () => {
    const nextDark = !prefs.darkMode;
    const nextPrefs = { ...prefs, darkMode: nextDark };
    setPrefs(nextPrefs);
    const mode = nextDark ? "dark" : "light";
    persistThemeMode(mode);
    applyThemeToDocument(mode);
    dispatchThemeChange(mode);
  };

  const handleSave = () => {
    saveUserPreferences(prefs);
    setSavedToast(true);
    setTimeout(() => setSavedToast(false), 3000);
    if (prefs.audioAlerts) {
      try {
        const ctx = new (window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext)();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = "sine";
        osc.frequency.setValueAtTime(587.33, ctx.currentTime);
        gain.gain.setValueAtTime(0.08, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.15);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start();
        osc.stop(ctx.currentTime + 0.15);
      } catch {}
    }
  };

  const handleReset = () => {
    const defaults: UserPreferences = {
      fontSize: "normal",
      audioAlerts: true,
      themeAccent: "sky",
      syncMode: "realtime",
      highContrast: false,
      darkMode: false,
    };
    setPrefs(defaults);
    saveUserPreferences(defaults);
    setSavedToast(true);
    setTimeout(() => setSavedToast(false), 3000);
  };

  return (
    <div dir="rtl" className="flex-1 flex flex-col bg-slate-50 dark:bg-slate-950 min-h-[calc(100vh-3.5rem)] p-4 sm:p-6 lg:p-8 transition-colors duration-200">
      <div className="max-w-4xl mx-auto w-full space-y-6">
        {/* Header */}
        <div className="bg-gradient-to-l from-slate-900 via-slate-800 to-sky-950 text-white rounded-3xl p-6 shadow-xl border-b-4 border-sky-400 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <div className="w-14 h-14 rounded-2xl bg-sky-500/20 border border-sky-400/40 flex items-center justify-center text-2xl font-black text-sky-300 shadow-inner">
              <Sliders className="w-7 h-7" aria-hidden="true" />
            </div>
            <div>
              <div className="flex items-center gap-2 flex-wrap">
                <h1 className="text-xl sm:text-2xl font-black">لوحة إعدادات المستخدم وتفضيلات النظام</h1>
                <span className="px-2.5 py-0.5 rounded-full bg-sky-400/20 text-sky-200 border border-sky-300/30 text-xs font-black">
                  User Preferences
                </span>
              </div>
              <p className="text-xs text-sky-100/90 font-semibold mt-1">
                تخصيص تجربة الاستخدام، وضع العرض المظلم، حجم الخط، التنبيهات الصوتية، ومعدل المزامنة
              </p>
            </div>
          </div>

          {savedToast && (
            <div className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-500 text-slate-950 font-black text-xs shadow-lg">
              <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
              <span>تم حفظ التفضيلات بنجاح!</span>
            </div>
          )}
        </div>

        {/* Preferences Sections */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {/* 1. Typography & Display Settings */}
          <div className="bg-white dark:bg-slate-900 rounded-2xl p-5 shadow-sm border border-slate-200 dark:border-slate-800 space-y-4">
            <div className="flex items-center gap-2.5 border-b border-slate-100 dark:border-slate-800 pb-3">
              <Eye className="w-5 h-5 text-sky-600 dark:text-sky-400" aria-hidden="true" />
              <div>
                <h2 className="text-sm font-black text-slate-900 dark:text-slate-100">وضع العرض وحجم الخط</h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">تحكم في الوضع المظلم وحجم الخط المناسب لراحتك البصرية</p>
              </div>
            </div>

            {/* Dark Mode Toggle Switch */}
            <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700">
              <div className="flex items-center gap-3">
                <div
                  className={`w-9 h-9 rounded-lg flex items-center justify-center ${
                    prefs.darkMode
                      ? "bg-sky-900/70 text-amber-300 border border-sky-700/60"
                      : "bg-sky-100 text-sky-700"
                  }`}
                >
                  {prefs.darkMode ? <Moon className="w-5 h-5" aria-hidden="true" /> : <Sun className="w-5 h-5" aria-hidden="true" />}
                </div>
                <div>
                  <span className="text-xs font-bold text-slate-900 dark:text-slate-100 block">
                    وضع العرض المظلم (Dark Mode)
                  </span>
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">
                    يُحفظ تلقائياً في المتصفح مع تباين مُحسَّن للجداول والشاشات
                  </span>
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={prefs.darkMode}
                aria-label="تفعيل أو تعطيل وضع العرض المظلم"
                onClick={handleToggleDarkMode}
                className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full p-0.5 transition-colors cursor-pointer ${
                  prefs.darkMode ? "bg-sky-500" : "bg-slate-300 dark:bg-slate-600"
                }`}
              >
                <span
                  className={`inline-block h-5 w-5 rounded-full bg-white shadow-md transition-transform ${
                    prefs.darkMode ? "-translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>

            <div className="space-y-3">
              <label className="block text-xs font-bold text-slate-700 dark:text-slate-300">مقياس حجم الخط (Font Size)</label>
              <div className="grid grid-cols-3 gap-2.5">
                {[
                  { key: "compact", label: "مضغوط (Compact)", desc: "عرض مكثف للبيانات" },
                  { key: "normal", label: "عادي (Normal)", desc: "الحجم القياسي الموصى به" },
                  { key: "large", label: "كبير (Large)", desc: "خطوط بارزة وواضحة" },
                ].map((item) => (
                  <button
                    key={item.key}
                    type="button"
                    onClick={() => setPrefs((p) => ({ ...p, fontSize: item.key as UserPreferences["fontSize"] }))}
                    className={`p-3 rounded-xl border text-right transition cursor-pointer flex flex-col justify-between ${
                      prefs.fontSize === item.key
                        ? "bg-sky-50 dark:bg-sky-950/60 border-sky-500 ring-2 ring-sky-200 dark:ring-sky-800 text-sky-950 dark:text-sky-100 font-black"
                        : "bg-slate-50 dark:bg-slate-800/70 border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 font-bold"
                    }`}
                  >
                    <span className="text-xs">{item.label}</span>
                    <span className="text-[10px] text-slate-500 dark:text-slate-400 font-normal mt-1">{item.desc}</span>
                  </button>
                ))}
              </div>
            </div>

            <div className="pt-2 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between">
              <div>
                <span className="text-xs font-bold text-slate-900 dark:text-slate-100 block">وضع التباين العالي (High Contrast)</span>
                <span className="text-[11px] text-slate-500 dark:text-slate-400">زيادة وضوح الحدود والنصوص للأقسام السريرية</span>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={prefs.highContrast}
                aria-label="تفعيل وضع التباين العالي"
                onClick={() => setPrefs((p) => ({ ...p, highContrast: !p.highContrast }))}
                className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full p-0.5 transition-colors cursor-pointer ${
                  prefs.highContrast ? "bg-sky-600" : "bg-slate-300 dark:bg-slate-600"
                }`}
              >
                <span
                  className={`inline-block h-5 w-5 rounded-full bg-white shadow-md transition-transform ${
                    prefs.highContrast ? "-translate-x-5" : "translate-x-0"
                  }`}
                />
              </button>
            </div>
          </div>

          {/* 2. Audio Notifications & Alerts */}
          <div className="bg-white dark:bg-slate-900 rounded-2xl p-5 shadow-sm border border-slate-200 dark:border-slate-800 space-y-4">
            <div className="flex items-center gap-2.5 border-b border-slate-100 dark:border-slate-800 pb-3">
              <Volume2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
              <div>
                <h2 className="text-sm font-black text-slate-900 dark:text-slate-100">التنبيهات والإشعارات الصوتية</h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">تفعيل الأصوات عند استلام النتائج الحرجة وتحديثات الشفت</p>
              </div>
            </div>

            <div className="space-y-4">
              <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700">
                <div className="flex items-center gap-3">
                  <div
                    className={`w-9 h-9 rounded-lg flex items-center justify-center ${
                      prefs.audioAlerts
                        ? "bg-emerald-100 dark:bg-emerald-950/70 text-emerald-700 dark:text-emerald-300"
                        : "bg-slate-200 dark:bg-slate-700 text-slate-600 dark:text-slate-300"
                    }`}
                  >
                    {prefs.audioAlerts ? <Volume2 className="w-5 h-5" /> : <VolumeX className="w-5 h-5" />}
                  </div>
                  <div>
                    <span className="text-xs font-bold text-slate-900 dark:text-slate-100 block">التنبيهات الصوتية الفورية (Audio Alerts)</span>
                    <span className="text-[11px] text-slate-500 dark:text-slate-400">تشغيل نغمة تنبيه عند الحفظ والنتائج الحرجة والتنبيهات العاجلة</span>
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={prefs.audioAlerts}
                  aria-label="تفعيل التنبيهات الصوتية"
                  onClick={() => setPrefs((p) => ({ ...p, audioAlerts: !p.audioAlerts }))}
                  className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full p-0.5 transition-colors cursor-pointer ${
                    prefs.audioAlerts ? "bg-emerald-600" : "bg-slate-300 dark:bg-slate-600"
                  }`}
                >
                  <span
                    className={`inline-block h-5 w-5 rounded-full bg-white shadow-md transition-transform ${
                      prefs.audioAlerts ? "-translate-x-5" : "translate-x-0"
                    }`}
                  />
                </button>
              </div>

              <div className="text-xs text-slate-600 dark:text-emerald-200 bg-emerald-50/60 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/60 rounded-xl p-3 space-y-1">
                <div className="font-bold text-emerald-900 dark:text-emerald-200 flex items-center gap-1.5">
                  <Sparkles className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                  <span>ميزة الإشعارات الذكية</span>
                </div>
                <p className="text-[11px] text-emerald-800 dark:text-emerald-300/90 leading-relaxed">
                  عند تفعيل التنبيهات الصوتية، يقوم النظام بإصدار نغمة تأكيد قصيرة عند نجاح عمليات الحفظ الهامة وتوثيق الشفتات ومؤشرات الـ KPI.
                </p>
              </div>
            </div>
          </div>

          {/* 3. Theme & Color Accent */}
          <div className="bg-white dark:bg-slate-900 rounded-2xl p-5 shadow-sm border border-slate-200 dark:border-slate-800 space-y-4">
            <div className="flex items-center gap-2.5 border-b border-slate-100 dark:border-slate-800 pb-3">
              <Palette className="w-5 h-5 text-indigo-600 dark:text-indigo-400" aria-hidden="true" />
              <div>
                <h2 className="text-sm font-black text-slate-900 dark:text-slate-100">هوية الألوان والتصميم (Theme Accent)</h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">اختر لون الطابع العام لواجهات المختبر السريري</p>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2.5">
              {[
                { key: "sky", label: "أزرق سماوي (Sky)", color: "bg-sky-600" },
                { key: "emerald", label: "أخضر مختبر (Emerald)", color: "bg-emerald-600" },
                { key: "indigo", label: "نيلي مستشفى (Indigo)", color: "bg-indigo-600" },
              ].map((th) => (
                <button
                  key={th.key}
                  type="button"
                  onClick={() => setPrefs((p) => ({ ...p, themeAccent: th.key as UserPreferences["themeAccent"] }))}
                  className={`p-3 rounded-xl border text-center transition cursor-pointer space-y-2 ${
                    prefs.themeAccent === th.key
                      ? "bg-slate-900 dark:bg-sky-600 text-white border-slate-900 dark:border-sky-400 font-black shadow-md"
                      : "bg-slate-50 dark:bg-slate-800/80 text-slate-700 dark:text-slate-200 border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 font-bold"
                  }`}
                >
                  <div className={`w-6 h-6 rounded-full ${th.color} mx-auto shadow-inner border border-white/40`} />
                  <span className="text-xs block">{th.label}</span>
                </button>
              ))}
            </div>
          </div>

          {/* 4. Sync & Data Frequency */}
          <div className="bg-white dark:bg-slate-900 rounded-2xl p-5 shadow-sm border border-slate-200 dark:border-slate-800 space-y-4">
            <div className="flex items-center gap-2.5 border-b border-slate-100 dark:border-slate-800 pb-3">
              <RefreshCw className="w-5 h-5 text-amber-600 dark:text-amber-400" aria-hidden="true" />
              <div>
                <h2 className="text-sm font-black text-slate-900 dark:text-slate-100">معدل التحديث والمزامنة السحابية</h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">إدارة وتيرة التحديث التلقائي للبيانات عبر الأجهزة</p>
              </div>
            </div>

            <div className="space-y-3">
              <label className="block text-xs font-bold text-slate-700 dark:text-slate-300">وضع المزامنة (Sync Frequency)</label>
              <select
                value={prefs.syncMode}
                onChange={(e) => setPrefs((p) => ({ ...p, syncMode: e.target.value as UserPreferences["syncMode"] }))}
                aria-label="وضع المزامنة"
                className="w-full px-3 py-2 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-xs font-bold text-slate-900 dark:text-slate-100 focus:bg-white dark:focus:bg-slate-900 focus:outline-none focus:border-sky-500"
              >
                <option value="realtime">مزامنة فورية حية (Realtime SSE — يوصى بها)</option>
                <option value="10s">تحديث كل 10 ثوانٍ (Polling 10s)</option>
                <option value="30s">تحديث كل 30 ثانية (Polling 30s)</option>
                <option value="manual">يدوي فقط (Manual Sync)</option>
              </select>
            </div>
          </div>
        </div>

        {/* Saved Mobile Devices & Linked Apple/Google Accounts */}
        <AdminPublicDisplayNameCard />
        <SavedDevicesAndOAuthSection />

        {/* Action Buttons Bar */}
        <div className="bg-white dark:bg-slate-900 rounded-2xl p-4 shadow-sm border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={handleReset}
            className="px-4 py-2.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 hover:bg-slate-50 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 text-xs font-bold cursor-pointer transition"
          >
            استعادة الإعدادات الافتراضية
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleSave}
              className="px-6 py-2.5 rounded-xl bg-sky-600 hover:bg-sky-700 text-white text-xs font-black shadow-md cursor-pointer transition flex items-center gap-2"
            >
              <CheckCircle2 className="w-4 h-4" />
              <span>حفظ وتطبيق التفضيلات</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

interface SavedDeviceItem {
  sessionId: string;
  provider: "google" | "apple" | "password";
  deviceName: string;
  lastUsedAt: string;
  expiresAt: string;
}

interface LinkedProviderItem {
  provider: "google" | "apple";
  email: string;
  linkedAt: string;
}

function AdminPublicDisplayNameCard() {
  const authSnapshot = readStoredAuthSnapshot();
  const [displayName, setDisplayName] = useState("");
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState("");

  useEffect(() => {
    if (!authSnapshot.isJamalAdmin) return;
    let active = true;
    fetch("/api/admin/controls", {
      credentials: "include",
      headers: getSessionAuthHeaders(),
      cache: "no-store",
    })
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!active || !data?.controls?.adminDisplayName) return;
        setDisplayName(String(data.controls.adminDisplayName));
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [authSnapshot.isJamalAdmin]);

  if (!authSnapshot.isJamalAdmin) return null;

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = displayName.trim();
    if (!trimmed) return;
    setSaving(true);
    setMsg("");
    try {
      const res = await fetch("/api/admin/controls", {
        method: "POST",
        credentials: "include",
        headers: getSessionAuthHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({ adminDisplayName: trimmed }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.success) {
        setDisplayName(data.controls?.adminDisplayName || trimmed);
        setMsg("✓ تم تحديث الاسم الظاهر للجميع في الواتساب والدعم والنظام.");
      } else {
        setMsg(data.error || "تعذر حفظ الاسم.");
      }
    } catch {
      setMsg("تعذر الاتصال بالخادم.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <form
      onSubmit={handleSave}
      className="bg-white dark:bg-slate-900 rounded-2xl p-5 shadow-sm border border-sky-200 dark:border-sky-800/70 space-y-3"
    >
      <div>
        <h3 className="text-sm font-black text-slate-900 dark:text-slate-100">
          الاسم الظاهر للجميع (تواصل الواتساب والدعم)
        </h3>
        <p className="text-[11px] text-slate-500 dark:text-slate-400">
          يظهر هذا الاسم في رسائل واتساب السريعة، نافذة الدعم، التوقيع الرسمي، والتقارير الصادرة.
        </p>
      </div>
      <div className="flex flex-col sm:flex-row gap-2">
        <input
          type="text"
          maxLength={80}
          value={displayName}
          onChange={(e) => setDisplayName(e.target.value)}
          placeholder="مثال: أ. جمال عسيري"
          aria-label="الاسم الظاهر للجميع"
          className="flex-1 h-10 px-3 rounded-xl border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 text-xs font-bold text-slate-900 dark:text-white"
        />
        <button
          type="submit"
          disabled={saving || !displayName.trim()}
          className="px-5 h-10 rounded-xl bg-sky-600 hover:bg-sky-700 text-white text-xs font-black cursor-pointer disabled:opacity-60 whitespace-nowrap"
        >
          {saving ? "جاري الحفظ..." : "حفظ الاسم"}
        </button>
      </div>
      {msg && (
        <p className="text-xs font-bold text-emerald-700 dark:text-emerald-400">{msg}</p>
      )}
    </form>
  );
}

function SavedDevicesAndOAuthSection() {
  const [devices, setDevices] = useState<SavedDeviceItem[]>([]);
  const [linked, setLinked] = useState<LinkedProviderItem[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [statusMsg, setStatusMsg] = useState<string>("");
  const [totpSecret, setTotpSecret] = useState<string>("");
  const [totpSvg, setTotpSvg] = useState<string>("");
  const [twoFaCode, setTwoFaCode] = useState<string>("");
  const [twoFaBusy, setTwoFaBusy] = useState<string>("");
  const [active2faMethod, setActive2faMethod] = useState<"email_otp" | "totp">("email_otp");
  const [backupCodes, setBackupCodes] = useState<string[]>([]);
  const authSnapshot = readStoredAuthSnapshot();

  const handleSendEmailOtp = async () => {
    setTwoFaBusy("email");
    setActive2faMethod("email_otp");
    setStatusMsg("");
    const res = await sendFirstLoginEmailOtp();
    setTwoFaBusy("");
    setStatusMsg(res.sent ? `تم إرسال رمز التحقق إلى ${res.maskedEmail}` : res.warning || res.error || "تعذر الإرسال.");
  };

  const handleSetupTotp = async () => {
    setTwoFaBusy("totp_setup");
    setActive2faMethod("totp");
    setStatusMsg("");
    const res = await setupTotp2fa();
    setTwoFaBusy("");
    if (res.success && res.secret && res.otpauthUri) {
      setTotpSecret(res.secret);
      setTotpSvg(renderOtpAuthQrSvg(res.otpauthUri, 168));
    } else {
      setStatusMsg(res.error || "تعذر إعداد تطبيق المصادقة.");
    }
  };

  const handleVerify2fa = async (method: "email_otp" | "totp") => {
    if (!twoFaCode.trim()) return;
    setTwoFaBusy(`verify_${method}`);
    const res = await verify2faActivation({ method, code: twoFaCode.trim() });
    setTwoFaBusy("");
    if (res.success) {
      setTwoFaCode("");
      if (Array.isArray(res.backupCodes)) setBackupCodes(res.backupCodes);
      setStatusMsg(method === "totp" ? "تم تفعيل تطبيق المصادقة (Google Authenticator) بنجاح ✓" : "تم تفعيل رمز التحقق عبر الإيميل بنجاح ✓");
    } else {
      setStatusMsg(res.error || "رمز التحقق غير صحيح.");
    }
  };

  const loadDevices = async () => {
    if (!authSnapshot.authenticated) return;
    setLoading(true);
    try {
      const res = await fetch("/api/auth/devices", {
        credentials: "include",
        headers: getSessionAuthHeaders(),
      });
      if (res.ok) {
        const data = (await res.json()) as {
          devices?: SavedDeviceItem[];
          linkedProviders?: LinkedProviderItem[];
        };
        setDevices(Array.isArray(data.devices) ? data.devices : []);
        setLinked(Array.isArray(data.linkedProviders) ? data.linkedProviders : []);
      }
    } catch {
      // Non-fatal offline state
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadDevices();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [authSnapshot.authenticated, authSnapshot.emp_id]);

  const handleLinkProvider = async (provider: EmployeeOAuthProvider) => {
    setStatusMsg("");
    const res = await startEmployeeOAuthSignIn(provider);
    if (res.redirecting) return;
    if (res.success) {
      setStatusMsg(`✓ تم ربط حساب ${provider === "apple" ? "Apple" : "Google"} وحفظ الجلسة على جهازك.`);
      void loadDevices();
    } else if (res.error) {
      setStatusMsg(res.error);
    }
  };

  const handleRevokeDevice = async (sessionId: string) => {
    try {
      const res = await fetch(`/api/auth/devices/${encodeURIComponent(sessionId)}`, {
        method: "DELETE",
        credentials: "include",
        headers: getSessionAuthHeaders(),
      });
      if (res.ok) {
        setDevices((prev) => prev.filter((d) => d.sessionId !== sessionId));
        setStatusMsg("✓ تم إلغاء جلسة الجهاز بنجاح.");
      }
    } catch {
      setStatusMsg("تعذر إلغاء الجلسة حالياً.");
    }
  };

  const handleLogoutHere = async () => {
    await logoutPersistentSession();
    window.location.reload();
  };

  if (!authSnapshot.authenticated) {
    return (
      <div className="bg-white dark:bg-slate-900 rounded-2xl p-5 shadow-sm border border-slate-200 dark:border-slate-800 space-y-2">
        <div className="flex items-center gap-2 text-sm font-black text-slate-900 dark:text-slate-100">
          <ShieldCheck className="w-4 h-4 text-sky-600" />
          <span>حفظ الجلسة وتسجيل الدخول السريع (Apple / Google)</span>
        </div>
        <p className="text-xs text-slate-600 dark:text-slate-300">
          سجّل دخولك مرة واحدة من الزر العلوي لحفظ جلستك تلقائياً على جوالك وإدارة أجهزتك الموثوقة.
        </p>
      </div>
    );
  }

  return (
    <div className="bg-white dark:bg-slate-900 rounded-2xl p-5 shadow-sm border border-slate-200 dark:border-slate-800 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Smartphone className="w-5 h-5 text-emerald-600" />
          <div>
            <h3 className="text-sm font-black text-slate-900 dark:text-slate-100">
              الأجهزة المحفوظة وحسابات Apple / Google
            </h3>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              الجلسة محفوظة تلقائياً لمدة 365 يوماً وتُجدّد عند كل استخدام ({authSnapshot.name || authSnapshot.emp_id})
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void handleLogoutHere()}
          className="px-3 py-1.5 rounded-xl border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/40 text-rose-700 dark:text-rose-300 text-xs font-bold flex items-center gap-1.5 cursor-pointer"
        >
          <LogOut className="w-3.5 h-3.5" />
          <span>تسجيل خروج من هذا الجهاز</span>
        </button>
      </div>

      {statusMsg && (
        <div className="p-2.5 rounded-xl bg-sky-50 dark:bg-sky-950/40 border border-sky-200 dark:border-sky-800 text-xs font-bold text-sky-900 dark:text-sky-200">
          {statusMsg}
        </div>
      )}

      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => void handleLinkProvider("apple")}
          className="px-3.5 py-2 rounded-xl bg-black text-white text-xs font-bold cursor-pointer"
        >
          {linked.some((l) => l.provider === "apple") ? "✓ Apple مرتبط" : "ربط حساب Apple"}
        </button>
        <button
          type="button"
          onClick={() => void handleLinkProvider("google")}
          className="px-3.5 py-2 rounded-xl bg-white border border-slate-300 text-slate-900 text-xs font-bold cursor-pointer"
        >
          {linked.some((l) => l.provider === "google") ? "✓ Google مرتبط" : "ربط حساب Google"}
        </button>
      </div>

      <div className="space-y-3 p-4 rounded-xl bg-sky-50/70 dark:bg-sky-950/30 border border-sky-200 dark:border-sky-800">
        <div className="flex items-center gap-2 text-xs font-black text-sky-900 dark:text-sky-200">
          <ShieldCheck className="w-4 h-4 text-sky-600" />
          <span>التحقق الثنائي (2FA) — كود الإيميل + تطبيق المصادقة</span>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={twoFaBusy !== ""}
            onClick={() => void handleSendEmailOtp()}
            className="px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-sky-700 text-white text-xs font-bold cursor-pointer disabled:opacity-60"
          >
            {twoFaBusy === "email" ? "جاري الإرسال..." : "تفعيل كود الإيميل (OTP)"}
          </button>
          <button
            type="button"
            disabled={twoFaBusy !== ""}
            onClick={() => void handleSetupTotp()}
            className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold cursor-pointer disabled:opacity-60"
          >
            {twoFaBusy === "totp_setup" ? "جاري التوليد..." : "إعداد Google Authenticator"}
          </button>
        </div>

        {totpSvg && (
          <div className="flex flex-col sm:flex-row items-center gap-3 p-3 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700">
            <div dangerouslySetInnerHTML={{ __html: totpSvg }} className="shrink-0" />
            <div className="space-y-1 text-xs">
              <div className="font-bold text-slate-800 dark:text-slate-200">امسح الباركود أو انسخ المفتاح:</div>
              <div className="font-mono text-[11px] bg-slate-100 dark:bg-slate-800 px-2 py-1 rounded break-all" dir="ltr">
                {totpSecret}
              </div>
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            inputMode="numeric"
            dir="ltr"
            value={twoFaCode}
            onChange={(e) => setTwoFaCode(e.target.value)}
            placeholder="رمز التحقق (6 أرقام)"
            className="w-44 h-9 px-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-center text-xs font-mono font-bold"
          />
          <button
            type="button"
            disabled={!twoFaCode.trim() || twoFaBusy !== ""}
            onClick={() => void handleVerify2fa(active2faMethod)}
            className="px-3 h-9 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-black cursor-pointer disabled:opacity-50"
          >
            تأكيد التفعيل
          </button>
        </div>

        {backupCodes.length > 0 && (
          <div className="p-3 rounded-lg bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800 text-[11px] space-y-1.5">
            <div className="font-black text-amber-900 dark:text-amber-200">احفظ هذه الرموز الاحتياطية في مكان آمن:</div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-1 font-mono font-bold text-center" dir="ltr">
              {backupCodes.map((c) => (
                <span key={c} className="bg-white dark:bg-slate-900 px-2 py-1 rounded border border-amber-200">
                  {c}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="space-y-2">
        <div className="text-xs font-extrabold text-slate-700 dark:text-slate-300">
          الأجهزة المسجّلة ({devices.length}) {loading ? "..." : ""}
        </div>
        {devices.length === 0 ? (
          <p className="text-xs text-slate-500">لا توجد أجهزة محفوظة حالياً.</p>
        ) : (
          devices.map((d) => (
            <div
              key={d.sessionId}
              className="flex items-center justify-between gap-3 p-3 rounded-xl bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 text-xs"
            >
              <div>
                <div className="font-black text-slate-900 dark:text-white">
                  {d.deviceName}{" "}
                  <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-sky-100 dark:bg-sky-900/50 text-sky-700 dark:text-sky-300">
                    {d.provider === "apple" ? "Apple" : d.provider === "google" ? "Google" : "كلمة مرور"}
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  آخر استخدام: {new Date(d.lastUsedAt).toLocaleString("en-GB")}
                </div>
              </div>
              <button
                type="button"
                onClick={() => void handleRevokeDevice(d.sessionId)}
                className="px-2.5 py-1.5 rounded-lg bg-rose-50 dark:bg-rose-950/50 text-rose-700 dark:text-rose-300 border border-rose-200 dark:border-rose-800 text-[11px] font-bold flex items-center gap-1 cursor-pointer"
              >
                <Trash2 className="w-3 h-3" />
                <span>إلغاء</span>
              </button>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
