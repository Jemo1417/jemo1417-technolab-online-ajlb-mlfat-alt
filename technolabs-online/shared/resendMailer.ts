// Free-tier Resend Email REST API client (3,000 free emails/month via noreply@technolabs.online).
// Zero Node.js built-ins — runs identically on Cloudflare Pages Functions and Node 20+.

export const DEFAULT_RESEND_FROM = "TechnoLabs Security <noreply@technolabs.online>";

export type SecurityEmailPurpose =
  | "first_login"
  | "password_reset"
  | "admin_reset_notice"
  | "test";

export interface ResendSendResult {
  sent: boolean;
  configured: boolean;
  messageId?: string;
  from: string;
  to: string;
  error?: string;
}

export function escapeEmailHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function stripHeaderNewlines(value: unknown): string {
  return String(value ?? "").replace(/[\r\n]+/g, " ").trim();
}

export function buildEmailOtpHtml(params: {
  recipientName?: string;
  empId?: string;
  otpCode?: string;
  purpose: SecurityEmailPurpose;
  expiresMinutes?: number;
  note?: string;
}): { subject: string; html: string } {
  const name = escapeEmailHtml(params.recipientName || "موظف مستشفى الحياة أبها");
  const empIdRaw = stripHeaderNewlines(params.empId || "");
  const empId = escapeEmailHtml(empIdRaw || "—");
  const otpCode = escapeEmailHtml(params.otpCode || "");
  const expires = Math.max(1, Number(params.expiresMinutes ?? 10));
  const note = params.note ? escapeEmailHtml(params.note) : "";
  const timestamp = new Date().toISOString().replace("T", " ").slice(0, 19);

  const shell = (accent: string, title: string, subtitle: string, bodyHtml: string) => `
    <div dir="rtl" style="font-family: Tahoma, Arial, sans-serif; background-color: #f1f5f9; padding: 24px 12px; color: #0f172a;">
      <div style="max-width: 560px; margin: 0 auto; background: #ffffff; border-radius: 16px; overflow: hidden; border: 1px solid #cbd5e1; box-shadow: 0 8px 24px rgba(15,23,42,0.08);">
        <div style="background: ${accent}; color: #ffffff; padding: 22px 24px;">
          <h1 style="margin: 0; font-size: 20px; font-weight: 800;">${title}</h1>
          <p style="margin: 6px 0 0; font-size: 13px; opacity: 0.92;">${subtitle}</p>
        </div>
        <div style="padding: 24px; font-size: 14px; line-height: 1.75; color: #334155;">
          ${bodyHtml}
        </div>
        <div style="background: #f8fafc; border-top: 1px solid #e2e8f0; padding: 14px 24px; text-align: center; font-size: 11px; color: #64748b;">
          TechnoLabs Security • مستشفى الحياة أبها • ${escapeEmailHtml(timestamp)} UTC<br/>
          هذه رسالة تلقائية من noreply@technolabs.online — لا تشارك رمز التحقق مع أي شخص.
        </div>
      </div>
    </div>
  `;

  if (params.purpose === "first_login") {
    return {
      subject: stripHeaderNewlines(`تفعيل حسابك في TechnoLabs — رمز التحقق ${params.otpCode || ""}`),
      html: shell(
        "linear-gradient(135deg, #0284c7, #0369a1)",
        "تفعيل الحساب لأول مرة",
        "التحقق الثنائي (2FA) — نظام مختبر مستشفى الحياة أبها",
        `
          <p style="margin: 0 0 12px;">مرحباً <b>${name}</b>،</p>
          <p style="margin: 0 0 16px;">أهلاً بك في نظام <b>TechnoLabs</b>. لإتمام تفعيل حسابك وتأكيد بريدك الإلكتروني عند أول تسجيل دخول، استخدم رمز التحقق التالي:</p>
          <div style="background: #f0f9ff; border: 2px dashed #0284c7; border-radius: 12px; padding: 18px; text-align: center; margin: 16px 0;">
            <div style="font-size: 12px; color: #0369a1; font-weight: 700; margin-bottom: 6px;">رمز التحقق (2FA)</div>
            <div dir="ltr" style="font-family: 'Courier New', monospace; font-size: 34px; font-weight: 900; letter-spacing: 8px; color: #0f172a;">${otpCode}</div>
          </div>
          <p style="margin: 0 0 8px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 10px 14px;">
            <b>الرقم الوظيفي (اسم المستخدم):</b> <span dir="ltr" style="font-family: 'Courier New', monospace; font-weight: 800; color: #0284c7;">${empId}</span>
          </p>
          <p style="margin: 12px 0 0; font-size: 12px; color: #64748b;">
            ينتهي هذا الرمز خلال <b>${expires} دقائق</b> ويمكن استخدامه مرة واحدة فقط.
          </p>
        `
      ),
    };
  }

  if (params.purpose === "password_reset") {
    return {
      subject: stripHeaderNewlines(`استعادة كلمة المرور والرقم الوظيفي — TechnoLabs (${empIdRaw})`),
      html: shell(
        "linear-gradient(135deg, #0f172a, #1e293b)",
        "إعادة ضبط كلمة المرور",
        "استعادة اسم المستخدم (الرقم الوظيفي) وكلمة المرور — TechnoLabs",
        `
          <p style="margin: 0 0 12px;">مرحباً <b>${name}</b>،</p>
          <p style="margin: 0 0 14px;">تم استلام طلب لإعادة ضبط كلمة المرور الخاصة بحسابك في نظام TechnoLabs. إليك بيانات الدخول ورمز التحقق:</p>
          <div style="background: #ecfdf5; border: 1px solid #6ee7b7; border-radius: 12px; padding: 14px 16px; margin: 14px 0;">
            <div style="font-size: 12px; color: #047857; font-weight: 700;">الرقم الوظيفي (اسم المستخدم الخاص بك):</div>
            <div dir="ltr" style="font-family: 'Courier New', monospace; font-size: 24px; font-weight: 900; color: #064e3b; margin-top: 4px;">${empId}</div>
          </div>
          <div style="background: #fef3c7; border: 2px dashed #d97706; border-radius: 12px; padding: 18px; text-align: center; margin: 16px 0;">
            <div style="font-size: 12px; color: #92400e; font-weight: 700; margin-bottom: 6px;">رمز إعادة ضبط كلمة المرور</div>
            <div dir="ltr" style="font-family: 'Courier New', monospace; font-size: 34px; font-weight: 900; letter-spacing: 8px; color: #0f172a;">${otpCode}</div>
          </div>
          <p style="margin: 12px 0 0; font-size: 12px; color: #64748b;">
            صلاحية هذا الرمز <b>${expires} دقائق</b>. إذا لم تطلب إعادة ضبط كلمة المرور، يمكنك تجاهل هذه الرسالة وسيبقى حسابك آمناً.
          </p>
        `
      ),
    };
  }

  if (params.purpose === "admin_reset_notice") {
    return {
      subject: stripHeaderNewlines(`تنبيه إداري: إعادة ضبط كلمة مرور حسابك (${empIdRaw}) — TechnoLabs`),
      html: shell(
        "linear-gradient(135deg, #b45309, #92400e)",
        "إشعار إعادة ضبط كلمة المرور",
        "صادر من مدير نظام المختبر — TechnoLabs",
        `
          <p style="margin: 0 0 12px;">مرحباً <b>${name}</b>،</p>
          <p style="margin: 0 0 12px;">قام مدير النظام بإعادة ضبط كلمة المرور المرتبطة بحسابك.</p>
          <p style="margin: 0 0 12px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 10px 14px;">
            <b>الرقم الوظيفي (اسم المستخدم):</b> <span dir="ltr" style="font-family: 'Courier New', monospace; font-weight: 800; color: #0284c7;">${empId}</span>
          </p>
          ${note ? `<p style="margin: 0 0 12px; font-size: 13px;">${note}</p>` : ""}
          <p style="margin: 12px 0 0; font-size: 12px; color: #64748b;">
            لأسباب أمنية لا يتم إرسال كلمة المرور كنص مكشوف عبر البريد. تواصل مع مدير النظام أو استخدم خيار "نسيت كلمة المرور" لاستلام رمز تحقق فوري.
          </p>
        `
      ),
    };
  }

  return {
    subject: stripHeaderNewlines("رسالة اختبار نجاح ربط Resend — TechnoLabs"),
    html: shell(
      "linear-gradient(135deg, #059669, #047857)",
      "تم ربط خدمة البريد بنجاح",
      "TechnoLabs — noreply@technolabs.online",
      `
        <p style="margin: 0 0 12px;">مرحباً <b>${name}</b>،</p>
        <p style="margin: 0 0 12px;">هذه رسالة اختبار تؤكد أن خدمة إرسال البريد الإلكتروني <b>Resend</b> تعمل بنجاح على دومين <b>technolabs.online</b>.</p>
        <p style="margin: 0; background: #ecfdf5; border: 1px solid #a7f3d0; border-radius: 10px; padding: 12px 14px; color: #065f46; font-weight: 700;">
          جاهز لإرسال أكواد التحقق الثنائي (2FA) ورسائل استعادة الرقم الوظيفي وكلمة المرور مجاناً (حتى 3,000 إيميل شهرياً).
        </p>
      `
    ),
  };
}

export async function sendResendEmail(params: {
  apiKey?: string;
  from?: string;
  to: string;
  subject: string;
  html: string;
  fetchFn?: typeof fetch;
}): Promise<ResendSendResult> {
  const from = (params.from || DEFAULT_RESEND_FROM).trim() || DEFAULT_RESEND_FROM;
  const to = String(params.to || "").trim().toLowerCase();
  const apiKey = String(params.apiKey || "").trim();

  if (!apiKey) {
    return {
      sent: false,
      configured: false,
      from,
      to,
      error: "RESEND_API_KEY_NOT_CONFIGURED",
    };
  }

  if (!to || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to)) {
    return {
      sent: false,
      configured: true,
      from,
      to,
      error: "INVALID_RECIPIENT_EMAIL",
    };
  }

  const doFetch = params.fetchFn || fetch;
  try {
    const response = await doFetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from,
        to: [to],
        subject: stripHeaderNewlines(params.subject),
        html: params.html,
      }),
    });

    const payload = (await response.json().catch(() => ({}))) as {
      id?: string;
      message?: string;
      name?: string;
    };

    if (!response.ok) {
      return {
        sent: false,
        configured: true,
        from,
        to,
        error: payload.message || payload.name || `RESEND_HTTP_${response.status}`,
      };
    }

    return {
      sent: true,
      configured: true,
      messageId: payload.id || "",
      from,
      to,
    };
  } catch (err) {
    return {
      sent: false,
      configured: true,
      from,
      to,
      error: err instanceof Error ? err.message : "RESEND_NETWORK_ERROR",
    };
  }
}
