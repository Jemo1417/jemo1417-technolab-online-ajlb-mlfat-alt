// Cloudflare Pages Function at /api/chat
// Authenticated multi-turn role-based clinical & DevOps AI assistant with zero-cost local fallback

import { buildCorsHeaders, jsonResponse, verifySessionEdge, type EdgeEnv } from "./_governance";

type ChatRole = "quality" | "inventory" | "devops";

const ROLE_PROMPTS: Record<ChatRole, string> = {
  quality:
    "أنت مستشار جودة المختبرات السريرية والاعتماد في نظام TechnoLabs لمستشفى الحياة أبها. قدّم إجابات دقيقة ومختصرة باللغة العربية الطبية وفق معايير CBAHI و CAP و CLIA 2024 TEa، بما يشمل قواعد Westgard وتقارير CAPA والتحقق من التشغيلات Lot-to-Lot.",
  inventory:
    "أنت مساعد إدارة مخزون المختبر والكواشف في نظام TechnoLabs لمستشفى الحياة أبها. ركّز على متابعة الكواشف الحرجة وتواريخ انتهاء الصلاحية وخطط طلبات الشراء وتوزيع الكواشف على أجهزة المختبر.",
  devops:
    "أنت مهندس نشر وتشغيل Cloudflare و GitHub لمنصة TechnoLabs ودومين technolabs.online. ساعد في تشخيص DNS و SSL Full (Strict) و Cloudflare Pages + Functions + D1/KV مع الحفاظ على سجلات البريد الإلكتروني.",
};

function buildLocalChatFallback(message: string, role: ChatRole): string {
  const lower = message.toLowerCase();
  if (lower.includes("westgard") || lower.includes("qc") || lower.includes("1_3s") || lower.includes("2_2s")) {
    return "قواعد Westgard الأساسية: 1_2s إنذار للمتابعة، بينما 1_3s و 2_2s و R_4s و 4_1s و 10_x قواعد رفض تستوجب إيقاف تشغيل عينات المرضى ومراجعة المعايرة وفتح سجل CAPA.";
  }
  if (lower.includes("lot") || lower.includes("تشغيل") || lower.includes("tea") || lower.includes("clia")) {
    return "للتحقق من التشغيلة الجديدة (Lot-to-Lot): اختبر 3-5 عينات مريض على التشغيلة الحالية والجديدة، وقارن متوسط الفرق مع حد CLIA 2024 TEa (أو نصف TEa للقبول المشدد) مع توقيع المشرف ومدير المختبر.";
  }
  if (role === "devops" || lower.includes("cloudflare") || lower.includes("dns") || lower.includes("ssl")) {
    return "إعدادات technolabs.online المعتمدة: SSL/TLS بوضع Full (Strict) مع Always Use HTTPS، وربط CNAME للنطاق الأساسي و www نحو technolabs-online.pages.dev مع الحفاظ على سجلات iCloud MX/TXT و Resend DKIM.";
  }
  return "المحرك المحلي لـ TechnoLabs نشط وجاهز. يمكنك الاستفسار عن قواعد Westgard أو CLIA 2024 TEa أو مخزون الكواشف أو إعدادات Cloudflare و GitHub. (لتفعيل إجابات Gemini السحابية أضف GEMINI_API_KEY في متغيرات Cloudflare Pages).";
}

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "POST, OPTIONS") });

export const onRequestPost = async (context: { request: Request; env: EdgeEnv }) => {
  const { request, env } = context;
  const session = await verifySessionEdge(env, request);
  if (!session.valid || !session.empId) {
    return jsonResponse({ error: "يجب تسجيل الدخول أولاً." }, 401, request);
  }

  try {
    const body = (await request.json()) as {
      message?: string;
      history?: Array<{ role?: string; text?: string }>;
      chatRole?: ChatRole;
      modelPreference?: string;
      liveContext?: string;
    };

    const message = String(body?.message || "").trim().slice(0, 4000);
    const chatRole: ChatRole =
      body?.chatRole === "inventory" || body?.chatRole === "devops" ? body.chatRole : "quality";

    if (!message) {
      return jsonResponse(
        {
          reply: "يرجى كتابة سؤالك أو طلبك الطبي أو التقني.",
          model: "local-rules-v1",
          source: "local_rule_engine",
          chatRole,
        },
        200,
        request
      );
    }

    const apiKey = env.GEMINI_API_KEY;
    if (!apiKey) {
      return jsonResponse(
        {
          reply: buildLocalChatFallback(message, chatRole),
          model: "local-rules-v1",
          source: "local_fallback",
          chatRole,
        },
        200,
        request
      );
    }

    const model =
      body?.modelPreference === "gemini-3.1-flash-lite"
        ? "gemini-3.1-flash-lite"
        : "gemini-4-hydrogen";

    const systemText = body?.liveContext
      ? `${ROLE_PROMPTS[chatRole]}\n\nسياق النظام:\n${String(body.liveContext).slice(0, 6000)}`
      : ROLE_PROMPTS[chatRole];

    const contents = [
      ...(Array.isArray(body?.history) ? body.history.slice(-10) : [])
        .filter((h) => h && typeof h.text === "string" && h.text.trim())
        .map((h) => ({
          role: h.role === "model" ? "model" : "user",
          parts: [{ text: String(h.text).slice(0, 2000) }],
        })),
      { role: "user", parts: [{ text: message }] },
    ];

    const geminiRes = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "User-Agent": "aistudio-build",
          "x-goog-api-key": apiKey,
        },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: systemText }] },
          contents,
        }),
      }
    );

    if (!geminiRes.ok) {
      return jsonResponse(
        {
          reply: buildLocalChatFallback(message, chatRole),
          model: "local-rules-v1",
          source: "local_fallback",
          chatRole,
          error: `GEMINI_HTTP_${geminiRes.status}`,
        },
        200,
        request
      );
    }

    const aiJson = (await geminiRes.json()) as {
      candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
    };
    const reply = aiJson?.candidates?.[0]?.content?.parts?.[0]?.text?.trim();

    return jsonResponse(
      {
        reply: reply || buildLocalChatFallback(message, chatRole),
        model,
        source: reply ? "gemini_free_tier" : "local_fallback",
        chatRole,
      },
      200,
      request
    );
  } catch (err) {
    return jsonResponse(
      {
        reply: "تعذر تنفيذ المحادثة السحابية حالياً؛ يستمر المحرك المحلي بالعمل فوراً.",
        model: "local-rules-v1",
        source: "local_fallback",
        chatRole: "quality",
        error: err instanceof Error ? err.message : "Chat error",
      },
      500,
      request
    );
  }
};
