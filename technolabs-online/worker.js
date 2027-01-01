/**
 * Cloudflare Worker for TechnoLab PWA & Lot-to-Lot Verification v2.5 Pro (Technolabs.online)
 * Hardened: allowlisted CORS, fail-closed bearer/admin auth, protected state keys, header API key.
 * Supports Gemini AI Analysis (reagent_box, device_photo, schedule_photo, chat, ai_autopilot)
 * and Cloud Database Synchronization via Cloudflare D1 (env.DB) & Cloudflare KV (env.TECHNOLAB_KV).
 */

const ALLOWED_ORIGINS = new Set([
  "https://technolabs.online",
  "https://www.technolabs.online",
  "https://technolabs-online.pages.dev",
  "http://localhost:3000",
  "http://127.0.0.1:3000",
]);

const PROTECTED_KEYS = new Set([
  "staffPasswords",
  "_explicitPasswordResetEmpId",
  "_explicitClearArchive",
  "_staff2fa",
  "_pendingOtps",
  "_deviceSessions",
  "_trustedGoogleDevices",
  "_oauthLinks",
  "_tokenVersions",
  "_syncChanges",
  "_stateVersion",
  "_visitLogs",
  "accessGovernance",
  "adminControls",
  "deletedArchive",
  "adminPhone",
  "labPhone",
  "waTargetPhone",
  "waLabPhone",
  "staff",
]);

function buildCorsHeaders(request) {
  const origin = (request.headers.get("Origin") || "").trim();
  const headers = {
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Admin-Token, X-Session-Token",
    Vary: "Origin",
  };
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Access-Control-Allow-Credentials"] = "true";
  }
  return headers;
}

async function timingSafeHexEqual(a, b) {
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(String(a || ""))),
    crypto.subtle.digest("SHA-256", enc.encode(String(b || ""))),
  ]);
  const ba = new Uint8Array(ha);
  const bb = new Uint8Array(hb);
  let diff = 0;
  for (let i = 0; i < ba.length; i += 1) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

async function verifyWorkerAuth(request, env) {
  const secret = String(env.ADMIN_SESSION_SECRET || "").trim();
  if (secret.length < 16) return { valid: false };
  const token =
    request.headers.get("x-admin-token") ||
    request.headers.get("x-session-token") ||
    (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
  if (!token) return { valid: false };
  const parts = token.split(".");
  if (parts.length !== 3 && parts.length !== 4) return { valid: false };
  const exp = Number(parts.length === 4 ? parts[2] : parts[1]);
  if (!Number.isFinite(exp) || exp < Date.now()) return { valid: false };
  const payload = parts.length === 4 ? `${parts[0]}.${parts[1]}.${parts[2]}` : `${parts[0]}.${parts[1]}`;
  const sig = parts[parts.length - 1];
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, enc.encode(payload));
  const expected = Array.from(new Uint8Array(mac)).map((b) => b.toString(16).padStart(2, "0")).join("");
  const valid = await timingSafeHexEqual(sig, expected);
  return valid ? { valid: true, empId: parts[0], isAdmin: parts[0] === "32726" } : { valid: false };
}

function sanitizeState(state, isAdmin) {
  if (!state || typeof state !== "object") return state;
  const copy = { ...state };
  delete copy.staffPasswords;
  delete copy._explicitPasswordResetEmpId;
  delete copy._explicitClearArchive;
  delete copy._staff2fa;
  delete copy._pendingOtps;
  delete copy._deviceSessions;
  delete copy._trustedGoogleDevices;
  delete copy._oauthLinks;
  delete copy._tokenVersions;
  delete copy._syncChanges;
  delete copy._visitLogs;
  if (!isAdmin) {
    delete copy.deletedArchive;
  } else if (Array.isArray(copy.deletedArchive)) {
    copy.deletedArchive = copy.deletedArchive.map((entry) => {
      if (!entry || typeof entry !== "object") return entry;
      const cleanEntry = { ...entry };
      if (cleanEntry.data && typeof cleanEntry.data === "object") {
        const cleanData = { ...cleanEntry.data };
        delete cleanData._savedPassword;
        cleanEntry.data = cleanData;
      }
      return cleanEntry;
    });
  }
  return copy;
}

export default {
  async fetch(request, env) {
    const corsHeaders = buildCorsHeaders(request);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const session = await verifyWorkerAuth(request, env);
    if (!session.valid) {
      return new Response(JSON.stringify({ error: "Unauthorized" }), {
        status: 401,
        headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store" },
      });
    }

    try {
      // 1. GET Request: return sanitized master_state
      if (request.method === "GET") {
        let raw = null;
        if (env.TECHNOLAB_KV) {
          raw = await env.TECHNOLAB_KV.get("master_state");
        }
        if (!raw && env.DB) {
          try {
            const row = await env.DB.prepare("SELECT state_json FROM app_state WHERE state_key = 'master_state'").first();
            if (row && row.state_json) raw = row.state_json;
          } catch {}
        }
        if (raw) {
          const parsed = JSON.parse(raw);
          return new Response(JSON.stringify(sanitizeState(parsed, Boolean(session.isAdmin))), {
            headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store" },
          });
        }
        return new Response(JSON.stringify({ empty: true, version: "v2.5 Pro + AI Autopilot" }), {
          headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store" },
        });
      }

      // 2. POST Request: Gemini AI or protected master_state merge
      if (request.method === "POST") {
        const payload = await request.json();

        if (payload && payload.action === "ai_analyze") {
          const apiKey = env.GEMINI_API_KEY;
          if (!apiKey) {
            return new Response(
              JSON.stringify({
                reply:
                  "يرجى إضافة مفتاح GEMINI_API_KEY في إعدادات Cloudflare Worker (Variables and Secrets) لتفعيل الاستشارات السحابية، بينما تستمر الأوامر المحلية والصوتية بالعمل فوراً.",
              }),
              { headers: { ...corsHeaders, "Content-Type": "application/json" } }
            );
          }

          const aiStartedAt = Date.now();
          const isVisionJsonMode =
            payload.mode === "reagent_box" ||
            payload.mode === "device_photo" ||
            payload.mode === "schedule_photo" ||
            payload.mode === "schedule_document" ||
            payload.mode === "staff_document";
          const targetModel = isVisionJsonMode ? "gemini-3.1-flash-lite" : "gemini-4-hydrogen";
          const geminiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(targetModel)}:generateContent`;

          const parts = [];
          if (payload.imageBase64) {
            const rawB64 = String(payload.imageBase64).replace(/^data:[^;]+;base64,/, "");
            parts.push({
              inline_data: {
                mime_type: payload.mimeType || "image/jpeg",
                data: rawB64,
              },
            });
          }

          let systemPrompt =
            "أنت المساعد الذكي ومحرك التحكم (AI Autopilot) لنظام TechnoLabs في مختبر مستشفى الحياة أبها. أجب بدقة واحترافية وفق معايير CBAHI و CAP.";
          if (payload.mode === "reagent_box") {
            systemPrompt =
              "Carefully inspect the ENTIRE clinical laboratory reagent box/cartridge label image and return JSON only: {name,company,category,lot,expiry,barcode,pack_size,tests_per_kit}. 1) NAME: Read full reagent/assay name combining stacked platform + assay lines (e.g. 'Alinity c Glucose'). Never return generic words like 'Reagent', 'Kit', 'IVD', or a REF/LOT code. 2) COMPANY: Read manufacturer name from printed text, brand logo, or analyzer line on the box. 3) LOT: Read LOT/Batch next to or below boxed [LOT] symbol or after GS1 AI (10) (e.g. 52418UD00). Never confuse LOT with REF/LIST/SN; put GTIN or REF in barcode. 4) EXP: YYYY-MM-DD (not MFG). 5) pack_size (>=1) and tests_per_kit (total tests or 0). 6) category in [كيمياء حيوية,الهرمونات,أمراض دم,POCT,بنك الدم,أخرى].";
          } else if (payload.mode === "device_photo") {
            systemPrompt = "استخرج من صورة الجهاز المخبري بيانات بصيغة JSON فقط: {name, serial, dept, reagents}.";
          } else if (payload.mode === "schedule_photo" || payload.mode === "schedule_document") {
            systemPrompt = "استخرج من جدول الشفتات والموظفين مصفوفة JSON فقط: [{name, emp_id, period, bench, days}]. لا تخترع أسماء غير موجودة.";
          } else if (payload.mode === "staff_document") {
            systemPrompt = "استخرج من جدول بيانات الموظفين مصفوفة JSON فقط: [{name, emp_id, phone, email, section, role, scfhsLicenseNo, scfhsExpiry}]. لا تخترع أسماء غير موجودة.";
          } else if (payload.mode === "ai_autopilot") {
            systemPrompt =
              String(payload.promptText || "") +
              '\nيمكنك إرفاق كائن JSON للأمر التنفيذي عند الحاجة مثل: {"command": {"type": "SWITCH_TAB", "tab": "lotVerification"}}.';
          } else if (payload.promptText) {
            systemPrompt = String(payload.promptText);
          }

          parts.push({ text: systemPrompt });

          const generationConfig = isVisionJsonMode
            ? {
                responseMimeType: "application/json",
                thinkingConfig: { thinkingLevel: targetModel === "gemini-3.1-flash-lite" ? "MINIMAL" : "LOW" },
              }
            : {
                thinkingConfig: { thinkingLevel: "LOW" },
              };

          const aiReq = await fetch(geminiUrl, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "User-Agent": "aistudio-build",
              "x-goog-api-key": apiKey,
            },
            body: JSON.stringify({ contents: [{ parts }], generationConfig }),
          });

          const aiData = await aiReq.json();
          const replyText = aiData?.candidates?.[0]?.content?.parts?.[0]?.text || "";
          const latencyMs = Date.now() - aiStartedAt;

          try {
            const jsonMatch = replyText.match(/\{[\s\S]*\}|\[[\s\S]*\]/);
            if (jsonMatch) {
              const parsed = JSON.parse(jsonMatch[0]);
              return new Response(
                JSON.stringify({
                  data: parsed,
                  reply: replyText.replace(jsonMatch[0], "").trim() || replyText,
                  model: targetModel,
                  source: "gemini_free_tier",
                  latencyMs,
                }),
                { headers: { ...corsHeaders, "Content-Type": "application/json" } }
              );
            }
          } catch {}

          return new Response(
            JSON.stringify({ reply: replyText, model: targetModel, source: "gemini_free_tier", latencyMs }),
            { headers: { ...corsHeaders, "Content-Type": "application/json" } }
          );
        }

        // Load existing state and block overwriting protected keys
        let existing = {};
        if (env.TECHNOLAB_KV) {
          const kvRaw = await env.TECHNOLAB_KV.get("master_state");
          if (kvRaw) {
            try { existing = JSON.parse(kvRaw); } catch {}
          }
        }
        const merged = { ...existing };
        for (const [k, v] of Object.entries(payload || {})) {
          if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
          if (PROTECTED_KEYS.has(k)) continue;
          merged[k] = v;
        }
        const stateStr = JSON.stringify(merged);
        if (env.TECHNOLAB_KV && merged.staff) {
          await env.TECHNOLAB_KV.put("master_state", stateStr);
        }
        if (env.DB && merged.staff) {
          try {
            await env.DB.prepare(
              "INSERT INTO app_state (state_key, state_json, updated_at) VALUES ('master_state', ?1, CURRENT_TIMESTAMP) ON CONFLICT(state_key) DO UPDATE SET state_json = ?1, updated_at = CURRENT_TIMESTAMP"
            )
              .bind(stateStr)
              .run();
          } catch {}
        }

        return new Response(JSON.stringify({ success: true, saved: true, version: "v2.5 Pro + AI Autopilot" }), {
          headers: { ...corsHeaders, "Content-Type": "application/json" },
        });
      }

      return new Response(JSON.stringify({ error: "Method not allowed" }), {
        status: 405,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    } catch (err) {
      return new Response(JSON.stringify({ error: err instanceof Error ? err.message : "Worker error" }), {
        status: 500,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }
  },
};
