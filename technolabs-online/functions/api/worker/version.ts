// Cloudflare Pages Function at /api/worker/version
// Returns lightweight state version metadata (Authenticated)

import { buildCorsHeaders, jsonResponse, verifySessionEdge, type EdgeEnv } from "../_governance";

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "GET, OPTIONS") });

function computeFastHashEdge(text: string): string {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, "0") + "_" + text.length.toString(16);
}

export const onRequestGet = async (context: { request: Request; env: EdgeEnv }) => {
  const { request, env } = context;
  const session = await verifySessionEdge(env, request);
  if (!session.valid) {
    return jsonResponse({ error: "يجب تسجيل الدخول أولاً." }, 401, request);
  }

  if (env.TECHNOLAB_KV) {
    const metaRaw = await env.TECHNOLAB_KV.get("master_state_meta");
    if (metaRaw) {
      return new Response(metaRaw, {
        headers: {
          ...buildCorsHeaders(request, "GET, OPTIONS"),
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
        },
      });
    }
    const kvData = await env.TECHNOLAB_KV.get("master_state");
    if (kvData) {
      return jsonResponse(
        {
          empty: false,
          versionHash: computeFastHashEdge(kvData),
          updatedAt: new Date().toISOString(),
        },
        200,
        request
      );
    }
  }

  if (env.DB) {
    try {
      const row = await env.DB.prepare(
        "SELECT state_json, updated_at FROM app_state WHERE state_key = 'master_state'"
      ).first<{ state_json?: string; updated_at?: string }>();
      if (row && row.state_json) {
        return jsonResponse(
          {
            empty: false,
            versionHash: computeFastHashEdge(row.state_json),
            updatedAt: row.updated_at || new Date().toISOString(),
          },
          200,
          request
        );
      }
    } catch {
      // Ignore if schema not yet migrated
    }
  }

  return jsonResponse({ empty: true, versionHash: "", updatedAt: null }, 200, request);
};
