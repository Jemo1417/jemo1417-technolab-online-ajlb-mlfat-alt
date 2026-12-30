// Cloudflare Pages Function at /api/sync/stream
// Authenticated SSE endpoint with allowlisted CORS headers.

import { buildCorsHeaders, jsonResponse, verifySessionEdge, type EdgeEnv } from "../_governance";

export const onRequestOptions = async (context?: { request?: Request }) =>
  new Response(null, {
    status: 204,
    headers: buildCorsHeaders(context?.request, "GET, OPTIONS"),
  });

export const onRequestGet = async (context: { request?: Request; env?: EdgeEnv }) => {
  const env = context?.env || {};
  const request = context?.request;
  if (request) {
    const session = await verifySessionEdge(env, request);
    if (!session.valid) {
      return jsonResponse({ error: "يجب تسجيل الدخول أولاً." }, 401, request);
    }
  }

  let versionHash = "";
  try {
    if (env.TECHNOLAB_KV) {
      const metaRaw = await env.TECHNOLAB_KV.get("master_state_meta");
      if (metaRaw) {
        const parsed = JSON.parse(metaRaw) as { versionHash?: string };
        versionHash = String(parsed?.versionHash || "");
      }
    }
  } catch {
    // Non-fatal metadata lookup
  }

  const connectedPayload = JSON.stringify({
    type: "connected",
    runtime: "cloudflare-pages-edge",
    versionHash,
    timestamp: new Date().toISOString(),
  });

  const body = `retry: 30000\nevent: connected\ndata: ${connectedPayload}\n\n`;

  return new Response(body, {
    status: 200,
    headers: {
      ...buildCorsHeaders(request, "GET, OPTIONS"),
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      "X-Accel-Buffering": "no",
    },
  });
};
