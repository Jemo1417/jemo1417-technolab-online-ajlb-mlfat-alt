// Cloudflare Pages Function at /api/health
// Lightweight edge healthcheck for technolabs.online & GitHub Actions post-deploy probes

import { buildCorsHeaders } from "../../shared/corsConfig";

interface Env {
  TECHNOLAB_KV?: unknown;
  DB?: unknown;
  GEMINI_API_KEY?: string;
  CUSTOM_DOMAIN?: string;
  SYSTEM_VERSION?: string;
}

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "GET, OPTIONS") });

export const onRequestGet = async (context: { request: Request; env: Env }) => {
  const { env, request } = context;
  return new Response(
    JSON.stringify({
      ok: true,
      service: "technolabs-online",
      domain: env.CUSTOM_DOMAIN || "technolabs.online",
      runtime: "cloudflare-pages-functions",
      version: env.SYSTEM_VERSION || "TechnoLabs v4.0 (v2 API) / v3.5 Pro",
      apiVersions: ["v1", "v2"],
      bindings: {
        kv: Boolean(env.TECHNOLAB_KV),
        d1: Boolean(env.DB),
        gemini: Boolean(env.GEMINI_API_KEY),
      },
      timestamp: new Date().toISOString(),
    }),
    {
      headers: {
        ...buildCorsHeaders(request, "GET, OPTIONS"),
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    }
  );
};
