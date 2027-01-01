// Web-Standard CORS allowlist shared by Express and Cloudflare Pages Functions.
// Zero Node.js built-ins.

export const ALLOWED_CORS_ORIGINS = new Set<string>([
  "https://technolabs.online",
  "https://www.technolabs.online",
  "https://technolabs-online.pages.dev",
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  "http://localhost:8788",
  "http://127.0.0.1:8788",
]);

export function resolveAllowedCorsOrigin(originOrRequest?: string | Request | null): string {
  const origin =
    typeof originOrRequest === "string"
      ? originOrRequest.trim()
      : originOrRequest && typeof originOrRequest === "object"
        ? originOrRequest.headers.get("origin")?.trim() || ""
        : "";
  if (!origin) return "";
  if (ALLOWED_CORS_ORIGINS.has(origin)) return origin;
  try {
    const parsed = new URL(origin);
    if (
      parsed.protocol === "https:" &&
      (parsed.hostname.endsWith(".technolabs.online") ||
        parsed.hostname.endsWith(".technolabs-online.pages.dev"))
    ) {
      return origin;
    }
  } catch {
    return "";
  }
  return "";
}

export function buildCorsHeaders(
  request?: Request,
  methods = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
): Record<string, string> {
  const allowedOrigin = resolveAllowedCorsOrigin(request);
  const headers: Record<string, string> = {
    "Access-Control-Allow-Methods": methods,
    "Access-Control-Allow-Headers":
      "Content-Type, Authorization, X-Admin-Token, X-Session-Token, X-Refresh-Token, X-Google-Gate-Token, X-2FA-Token, If-None-Match",
    "Access-Control-Expose-Headers": "ETag, X-State-Hash",
    Vary: "Origin",
  };
  if (allowedOrigin) {
    headers["Access-Control-Allow-Origin"] = allowedOrigin;
    headers["Access-Control-Allow-Credentials"] = "true";
  }
  return headers;
}
