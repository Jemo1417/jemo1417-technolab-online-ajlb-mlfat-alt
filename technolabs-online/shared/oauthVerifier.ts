// Pure Web Crypto OAuth ID Token / JWKS Verifier for Firebase Auth (Google/Apple),
// Native Sign in with Apple, and direct Google OAuth ID Tokens.
// Zero Node.js built-ins — runs on Cloudflare Pages Functions and Node 20+ Express.

export type OAuthProviderType = "google" | "apple";

export interface JwkKey {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
  [key: string]: unknown;
}

export interface JwkSet {
  keys: JwkKey[];
}

export type JwkFetcher = (url: string) => Promise<JwkSet>;

export interface OAuthVerifyOptions {
  expectedProvider?: OAuthProviderType;
  firebaseProjectId?: string;
  googleClientIds?: string[];
  appleClientIds?: string[];
  nowMs?: number;
  jwkFetcher?: JwkFetcher;
}

export interface VerifiedOAuthIdentity {
  valid: boolean;
  provider?: OAuthProviderType;
  tokenKind?: "firebase" | "apple" | "google";
  sub?: string;
  email?: string;
  emailVerified?: boolean;
  name?: string;
  picture?: string;
  issuer?: string;
  error?: string;
}

export const FIREBASE_JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
export const APPLE_JWKS_URL = "https://appleid.apple.com/auth/keys";
export const GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs";

const JWKS_TTL_MS = 60 * 60 * 1000;
const jwksCache = new Map<string, { fetchedAtMs: number; keys: JwkKey[] }>();

function base64UrlToUint8Array(segment: string): Uint8Array {
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(segment.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeJsonSegment<T = Record<string, unknown>>(segment: string): T {
  const bytes = base64UrlToUint8Array(segment);
  const text = new TextDecoder().decode(bytes);
  return JSON.parse(text) as T;
}

export function decodeJwtParts(token: string): {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signingInput: string;
  signature: Uint8Array;
} | null {
  if (!token || typeof token !== "string") return null;
  const parts = token.trim().split(".");
  if (parts.length !== 3) return null;
  try {
    const header = decodeJsonSegment(parts[0]);
    const payload = decodeJsonSegment(parts[1]);
    const signature = base64UrlToUint8Array(parts[2]);
    return {
      header,
      payload,
      signingInput: `${parts[0]}.${parts[1]}`,
      signature,
    };
  } catch {
    return null;
  }
}

async function defaultJwkFetcher(url: string): Promise<JwkSet> {
  const res = await fetch(url, { headers: { Accept: "application/json" } });
  if (!res.ok) {
    throw new Error(`JWKS_FETCH_FAILED_${res.status}`);
  }
  return (await res.json()) as JwkSet;
}

async function getJwksForUrl(
  url: string,
  fetcher?: JwkFetcher,
  nowMs = Date.now(),
  forceRefresh = false
): Promise<JwkKey[]> {
  if (fetcher) {
    const data = await fetcher(url);
    return Array.isArray(data?.keys) ? data.keys : [];
  }
  const cached = jwksCache.get(url);
  if (!forceRefresh && cached && nowMs - cached.fetchedAtMs < JWKS_TTL_MS && cached.keys.length > 0) {
    return cached.keys;
  }
  const data = await defaultJwkFetcher(url);
  const keys = Array.isArray(data?.keys) ? data.keys : [];
  if (keys.length > 0) {
    jwksCache.set(url, { fetchedAtMs: nowMs, keys });
  }
  return keys;
}

export function clearJwksCache(): void {
  jwksCache.clear();
}

async function verifyRs256Signature(
  jwk: JwkKey,
  signingInput: string,
  signature: Uint8Array
): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      jwk as JsonWebKey,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const data = new TextEncoder().encode(signingInput);
    const sigBuffer = signature.buffer.slice(
      signature.byteOffset,
      signature.byteOffset + signature.byteLength
    ) as ArrayBuffer;
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sigBuffer, data);
  } catch {
    return false;
  }
}

function audMatches(aud: unknown, allowedList: string[]): boolean {
  if (allowedList.length === 0) return false;
  const values = Array.isArray(aud) ? aud.map(String) : typeof aud === "string" ? [aud] : [];
  return values.some((v) => allowedList.includes(v));
}

export async function verifyOAuthIdToken(
  idToken: string,
  options: OAuthVerifyOptions
): Promise<VerifiedOAuthIdentity> {
  const decoded = decodeJwtParts(idToken);
  if (!decoded) {
    return { valid: false, error: "INVALID_JWT_FORMAT" };
  }

  const { header, payload, signingInput, signature } = decoded;
  if (String(header.alg || "").toUpperCase() !== "RS256") {
    return { valid: false, error: "UNSUPPORTED_JWT_ALG" };
  }

  const kid = typeof header.kid === "string" ? header.kid : "";
  const iss = typeof payload.iss === "string" ? payload.iss : "";
  const sub = typeof payload.sub === "string" ? payload.sub.trim() : "";
  if (!sub) {
    return { valid: false, error: "MISSING_SUB" };
  }

  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const exp = Number(payload.exp);
  if (!Number.isFinite(exp) || exp < nowSec - 60) {
    return { valid: false, error: "TOKEN_EXPIRED" };
  }
  if (payload.iat !== undefined) {
    const iat = Number(payload.iat);
    if (!Number.isFinite(iat) || iat > nowSec + 300) {
      return { valid: false, error: "TOKEN_ISSUED_IN_FUTURE" };
    }
  }

  let tokenKind: "firebase" | "apple" | "google";
  let jwksUrl: string;
  let provider: OAuthProviderType;

  const projectId = String(options.firebaseProjectId || "").trim();
  const firebaseIssuer = projectId ? `https://securetoken.google.com/${projectId}` : "";

  if (firebaseIssuer && iss === firebaseIssuer) {
    if (!audMatches(payload.aud, [projectId])) {
      return { valid: false, error: "INVALID_AUDIENCE" };
    }
    tokenKind = "firebase";
    jwksUrl = FIREBASE_JWKS_URL;
    const fbClaim =
      payload.firebase && typeof payload.firebase === "object"
        ? (payload.firebase as Record<string, unknown>)
        : {};
    const signInProvider = String(fbClaim.sign_in_provider || "").toLowerCase();
    if (signInProvider === "apple.com") {
      provider = "apple";
    } else if (signInProvider === "google.com") {
      provider = "google";
    } else if (options.expectedProvider) {
      provider = options.expectedProvider;
    } else {
      return { valid: false, error: "UNSUPPORTED_FIREBASE_PROVIDER" };
    }
  } else if (iss === "https://appleid.apple.com") {
    const allowedApple = (options.appleClientIds || []).filter(Boolean);
    if (allowedApple.length > 0 && !audMatches(payload.aud, allowedApple)) {
      return { valid: false, error: "INVALID_APPLE_AUDIENCE" };
    }
    tokenKind = "apple";
    jwksUrl = APPLE_JWKS_URL;
    provider = "apple";
  } else if (iss === "https://accounts.google.com" || iss === "accounts.google.com") {
    const allowedGoogle = (options.googleClientIds || []).filter(Boolean);
    if (allowedGoogle.length === 0 || !audMatches(payload.aud, allowedGoogle)) {
      return { valid: false, error: "INVALID_GOOGLE_AUDIENCE" };
    }
    tokenKind = "google";
    jwksUrl = GOOGLE_JWKS_URL;
    provider = "google";
  } else {
    return { valid: false, error: "UNTRUSTED_ISSUER" };
  }

  if (options.expectedProvider && options.expectedProvider !== provider) {
    return { valid: false, error: "PROVIDER_MISMATCH" };
  }

  let keys: JwkKey[];
  try {
    keys = await getJwksForUrl(jwksUrl, options.jwkFetcher, options.nowMs);
  } catch {
    return { valid: false, error: "JWKS_UNAVAILABLE" };
  }

  let candidateKeys = kid ? keys.filter((k) => k.kid === kid) : keys;
  if (candidateKeys.length === 0 && !options.jwkFetcher) {
    try {
      keys = await getJwksForUrl(jwksUrl, undefined, options.nowMs, true);
      candidateKeys = kid ? keys.filter((k) => k.kid === kid) : keys;
    } catch {
      return { valid: false, error: "JWKS_UNAVAILABLE" };
    }
  }
  if (candidateKeys.length === 0) {
    return { valid: false, error: "SIGNING_KEY_NOT_FOUND" };
  }

  let verified = false;
  for (const key of candidateKeys) {
    if (await verifyRs256Signature(key, signingInput, signature)) {
      verified = true;
      break;
    }
  }
  if (!verified) {
    return { valid: false, error: "INVALID_SIGNATURE" };
  }

  const email = typeof payload.email === "string" ? payload.email.trim().toLowerCase() : "";
  const rawVerified = payload.email_verified;
  const emailVerified = rawVerified === true || rawVerified === "true";
  const name = typeof payload.name === "string" ? payload.name.trim() : "";
  const picture = typeof payload.picture === "string" ? payload.picture.trim() : "";

  return {
    valid: true,
    provider,
    tokenKind,
    sub,
    email,
    emailVerified,
    name,
    picture,
    issuer: iss,
  };
}
