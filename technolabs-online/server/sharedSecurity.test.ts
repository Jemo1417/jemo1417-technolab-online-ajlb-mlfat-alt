import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { redactClinicalPii, sanitizeAiContextBlock } from "../shared/piiRedactor";
import { escapeCsvCell, sanitizeSpreadsheetCell } from "../shared/spreadsheetSanitizer";
import { computeSha256Hex, computeVerificationSeal } from "../shared/sha256Seal";
import {
  APPLE_JWKS_URL,
  FIREBASE_JWKS_URL,
  GOOGLE_JWKS_URL,
  verifyOAuthIdToken,
  type JwkSet,
} from "../shared/oauthVerifier";
import { buildCorsHeaders, resolveAllowedCorsOrigin } from "../shared/corsConfig";

function base64Url(input: Buffer | string): string {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, "utf8");
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function createSignedJwt(
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject,
  kid = "test-kid-1"
): string {
  const headerB64 = base64Url(JSON.stringify({ alg: "RS256", typ: "JWT", kid }));
  const payloadB64 = base64Url(JSON.stringify(payload));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.sign("RSA-SHA256", Buffer.from(signingInput, "utf8"), privateKey);
  return `${signingInput}.${base64Url(sig)}`;
}

test("redactClinicalPii redacts Saudi phones, National ID/Iqama, emails, and patient labels", () => {
  const input =
    "Patient Name: Ahmed Ali, MRN: 882193, phone +966 50 123 4567, backup ٠٥٥٩٨٧٦٥٤٣, ID 1098765432, email doctor@hospital.sa";
  const redacted = redactClinicalPii(input);
  assert.doesNotMatch(redacted, /Ahmed Ali/);
  assert.doesNotMatch(redacted, /882193/);
  assert.doesNotMatch(redacted, /50 123 4567/);
  assert.doesNotMatch(redacted, /559876543/);
  assert.doesNotMatch(redacted, /1098765432/);
  assert.doesNotMatch(redacted, /doctor@hospital\.sa/);
  assert.match(redacted, /\[REDACTED_PATIENT\]/);
  assert.match(redacted, /\[REDACTED_PHONE\]/);
  assert.match(redacted, /\[REDACTED_ID\]/);
  assert.match(redacted, /\[REDACTED_EMAIL\]/);

  const ctx = sanitizeAiContextBlock({ test: "Glucose", note: "رقم الملف: 441122" }, 100);
  assert.doesNotMatch(ctx, /441122/);
  assert.match(ctx, /\[REDACTED_PATIENT\]/);
});

test("sanitizeSpreadsheetCell and escapeCsvCell neutralize CSV/Sheets formula injection", () => {
  assert.equal(sanitizeSpreadsheetCell("=SUM(A1:A5)"), "'=SUM(A1:A5)");
  assert.equal(sanitizeSpreadsheetCell("+12345"), "'+12345");
  assert.equal(sanitizeSpreadsheetCell("-cmd|' /C calc'!A0"), "'-cmd|' /C calc'!A0");
  assert.equal(sanitizeSpreadsheetCell("@SUM(1+1)"), "'@SUM(1+1)");
  assert.equal(sanitizeSpreadsheetCell("  =HYPERLINK(\"http://evil\")"), "'  =HYPERLINK(\"http://evil\")");
  assert.equal(sanitizeSpreadsheetCell("Normal reagent"), "Normal reagent");
  assert.equal(escapeCsvCell('=1+1,"quoted"'), '"\'=1+1,""quoted"""');
});

test("computeSha256Hex and computeVerificationSeal return deterministic SHA-256 digests", async () => {
  const hex = await computeSha256Hex("technolabs-v2");
  assert.equal(hex.length, 64);
  assert.equal(hex, crypto.createHash("sha256").update("technolabs-v2", "utf8").digest("hex"));
  const seal = await computeVerificationSeal("TL-LOT", "technolabs-v2");
  assert.equal(seal, `TL-LOT-${hex.slice(0, 16).toUpperCase()}`);
});

test("buildCorsHeaders strictly allowlists known origins and never emits wildcard *", () => {
  assert.equal(resolveAllowedCorsOrigin("https://technolabs.online"), "https://technolabs.online");
  assert.equal(resolveAllowedCorsOrigin("https://evil.example"), "");
  const allowed = buildCorsHeaders(new Request("https://technolabs.online/api/health", { headers: { Origin: "https://technolabs.online" } }));
  assert.equal(allowed["Access-Control-Allow-Origin"], "https://technolabs.online");
  const blocked = buildCorsHeaders(new Request("https://technolabs.online/api/health", { headers: { Origin: "https://attacker.com" } }));
  assert.equal(blocked["Access-Control-Allow-Origin"], undefined);
});

test("verifyOAuthIdToken verifies Firebase Google, Firebase Apple, Native Apple, and rejects tampered/expired tokens", async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...(publicKey.export({ format: "jwk" }) as Record<string, unknown>), kid: "test-kid-1", alg: "RS256", use: "sig" };
  const mockJwks = new Map<string, JwkSet>([
    [FIREBASE_JWKS_URL, { keys: [jwk as JwkSet["keys"][number]] }],
    [APPLE_JWKS_URL, { keys: [jwk as JwkSet["keys"][number]] }],
    [GOOGLE_JWKS_URL, { keys: [jwk as JwkSet["keys"][number]] }],
  ]);
  const jwkFetcher = async (url: string) => mockJwks.get(url) || { keys: [] };
  const nowSec = Math.floor(Date.now() / 1000);

  // 1. Firebase Google ID token
  const fbGoogleToken = createSignedJwt(
    {
      iss: "https://securetoken.google.com/test-38250",
      aud: "test-38250",
      sub: "uid-google-123",
      email: "Staff@Hospital.sa",
      email_verified: true,
      name: "Lab Tech",
      iat: nowSec - 10,
      exp: nowSec + 3600,
      firebase: { sign_in_provider: "google.com" },
    },
    privateKey
  );
  const resGoogle = await verifyOAuthIdToken(fbGoogleToken, {
    firebaseProjectId: "test-38250",
    jwkFetcher,
  });
  assert.equal(resGoogle.valid, true);
  assert.equal(resGoogle.provider, "google");
  assert.equal(resGoogle.tokenKind, "firebase");
  assert.equal(resGoogle.email, "staff@hospital.sa");
  assert.equal(resGoogle.emailVerified, true);

  // 2. Firebase Apple ID token
  const fbAppleToken = createSignedJwt(
    {
      iss: "https://securetoken.google.com/test-38250",
      aud: "test-38250",
      sub: "uid-apple-456",
      email: "user@privaterelay.appleid.com",
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
      firebase: { sign_in_provider: "apple.com" },
    },
    privateKey
  );
  const resApple = await verifyOAuthIdToken(fbAppleToken, {
    firebaseProjectId: "test-38250",
    jwkFetcher,
  });
  assert.equal(resApple.valid, true);
  assert.equal(resApple.provider, "apple");

  // 3. Native Sign in with Apple identity token
  const nativeAppleToken = createSignedJwt(
    {
      iss: "https://appleid.apple.com",
      aud: "online.technolabs.app",
      sub: "001234.abcdef",
      email: "appleuser@icloud.com",
      email_verified: "true",
      iat: nowSec - 10,
      exp: nowSec + 3600,
    },
    privateKey
  );
  const resNativeApple = await verifyOAuthIdToken(nativeAppleToken, {
    appleClientIds: ["online.technolabs.app"],
    jwkFetcher,
  });
  assert.equal(resNativeApple.valid, true);
  assert.equal(resNativeApple.provider, "apple");
  assert.equal(resNativeApple.tokenKind, "apple");
  assert.equal(resNativeApple.emailVerified, true);

  // 4. Expired token rejected
  const expiredToken = createSignedJwt(
    {
      iss: "https://appleid.apple.com",
      aud: "online.technolabs.app",
      sub: "001234.expired",
      iat: nowSec - 7200,
      exp: nowSec - 3600,
    },
    privateKey
  );
  const resExpired = await verifyOAuthIdToken(expiredToken, {
    appleClientIds: ["online.technolabs.app"],
    jwkFetcher,
  });
  assert.equal(resExpired.valid, false);
  assert.equal(resExpired.error, "TOKEN_EXPIRED");

  // 5. Wrong audience rejected
  const resWrongAud = await verifyOAuthIdToken(nativeAppleToken, {
    appleClientIds: ["com.other.app"],
    jwkFetcher,
  });
  assert.equal(resWrongAud.valid, false);
  assert.equal(resWrongAud.error, "INVALID_APPLE_AUDIENCE");

  // 6. Tampered signature rejected
  const parts = nativeAppleToken.split(".");
  const tampered = `${parts[0]}.${base64Url(JSON.stringify({ iss: "https://appleid.apple.com", aud: "online.technolabs.app", sub: "HACKED", iat: nowSec, exp: nowSec + 3600 }))}.${parts[2]}`;
  const resTampered = await verifyOAuthIdToken(tampered, {
    appleClientIds: ["online.technolabs.app"],
    jwkFetcher,
  });
  assert.equal(resTampered.valid, false);
  assert.equal(resTampered.error, "INVALID_SIGNATURE");

  // 7. Empty appleClientIds must reject instead of bypassing aud check
  const resAppleNoAudConfig = await verifyOAuthIdToken(nativeAppleToken, {
    appleClientIds: [],
    jwkFetcher,
  });
  assert.equal(resAppleNoAudConfig.valid, false);
  assert.equal(resAppleNoAudConfig.error, "INVALID_APPLE_AUDIENCE");

  // 8. Firebase unsupported sign_in_provider rejected even when expectedProvider is set
  const fbPasswordToken = createSignedJwt(
    {
      iss: "https://securetoken.google.com/test-38250",
      aud: "test-38250",
      sub: "uid-pwd-1",
      email: "user@example.com",
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 3600,
      firebase: { sign_in_provider: "password" },
    },
    privateKey
  );
  const resBadProvider = await verifyOAuthIdToken(fbPasswordToken, {
    expectedProvider: "google",
    firebaseProjectId: "test-38250",
    jwkFetcher,
  });
  assert.equal(resBadProvider.valid, false);
  assert.equal(resBadProvider.error, "UNSUPPORTED_FIREBASE_PROVIDER");

  // 9. JSON-keyed PII redaction and CORS X-2FA-Token
  const jsonRedacted = sanitizeAiContextBlock({ MRN: "882193", "Patient Name": "Ahmed Ali", test: "Glucose" }, 200);
  assert.doesNotMatch(jsonRedacted, /882193/);
  assert.doesNotMatch(jsonRedacted, /Ahmed Ali/);
  const parsedRedacted = JSON.parse(jsonRedacted) as Record<string, string>;
  assert.equal(parsedRedacted.MRN, "[REDACTED_PATIENT]");
  assert.equal(parsedRedacted["Patient Name"], "[REDACTED_PATIENT]");
  assert.equal(parsedRedacted.test, "Glucose");
  const corsAllowed = buildCorsHeaders(
    new Request("https://technolabs.online/api/health", { headers: { Origin: "https://technolabs.online" } })
  );
  assert.match(corsAllowed["Access-Control-Allow-Headers"], /X-2FA-Token/);
});
