// Pure Web Crypto RFC 6238 TOTP (Google Authenticator / Apple Passwords / Authy)
// and backup recovery code generator. Zero Node.js built-ins — runs on Cloudflare
// Pages Functions (Edge), Node 20+, and browsers.

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BACKUP_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

export function normalizeTotpDigits(raw: string): string {
  return String(raw || "")
    .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660))
    .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
    .replace(/[\s-]+/g, "")
    .trim();
}

export function base32Encode(bytes: Uint8Array): string {
  if (!bytes || bytes.length === 0) return "";
  let bits = 0;
  let value = 0;
  let output = "";
  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(input: string): Uint8Array {
  const cleaned = String(input || "")
    .toUpperCase()
    .replace(/=+$/g, "")
    .replace(/[\s-]+/g, "");
  if (!cleaned) return new Uint8Array(0);
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < cleaned.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) {
      throw new Error(`Invalid base32 character: ${cleaned[i]}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export function generateTotpSecret(byteLength = 20): string {
  const bytes = new Uint8Array(Math.max(10, Math.min(64, byteLength)));
  crypto.getRandomValues(bytes);
  return base32Encode(bytes);
}

function timingSafeEqualAscii(a: string, b: string): boolean {
  const lenA = a.length;
  const lenB = b.length;
  let diff = lenA ^ lenB;
  const max = Math.max(lenA, lenB);
  for (let i = 0; i < max; i += 1) {
    const ca = i < lenA ? a.charCodeAt(i) : 0;
    const cb = i < lenB ? b.charCodeAt(i) : 0;
    diff |= ca ^ cb;
  }
  return diff === 0;
}

async function computeHotpForCounter(
  secretBytes: Uint8Array,
  counter: number,
  digits = 6
): Promise<string> {
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  const high = Math.floor(counter / 0x100000000);
  const low = counter >>> 0;
  view.setUint32(0, high, false);
  view.setUint32(4, low, false);

  const keyBytes = secretBytes.buffer.slice(
    secretBytes.byteOffset,
    secretBytes.byteOffset + secretBytes.byteLength
  ) as ArrayBuffer;

  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  const hmac = new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, counterBuf));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const mod = 10 ** digits;
  return String(binary % mod).padStart(digits, "0");
}

export async function generateTotpCode(
  secretBase32: string,
  nowMs = Date.now(),
  periodSec = 30,
  digits = 6
): Promise<string> {
  const secretBytes = base32Decode(secretBase32);
  if (secretBytes.length === 0) {
    throw new Error("TOTP secret is empty.");
  }
  const counter = Math.floor(nowMs / 1000 / periodSec);
  return computeHotpForCounter(secretBytes, counter, digits);
}

export async function verifyTotpCode(
  secretBase32: string,
  candidateCode: string,
  nowMs = Date.now(),
  windowSteps = 1,
  periodSec = 30,
  digits = 6
): Promise<boolean> {
  const normalized = normalizeTotpDigits(candidateCode);
  if (!new RegExp(`^\\d{${digits}}$`).test(normalized)) {
    return false;
  }
  let secretBytes: Uint8Array;
  try {
    secretBytes = base32Decode(secretBase32);
  } catch {
    return false;
  }
  if (secretBytes.length === 0) return false;

  const baseCounter = Math.floor(nowMs / 1000 / periodSec);
  let matched = false;
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const step = baseCounter + delta;
    if (step < 0) continue;
    const expected = await computeHotpForCounter(secretBytes, step, digits);
    if (timingSafeEqualAscii(normalized, expected)) {
      matched = true;
    }
  }
  return matched;
}

export function buildOtpAuthUri(params: {
  issuer: string;
  accountLabel: string;
  secret: string;
}): string {
  const issuer = String(params.issuer || "TechnoLabs").trim();
  const label = String(params.accountLabel || "staff").trim();
  const secret = String(params.secret || "").toUpperCase().replace(/[\s-]+/g, "");
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(label)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

export function generateBackupCodes(count = 8): string[] {
  const total = Math.max(1, Math.min(20, count));
  const alphabetLen = BACKUP_CODE_ALPHABET.length;
  const codes: string[] = [];
  for (let i = 0; i < total; i += 1) {
    const raw = new Uint8Array(8);
    crypto.getRandomValues(raw);
    let chars = "";
    for (let j = 0; j < 8; j += 1) {
      chars += BACKUP_CODE_ALPHABET[raw[j] % alphabetLen];
    }
    codes.push(`${chars.slice(0, 4)}-${chars.slice(4, 8)}`);
  }
  return codes;
}

export function generateNumericOtp(digits = 6): string {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  const mod = 10 ** digits;
  const min = 10 ** (digits - 1);
  const value = min + (buf[0] % (mod - min));
  return String(value);
}
