// Pure Web Crypto SHA-256 hashing & deterministic verification seal helper.
// Works identically in Node 20+ and Cloudflare Workers / Pages Functions.

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function computeSha256Hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(String(input));
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}

export async function computeVerificationSeal(prefix: string, payload: string): Promise<string> {
  const hex = await computeSha256Hex(payload);
  const cleanPrefix = String(prefix || "TL").toUpperCase().replace(/[^A-Z0-9-]/g, "") || "TL";
  return `${cleanPrefix}-${hex.slice(0, 16).toUpperCase()}`;
}
