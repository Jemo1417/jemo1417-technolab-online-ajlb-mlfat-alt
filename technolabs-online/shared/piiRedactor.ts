// Pure Web-Standard PDPL Clinical PII Redactor for AI prompts and context snapshots.
// Strips Saudi phone numbers, National ID / Iqama numbers, emails, and explicit MRN/Patient Name fields.

const ARABIC_DIGIT_MAP: Record<string, string> = {
  "٠": "0",
  "١": "1",
  "٢": "2",
  "٣": "3",
  "٤": "4",
  "٥": "5",
  "٦": "6",
  "٧": "7",
  "٨": "8",
  "٩": "9",
  "۰": "0",
  "۱": "1",
  "۲": "2",
  "۳": "3",
  "۴": "4",
  "۵": "5",
  "۶": "6",
  "۷": "7",
  "۸": "8",
  "۹": "9",
};

function normalizeIndicDigits(input: string): string {
  return input.replace(/[٠-٩۰-۹]/g, (ch) => ARABIC_DIGIT_MAP[ch] ?? ch);
}

// Explicit patient identifier labels inside JSON strings (e.g. {"MRN":"882193","Patient Name":"Ahmed Ali"})
const JSON_PATIENT_LABEL_RE =
  /("(?:MRN|File\s*(?:No|Number|#)|Medical\s*Record|Patient\s*Name|رقم\s*الملف(?:\s*الطبي)?|اسم\s*المريض|هوية\s*المريض)"\s*:\s*")((?:\\.|[^"\\])*)(")/gi;

// Explicit patient identifier labels (English & Arabic)
const PATIENT_LABEL_RE =
  /((?:MRN|File\s*(?:No|Number|#)|Medical\s*Record|Patient\s*Name|رقم\s*الملف(?:\s*الطبي)?|اسم\s*المريض|هوية\s*المريض)\s*[:#\-=]\s*)([^\n,;|]+)/gi;

// Standard email addresses
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

// Saudi mobile numbers: +9665xxxxxxxx, 009665xxxxxxxx, 9665xxxxxxxx, 05xxxxxxxx, 5xxxxxxxx (with optional spaces/dashes)
const SAUDI_PHONE_RE = /(?<![A-Za-z0-9])(?:\+?966|00966|0)?[\s-]*5\d[\s-]*\d{3}[\s-]*\d{4}(?![A-Za-z0-9])/g;

// Saudi National ID / Iqama (10 digits starting with 1 or 2)
const SAUDI_ID_RE = /(?<![0-9])[12]\d{9}(?![0-9])/g;

export function redactClinicalPii(text: string): string {
  if (!text) return "";
  let out = normalizeIndicDigits(String(text));
  out = out.replace(JSON_PATIENT_LABEL_RE, "$1[REDACTED_PATIENT]$3");
  out = out.replace(PATIENT_LABEL_RE, "$1[REDACTED_PATIENT]");
  out = out.replace(EMAIL_RE, "[REDACTED_EMAIL]");
  out = out.replace(SAUDI_PHONE_RE, "[REDACTED_PHONE]");
  out = out.replace(SAUDI_ID_RE, "[REDACTED_ID]");
  return out;
}

export function sanitizeAiContextBlock(context: unknown, maxLen = 6000): string {
  if (context === null || context === undefined) return "";
  const raw =
    typeof context === "string"
      ? context
      : (() => {
          try {
            return JSON.stringify(context);
          } catch {
            return String(context);
          }
        })();
  const truncated = raw.trim().slice(0, Math.max(0, maxLen));
  return redactClinicalPii(truncated);
}
