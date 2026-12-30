// Pure Web-Standard Spreadsheet & CSV Formula Injection Sanitizer (CWE-1236).

const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

export function sanitizeSpreadsheetCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  const clean = String(value).replace(/\0/g, "");
  if (!clean) return "";
  if (FORMULA_PREFIX_RE.test(clean) || FORMULA_PREFIX_RE.test(clean.trimStart())) {
    return `'${clean}`;
  }
  return clean;
}

export function escapeCsvCell(value: unknown): string {
  const safe = sanitizeSpreadsheetCell(value).replace(/"/g, '""');
  return `"${safe}"`;
}
