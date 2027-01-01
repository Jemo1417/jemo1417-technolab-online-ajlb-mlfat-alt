/**
 * TechnoLabs Pro — Staff Schedule & Employee Directory Import Engine (PDF / Excel .xlsx / .xls / .csv)
 * Strictly non-destructive: appends new rows and attachments without deleting or overwriting existing data.
 */

export interface StaffShiftRecord {
  id: number | string;
  name: string;
  emp_id: string;
  period: string;
  bench: string;
  days: string;
  approved?: boolean;
  sourceFile?: string;
}

export interface StaffMemberRecord {
  id: number | string;
  name: string;
  emp_id: string;
  phone: string;
  hiring?: string;
  email?: string;
  section: string;
  role: string;
  permissions?: string[];
  scfhsLicenseNo?: string;
  scfhsExpiry?: string;
}

export interface ScheduleAttachmentRecord {
  id: string;
  title: string;
  fileName: string;
  fileType: "pdf" | "excel";
  mimeType: string;
  sizeBytes: number;
  uploadedAt: string;
  uploadedBy: string;
  extractedRowsCount: number;
  sheetSummary?: string;
  storageMode: "inline" | "indexeddb";
  dataBase64?: string;
}

export interface ParsedTabularResult {
  format: "xlsx" | "xls_html" | "xls_xml" | "csv" | "pdf_text" | "legacy_binary_xls" | "unknown";
  rows: string[][];
  sheetNames: string[];
  warnings: string[];
}

export interface ParsedShiftCandidate {
  name: string;
  emp_id: string;
  period: string;
  bench: string;
  days: string;
}

export interface AppendShiftsResult {
  shifts: StaffShiftRecord[];
  addedCount: number;
  duplicateCount: number;
  skippedCount: number;
  existingPreservedCount: number;
  previewRows: Array<ParsedShiftCandidate & { status: "new" | "duplicate" }>;
  warnings: string[];
}

export interface ParsedStaffCandidate {
  name: string;
  emp_id: string;
  phone: string;
  email: string;
  section: string;
  role: string;
  scfhsLicenseNo?: string;
  scfhsExpiry?: string;
  hiring?: string;
}

export interface AppendStaffResult {
  staff: StaffMemberRecord[];
  addedCount: number;
  duplicateCount: number;
  skippedCount: number;
  existingPreservedCount: number;
  previewRows: Array<ParsedStaffCandidate & { status: "new" | "duplicate" }>;
  warnings: string[];
}

const MAX_IMPORT_ROWS = 500;
export const MAX_INLINE_FILE_BYTES = 350 * 1024; // 350 KB inline in state for instant cross-device sync
export const MAX_TOTAL_INLINE_BYTES = 1200 * 1024; // 1.2 MB total inline budget across all attached files

const ARABIC_INDIC_MAP: Record<string, string> = {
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

const DEFAULT_ROLE_PERMS: Record<string, string[]> = {
  admin: [
    "manage_inventory",
    "devices_maint",
    "critical_results",
    "smart_audit",
    "edit_ranges",
    "fridges_temp",
    "suppliers_mgmt",
    "shifts_edit",
    "approve_shifts",
    "policies_mgmt",
    "admin_reports",
    "annual_reports_mgmt",
  ],
  director: [
    "manage_inventory",
    "devices_maint",
    "critical_results",
    "approve_shifts",
    "policies_mgmt",
    "suppliers_mgmt",
  ],
  supervisor: [
    "manage_inventory",
    "devices_maint",
    "critical_results",
    "smart_audit",
    "fridges_temp",
    "shifts_edit",
    "approve_shifts",
  ],
  head_section: [
    "manage_inventory",
    "devices_maint",
    "critical_results",
    "smart_audit",
    "fridges_temp",
    "shifts_edit",
    "policies_mgmt",
  ],
  staff: ["manage_inventory", "devices_maint", "critical_results", "fridges_temp"],
};

export function normalizeDigits(input: unknown): string {
  return String(input ?? "").replace(/[٠-٩۰-۹]/g, (ch) => ARABIC_INDIC_MAP[ch] ?? ch);
}

function normalizeHeader(cell: string): string {
  return normalizeDigits(cell)
    .toLowerCase()
    .replace(/[\u064B-\u065F\u0640]/g, "")
    .replace(/[^\p{L}\p{N}\s/%_-]+/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function normalizeLookupKey(text: string): string {
  return normalizeDigits(text)
    .toLowerCase()
    .replace(/[\u064B-\u065F\u0640]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

export function detectFileKind(fileName: string, mimeType?: string): "pdf" | "excel" | "unknown" {
  const lower = String(fileName || "").toLowerCase().trim();
  const mime = String(mimeType || "").toLowerCase().trim();
  if (lower.endsWith(".pdf") || mime === "application/pdf") return "pdf";
  if (
    lower.endsWith(".xlsx") ||
    lower.endsWith(".xls") ||
    lower.endsWith(".csv") ||
    lower.endsWith(".tsv") ||
    lower.endsWith(".xlsm") ||
    mime.includes("spreadsheet") ||
    mime.includes("excel") ||
    mime === "text/csv" ||
    mime === "text/tab-separated-values"
  ) {
    return "excel";
  }
  return "unknown";
}

export function decodeSpreadsheetText(bytes: Uint8Array): string {
  const utf8 = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  if (utf8.includes("\uFFFD")) {
    try {
      const arabicAnsi = new TextDecoder("windows-1256", { fatal: false }).decode(bytes);
      const utf8ReplacementCount = (utf8.match(/\uFFFD/g) || []).length;
      const ansiReplacementCount = (arabicAnsi.match(/\uFFFD/g) || []).length;
      if (ansiReplacementCount < utf8ReplacementCount) {
        return arabicAnsi;
      }
    } catch {
      // Fallback to UTF-8 if runtime lacks windows-1256
    }
  }
  return utf8;
}

export function detectCsvDelimiter(csvText: string): "," | ";" | "\t" {
  const firstNonEmpty = String(csvText || "")
    .replace(/^\uFEFF/, "")
    .split(/\r?\n/)
    .find((line) => line.trim().length > 0);
  if (!firstNonEmpty) return ",";

  let commas = 0;
  let semicolons = 0;
  let tabs = 0;
  let inQuotes = false;
  for (let i = 0; i < firstNonEmpty.length; i += 1) {
    const ch = firstNonEmpty[i];
    if (ch === '"') {
      inQuotes = !inQuotes;
    } else if (!inQuotes) {
      if (ch === ",") commas += 1;
      else if (ch === ";") semicolons += 1;
      else if (ch === "\t") tabs += 1;
    }
  }
  if (tabs > commas && tabs > semicolons) return "\t";
  return semicolons > commas ? ";" : ",";
}

export function parseCsvRows(csvText: string): string[][] {
  const clean = String(csvText ?? "").replace(/^\uFEFF/, "");
  if (!clean.trim()) return [];

  const delimiter = detectCsvDelimiter(clean);
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < clean.length; i += 1) {
    const ch = clean[i];
    const next = clean[i + 1];

    if (inQuotes) {
      if (ch === '"') {
        if (next === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === delimiter) {
      row.push(field.trim());
      field = "";
    } else if (ch === "\r" && next === "\n") {
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) rows.push(row);
      row = [];
      field = "";
      i += 1;
    } else if (ch === "\n" || ch === "\r") {
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }

  row.push(field.trim());
  if (row.some((cell) => cell.length > 0)) rows.push(row);
  return rows;
}

function unescapeXmlEntities(str: string): string {
  return String(str || "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : "";
    })
    .replace(/&#([0-9]+);/g, (_, dec) => {
      const code = parseInt(dec, 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : "";
    })
    .replace(/&amp;/g, "&");
}

function columnLettersToIndex(letters: string): number {
  let idx = 0;
  const upper = letters.toUpperCase();
  for (let i = 0; i < upper.length; i += 1) {
    idx = idx * 26 + (upper.charCodeAt(i) - 64);
  }
  return idx - 1;
}

async function decompressBytes(compressed: Uint8Array, format: "deflate-raw" | "deflate"): Promise<Uint8Array> {
  if (typeof DecompressionStream !== "function") {
    throw new Error("DECOMPRESSION_STREAM_UNAVAILABLE");
  }
  const ds = new DecompressionStream(format);
  const writer = ds.writable.getWriter();
  const writePromise = writer.write(new Uint8Array(compressed)).then(() => writer.close());
  const reader = ds.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
    await writePromise;
  } catch (err) {
    await writePromise.catch(() => {});
    throw err;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function readUint16LE(bytes: Uint8Array, offset: number): number {
  return bytes[offset] | (bytes[offset + 1] << 8);
}

function readUint32LE(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset] |
      (bytes[offset + 1] << 8) |
      (bytes[offset + 2] << 16) |
      (bytes[offset + 3] << 24)) >>>
    0
  );
}

async function extractZipEntries(zipBytes: Uint8Array): Promise<Map<string, Uint8Array>> {
  const entries = new Map<string, Uint8Array>();
  if (zipBytes.byteLength < 22) return entries;

  // Locate End of Central Directory (0x06054b50)
  const minPos = Math.max(0, zipBytes.byteLength - 65557);
  let eocdOffset = -1;
  for (let pos = zipBytes.byteLength - 22; pos >= minPos; pos -= 1) {
    if (
      zipBytes[pos] === 0x50 &&
      zipBytes[pos + 1] === 0x4b &&
      zipBytes[pos + 2] === 0x05 &&
      zipBytes[pos + 3] === 0x06
    ) {
      eocdOffset = pos;
      break;
    }
  }
  if (eocdOffset < 0) return entries;

  const cdCount = readUint16LE(zipBytes, eocdOffset + 10);
  const cdOffset = readUint32LE(zipBytes, eocdOffset + 16);
  const decoder = new TextDecoder("utf-8");

  let cursor = cdOffset;
  for (let i = 0; i < cdCount && cursor + 46 <= zipBytes.byteLength; i += 1) {
    if (readUint32LE(zipBytes, cursor) !== 0x02014b50) break;
    const compressionMethod = readUint16LE(zipBytes, cursor + 10);
    const compressedSize = readUint32LE(zipBytes, cursor + 20);
    const nameLen = readUint16LE(zipBytes, cursor + 28);
    const extraLen = readUint16LE(zipBytes, cursor + 30);
    const commentLen = readUint16LE(zipBytes, cursor + 32);
    const localHeaderOffset = readUint32LE(zipBytes, cursor + 42);

    const fileName = decoder.decode(zipBytes.subarray(cursor + 46, cursor + 46 + nameLen));
    cursor += 46 + nameLen + extraLen + commentLen;

    if (fileName.endsWith("/") || localHeaderOffset + 30 > zipBytes.byteLength) continue;
    if (readUint32LE(zipBytes, localHeaderOffset) !== 0x04034b50) continue;

    const localNameLen = readUint16LE(zipBytes, localHeaderOffset + 26);
    const localExtraLen = readUint16LE(zipBytes, localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > zipBytes.byteLength) continue;

    const rawSlice = zipBytes.subarray(dataStart, dataEnd);
    if (compressionMethod === 0) {
      entries.set(fileName, rawSlice);
    } else if (compressionMethod === 8) {
      try {
        const inflated = await decompressBytes(rawSlice, "deflate-raw");
        entries.set(fileName, inflated);
      } catch {
        // Skip unreadable entry
      }
    }
  }
  return entries;
}

function parseSharedStringsXml(xml: string): string[] {
  const strings: string[] = [];
  const siRe = /<si\b[^>]*>([\s\S]*?)<\/si>/gi;
  let siMatch: RegExpExecArray | null;
  while ((siMatch = siRe.exec(xml)) !== null) {
    const inner = siMatch[1];
    const tRe = /<t\b[^>]*>([\s\S]*?)<\/t>/gi;
    let tMatch: RegExpExecArray | null;
    let combined = "";
    while ((tMatch = tRe.exec(inner)) !== null) {
      combined += unescapeXmlEntities(tMatch[1]);
    }
    strings.push(combined);
  }
  return strings;
}

function parseWorksheetXml(xml: string, sharedStrings: string[]): string[][] {
  const rows: string[][] = [];
  const rowRe = /<row\b[^>]*>([\s\S]*?)<\/row>/gi;
  let rowMatch: RegExpExecArray | null;

  while ((rowMatch = rowRe.exec(xml)) !== null) {
    const rowInner = rowMatch[1];
    const cells: string[] = [];
    const cellRe = /<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/gi;
    let cellMatch: RegExpExecArray | null;
    let fallbackCol = 0;

    while ((cellMatch = cellRe.exec(rowInner)) !== null) {
      const attrs = cellMatch[1] || "";
      const body = cellMatch[2] || "";
      const refMatch = attrs.match(/\br\s*=\s*"([A-Za-z]+)\d+"/i);
      const colIdx = refMatch ? columnLettersToIndex(refMatch[1]) : fallbackCol;
      fallbackCol = colIdx + 1;

      const typeMatch = attrs.match(/\bt\s*=\s*"([^"]+)"/i);
      const cellType = typeMatch ? typeMatch[1] : "";

      let value = "";
      if (cellType === "inlineStr") {
        const tRe = /<t\b[^>]*>([\s\S]*?)<\/t>/gi;
        let tMatch: RegExpExecArray | null;
        while ((tMatch = tRe.exec(body)) !== null) {
          value += unescapeXmlEntities(tMatch[1]);
        }
      } else {
        const vMatch = body.match(/<v\b[^>]*>([\s\S]*?)<\/v>/i);
        const rawVal = vMatch ? unescapeXmlEntities(vMatch[1]) : "";
        if (cellType === "s") {
          const idx = parseInt(rawVal, 10);
          value = Number.isFinite(idx) && idx >= 0 && idx < sharedStrings.length ? sharedStrings[idx] : "";
        } else if (cellType === "b") {
          value = rawVal === "1" ? "TRUE" : "FALSE";
        } else {
          value = rawVal;
        }
      }

      while (cells.length < colIdx) cells.push("");
      cells[colIdx] = value.trim();
    }

    if (cells.some((c) => c.length > 0)) {
      rows.push(cells);
    }
  }
  return rows;
}

export async function parseXlsxBytes(bytes: Uint8Array): Promise<ParsedTabularResult> {
  const entries = await extractZipEntries(bytes);
  const decoder = new TextDecoder("utf-8");

  const sharedStringsBytes = entries.get("xl/sharedStrings.xml");
  const sharedStrings = sharedStringsBytes ? parseSharedStringsXml(decoder.decode(sharedStringsBytes)) : [];

  // Resolve sheet paths in workbook order when possible
  const sheetEntries: Array<{ name: string; path: string }> = [];
  const wbBytes = entries.get("xl/workbook.xml");
  const relsBytes = entries.get("xl/_rels/workbook.xml.rels");

  if (wbBytes && relsBytes) {
    const wbXml = decoder.decode(wbBytes);
    const relsXml = decoder.decode(relsBytes);
    const relMap = new Map<string, string>();
    const relRe = /<Relationship\b([^>]+)\/?>/gi;
    let relMatch: RegExpExecArray | null;
    while ((relMatch = relRe.exec(relsXml)) !== null) {
      const attrs = relMatch[1];
      const idM = attrs.match(/\bId\s*=\s*"([^"]+)"/i);
      const targetM = attrs.match(/\bTarget\s*=\s*"([^"]+)"/i);
      if (idM && targetM) {
        const target = targetM[1].replace(/^\/+/, "");
        relMap.set(idM[1], target.startsWith("xl/") ? target : `xl/${target}`);
      }
    }

    const sheetRe = /<sheet\b([^>]+)\/?>/gi;
    let sMatch: RegExpExecArray | null;
    while ((sMatch = sheetRe.exec(wbXml)) !== null) {
      const attrs = sMatch[1];
      const nameM = attrs.match(/\bname\s*=\s*"([^"]+)"/i);
      const ridM = attrs.match(/\br:id\s*=\s*"([^"]+)"/i);
      const target = ridM ? relMap.get(ridM[1]) : undefined;
      if (target && entries.has(target)) {
        sheetEntries.push({
          name: nameM ? unescapeXmlEntities(nameM[1]) : target,
          path: target,
        });
      }
    }
  }

  if (sheetEntries.length === 0) {
    const fallbackPaths = Array.from(entries.keys())
      .filter((k) => /^xl\/worksheets\/sheet\d+\.xml$/i.test(k))
      .sort();
    for (const p of fallbackPaths) {
      sheetEntries.push({ name: p.replace(/^xl\/worksheets\/|\.xml$/gi, ""), path: p });
    }
  }

  const allRows: string[][] = [];
  const sheetNames: string[] = [];
  for (const sheet of sheetEntries) {
    const sheetBytes = entries.get(sheet.path);
    if (!sheetBytes) continue;
    const sheetRows = parseWorksheetXml(decoder.decode(sheetBytes), sharedStrings);
    if (sheetRows.length > 0) {
      sheetNames.push(sheet.name);
      // Avoid repeating header row when combining multiple sheets with identical headers
      if (allRows.length > 0 && sheetRows.length > 1) {
        const firstExisting = allRows[0].map(normalizeHeader).join("|");
        const firstNext = sheetRows[0].map(normalizeHeader).join("|");
        if (firstExisting === firstNext) {
          allRows.push(...sheetRows.slice(1));
          continue;
        }
      }
      allRows.push(...sheetRows);
    }
  }

  return {
    format: "xlsx",
    rows: allRows,
    sheetNames,
    warnings: allRows.length === 0 ? ["لم يتم العثور على صفوف بيانات قابلة للقراءة داخل ملف الإكسل (.xlsx)."] : [],
  };
}

function parseHtmlTableSpreadsheet(html: string): string[][] {
  const rows: string[][] = [];
  const trRe = /<tr\b[^>]*>([\s\S]*?)<\/tr>/gi;
  let trMatch: RegExpExecArray | null;
  while ((trMatch = trRe.exec(html)) !== null) {
    const row: string[] = [];
    const cellRe = /<t[dh]\b[^>]*>([\s\S]*?)<\/t[dh]>/gi;
    let cellMatch: RegExpExecArray | null;
    while ((cellMatch = cellRe.exec(trMatch[1])) !== null) {
      const text = unescapeXmlEntities(
        cellMatch[1]
          .replace(/<br\s*\/?>/gi, " ")
          .replace(/<[^>]+>/g, " ")
          .replace(/&nbsp;/gi, " ")
      )
        .replace(/\s+/g, " ")
        .trim();
      row.push(text);
    }
    if (row.some((c) => c.length > 0)) rows.push(row);
  }
  return rows;
}

function parseSpreadsheetMlXml(xml: string): string[][] {
  const rows: string[][] = [];
  const rowRe = /<Row\b[^>]*>([\s\S]*?)<\/Row>/gi;
  let rowMatch: RegExpExecArray | null;
  while ((rowMatch = rowRe.exec(xml)) !== null) {
    const row: string[] = [];
    const cellRe = /<Cell\b([^>]*?)(?:\/>|>([\s\S]*?)<\/Cell>)/gi;
    let cellMatch: RegExpExecArray | null;
    let colIdx = 0;
    while ((cellMatch = cellRe.exec(rowMatch[1])) !== null) {
      const attrs = cellMatch[1] || "";
      const body = cellMatch[2] || "";
      const idxMatch = attrs.match(/\bss:Index\s*=\s*"(\d+)"/i);
      if (idxMatch) {
        colIdx = Math.max(0, parseInt(idxMatch[1], 10) - 1);
      }
      const dataMatch = body.match(/<Data\b[^>]*>([\s\S]*?)<\/Data>/i);
      const val = dataMatch ? unescapeXmlEntities(dataMatch[1]).trim() : "";
      while (row.length < colIdx) row.push("");
      row[colIdx] = val;
      colIdx += 1;
    }
    if (row.some((c) => c.length > 0)) rows.push(row);
  }
  return rows;
}

function decodePdfLiteralString(raw: string): string {
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === "\\" && i + 1 < raw.length) {
      const next = raw[i + 1];
      if (next === "n") {
        out += "\n";
        i += 1;
      } else if (next === "r") {
        out += "\r";
        i += 1;
      } else if (next === "t") {
        out += "\t";
        i += 1;
      } else if (next === "(" || next === ")" || next === "\\") {
        out += next;
        i += 1;
      } else if (/[0-7]/.test(next)) {
        const oct = raw.slice(i + 1, i + 4).match(/^[0-7]{1,3}/)?.[0] || next;
        out += String.fromCharCode(parseInt(oct, 8));
        i += oct.length;
      } else {
        out += next;
        i += 1;
      }
    } else {
      out += ch;
    }
  }
  return out;
}

function extractTextOperatorsFromPdfStream(streamText: string): string[] {
  const lines: string[] = [];
  const btRe = /BT([\s\S]*?)ET/g;
  let btMatch: RegExpExecArray | null;
  while ((btMatch = btRe.exec(streamText)) !== null) {
    const block = btMatch[1];
    const parts: string[] = [];
    // Match TJ arrays [(...) -20 (...)] or single Tj (...) strings
    const tokenRe = /\((?:\\.|[^\\()])*\)\s*Tj|\[([\s\S]*?)\]\s*TJ/g;
    let tok: RegExpExecArray | null;
    while ((tok = tokenRe.exec(block)) !== null) {
      if (tok[1] !== undefined) {
        const subRe = /\(((?:\\.|[^\\()])*)\)/g;
        let sm: RegExpExecArray | null;
        let joined = "";
        while ((sm = subRe.exec(tok[1])) !== null) {
          joined += decodePdfLiteralString(sm[1]);
        }
        if (joined.trim()) parts.push(joined.trim());
      } else {
        const lit = tok[0].replace(/\)\s*Tj$/, "").slice(1);
        const decoded = decodePdfLiteralString(lit).trim();
        if (decoded) parts.push(decoded);
      }
    }
    if (parts.length > 0) {
      lines.push(parts.join(" "));
    }
  }
  return lines;
}

export async function extractBasicPdfTextLines(pdfBytes: Uint8Array): Promise<string[]> {
  const latin1 = new TextDecoder("latin1").decode(pdfBytes);
  const collected: string[] = [];
  const streamRe = /stream\r?\n([\s\S]*?)\r?\nendstream/g;
  let match: RegExpExecArray | null;

  while ((match = streamRe.exec(latin1)) !== null) {
    const headerSlice = latin1.slice(Math.max(0, match.index - 220), match.index);
    const bodyStart = match.index + match[0].indexOf("\n") + 1;
    const rawBodyStr = match[1];
    let decodedStream = rawBodyStr;

    if (/\/FlateDecode\b/i.test(headerSlice)) {
      const sliceBytes = pdfBytes.subarray(bodyStart, bodyStart + rawBodyStr.length);
      try {
        const inflated = await decompressBytes(sliceBytes, "deflate");
        decodedStream = new TextDecoder("utf-8", { fatal: false }).decode(inflated);
      } catch {
        continue;
      }
    }

    const lines = extractTextOperatorsFromPdfStream(decodedStream);
    for (const ln of lines) {
      const cleaned = ln.replace(/[\r\n]+/g, " ").trim();
      if (cleaned.length >= 2) collected.push(cleaned);
    }
  }
  return collected;
}

export async function parseTabularFileBytes(
  bytes: Uint8Array,
  fileName: string,
  mimeType?: string
): Promise<ParsedTabularResult> {
  if (!bytes || bytes.byteLength === 0) {
    return { format: "unknown", rows: [], sheetNames: [], warnings: ["الملف فارغ."] };
  }

  // ZIP / XLSX magic: PK\x03\x04
  const isZip =
    bytes.byteLength >= 4 &&
    bytes[0] === 0x50 &&
    bytes[1] === 0x4b &&
    bytes[2] === 0x03 &&
    bytes[3] === 0x04;
  if (isZip) {
    return parseXlsxBytes(bytes);
  }

  // PDF magic: %PDF-
  const isPdf =
    bytes.byteLength >= 5 &&
    bytes[0] === 0x25 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x46 &&
    bytes[4] === 0x2d;
  if (isPdf || detectFileKind(fileName, mimeType) === "pdf") {
    const lines = await extractBasicPdfTextLines(bytes);
    const rows = lines
      .map((line) => line.split(/\t|\s{2,}|\s*\|\s*/).map((c) => c.trim()).filter(Boolean))
      .filter((r) => r.length >= 2);
    return {
      format: "pdf_text",
      rows,
      sheetNames: ["PDF"],
      warnings:
        rows.length === 0
          ? ["تعذر استخراج نص جدولي محلياً من ملف PDF؛ سيتم حفظ الملف الأصلي مرفقاً ويمكنك الاعتماد على الذكاء الاصطناعي عند توفره."]
          : [],
    };
  }

  // Legacy OLE2 BIFF8 binary .xls magic: D0 CF 11 E0 A1 B1 1A E1
  const isOle2 =
    bytes.byteLength >= 8 &&
    bytes[0] === 0xd0 &&
    bytes[1] === 0xcf &&
    bytes[2] === 0x11 &&
    bytes[3] === 0xe0 &&
    bytes[4] === 0xa1 &&
    bytes[5] === 0xb1 &&
    bytes[6] === 0x1a &&
    bytes[7] === 0xe1;
  if (isOle2) {
    return {
      format: "legacy_binary_xls",
      rows: [],
      sheetNames: [],
      warnings: [
        "هذا الملف بصيغة Excel القديمة الثنائية (.xls 97-2003). يمكنك إرفاقه مباشرة في مكتبة الجداول للعرض والتحميل، أو حفظه بصيغة (.xlsx أو .csv) لاستخراج الصفوف تلقائياً.",
      ],
    };
  }

  const text = decodeSpreadsheetText(bytes);
  const trimmed = text.trim();

  if (/<table\b/i.test(trimmed) && /<tr\b/i.test(trimmed)) {
    const rows = parseHtmlTableSpreadsheet(trimmed);
    return { format: "xls_html", rows, sheetNames: ["Excel HTML"], warnings: [] };
  }

  if (/<Workbook\b/i.test(trimmed) && /<Row\b/i.test(trimmed)) {
    const rows = parseSpreadsheetMlXml(trimmed);
    return { format: "xls_xml", rows, sheetNames: ["Excel XML"], warnings: [] };
  }

  const rows = parseCsvRows(trimmed);
  return { format: "csv", rows, sheetNames: ["CSV"], warnings: [] };
}

type ShiftHeaderKey = "name" | "emp_id" | "period" | "bench" | "days";

function classifyShiftHeader(cell: string): ShiftHeaderKey | null {
  const h = normalizeHeader(cell);
  if (!h) return null;

  if (
    h === "name" ||
    h === "staff" ||
    h === "employee" ||
    h === "employee name" ||
    h === "staff name" ||
    h === "full name" ||
    h === "technician" ||
    h === "الاسم" ||
    h === "الموظف" ||
    h.includes("اسم الموظف") ||
    h.includes("الموظف / المجموعة") ||
    h.includes("الموظف المجموعة") ||
    h.includes("الاسم الكامل")
  ) {
    return "name";
  }

  if (
    h === "emp_id" ||
    h === "emp id" ||
    h === "employee id" ||
    h === "staff id" ||
    h === "id" ||
    h === "badge" ||
    h === "badge no" ||
    h === "file no" ||
    h.includes("الرقم الوظيفي") ||
    h.includes("رقم الموظف") ||
    h === "الرقم"
  ) {
    return "emp_id";
  }

  if (
    h === "period" ||
    h === "shift" ||
    h === "shift time" ||
    h === "timing" ||
    h === "time" ||
    h === "duty" ||
    h === "الشفت" ||
    h === "الفترة" ||
    h === "الوردية" ||
    h === "الوقت" ||
    h.includes("الشفت والاو") ||
    h.includes("الشفت والأو") ||
    h.includes("وقت الشفت") ||
    h.includes("فترة العمل") ||
    h.includes("المناوبة")
  ) {
    return "period";
  }

  if (
    h === "bench" ||
    h === "section" ||
    h === "department" ||
    h === "dept" ||
    h === "area" ||
    h === "unit" ||
    h === "location" ||
    h === "القسم" ||
    h === "المحطة" ||
    h === "المهمة" ||
    h.includes("القسم المكلف") ||
    h.includes("القسم وال") ||
    h.includes("نقطة العمل")
  ) {
    return "bench";
  }

  if (
    h === "days" ||
    h === "day" ||
    h === "date" ||
    h === "dates" ||
    h === "week" ||
    h === "الأيام" ||
    h === "الايام" ||
    h === "أيام العمل" ||
    h === "ايام العمل" ||
    h === "التاريخ" ||
    h === "اليوم"
  ) {
    return "days";
  }

  return null;
}

const WEEKDAY_HEADER_RE =
  /^(?:sun(?:day)?|mon(?:day)?|tue(?:sday)?|wed(?:nesday)?|thu(?:rsday)?|fri(?:day)?|sat(?:urday)?|الأحد|الاحد|الإثنين|الاثنين|الثلاثاء|الأربعاء|الاربعاء|الخميس|الجمعة|السبت)$/i;

function isDayColumnHeader(cell: string): boolean {
  const clean = normalizeDigits(cell).trim();
  if (!clean) return false;
  if (/^\d{1,2}$/.test(clean)) {
    const n = parseInt(clean, 10);
    return n >= 1 && n <= 31;
  }
  if (/^\d{1,2}[/-]\d{1,2}(?:[/-]\d{2,4})?$/.test(clean)) return true;
  const firstWord = clean.split(/\s+/)[0] || "";
  return WEEKDAY_HEADER_RE.test(clean) || WEEKDAY_HEADER_RE.test(firstWord);
}

const OFF_SHIFT_CELL_RE = /^(?:-|–|—|off|day\s*off|rest|leave|al|sl|vl|vac|vacation|إجازة|اجازة|راحة|عطلة|غائب|مرضية|سنوية)$/i;

function expandMatrixShiftCode(code: string): string {
  const raw = String(code || "").trim();
  const upper = raw.toUpperCase();
  if (upper === "M" || upper === "AM" || upper === "MORNING" || upper === "D" || upper === "DAY") {
    return "صباحي (07:30 - 15:30)";
  }
  if (upper === "E" || upper === "EV" || upper === "PM" || upper === "EVENING" || upper === "A" || upper === "AFTERNOON") {
    return "مسائي (15:30 - 23:30)";
  }
  if (upper === "N" || upper === "NIGHT" || upper === "MN") {
    return "ليلي (23:30 - 07:30)";
  }
  if (upper === "OC" || upper === "ONCALL" || upper === "ON-CALL") {
    return "مناوبة استدعاء (On-Call)";
  }
  return raw;
}

function buildStaffEmpIdLookup(existingStaff: StaffMemberRecord[]): Map<string, string> {
  const map = new Map<string, string>();
  for (const member of existingStaff || []) {
    if (!member || !member.name || !member.emp_id) continue;
    map.set(normalizeLookupKey(member.name), normalizeDigits(member.emp_id).trim());
  }
  return map;
}

export function parseShiftRowsFromGrid(
  rows: string[][],
  existingStaff: StaffMemberRecord[] = []
): { candidates: ParsedShiftCandidate[]; warnings: string[]; mode: "tabular" | "matrix" } {
  const warnings: string[] = [];
  if (!Array.isArray(rows) || rows.length === 0) {
    return { candidates: [], warnings: ["لا توجد صفوف في الملف."], mode: "tabular" };
  }

  const staffLookup = buildStaffEmpIdLookup(existingStaff);

  // Locate best header row among first 10 rows
  let headerRowIdx = -1;
  let colMap: Partial<Record<ShiftHeaderKey, number>> = {};
  let dayCols: Array<{ idx: number; label: string }> = [];

  for (let r = 0; r < Math.min(rows.length, 10); r += 1) {
    const candidateRow = rows[r] || [];
    const mapped: Partial<Record<ShiftHeaderKey, number>> = {};
    const daysFound: Array<{ idx: number; label: string }> = [];

    candidateRow.forEach((cell, cIdx) => {
      const key = classifyShiftHeader(cell);
      if (key && mapped[key] === undefined) {
        mapped[key] = cIdx;
      } else if (isDayColumnHeader(cell)) {
        daysFound.push({ idx: cIdx, label: normalizeDigits(cell).trim() });
      }
    });

    if (mapped.name !== undefined && daysFound.length >= 4) {
      headerRowIdx = r;
      colMap = mapped;
      dayCols = daysFound;
      break;
    }

    if (mapped.name !== undefined && Object.keys(mapped).length >= 2) {
      headerRowIdx = r;
      colMap = mapped;
      dayCols = [];
      break;
    }
  }

  // Matrix roster mode (rows = employees, columns = days 1..31 or Sun..Sat)
  if (headerRowIdx >= 0 && dayCols.length >= 4) {
    const candidates: ParsedShiftCandidate[] = [];
    for (let r = headerRowIdx + 1; r < rows.length && candidates.length < MAX_IMPORT_ROWS; r += 1) {
      const row = rows[r] || [];
      const name = String(row[colMap.name!] || "").trim();
      if (!name || name.length < 2) continue;

      let empId = colMap.emp_id !== undefined ? normalizeDigits(row[colMap.emp_id] || "").trim() : "";
      if (!empId) {
        empId = staffLookup.get(normalizeLookupKey(name)) || "-";
      }
      const bench =
        (colMap.bench !== undefined ? String(row[colMap.bench] || "").trim() : "") || "Core Lab";

      const daysByPeriod = new Map<string, string[]>();
      for (const dc of dayCols) {
        const cellVal = String(row[dc.idx] || "").trim();
        if (!cellVal || OFF_SHIFT_CELL_RE.test(cellVal)) continue;
        const periodLabel = expandMatrixShiftCode(cellVal);
        const list = daysByPeriod.get(periodLabel) || [];
        list.push(dc.label);
        daysByPeriod.set(periodLabel, list);
      }

      for (const [period, dayList] of daysByPeriod.entries()) {
        if (candidates.length >= MAX_IMPORT_ROWS) break;
        candidates.push({
          name,
          emp_id: empId || "-",
          period,
          bench,
          days: dayList.join("، "),
        });
      }
    }
    return { candidates, warnings, mode: "matrix" };
  }

  // Standard tabular mode (with detected header or positional fallback)
  let startRow = headerRowIdx >= 0 ? headerRowIdx + 1 : 0;
  if (headerRowIdx < 0) {
    // Positional fallback: [name, emp_id, period, bench, days]
    colMap = { name: 0, emp_id: 1, period: 2, bench: 3, days: 4 };
    // Check if row 0 looks like a generic header
    const first = (rows[0] || []).map(normalizeHeader).join(" ");
    if (first.includes("name") || first.includes("الموظف") || first.includes("الاسم") || first.includes("الشفت")) {
      startRow = 1;
    }
  }

  const candidates: ParsedShiftCandidate[] = [];
  for (let r = startRow; r < rows.length && candidates.length < MAX_IMPORT_ROWS; r += 1) {
    const row = rows[r] || [];
    const name = String(colMap.name !== undefined ? row[colMap.name] || "" : "").trim();
    if (!name || name.length < 2) continue;

    // Skip repeated header lines or total rows
    const normName = normalizeHeader(name);
    if (normName === "name" || normName === "الموظف" || normName === "الاسم" || normName === "الإجمالي" || normName === "total") {
      continue;
    }

    let empId = colMap.emp_id !== undefined ? normalizeDigits(row[colMap.emp_id] || "").trim() : "";
    if (!empId) {
      empId = staffLookup.get(normalizeLookupKey(name)) || "-";
    }
    const period =
      (colMap.period !== undefined ? normalizeDigits(row[colMap.period] || "").trim() : "") ||
      "صباحي (07:30 - 15:30)";
    const bench =
      (colMap.bench !== undefined ? String(row[colMap.bench] || "").trim() : "") || "Core Lab";
    const days =
      (colMap.days !== undefined ? normalizeDigits(row[colMap.days] || "").trim() : "") ||
      "الأحد - الخميس";

    candidates.push({
      name,
      emp_id: empId || "-",
      period,
      bench,
      days,
    });
  }

  return { candidates, warnings, mode: "tabular" };
}

function makeShiftFingerprint(sh: {
  name?: string;
  emp_id?: string;
  period?: string;
  bench?: string;
  days?: string;
}): string {
  return [
    normalizeLookupKey(sh.name || ""),
    normalizeLookupKey(sh.emp_id || ""),
    normalizeLookupKey(sh.period || ""),
    normalizeLookupKey(sh.bench || ""),
    normalizeLookupKey(sh.days || ""),
  ].join("|");
}

/**
 * Strictly non-destructive shift append: preserves 100% of existingShifts and appends only new rows.
 */
export function appendShiftsWithoutDeleting(
  existingShifts: StaffShiftRecord[],
  incomingCandidates: ParsedShiftCandidate[],
  options: { nowMs?: number; sourceFile?: string; existingStaff?: StaffMemberRecord[] } = {}
): AppendShiftsResult {
  const safeExisting = Array.isArray(existingShifts) ? existingShifts.map((s) => ({ ...s })) : [];
  const existingKeys = new Set<string>(safeExisting.map((s) => makeShiftFingerprint(s)));
  const staffLookup = buildStaffEmpIdLookup(options.existingStaff || []);

  const baseId = options.nowMs ?? Date.now();
  const previewRows: Array<ParsedShiftCandidate & { status: "new" | "duplicate" }> = [];
  const warnings: string[] = [];
  let addedCount = 0;
  let duplicateCount = 0;
  let skippedCount = 0;

  for (const raw of incomingCandidates || []) {
    const name = String(raw?.name || "").trim();
    if (!name) {
      skippedCount += 1;
      continue;
    }
    let empId = normalizeDigits(raw?.emp_id || "").trim();
    if (!empId || empId === "-") {
      empId = staffLookup.get(normalizeLookupKey(name)) || "-";
    }
    const candidate: ParsedShiftCandidate = {
      name,
      emp_id: empId || "-",
      period: normalizeDigits(raw?.period || "").trim() || "صباحي (07:30 - 15:30)",
      bench: String(raw?.bench || "").trim() || "Core Lab",
      days: normalizeDigits(raw?.days || "").trim() || "الأحد - الخميس",
    };

    const fp = makeShiftFingerprint(candidate);
    if (existingKeys.has(fp)) {
      duplicateCount += 1;
      previewRows.push({ ...candidate, status: "duplicate" });
      continue;
    }

    existingKeys.add(fp);
    addedCount += 1;
    previewRows.push({ ...candidate, status: "new" });
    safeExisting.push({
      id: baseId + addedCount,
      ...candidate,
      approved: false,
      ...(options.sourceFile ? { sourceFile: options.sourceFile } : {}),
    });
  }

  return {
    shifts: safeExisting,
    addedCount,
    duplicateCount,
    skippedCount,
    existingPreservedCount: Array.isArray(existingShifts) ? existingShifts.length : 0,
    previewRows,
    warnings,
  };
}

type StaffHeaderKey =
  | "name"
  | "emp_id"
  | "phone"
  | "email"
  | "section"
  | "role"
  | "scfhsLicenseNo"
  | "scfhsExpiry"
  | "hiring";

function classifyStaffHeader(cell: string): StaffHeaderKey | null {
  const h = normalizeHeader(cell);
  if (!h) return null;

  if (
    h === "name" ||
    h === "full name" ||
    h === "employee" ||
    h === "employee name" ||
    h === "staff name" ||
    h === "الاسم" ||
    h === "الموظف" ||
    h.includes("الاسم الكامل") ||
    h.includes("اسم الموظف")
  ) {
    return "name";
  }
  if (
    h === "emp_id" ||
    h === "emp id" ||
    h === "employee id" ||
    h === "id" ||
    h === "badge" ||
    h.includes("الرقم الوظيفي") ||
    h.includes("رقم الموظف")
  ) {
    return "emp_id";
  }
  if (
    h === "phone" ||
    h === "mobile" ||
    h === "tel" ||
    h === "whatsapp" ||
    h.includes("الجوال") ||
    h.includes("الهاتف") ||
    h.includes("رقم الجوال")
  ) {
    return "phone";
  }
  if (h === "email" || h === "e-mail" || h.includes("البريد")) {
    return "email";
  }
  if (
    h === "section" ||
    h === "department" ||
    h === "dept" ||
    h === "unit" ||
    h === "القسم"
  ) {
    return "section";
  }
  if (
    h === "role" ||
    h === "title" ||
    h === "position" ||
    h === "classification" ||
    h.includes("التصنيف") ||
    h.includes("المسمى") ||
    h.includes("الدور") ||
    h.includes("الوظيفة")
  ) {
    return "role";
  }
  if (h.includes("scfhs") && !h.includes("exp") && !h.includes("تاريخ")) {
    return "scfhsLicenseNo";
  }
  if (h.includes("رقم الهيئة") || h.includes("رقم التصنيف") || h.includes("رقم الترخيص")) {
    return "scfhsLicenseNo";
  }
  if ((h.includes("scfhs") && h.includes("exp")) || h.includes("انتهاء الهيئة") || h.includes("انتهاء الترخيص")) {
    return "scfhsExpiry";
  }
  if (h.includes("hiring") || h.includes("hire") || h.includes("التعيين")) {
    return "hiring";
  }
  return null;
}

function normalizeStaffRole(rawRole: string): string {
  const r = normalizeHeader(rawRole);
  if (r.includes("head") || r.includes("رئيس قسم") || r.includes("رئيس")) return "head_section";
  if (r.includes("supervisor") || r.includes("مشرف")) return "supervisor";
  if (r.includes("director") || r.includes("مدير")) return "director";
  return "staff";
}

function normalizeStaffSection(rawSection: string): string {
  const s = String(rawSection || "").trim();
  const lower = s.toLowerCase();
  if (lower.includes("blood") || s.includes("بنك الدم") || s.includes("بنك دم")) return "BLOOD BANK";
  if (lower.includes("admin") || s.includes("إدار") || s.includes("ادار")) return "ADMINISTRATION";
  if (!s) return "CORE LAB";
  return s;
}

export function parseStaffRowsFromGrid(rows: string[][]): {
  candidates: ParsedStaffCandidate[];
  warnings: string[];
} {
  const warnings: string[] = [];
  if (!Array.isArray(rows) || rows.length === 0) {
    return { candidates: [], warnings: ["لا توجد صفوف في الملف."] };
  }

  let headerRowIdx = -1;
  let colMap: Partial<Record<StaffHeaderKey, number>> = {};

  for (let r = 0; r < Math.min(rows.length, 10); r += 1) {
    const row = rows[r] || [];
    const mapped: Partial<Record<StaffHeaderKey, number>> = {};
    row.forEach((cell, idx) => {
      const k = classifyStaffHeader(cell);
      if (k && mapped[k] === undefined) mapped[k] = idx;
    });
    if (mapped.name !== undefined && Object.keys(mapped).length >= 2) {
      headerRowIdx = r;
      colMap = mapped;
      break;
    }
  }

  let startRow = headerRowIdx >= 0 ? headerRowIdx + 1 : 0;
  if (headerRowIdx < 0) {
    colMap = { name: 0, emp_id: 1, phone: 2, email: 3, section: 4, role: 5 };
    const first = (rows[0] || []).map(normalizeHeader).join(" ");
    if (first.includes("name") || first.includes("الاسم") || first.includes("الموظف")) {
      startRow = 1;
    }
  }

  const candidates: ParsedStaffCandidate[] = [];
  for (let r = startRow; r < rows.length && candidates.length < MAX_IMPORT_ROWS; r += 1) {
    const row = rows[r] || [];
    const name = String(colMap.name !== undefined ? row[colMap.name] || "" : "").trim();
    if (!name || name.length < 2) continue;
    const normName = normalizeHeader(name);
    if (normName === "name" || normName === "الاسم" || normName === "الموظف" || normName === "الإجمالي") {
      continue;
    }

    const empId = colMap.emp_id !== undefined ? normalizeDigits(row[colMap.emp_id] || "").trim() : "";
    const phone = colMap.phone !== undefined ? normalizeDigits(row[colMap.phone] || "").trim() : "-";
    const email = colMap.email !== undefined ? String(row[colMap.email] || "").trim() : "-";
    const section = normalizeStaffSection(colMap.section !== undefined ? row[colMap.section] || "" : "CORE LAB");
    const role = normalizeStaffRole(colMap.role !== undefined ? row[colMap.role] || "" : "staff");
    const scfhsLicenseNo =
      colMap.scfhsLicenseNo !== undefined ? normalizeDigits(row[colMap.scfhsLicenseNo] || "").trim() : "";
    const scfhsExpiry =
      colMap.scfhsExpiry !== undefined ? normalizeDigits(row[colMap.scfhsExpiry] || "").trim() : "";
    const hiring = colMap.hiring !== undefined ? normalizeDigits(row[colMap.hiring] || "").trim() : "";

    candidates.push({
      name,
      emp_id: empId || `EMP-${r + 1}`,
      phone: phone || "-",
      email: email || "-",
      section,
      role,
      ...(scfhsLicenseNo ? { scfhsLicenseNo } : {}),
      ...(scfhsExpiry ? { scfhsExpiry } : {}),
      ...(hiring ? { hiring } : {}),
    });
  }

  return { candidates, warnings };
}

/**
 * Strictly non-destructive staff append: preserves 100% of existingStaff and appends only new employees.
 */
export function appendStaffWithoutDeleting(
  existingStaff: StaffMemberRecord[],
  incomingCandidates: ParsedStaffCandidate[],
  options: { nowMs?: number } = {}
): AppendStaffResult {
  const safeExisting = Array.isArray(existingStaff) ? existingStaff.map((s) => ({ ...s })) : [];
  const existingEmpIds = new Set<string>(
    safeExisting.map((s) => normalizeLookupKey(s.emp_id)).filter(Boolean)
  );
  const existingNames = new Set<string>(
    safeExisting.map((s) => normalizeLookupKey(s.name)).filter(Boolean)
  );

  const baseId = options.nowMs ?? Date.now();
  const todayStr = new Date(baseId).toLocaleDateString("en-GB");
  const previewRows: Array<ParsedStaffCandidate & { status: "new" | "duplicate" }> = [];
  const warnings: string[] = [];
  let addedCount = 0;
  let duplicateCount = 0;
  let skippedCount = 0;

  for (const raw of incomingCandidates || []) {
    const name = String(raw?.name || "").trim();
    if (!name) {
      skippedCount += 1;
      continue;
    }

    const empId = normalizeDigits(raw?.emp_id || "").trim();
    const normEmpId = normalizeLookupKey(empId);
    const normName = normalizeLookupKey(name);
    const role = normalizeStaffRole(raw?.role || "staff");
    const section = normalizeStaffSection(raw?.section || "CORE LAB");

    const candidate: ParsedStaffCandidate = {
      name,
      emp_id: empId || `EMP-${baseId % 10000}-${addedCount + 1}`,
      phone: normalizeDigits(raw?.phone || "").trim() || "-",
      email: String(raw?.email || "").trim() || "-",
      section,
      role,
      ...(raw?.scfhsLicenseNo ? { scfhsLicenseNo: normalizeDigits(raw.scfhsLicenseNo).trim() } : {}),
      ...(raw?.scfhsExpiry ? { scfhsExpiry: normalizeDigits(raw.scfhsExpiry).trim() } : {}),
      hiring: raw?.hiring ? normalizeDigits(raw.hiring).trim() : todayStr,
    };

    const isDup =
      (normEmpId && normEmpId !== "-" && existingEmpIds.has(normEmpId)) ||
      (!normEmpId && existingNames.has(normName));

    if (isDup) {
      duplicateCount += 1;
      previewRows.push({ ...candidate, status: "duplicate" });
      continue;
    }

    if (normEmpId && normEmpId !== "-") existingEmpIds.add(normEmpId);
    existingNames.add(normName);
    addedCount += 1;
    previewRows.push({ ...candidate, status: "new" });
    safeExisting.push({
      id: baseId + addedCount,
      name: candidate.name,
      emp_id: candidate.emp_id,
      phone: candidate.phone,
      hiring: candidate.hiring || todayStr,
      email: candidate.email,
      section: candidate.section,
      role: candidate.role,
      permissions: [...(DEFAULT_ROLE_PERMS[candidate.role] || DEFAULT_ROLE_PERMS.staff)],
      ...(candidate.scfhsLicenseNo ? { scfhsLicenseNo: candidate.scfhsLicenseNo } : {}),
      ...(candidate.scfhsExpiry ? { scfhsExpiry: candidate.scfhsExpiry } : {}),
    });
  }

  return {
    staff: safeExisting,
    addedCount,
    duplicateCount,
    skippedCount,
    existingPreservedCount: Array.isArray(existingStaff) ? existingStaff.length : 0,
    previewRows,
    warnings,
  };
}

export function decideAttachmentStorageMode(
  existingFiles: ScheduleAttachmentRecord[],
  newFileSizeBytes: number
): "inline" | "indexeddb" {
  if (newFileSizeBytes > MAX_INLINE_FILE_BYTES) return "indexeddb";
  let currentInlineBytes = 0;
  for (const f of existingFiles || []) {
    if (f && f.storageMode === "inline" && typeof f.dataBase64 === "string") {
      currentInlineBytes += Math.floor((f.dataBase64.length * 3) / 4);
    }
  }
  return currentInlineBytes + newFileSizeBytes <= MAX_TOTAL_INLINE_BYTES ? "inline" : "indexeddb";
}

/**
 * Strictly non-destructive file attachment append: preserves all existing attached files.
 */
export function appendScheduleFileWithoutDeleting(
  existingFiles: ScheduleAttachmentRecord[],
  newRecord: ScheduleAttachmentRecord
): ScheduleAttachmentRecord[] {
  const safeExisting = Array.isArray(existingFiles) ? existingFiles.map((f) => ({ ...f })) : [];
  return [newRecord, ...safeExisting];
}

export function buildScheduleExcelTemplate(): string {
  const header = "الموظف,الرقم الوظيفي,الشفت والأوقات,القسم المكلف به,الأيام";
  const sample1 = '"Jamal Asiri","32726","صباحي (07:30 - 15:30)","HNH ABHA CORE LAB","الأحد - الخميس"';
  const sample2 = '"أحمد القحطاني","34110","مسائي (15:30 - 23:30)","HNH ABHA BLOOD BANK","الأحد - الخميس"';
  return `\uFEFF${header}\n${sample1}\n${sample2}\n`;
}

export function buildStaffExcelTemplate(): string {
  const header = "الاسم الكامل,الرقم الوظيفي,رقم الجوال,البريد الإلكتروني,القسم,التصنيف الوظيفي,رقم الهيئة,انتهاء الهيئة";
  const sample1 = '"سارة العسيري","35201","0551234567","sara@example.com","CORE LAB","staff","19-K-0041234","2028-06-30"';
  const sample2 = '"خالد الشهري","35202","0557654321","khaled@example.com","BLOOD BANK","head_section","18-K-0089123","2027-12-31"';
  return `\uFEFF${header}\n${sample1}\n${sample2}\n`;
}
