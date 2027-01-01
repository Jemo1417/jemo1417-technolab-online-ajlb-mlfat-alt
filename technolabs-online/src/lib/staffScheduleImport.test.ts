import test from "node:test";
import assert from "node:assert/strict";
import { deflateRawSync } from "node:zlib";
import {
  appendScheduleFileWithoutDeleting,
  appendShiftsWithoutDeleting,
  appendStaffWithoutDeleting,
  buildScheduleExcelTemplate,
  buildStaffExcelTemplate,
  decideAttachmentStorageMode,
  detectFileKind,
  parseShiftRowsFromGrid,
  parseStaffRowsFromGrid,
  parseTabularFileBytes,
  type ScheduleAttachmentRecord,
  type StaffMemberRecord,
  type StaffShiftRecord,
} from "./staffScheduleImport";

/**
 * Helper: builds a minimal valid ZIP archive (.xlsx) in memory (supports both stored & deflate-raw entries).
 */
function buildMinimalZip(entries: Array<{ name: string; content: string; deflate?: boolean }>): Uint8Array {
  const localParts: Uint8Array[] = [];
  const cdParts: Uint8Array[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBytes = new TextEncoder().encode(entry.name);
    const rawBytes = new TextEncoder().encode(entry.content);
    const dataBytes = entry.deflate ? new Uint8Array(deflateRawSync(rawBytes)) : rawBytes;
    const method = entry.deflate ? 8 : 0;

    // Local file header (30 bytes + name + data)
    const lfh = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(8, method, true);
    lv.setUint32(18, dataBytes.length, true);
    lv.setUint32(22, rawBytes.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lfh.set(nameBytes, 30);

    localParts.push(lfh, dataBytes);

    // Central directory header (46 bytes + name)
    const cdh = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(cdh.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(10, method, true);
    cv.setUint32(20, dataBytes.length, true);
    cv.setUint32(24, rawBytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint32(42, offset, true);
    cdh.set(nameBytes, 46);
    cdParts.push(cdh);

    offset += lfh.length + dataBytes.length;
  }

  const cdStart = offset;
  let cdSize = 0;
  for (const c of cdParts) cdSize += c.length;

  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, cdStart, true);

  const total = offset + cdSize + eocd.length;
  const out = new Uint8Array(total);
  let cursor = 0;
  for (const part of [...localParts, ...cdParts, eocd]) {
    out.set(part, cursor);
    cursor += part.length;
  }
  return out;
}

test("detectFileKind classifies PDF and Excel formats accurately", () => {
  assert.equal(detectFileKind("schedule_jan.pdf", "application/pdf"), "pdf");
  assert.equal(detectFileKind("roster.xlsx", ""), "excel");
  assert.equal(detectFileKind("roster.xls", ""), "excel");
  assert.equal(detectFileKind("roster.csv", "text/csv"), "excel");
  assert.equal(detectFileKind("photo.jpg", "image/jpeg"), "unknown");
});

test("parseTabularFileBytes parses real deflated .xlsx OpenXML workbooks with Arabic headers", async () => {
  const sharedStringsXml = `<?xml version="1.0" encoding="UTF-8"?>
    <sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="7" uniqueCount="7">
      <si><t>الموظف</t></si>
      <si><t>الرقم الوظيفي</t></si>
      <si><t>الشفت</t></si>
      <si><t>القسم</t></si>
      <si><t>الأيام</t></si>
      <si><t>سارة العسيري</t></si>
      <si><t>مسائي (15:30 - 23:30)</t></si>
    </sst>`;

  const sheet1Xml = `<?xml version="1.0" encoding="UTF-8"?>
    <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
      <sheetData>
        <row r="1">
          <c r="A1" t="s"><v>0</v></c>
          <c r="B1" t="s"><v>1</v></c>
          <c r="C1" t="s"><v>2</v></c>
          <c r="D1" t="s"><v>3</v></c>
          <c r="E1" t="s"><v>4</v></c>
        </row>
        <row r="2">
          <c r="A2" t="s"><v>5</v></c>
          <c r="B2"><v>35201</v></c>
          <c r="C2" t="s"><v>6</v></c>
          <c r="D2" t="inlineStr"><is><t>BLOOD BANK</t></is></c>
          <c r="E2" t="inlineStr"><is><t>الأحد - الخميس</t></is></c>
        </row>
      </sheetData>
    </worksheet>`;

  const workbookXml = `<?xml version="1.0" encoding="UTF-8"?>
    <workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
      <sheets><sheet name="يناير 2027" sheetId="1" r:id="rId1"/></sheets>
    </workbook>`;

  const relsXml = `<?xml version="1.0" encoding="UTF-8"?>
    <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
      <Relationship Id="rId1" Target="worksheets/sheet1.xml"/>
    </Relationships>`;

  const xlsxBytes = buildMinimalZip([
    { name: "xl/sharedStrings.xml", content: sharedStringsXml, deflate: true },
    { name: "xl/workbook.xml", content: workbookXml, deflate: true },
    { name: "xl/_rels/workbook.xml.rels", content: relsXml, deflate: false },
    { name: "xl/worksheets/sheet1.xml", content: sheet1Xml, deflate: true },
  ]);

  const parsed = await parseTabularFileBytes(xlsxBytes, "Jan_Schedule.xlsx");
  assert.equal(parsed.format, "xlsx");
  assert.deepEqual(parsed.sheetNames, ["يناير 2027"]);
  assert.equal(parsed.rows.length, 2);

  const shifts = parseShiftRowsFromGrid(parsed.rows);
  assert.equal(shifts.mode, "tabular");
  assert.equal(shifts.candidates.length, 1);
  assert.equal(shifts.candidates[0].name, "سارة العسيري");
  assert.equal(shifts.candidates[0].emp_id, "35201");
  assert.equal(shifts.candidates[0].bench, "BLOOD BANK");
});

test("parseShiftRowsFromGrid handles monthly matrix rosters (days 1..7) and skips OFF days", () => {
  const matrixRows = [
    ["الموظف", "القسم", "1", "2", "3", "4", "5", "6", "7"],
    ["خالد الشهري", "Core Lab", "M", "M", "OFF", "E", "E", "OFF", "N"],
  ];
  const staff: StaffMemberRecord[] = [
    { id: 1, name: "خالد الشهري", emp_id: "34099", phone: "055", section: "CORE LAB", role: "staff" },
  ];

  const res = parseShiftRowsFromGrid(matrixRows, staff);
  assert.equal(res.mode, "matrix");
  assert.equal(res.candidates.length, 3);
  assert.equal(res.candidates[0].emp_id, "34099");
  assert.match(res.candidates[0].period, /صباحي/);
  assert.equal(res.candidates[0].days, "1، 2");
  assert.match(res.candidates[1].period, /مسائي/);
  assert.equal(res.candidates[1].days, "4، 5");
  assert.match(res.candidates[2].period, /ليلي/);
  assert.equal(res.candidates[2].days, "7");
});

test("parseTabularFileBytes parses HTML .xls, SpreadsheetML XML .xls, CSV, basic PDF, and detects legacy binary .xls", async () => {
  const htmlXls = `<html><body><table><tr><th>الموظف</th><th>الرقم الوظيفي</th><th>الشفت</th><th>القسم</th><th>الأيام</th></tr><tr><td>أحمد علي</td><td>٣١٢٣٤</td><td>صباحي</td><td>Core Lab</td><td>الأحد</td></tr></table></body></html>`;
  const rHtml = await parseTabularFileBytes(new TextEncoder().encode(htmlXls), "shifts.xls");
  assert.equal(rHtml.format, "xls_html");
  assert.equal(parseShiftRowsFromGrid(rHtml.rows).candidates[0].emp_id, "31234");

  const xmlXls = `<?xml version="1.0"?><Workbook><Worksheet><Table><Row><Cell><Data>Name</Data></Cell><Cell><Data>Emp ID</Data></Cell><Cell><Data>Shift</Data></Cell></Row><Row><Cell><Data>Noura</Data></Cell><Cell><Data>40112</Data></Cell><Cell><Data>Night</Data></Cell></Row></Table></Worksheet></Workbook>`;
  const rXml = await parseTabularFileBytes(new TextEncoder().encode(xmlXls), "shifts.xls");
  assert.equal(rXml.format, "xls_xml");
  assert.equal(parseShiftRowsFromGrid(rXml.rows).candidates[0].name, "Noura");

  const pdfSample = "%PDF-1.4\n1 0 obj\n<< /Length 90 >>\nstream\nBT (Name  Emp ID  Shift  Bench  Days) Tj ET\nBT (Omar Hassan  39001  Morning  Core Lab  Sun-Thu) Tj ET\nendstream\nendobj\n%%EOF";
  const rPdf = await parseTabularFileBytes(new TextEncoder().encode(pdfSample), "roster.pdf", "application/pdf");
  assert.equal(rPdf.format, "pdf_text");
  assert.equal(rPdf.rows.length, 2);
  assert.equal(parseShiftRowsFromGrid(rPdf.rows).candidates[0].name, "Omar Hassan");

  const ole2Magic = new Uint8Array([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0x00, 0x00]);
  const rOldXls = await parseTabularFileBytes(ole2Magic, "legacy.xls");
  assert.equal(rOldXls.format, "legacy_binary_xls");
  assert.equal(rOldXls.rows.length, 0);
  assert.ok(rOldXls.warnings.length > 0);
});

test("appendShiftsWithoutDeleting strictly preserves all existing shifts and skips only exact duplicates", () => {
  const existing: StaffShiftRecord[] = [
    {
      id: 100,
      name: "Jamal Asiri",
      emp_id: "32726",
      period: "صباحي (07:30 - 15:30)",
      bench: "Core Lab",
      days: "الأحد - الخميس",
      approved: true,
    },
  ];

  const merged = appendShiftsWithoutDeleting(
    existing,
    [
      {
        name: "Jamal Asiri",
        emp_id: "32726",
        period: "صباحي (07:30 - 15:30)",
        bench: "Core Lab",
        days: "الأحد - الخميس",
      },
      {
        name: "أحمد القحطاني",
        emp_id: "34110",
        period: "مسائي (15:30 - 23:30)",
        bench: "Blood Bank",
        days: "الأحد - الخميس",
      },
    ],
    { nowMs: 1700000000000, sourceFile: "jan.xlsx" }
  );

  assert.equal(merged.existingPreservedCount, 1);
  assert.equal(merged.addedCount, 1);
  assert.equal(merged.duplicateCount, 1);
  assert.equal(merged.shifts.length, 2);
  // Original record untouched (including approved: true)
  assert.equal(merged.shifts[0].id, 100);
  assert.equal(merged.shifts[0].approved, true);
  assert.equal(merged.shifts[1].name, "أحمد القحطاني");
  assert.equal(merged.shifts[1].sourceFile, "jan.xlsx");
});

test("appendStaffWithoutDeleting strictly preserves all existing employees and appends only new staff", async () => {
  const existingStaff: StaffMemberRecord[] = [
    {
      id: 1,
      name: "Jamal Asiri",
      emp_id: "32726",
      phone: "0550000000",
      section: "ADMINISTRATION",
      role: "admin",
    },
  ];

  const csvTemplate = buildStaffExcelTemplate() + '"Jamal Asiri","32726","0559999999","dup@example.com","CORE LAB","staff","",""\n';
  const parsed = await parseTabularFileBytes(new TextEncoder().encode(csvTemplate), "staff.csv", "text/csv");
  const { candidates } = parseStaffRowsFromGrid(parsed.rows);
  const res = appendStaffWithoutDeleting(existingStaff, candidates, { nowMs: 1700000000000 });

  assert.equal(res.existingPreservedCount, 1);
  assert.equal(res.addedCount, 2);
  assert.equal(res.duplicateCount, 1);
  assert.equal(res.staff.length, 3);
  // Existing admin record 32726 is completely untouched
  assert.equal(res.staff[0].emp_id, "32726");
  assert.equal(res.staff[0].role, "admin");
  assert.equal(res.staff[0].phone, "0550000000");
  assert.equal(res.staff[2].role, "head_section");
});

test("schedule attachment storage mode respects inline quota and appends without deleting existing files", () => {
  const file1: ScheduleAttachmentRecord = {
    id: "f1",
    title: "جدول يناير",
    fileName: "jan.pdf",
    fileType: "pdf",
    mimeType: "application/pdf",
    sizeBytes: 120 * 1024,
    uploadedAt: "2027-01-01T00:00:00Z",
    uploadedBy: "Jamal",
    extractedRowsCount: 10,
    storageMode: "inline",
    dataBase64: "A".repeat(160 * 1024),
  };

  assert.equal(decideAttachmentStorageMode([file1], 200 * 1024), "inline");
  assert.equal(decideAttachmentStorageMode([file1], 500 * 1024), "indexeddb");

  const file2: ScheduleAttachmentRecord = { ...file1, id: "f2", title: "جدول فبراير", fileName: "feb.xlsx", fileType: "excel" };
  const combined = appendScheduleFileWithoutDeleting([file1], file2);
  assert.equal(combined.length, 2);
  assert.equal(combined[0].id, "f2");
  assert.equal(combined[1].id, "f1");
  assert.ok(buildScheduleExcelTemplate().includes("الموظف"));
});
