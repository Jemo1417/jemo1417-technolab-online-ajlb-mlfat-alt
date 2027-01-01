import test from "node:test";
import assert from "node:assert/strict";
import {
  buildMultipartPdfEmailMime,
  encodeMimeHeaderUtf8,
  parseAndValidateEmailList,
  toBase64Url,
} from "./gmailMailer";

test("parseAndValidateEmailList separates valid and invalid addresses and deduplicates case-insensitively", () => {
  const result = parseAndValidateEmailList(
    "director@hospital.sa, QUALITY@hospital.sa; bad-email, director@hospital.sa\nqa.lead@clinic.org"
  );
  assert.deepEqual(result.valid, [
    "director@hospital.sa",
    "QUALITY@hospital.sa",
    "qa.lead@clinic.org",
  ]);
  assert.deepEqual(result.invalid, ["bad-email"]);
});

test("encodeMimeHeaderUtf8 preserves ASCII and encodes Arabic subjects using RFC 2047 UTF-8 Base64", () => {
  assert.equal(encodeMimeHeaderUtf8("Lab Report 2026"), "Lab Report 2026");
  const arEncoded = encodeMimeHeaderUtf8("التقرير الإداري المجمع — المختبر");
  assert.ok(arEncoded.startsWith("=?UTF-8?B?"));
  assert.ok(arEncoded.endsWith("?="));
  const inner = arEncoded.slice("=?UTF-8?B?".length, -2);
  const decoded = Buffer.from(inner, "base64").toString("utf8");
  assert.equal(decoded, "التقرير الإداري المجمع — المختبر");
});

test("buildMultipartPdfEmailMime constructs valid multipart/mixed MIME with PDF attachment and Base64URL raw payload", () => {
  const samplePdf = new TextEncoder().encode("%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF");
  const { mimeMessage, rawBase64Url } = buildMultipartPdfEmailMime({
    to: ["director@alhayat.sa"],
    cc: ["quality@alhayat.sa"],
    subject: "التقرير الإداري المجمع للمختبر",
    bodyText: "مرفق ملف PDF المجمع لتقارير المخزون والطوارئ و EQA.",
    attachmentFilename: "TechnoLabs_Admin_Bundle_2026.pdf",
    pdfBytes: samplePdf,
    boundary: "test_boundary_123",
  });

  assert.ok(mimeMessage.includes("To: director@alhayat.sa"));
  assert.ok(mimeMessage.includes("Cc: quality@alhayat.sa"));
  assert.ok(mimeMessage.includes('Content-Type: multipart/mixed; boundary="test_boundary_123"'));
  assert.ok(mimeMessage.includes('Content-Type: text/plain; charset="UTF-8"'));
  assert.ok(mimeMessage.includes('Content-Type: application/pdf; name="TechnoLabs_Admin_Bundle_2026.pdf"'));
  assert.ok(mimeMessage.includes("Content-Transfer-Encoding: base64"));
  assert.ok(mimeMessage.includes("--test_boundary_123--"));

  // Base64URL must not contain +, /, or =
  assert.ok(!/[+/=]/.test(rawBase64Url));
  assert.equal(rawBase64Url, toBase64Url(mimeMessage));
});

test("buildMultipartPdfEmailMime rejects missing recipients or empty PDF bytes", () => {
  assert.throws(
    () =>
      buildMultipartPdfEmailMime({
        to: [],
        subject: "Test",
        bodyText: "Hello",
        attachmentFilename: "test.pdf",
        pdfBytes: new Uint8Array([1, 2, 3]),
      }),
    /recipient/i
  );

  assert.throws(
    () =>
      buildMultipartPdfEmailMime({
        to: ["a@b.com"],
        subject: "Test",
        bodyText: "Hello",
        attachmentFilename: "test.pdf",
        pdfBytes: new Uint8Array([]),
      }),
    /PDF/i
  );
});

test("buildMultipartPdfEmailMime strips CRLF header injection from To, Cc, From, and boundary", () => {
  const { mimeMessage } = buildMultipartPdfEmailMime({
    to: ["user@example.com\r\nBcc: evil@attacker.com"],
    cc: ["cc@example.com\nX-Evil: 1"],
    fromEmail: "lab@example.com\r\nReply-To: evil@attacker.com",
    subject: "Report",
    bodyText: "Hello",
    attachmentFilename: "report.pdf",
    boundary: "safe\r\nBcc: evil@attacker.com",
    pdfBytes: new Uint8Array([37, 80, 68, 70]),
  });
  assert.equal(mimeMessage.includes("\r\nBcc: evil@attacker.com"), false);
  assert.equal(mimeMessage.includes("\nX-Evil: 1"), false);
  assert.equal(mimeMessage.includes("\r\nReply-To:"), false);
});
