import test from "node:test";
import assert from "node:assert/strict";
import { formatLabEmailHtml, dispatchLabEmailNotification, getEmailDispatchLogs } from "./emailDispatcher.ts";

test("formatLabEmailHtml formats critical result email correctly", () => {
  const res = formatLabEmailHtml({
    type: "CRITICAL_RESULT",
    recipientEmail: "amr@technolabs.online",
    patientName: "محمد القحطاني",
    testName: "Troponin-I",
    resultValue: "5.4 ng/mL",
    department: "الطوارئ",
  });
  assert.ok(res.subject.includes("Troponin-I"));
  assert.ok(res.html.includes("محمد القحطاني"));
  assert.ok(res.html.includes("5.4 ng/mL"));
});

test("formatLabEmailHtml formats monthly quality report email correctly", () => {
  const res = formatLabEmailHtml({
    type: "MONTHLY_QUALITY_REPORT",
    recipientEmail: "quality@technolabs.online",
    reportMonth: "نوفمبر 2026",
    complianceRate: 99.2,
  });
  assert.ok(res.subject.includes("نوفمبر 2026"));
  assert.ok(res.html.includes("99.2%"));
});

test("dispatchLabEmailNotification successfully logs email and returns result", () => {
  const result = dispatchLabEmailNotification({
    type: "CUSTOM",
    recipientEmail: "test@technolabs.online",
    subject: "اختبار البريد",
    customMessage: "رسالة اختبار",
  });
  assert.equal(result.success, true);
  assert.equal(result.recipient, "test@technolabs.online");
  const logs = getEmailDispatchLogs();
  assert.ok(logs.length > 0);
});

test("formatLabEmailHtml escapes untrusted HTML/script tags across all templates", () => {
  const res = formatLabEmailHtml({
    type: "CRITICAL_RESULT",
    recipientEmail: "sec@technolabs.online",
    patientName: "<img src=x onerror=alert(1)>",
    testName: "<script>alert(2)</script>",
    department: '" onload="alert(3)',
  });
  assert.equal(res.html.includes("<script>"), false);
  assert.equal(res.html.includes("<img src=x"), false);
  assert.ok(res.html.includes("&lt;img src=x onerror=alert(1)&gt;"));
  assert.ok(res.html.includes("&lt;script&gt;alert(2)&lt;/script&gt;"));

  const custom = formatLabEmailHtml({
    type: "CUSTOM",
    recipientEmail: "sec@technolabs.online",
    subject: "<b>Subj</b>",
    customMessage: "<script>evil()</script>",
  });
  assert.equal(custom.html.includes("<script>evil()</script>"), false);
  assert.ok(custom.html.includes("&lt;b&gt;Subj&lt;/b&gt;"));
  assert.ok(custom.html.includes("&lt;script&gt;evil()&lt;/script&gt;"));
});
