import test from "node:test";
import assert from "node:assert/strict";
import { computeStateHash, mergeProtectedStateFields, projectMasterStateToTables } from "./stateStore";

test("projectMasterStateToTables maps master_state into all 9 D1 schema tables", () => {
  const tables = projectMasterStateToTables({
    staff: [{ emp_id: "32726", name: "JAMAL ASIRI", section: "QUALITY", role: "admin" }],
    inventory: [
      { id: 1, name: "Glucose Reagent", lot: "L-101", expiry: "2027-01-01", lab_carts: 1, wh_carts: 0 },
    ],
    devices: [{ id: 1, name: "Cobas c311", serial: "SN-9", dept: "Chemistry" }],
    lotVerifications: [{ test_id: "GLU", test_name: "Glucose", final_status: "PASS" }],
    capTeaCustom: [{ id: "CUSTOM_1", cat: "Chemistry", name: "Custom Test", unit: "mg/dL", pct: 10 }],
    auditLogs: [{ user: "32726", action: "Verified GLU" }],
    labKpis: [{ id: "KPI-1", code: "TAT-01", name: "ER TAT", phase: "Post", target: 95, actual: 97 }],
    capaLogs: [{ event_date: "2026-11-15", event_type: "EQA", description: "Minor drift" }],
  });

  assert.equal(tables.staff.length, 1);
  assert.equal(tables.staff[0].emp_id, "32726");
  assert.equal(tables.inventory.length, 1);
  assert.equal(tables.inventory[0].lab_carts, 1);
  assert.equal(tables.devices.length, 1);
  assert.equal(tables.lot_verifications.length, 1);
  assert.equal(tables.cap_tea_analytes.length, 1);
  assert.equal(tables.audit_logs.length, 1);
  assert.equal(tables.lab_kpis.length, 1);
  assert.equal(tables.capa_logs.length, 1);
});

test("computeStateHash produces identical hash regardless of activeUser session field", () => {
  const h1 = computeStateHash({ staff: [{ emp_id: "32726" }], inventory: [], activeUser: { emp_id: "32726" } });
  const h2 = computeStateHash({ staff: [{ emp_id: "32726" }], inventory: [], activeUser: { emp_id: "30129" } });
  const h3 = computeStateHash({ staff: [{ emp_id: "32726" }], inventory: [{ id: 1 }] });
  assert.equal(h1, h2);
  assert.notEqual(h1, h3);
});

test("mergeProtectedStateFields blocks untrusted syncs from modifying passwords, roles, governance, or archive", () => {
  const existing = {
    staff: [{ emp_id: "32726", name: "Jamal", role: "admin" }],
    staffPasswords: { "32726": "SecretJamal#1" },
    accessGovernance: { version: 5 },
    adminControls: { maintenanceReadOnly: false },
    deletedArchive: [{ archiveId: "A1" }],
  };
  const untrusted = mergeProtectedStateFields(
    existing,
    {
      staff: [],
      staffPasswords: { "32726": "Hacked" },
      accessGovernance: { version: 99 },
      adminControls: { maintenanceReadOnly: true },
      deletedArchive: [],
      _explicitPasswordResetEmpId: "32726",
    },
    { trustedAdmin: false }
  );
  assert.deepEqual(untrusted.staffPasswords, { "32726": "SecretJamal#1" });
  assert.deepEqual(untrusted.accessGovernance, { version: 5 });
  assert.deepEqual(untrusted.adminControls, { maintenanceReadOnly: false });
  assert.equal((untrusted.staff as Array<unknown>).length, 1);
  assert.equal((untrusted.deletedArchive as Array<unknown>).length, 1);

  const afterReset = mergeProtectedStateFields(
    existing,
    {
      staff: [],
      staffPasswords: {},
      _explicitPasswordResetEmpId: "32726",
    },
    { trustedAdmin: true }
  );
  assert.deepEqual(afterReset.staffPasswords, {});
});

test("mergeProtectedStateFields preserves all internal security/sync keys across untrusted and trusted syncs", () => {
  const existing = {
    staff: [{ emp_id: "32726", name: "Jamal", role: "admin" }],
    _deviceSessions: [{ sessionId: "ds_1", empId: "32726" }],
    _staff2fa: { "32726": { activated: true, totpSecret: "S" } },
    _oauthLinks: { "google:sub": { empId: "32726" } },
    _trustedGoogleDevices: [{ gateId: "gt_1" }],
    _tokenVersions: { "32726": 2 },
    _syncChanges: [{ cursor: 5 }],
    _stateVersion: 5,
    _visitLogs: [{ visitId: "v_1" }],
    _pendingOtps: [{ id: "o_1" }],
  };

  const untrusted = mergeProtectedStateFields(
    existing,
    {
      inventory: [{ id: 1 }],
      _deviceSessions: [],
      _staff2fa: {},
      _tokenVersions: {},
    },
    { trustedAdmin: false }
  );
  assert.deepEqual(untrusted._deviceSessions, existing._deviceSessions);
  assert.deepEqual(untrusted._staff2fa, existing._staff2fa);
  assert.deepEqual(untrusted._oauthLinks, existing._oauthLinks);
  assert.deepEqual(untrusted._trustedGoogleDevices, existing._trustedGoogleDevices);
  assert.deepEqual(untrusted._tokenVersions, existing._tokenVersions);
  assert.deepEqual(untrusted._syncChanges, existing._syncChanges);
  assert.equal(untrusted._stateVersion, 5);
  assert.deepEqual(untrusted._visitLogs, existing._visitLogs);
  assert.deepEqual(untrusted._pendingOtps, existing._pendingOtps);

  // Trusted update omitting internal keys must also retain them
  const trustedOmit = mergeProtectedStateFields(
    existing,
    { inventory: [{ id: 2 }] },
    { trustedAdmin: true }
  );
  assert.deepEqual(trustedOmit._deviceSessions, existing._deviceSessions);
  assert.deepEqual(trustedOmit._tokenVersions, existing._tokenVersions);
});
