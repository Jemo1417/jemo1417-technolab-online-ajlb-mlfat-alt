import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  broadcastSyncUpdate,
  createSnapshot,
  deleteSnapshot,
  getSnapshotPayload,
  getSyncMetrics,
  listActiveSessions,
  listSnapshots,
  recordSessionHeartbeat,
  restoreSnapshot,
  restoreSnapshotPartial,
  revokeUserSessions,
} from "./snapshotStore";
import { readStoredDatabase, saveMasterState } from "./stateStore";

const DATA_DIR = path.resolve(process.cwd(), ".data");
const SNAPSHOT_DIR = path.join(DATA_DIR, "snapshots");
const DB_FILE = path.join(DATA_DIR, "db.json");

function backupFileIfExists(filePath: string): string | null {
  try {
    return fs.existsSync(filePath) ? fs.readFileSync(filePath, "utf8") : null;
  } catch {
    return null;
  }
}

function restoreFile(filePath: string, content: string | null) {
  try {
    if (content === null) {
      if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
    } else {
      fs.mkdirSync(path.dirname(filePath), { recursive: true });
      fs.writeFileSync(filePath, content, "utf8");
    }
  } catch {}
}

test("snapshot create, list, full restore, partial restore preserve live security state, and delete", async () => {
  const prevDb = backupFileIfExists(DB_FILE);
  const createdIds: string[] = [];

  try {
    saveMasterState(
      {
        staff: [
          { emp_id: "32726", name: "Jamal Asiri", role: "admin" },
          { emp_id: "44001", name: "Initial Tech", role: "staff" },
        ],
        inventory: [{ id: 1, name: "Glucose", lot: "L1", lab_boxes: 2, lab_carts: 0, pack_size: 4 }],
        staffPasswords: { "44001": "hash_v1" },
        _deviceSessions: [{ sessionId: "sess_old", empId: "44001", revoked: false }],
        _tokenVersions: { "44001": 1 },
        _trustedGoogleDevices: [{ gateId: "gt_old", revoked: false }],
        _pendingOtps: [{ id: "otp_old" }],
      },
      { trustedAdmin: true }
    );

    const snap = createSnapshot("Baseline Test Snap", "Jamal Asiri (32726)");
    createdIds.push(snap.id);
    assert.ok(snap.id.startsWith("snap_"));
    assert.equal(snap.label, "Baseline Test Snap");
    assert.equal(snap.counts.staff, 2);
    assert.equal(snap.counts.inventory, 1);

    const listed = listSnapshots();
    assert.ok(listed.some((s) => s.id === snap.id));
    assert.ok(getSnapshotPayload(snap.id)?.master_state);

    // Mutate live state: change staff, inventory, and rotate live security state
    saveMasterState(
      {
        staff: [{ emp_id: "32726", name: "Jamal Asiri", role: "admin" }],
        inventory: [{ id: 1, name: "Glucose", lot: "L2", lab_boxes: 5, lab_carts: 0, pack_size: 4 }],
        staffPasswords: { "44001": "hash_v2" },
        _deviceSessions: [{ sessionId: "sess_revoked", empId: "44001", revoked: true }],
        _tokenVersions: { "44001": 7 },
        _trustedGoogleDevices: [{ gateId: "gt_new", revoked: true }],
        _pendingOtps: [],
      },
      { trustedAdmin: true }
    );

    // Partial restore of staff should restore staff while keeping live inventory & live security keys
    const partial = restoreSnapshotPartial(snap.id, ["staff"]);
    assert.ok(partial.restoredSections.length > 0);
    const afterPartial = readStoredDatabase().master_state as Record<string, unknown>;
    assert.equal((afterPartial.staff as unknown[]).length, 2);
    assert.equal((afterPartial.inventory as Array<{ lot: string }>)[0].lot, "L2");
    assert.deepEqual(afterPartial._tokenVersions, { "44001": 7 });
    assert.deepEqual(afterPartial._deviceSessions, [{ sessionId: "sess_revoked", empId: "44001", revoked: true }]);

    // Full restore should restore inventory/staff/passwords while STILL preserving live security keys
    const full = restoreSnapshot(snap.id);
    assert.equal(full.restored.id, snap.id);
    const afterFull = readStoredDatabase().master_state as Record<string, unknown>;
    assert.equal((afterFull.inventory as Array<{ lot: string }>)[0].lot, "L1");
    assert.equal((afterFull.staffPasswords as Record<string, string>)["44001"], "hash_v1");
    assert.deepEqual(afterFull._tokenVersions, { "44001": 7 });
    assert.deepEqual(afterFull._trustedGoogleDevices, [{ gateId: "gt_new", revoked: true }]);
    assert.deepEqual(afterFull._pendingOtps, []);

    assert.equal(deleteSnapshot(snap.id), true);
    assert.equal(deleteSnapshot(snap.id), false);
    assert.equal(getSnapshotPayload("../evil"), null);
  } finally {
    // Allow async disk flush to settle before restoring original file
    await new Promise((r) => setTimeout(r, 40));
    for (const id of createdIds) {
      try {
        const p = path.join(SNAPSHOT_DIR, `${id}.json`);
        if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch {}
    }
    restoreFile(DB_FILE, prevDb);
  }
});

test("heartbeats, listActiveSessions, revokeUserSessions (empId, ALL, admin immunity), and sync metrics", () => {
  recordSessionHeartbeat({
    emp_id: "32726",
    name: "Jamal Asiri",
    role: "admin",
    activeScreen: "dashboard",
  });
  recordSessionHeartbeat({
    emp_id: "44010",
    name: "Tech One",
    role: "staff",
    activeScreen: "inventory",
  });
  recordSessionHeartbeat({
    emp_id: "44011",
    name: "Tech Two",
    role: "staff",
    activeScreen: "fridges",
  });

  const active = listActiveSessions();
  assert.ok(active.some((s) => s.emp_id === "32726"));
  assert.ok(active.some((s) => s.emp_id === "44010"));
  assert.ok(active.some((s) => s.emp_id === "44011"));

  // Admin 32726 is immune to revocation
  assert.equal(revokeUserSessions("32726"), 0);
  assert.ok(listActiveSessions().some((s) => s.emp_id === "32726"));

  // Single employee revocation
  revokeUserSessions("44010");
  assert.equal(listActiveSessions().some((s) => s.emp_id === "44010"), false);
  assert.ok(listActiveSessions().some((s) => s.emp_id === "44011"));

  // ALL revocation clears remaining non-admin staff while keeping Admin
  revokeUserSessions("ALL");
  assert.equal(listActiveSessions().some((s) => s.emp_id === "44011"), false);
  assert.ok(listActiveSessions().some((s) => s.emp_id === "32726"));

  const delivered = broadcastSyncUpdate({
    versionHash: "v_test",
    updatedAt: new Date().toISOString(),
    reason: "unit_test",
  });
  assert.equal(typeof delivered, "number");
  const metrics = getSyncMetrics();
  assert.ok(metrics.totalSyncPushes >= 1);
  assert.ok(Array.isArray(metrics.counts) === false);
});
