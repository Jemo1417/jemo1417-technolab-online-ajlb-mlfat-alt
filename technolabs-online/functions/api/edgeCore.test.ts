import test from "node:test";
import assert from "node:assert/strict";
import {
  bumpEdgeTokenVersion,
  signAdminTokenEdge,
  signUserSessionEdge,
  type EdgeEnv,
} from "./_governance";
import { onRequestPost as syncQueuePost } from "./inventory/sync-queue";
import { onRequestGet as workerGet, onRequestPost as workerPost } from "./worker";
import { onRequestGet as tablesGet } from "./worker/tables";
import { onRequestPost as ackPost } from "./broadcast/ack";
import { onRequestGet as effectiveGet } from "./governance/effective";
import { onRequestGet as metricsGet } from "./sync/metrics";
import { onRequest as v2Handler } from "./v2/[[route]]";
import { onRequest as adminHandler } from "./admin/[[route]]";
import { onRequest as authHandler } from "./auth/[[route]]";

function createMockKv() {
  const store = new Map<string, string>();
  return {
    store,
    async get(key: string) {
      return store.get(key) ?? null;
    },
    async put(key: string, value: string) {
      store.set(key, value);
    },
    async delete(key: string) {
      store.delete(key);
    },
  };
}

function createMockD1(initialMaster?: Record<string, unknown>) {
  const appState = new Map<string, string>();
  if (initialMaster) appState.set("master_state", JSON.stringify(initialMaster));
  const inventoryRows: unknown[][] = [];

  return {
    appState,
    inventoryRows,
    prepare(sql: string) {
      let args: unknown[] = [];
      const stmt = {
        bind(...values: unknown[]) {
          args = values;
          return stmt;
        },
        async first<T = Record<string, unknown>>() {
          if (sql.includes("FROM app_state")) {
            const val = appState.get("master_state");
            return val ? ({ state_json: val } as T) : null;
          }
          return null;
        },
        async run() {
          if (sql.includes("INSERT INTO app_state")) {
            appState.set("master_state", String(args[0] || "{}"));
          } else if (sql.includes("INSERT INTO inventory")) {
            if (args.some((a) => typeof a === "number" && !Number.isFinite(a))) {
              throw new Error("D1_TYPE_ERROR: NaN binding");
            }
            inventoryRows.push(args);
          }
          return { success: true };
        },
      };
      return stmt;
    },
    async batch(statements: Array<{ run(): Promise<unknown> }>) {
      const snapshotState = appState.get("master_state");
      const snapshotLen = inventoryRows.length;
      try {
        for (const s of statements) await s.run();
      } catch (err) {
        if (snapshotState !== undefined) appState.set("master_state", snapshotState);
        inventoryRows.length = snapshotLen;
        throw err;
      }
      return [];
    },
  };
}

function createEnv(seedMaster?: Record<string, unknown>, kvSeed = true) {
  const kv = createMockKv();
  const db = createMockD1(seedMaster);
  if (seedMaster && kvSeed) {
    kv.store.set("master_state", JSON.stringify(seedMaster));
  }
  const env: EdgeEnv = {
    ADMIN_SESSION_SECRET: "edge-test-secret-0123456789abcdef",
    ENVIRONMENT: "test",
    TECHNOLAB_KV: kv as unknown as EdgeEnv["TECHNOLAB_KV"],
    DB: db as unknown as EdgeEnv["DB"],
  };
  return { env, kv, db };
}

test("inventory/sync-queue falls back to D1 on KV miss, updates master_state_meta, and calculates box/cart properly", async () => {
  const seed = {
    staff: [{ emp_id: "32726", name: "Jamal", role: "admin" }],
    inventory: [{ id: 101, name: "Glucose", pack_size: 4, lab_boxes: 2, lab_carts: 1 }],
  };
  // KV intentionally empty to verify D1 fallback prevents DB wipe
  const { env, kv } = createEnv(seed, false);
  const adminToken = await signAdminTokenEdge(env, "32726");

  const req = new Request("https://technolabs.online/api/inventory/sync-queue", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
    body: JSON.stringify({ items: [{ type: "ADJUST_QUANTITY", payload: { id: "101", delta: -1 } }] }),
  });
  const res = await syncQueuePost({ request: req, env });
  assert.equal(res.status, 200);
  const updated = JSON.parse(kv.store.get("master_state") || "{}");
  assert.equal(updated.staff.length, 1); // preserved from D1
  assert.equal(updated.inventory[0].lab_boxes, 2); // 9 - 1 = 8 cartridges = 2 boxes, 0 carts
  assert.equal(updated.inventory[0].lab_carts, 0);
  assert.ok(kv.store.get("master_state_meta"));
});

test("worker GET supports scoped & unscoped ETag 304 and POST skips non-integer D1 inventory IDs", async () => {
  const seed = {
    staff: [{ emp_id: "32726", name: "Jamal", role: "admin" }, { emp_id: "44001", name: "Tech", role: "staff" }],
    inventory: [{ id: 1, name: "HDL", pack_size: 1, lab_boxes: 3, lab_carts: 0 }],
    _staff2fa: { "44001": { totpSecret: "SECRET" } },
  };
  const { env, db } = createEnv(seed);
  const staffToken = await signUserSessionEdge(env, "44001", "staff");

  const get1 = await workerGet({
    request: new Request("https://technolabs.online/api/worker", { headers: { "X-Session-Token": staffToken } }),
    env,
  });
  assert.equal(get1.status, 200);
  const stateHash = get1.headers.get("X-State-Hash")!;
  const body1 = (await get1.json()) as Record<string, unknown>;
  assert.equal("_staff2fa" in body1, false);

  // Unscoped If-None-Match (matching X-State-Hash) now returns 304!
  const get304 = await workerGet({
    request: new Request("https://technolabs.online/api/worker", {
      headers: { "X-Session-Token": staffToken, "If-None-Match": `"${stateHash}"` },
    }),
    env,
  });
  assert.equal(get304.status, 304);

  // POST with string inventory id ("reag_abc") must NOT fail D1 batch with NaN
  const adminToken = await signAdminTokenEdge(env, "32726");
  const postRes = await workerPost({
    request: new Request("https://technolabs.online/api/worker", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
      body: JSON.stringify({
        inventory: [
          { id: "reag_abc", name: "String ID Reagent" },
          { id: 2, name: "Numeric ID Reagent", lab_boxes: 4 },
        ],
      }),
    }),
    env,
  });
  assert.equal(postRes.status, 200);
  assert.equal(db.inventoryRows.length, 1); // skipped string ID safely, inserted numeric ID
});

test("worker/tables reads accurate master_state keys with D1 fallback", async () => {
  const seed = {
    staff: [{ emp_id: "32726" }],
    inventory: [{ id: 1 }],
    devices: [{ id: 1 }, { id: 2 }],
    lotVerifications: [{ id: "l1" }],
    capTeaCustom: [{ id: "c1" }],
    auditLogs: [{ action: "a" }, { action: "b" }],
    labKpis: [{ id: "k1" }],
    capaLogs: [{ id: "ca1" }],
  };
  const { env } = createEnv(seed, false);
  const token = await signUserSessionEdge(env, "32726", "admin");
  const res = await tablesGet({
    request: new Request("https://technolabs.online/api/worker/tables", {
      headers: { "X-Session-Token": token },
    }),
    env,
  });
  assert.equal(res.status, 200);
  const data = (await res.json()) as { counts: Record<string, number> };
  assert.equal(data.counts.lot_verifications, 1);
  assert.equal(data.counts.cap_tea_analytes, 1);
  assert.equal(data.counts.audit_logs, 2);
  assert.equal(data.counts.lab_kpis, 1);
  assert.equal(data.counts.capa_logs, 1);
});

test("broadcast/ack sets `at` timestamp and governance/effective reports broadcastAcknowledged", async () => {
  const seed = {
    staff: [{ emp_id: "44001", name: "Sara", role: "staff" }],
    accessGovernance: {
      broadcast: {
        id: "bc_1",
        message: "Urgent memo",
        tone: "urgent",
        requireAck: true,
        acknowledgedBy: [],
      },
    },
  };
  const { env } = createEnv(seed);
  const staffToken = await signUserSessionEdge(env, "44001", "staff");

  const ackRes = await ackPost({
    request: new Request("https://technolabs.online/api/broadcast/ack", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Session-Token": staffToken },
      body: JSON.stringify({ name: "Sara" }),
    }),
    env,
  });
  assert.equal(ackRes.status, 200);
  const ackData = (await ackRes.json()) as { broadcast: { acknowledgedBy: Array<{ at?: string }> } };
  assert.ok(ackData.broadcast.acknowledgedBy[0].at);

  const effRes = await effectiveGet({
    request: new Request("https://technolabs.online/api/governance/effective", {
      headers: { "X-Session-Token": staffToken },
    }),
    env,
  });
  assert.equal(effRes.status, 200);
  const effData = (await effRes.json()) as { effective: { broadcastAcknowledged?: boolean; emp_id?: string } };
  assert.equal(effData.effective.broadcastAcknowledged, true);
  assert.equal(effData.effective.emp_id, "44001");
});

test("sync/metrics requires admin role", async () => {
  const { env } = createEnv({ staff: [{ emp_id: "44001", role: "staff" }] });
  const staffToken = await signUserSessionEdge(env, "44001", "staff");
  const adminToken = await signAdminTokenEdge(env, "32726");

  const staffRes = await metricsGet({
    request: new Request("https://technolabs.online/api/sync/metrics", {
      headers: { "X-Session-Token": staffToken },
    }),
    env,
  });
  assert.equal(staffRes.status, 403);

  const adminRes = await metricsGet({
    request: new Request("https://technolabs.online/api/sync/metrics", {
      headers: { "X-Admin-Token": adminToken },
    }),
    env,
  });
  assert.equal(adminRes.status, 200);
});

test("Edge API v2 enforces governance lock, strict segments, criticalResults read-back, and minC<=maxC", async () => {
  const seed = {
    staff: [{ emp_id: "44001", name: "Sara", role: "staff" }],
    criticalResults: [{ id: "cr1", test: "K+", createdAt: new Date(Date.now() - 60_000).toISOString() }],
    accessGovernance: {
      globalPolicy: { globalReadOnly: { enabled: true, reason: "Audit lock" } },
    },
  };
  const { env } = createEnv(seed);
  const staffToken = await signUserSessionEdge(env, "44001", "staff");
  const adminToken = await signAdminTokenEdge(env, "32726");

  // Non-admin blocked by globalReadOnly
  const blocked = await v2Handler({
    request: new Request("https://technolabs.online/api/v2/inventory", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Session-Token": staffToken },
      body: JSON.stringify({ name: "Blocked item" }),
    }),
    env,
    params: { route: ["inventory"] },
  });
  assert.equal(blocked.status, 403);

  // Trailing garbage segment rejected with 404
  const badSeg = await v2Handler({
    request: new Request("https://technolabs.online/api/v2/inventory/1/extra", {
      method: "PATCH",
      headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
      body: JSON.stringify({ lab_carts: 2 }),
    }),
    env,
    params: { route: ["inventory", "1", "extra"] },
  });
  assert.equal(badSeg.status, 404);

  // Invalid cold-chain range rejected with 400
  const badRange = await v2Handler({
    request: new Request("https://technolabs.online/api/v2/cold-chain/readings", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
      body: JSON.stringify({ fridgeId: "f1", tempC: 4, minC: 10, maxC: 2 }),
    }),
    env,
    params: { route: ["cold-chain", "readings"] },
  });
  assert.equal(badRange.status, 400);

  // Read-back finds record in master.criticalResults fallback
  const rb = await v2Handler({
    request: new Request("https://technolabs.online/api/v2/critical-results/cr1/read-back", {
      method: "PATCH",
      headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
      body: JSON.stringify({ readBackBy: "Dr. Ali" }),
    }),
    env,
    params: { route: ["critical-results", "cr1", "read-back"] },
  });
  assert.equal(rb.status, 200);
});

test("Edge admin delete_staff archives & revokes credentials, archive/restore maps device/staff safely without _savedPassword leak", async () => {
  const seed = {
    staff: [
      { emp_id: "32726", name: "Jamal", role: "admin" },
      { emp_id: "44002", name: "Khaled", role: "staff", section: "CHEM" },
    ],
    devices: [],
    staffPasswords: { "44002": "secret_hash_44002" },
    _deviceSessions: [{ sessionId: "ds_1", empId: "44002", revoked: false }],
    _tokenVersions: { "44002": 1 },
    deletedArchive: [
      { archiveId: "A_DEV", category: "device", title: "Architect", data: { id: 9, name: "Architect c8000" } },
    ],
  };
  const { env, kv } = createEnv(seed);
  const adminToken = await signAdminTokenEdge(env, "32726");

  // Delete staff
  const delRes = await adminHandler({
    request: new Request("https://technolabs.online/api/admin/staff-permissions", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
      body: JSON.stringify({ action: "delete_staff", emp_id: "44002" }),
    }),
    env,
    params: { route: ["staff-permissions"] },
  });
  assert.equal(delRes.status, 200);
  const delJson = (await delRes.json()) as { deletedArchive: Array<{ archiveId: string; data: Record<string, unknown> }> };
  assert.equal(delJson.deletedArchive.length, 2);
  assert.equal("_savedPassword" in delJson.deletedArchive[0].data, false);
  const storedAfterDel = JSON.parse(kv.store.get("master_state") || "{}");
  assert.equal(storedAfterDel.staffPasswords["44002"], undefined);
  assert.equal(storedAfterDel._deviceSessions[0].revoked, true);
  assert.equal(storedAfterDel._tokenVersions["44002"], 2);

  // Restore device from archive ("device" -> devices[])
  const restDev = await adminHandler({
    request: new Request("https://technolabs.online/api/admin/archive/restore", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
      body: JSON.stringify({ archiveId: "A_DEV" }),
    }),
    env,
    params: { route: ["archive", "restore"] },
  });
  assert.equal(restDev.status, 200);
  const restDevJson = (await restDev.json()) as { restoredTitle?: string };
  assert.equal(restDevJson.restoredTitle, "Architect c8000");
  const storedAfterDev = JSON.parse(kv.store.get("master_state") || "{}");
  assert.equal(storedAfterDev.devices.length, 1);

  // Restore archived staff safely without leaking _savedPassword into public staff[]
  const staffArchiveId = delJson.deletedArchive[0].archiveId;
  const restStaff = await adminHandler({
    request: new Request("https://technolabs.online/api/admin/archive/restore", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Admin-Token": adminToken },
      body: JSON.stringify({ archiveId: staffArchiveId }),
    }),
    env,
    params: { route: ["archive", "restore"] },
  });
  assert.equal(restStaff.status, 200);
  const storedAfterStaff = JSON.parse(kv.store.get("master_state") || "{}");
  const khaled = storedAfterStaff.staff.find((s: { emp_id: string }) => s.emp_id === "44002");
  assert.ok(khaled);
  assert.equal("_savedPassword" in khaled, false);
  assert.equal(storedAfterStaff.staffPasswords["44002"], "secret_hash_44002");

  // GET /governance includes sessions array
  const govRes = await adminHandler({
    request: new Request("https://technolabs.online/api/admin/governance", {
      headers: { "X-Admin-Token": adminToken },
    }),
    env,
    params: { route: ["governance"] },
  });
  assert.equal(govRes.status, 200);
  const govJson = (await govRes.json()) as { sessions?: unknown[] };
  assert.ok(Array.isArray(govJson.sessions));
});

test("Edge auth /me rejects revoked tokenVersion and deleted non-admin employees", async () => {
  const seed = {
    staff: [{ emp_id: "32726", name: "Jamal", role: "admin" }],
    _tokenVersions: bumpEdgeTokenVersion({}, "44005"),
  };
  const { env } = createEnv(seed);

  const staleToken = await signUserSessionEdge(env, "44005", "staff", 0);
  const meRevoked = await authHandler({
    request: new Request("https://technolabs.online/api/auth/me", {
      headers: { "X-Session-Token": staleToken },
    }),
    env,
    params: { route: ["me"] },
  });
  assert.equal(meRevoked.status, 401);

  const deletedUserToken = await signUserSessionEdge(env, "99999", "staff", 0);
  const meDeleted = await authHandler({
    request: new Request("https://technolabs.online/api/auth/me", {
      headers: { "X-Session-Token": deletedUserToken },
    }),
    env,
    params: { route: ["me"] },
  });
  assert.equal(meDeleted.status, 401);
});
