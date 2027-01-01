import test from "node:test";
import assert from "node:assert/strict";
import {
  appendSyncChange,
  buildOpenApiV2Spec,
  computeCriticalResultSla,
  evaluateColdChainReading,
  getSyncChangesSince,
  summarizeInventoryV2,
} from "../shared/apiV2Core";

test("summarizeInventoryV2 counts critical stock (<=1) and expiring-soon items (<=30d)", () => {
  const nowMs = Date.parse("2026-12-01T00:00:00.000Z");
  const summary = summarizeInventoryV2(
    [
      { id: 1, name: "Glucose", pack_size: 2, lab_boxes: 0, lab_carts: 1, expiry: "2026-12-15" },
      { id: 2, name: "ALT", pack_size: 2, lab_boxes: 1, lab_carts: 2, expiry: "2027-06-01" },
      { id: 3, name: "TSH", quantity: 0, expiry: "2026-12-20" },
    ],
    7,
    nowMs
  );
  assert.equal(summary.version, 7);
  assert.equal(summary.count, 3);
  assert.equal(summary.criticalCount, 2);
  assert.equal(summary.expiringSoonCount, 2);
});

test("computeCriticalResultSla enforces 15-minute (900s) CBAHI IPSG.2 SLA", () => {
  const onTime = computeCriticalResultSla("2026-12-01T10:00:00.000Z", "2026-12-01T10:12:00.000Z");
  assert.equal(onTime.slaSeconds, 720);
  assert.equal(onTime.slaBreached, false);

  const exact = computeCriticalResultSla("2026-12-01T10:00:00.000Z", "2026-12-01T10:15:00.000Z");
  assert.equal(exact.slaSeconds, 900);
  assert.equal(exact.slaBreached, false);

  const breached = computeCriticalResultSla("2026-12-01T10:00:00.000Z", "2026-12-01T10:16:00.000Z");
  assert.equal(breached.slaSeconds, 960);
  assert.equal(breached.slaBreached, true);
});

test("evaluateColdChainReading distinguishes normal, warning margin, and excursion", () => {
  assert.deepEqual(evaluateColdChainReading(4.5, 2, 8), { inRange: true, status: "normal" });
  assert.deepEqual(evaluateColdChainReading(2.2, 2, 8), { inRange: true, status: "warning" });
  assert.deepEqual(evaluateColdChainReading(9.1, 2, 8), { inRange: false, status: "excursion" });
  assert.deepEqual(evaluateColdChainReading(1.5, 2, 8), { inRange: false, status: "excursion" });
  assert.deepEqual(evaluateColdChainReading(-32, -80, -30), { inRange: true, status: "normal" });
  assert.deepEqual(evaluateColdChainReading(-30.3, -80, -30), { inRange: true, status: "warning" });
});

test("appendSyncChange and getSyncChangesSince maintain monotonic cursor and incremental pagination", () => {
  let changes: unknown[] = [];
  for (let i = 1; i <= 5; i += 1) {
    const res = appendSyncChange(changes, {
      entityType: "inventory",
      entityId: `item_${i}`,
      action: "update",
      actorEmpId: "32726",
      summary: { i },
    });
    changes = res.nextChanges;
    assert.equal(res.change.cursor, i);
  }
  const page1 = getSyncChangesSince(changes, 1, 2);
  assert.equal(page1.changes.length, 2);
  assert.equal(page1.cursor, 3);
  assert.equal(page1.hasMore, true);
  assert.equal(page1.changes[0].entityId, "item_2");

  const page2 = getSyncChangesSince(changes, 3, 10);
  assert.equal(page2.changes.length, 2);
  assert.equal(page2.cursor, 5);
  assert.equal(page2.hasMore, false);
});

test("buildOpenApiV2Spec returns valid OpenAPI 3.1.0 contract covering all core v2 endpoints", () => {
  const spec = buildOpenApiV2Spec();
  assert.equal(spec.openapi, "3.1.0");
  assert.ok(spec.paths["/auth/oauth"]);
  assert.ok(spec.paths["/auth/refresh"]);
  assert.ok(spec.paths["/auth/devices"]);
  assert.ok(spec.paths["/inventory"]);
  assert.ok(spec.paths["/inventory/{id}"]);
  assert.ok(spec.paths["/critical-results/{id}/read-back"]);
  assert.ok(spec.paths["/cold-chain/readings"]);
  assert.ok(spec.paths["/lot-verifications"]);
  assert.ok(spec.paths["/sync/changes"]);
});

test("createApiV2Router HTTP integration enforces optimistic concurrency, governance lock, cold-chain validation, SHA-256 lot seal, and broadcasts sync", async () => {
  const express = (await import("express")).default;
  const fs = await import("node:fs");
  const path = await import("node:path");
  const { createApiV2Router } = await import("./apiV2");
  const { readStoredDatabase, saveMasterState } = await import("./stateStore");

  const dbFile = path.resolve(process.cwd(), ".data", "db.json");
  const prevDb = fs.existsSync(dbFile) ? fs.readFileSync(dbFile, "utf8") : null;
  const broadcasted: string[] = [];

  try {
    saveMasterState(
      {
        staff: [{ emp_id: "32726", name: "Jamal", role: "admin" }, { emp_id: "44001", name: "Sara", role: "staff" }],
        inventory: [],
        accessGovernance: {
          globalPolicy: { globalReadOnly: { enabled: true, reason: "Locked for audit" } },
        },
        _stateVersion: 1,
        _syncChanges: [],
      },
      { trustedAdmin: true }
    );

    const app = express();
    app.use(express.json());
    const noop: import("express").RequestHandler = (_req, res) => res.json({ ok: true });
    app.use(
      "/api/v2",
      createApiV2Router({
        requireSession: (req, _res, next) => {
          const isStaff = req.headers["x-test-role"] === "staff";
          (req as { authSession?: { empId: string; role: string; isAdmin: boolean } }).authSession = isStaff
            ? { empId: "44001", role: "staff", isAdmin: false }
            : { empId: "32726", role: "admin", isAdmin: true };
          next();
        },
        handleOAuthLogin: noop,
        handleRefreshSession: noop,
        handleLogout: noop,
        handleListDevices: noop,
        handleRevokeDevice: noop,
        broadcastSyncUpdate: (info) => broadcasted.push(info.reason),
      })
    );

    const server = await new Promise<import("node:http").Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const addr = server.address() as import("node:net").AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}/api/v2`;

    try {
      const health = await fetch(`${baseUrl}/health`);
      assert.equal(health.status, 200);

      // Staff blocked by globalReadOnly
      const blocked = await fetch(`${baseUrl}/inventory`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-test-role": "staff" },
        body: JSON.stringify({ name: "Blocked Reagent" }),
      });
      assert.equal(blocked.status, 403);

      // Admin optimistic concurrency conflict (expectedVersion=99 != 1)
      const conflict = await fetch(`${baseUrl}/inventory`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "Glucose", expectedVersion: 99 }),
      });
      assert.equal(conflict.status, 409);

      // Admin creates inventory item
      const created = await fetch(`${baseUrl}/inventory`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: "inv_1", name: "Glucose", pack_size: 4, lab_boxes: 2, lab_carts: 0, expectedVersion: 1 }),
      });
      assert.equal(created.status, 201);
      assert.ok(broadcasted.includes("v2_inventory_create"));

      // Invalid cold-chain range (minC > maxC) -> 400
      const badTemp = await fetch(`${baseUrl}/cold-chain/readings`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fridgeId: "F1", tempC: 4, minC: 8, maxC: 2 }),
      });
      assert.equal(badTemp.status, 400);

      // Critical result create + read-back SLA
      const cr = await fetch(`${baseUrl}/critical-results`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id: "cr_1", test: "K+", value: "6.5" }),
      });
      assert.equal(cr.status, 201);
      const rb = await fetch(`${baseUrl}/critical-results/cr_1/read-back`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ readBackBy: "Dr. Ali" }),
      });
      assert.equal(rb.status, 200);
      const rbBody = (await rb.json()) as { item: { status: string; slaSeconds: number } };
      assert.equal(rbBody.item.status, "read_back_confirmed");
      assert.equal(typeof rbBody.item.slaSeconds, "number");

      // Lot verification gets SHA-256 seal
      const lot = await fetch(`${baseUrl}/lot-verifications`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ testName: "Glucose", newLot: "L2" }),
      });
      assert.equal(lot.status, 201);
      const lotBody = (await lot.json()) as { item: { verificationSeal: string } };
      assert.match(lotBody.item.verificationSeal, /^TL-LOT-[A-F0-9]{16}$/);

      // Incremental sync feed returns all recorded changes
      const changes = await fetch(`${baseUrl}/sync/changes?since=0&limit=10`);
      assert.equal(changes.status, 200);
      const changesBody = (await changes.json()) as { changes: unknown[] };
      assert.equal(changesBody.changes.length, 4);
      assert.ok(readStoredDatabase().master_state);
    } finally {
      server.close();
    }
  } finally {
    await new Promise((r) => setTimeout(r, 40));
    if (prevDb === null) {
      if (fs.existsSync(dbFile)) fs.unlinkSync(dbFile);
    } else {
      fs.writeFileSync(dbFile, prevDb, "utf8");
    }
  }
});
