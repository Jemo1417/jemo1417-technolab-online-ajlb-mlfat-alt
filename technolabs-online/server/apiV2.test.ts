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
