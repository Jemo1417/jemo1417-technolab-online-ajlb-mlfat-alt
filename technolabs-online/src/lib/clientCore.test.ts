import test from "node:test";
import assert from "node:assert/strict";
import { classifyInventoryItemForAudit } from "./inventoryAuditHelpers";
import { clearQueueItems, getQueuedAdjustments, queueOfflineAdjustment } from "./syncQueue";

test("classifyInventoryItemForAudit preserves explicit minThreshold: 0 and handles non-numeric strings safely", () => {
  const ref = new Date("2026-11-20T10:00:00Z");

  const zeroThresh = classifyInventoryItemForAudit(
    { id: "1", name: "Reagent A", quantity: 0, minThreshold: 0, expiryDate: "2027-06-01" },
    ref
  );
  assert.equal(zeroThresh.minThreshold, 0);
  assert.equal(zeroThresh.quantity, 0);
  assert.equal(zeroThresh.status, "low");

  const badNums = classifyInventoryItemForAudit(
    { id: "2", name: "Reagent B", pack_size: "bad", lab_boxes: "oops", minThreshold: "n/a", expiryDate: "2027-06-01" },
    ref
  );
  assert.equal(Number.isNaN(badNums.quantity), false);
  assert.equal(badNums.quantity, 0);
  assert.equal(Number.isNaN(badNums.minThreshold), false);
  assert.equal(badNums.minThreshold, 2);

  const expired = classifyInventoryItemForAudit(
    { id: "3", name: "Reagent C", quantity: 10, minThreshold: 2, expiryDate: "2026-10-01" },
    ref
  );
  assert.equal(expired.status, "expired");
});

test("syncQueue waits for tx.oncomplete and closes DB handles on queue/read/clear", async () => {
  const prevIdb = (globalThis as Record<string, unknown>).indexedDB;
  const rows = new Map<number, Record<string, unknown>>();
  let nextId = 1;
  let closedCount = 0;

  (globalThis as Record<string, unknown>).indexedDB = {
    open() {
      const req: Record<string, unknown> = {
        result: {
          objectStoreNames: { contains: () => true },
          close() {
            closedCount += 1;
          },
          transaction() {
            const tx: Record<string, unknown> = {
              oncomplete: null,
              onerror: null,
              onabort: null,
              objectStore() {
                return {
                  add(val: Record<string, unknown>) {
                    const id = nextId++;
                    rows.set(id, val);
                    const op: Record<string, unknown> = { result: id, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      (op.onsuccess as (() => void) | null)?.();
                      (tx.oncomplete as (() => void) | null)?.();
                    });
                    return op;
                  },
                  getAll() {
                    const op: Record<string, unknown> = {
                      result: Array.from(rows.values()),
                      onsuccess: null,
                      onerror: null,
                    };
                    queueMicrotask(() => (op.onsuccess as (() => void) | null)?.());
                    return op;
                  },
                  getAllKeys() {
                    const op: Record<string, unknown> = {
                      result: Array.from(rows.keys()),
                      onsuccess: null,
                      onerror: null,
                    };
                    queueMicrotask(() => {
                      (op.onsuccess as (() => void) | null)?.();
                      (tx.oncomplete as (() => void) | null)?.();
                    });
                    return op;
                  },
                  delete(id: number) {
                    rows.delete(id);
                    const op: Record<string, unknown> = { onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      (op.onsuccess as (() => void) | null)?.();
                      if (rows.size === 0) (tx.oncomplete as (() => void) | null)?.();
                    });
                    return op;
                  },
                };
              },
            };
            return tx;
          },
        },
        onsuccess: null,
        onerror: null,
        onupgradeneeded: null,
      };
      queueMicrotask(() => (req.onsuccess as (() => void) | null)?.());
      return req;
    },
  };

  try {
    const id = await queueOfflineAdjustment({ type: "ADJUST_QUANTITY", payload: { id: "1", delta: -1 } });
    assert.equal(id, 1);
    const items = await getQueuedAdjustments();
    assert.equal(items.length, 1);
    assert.equal(items[0].id, 1);
    await clearQueueItems([1]);
    assert.equal(rows.size, 0);
    assert.equal(closedCount, 3);
  } finally {
    if (prevIdb === undefined) delete (globalThis as Record<string, unknown>).indexedDB;
    else (globalThis as Record<string, unknown>).indexedDB = prevIdb;
  }
});
