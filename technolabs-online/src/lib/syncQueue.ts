export interface SyncQueueItem {
  id?: number;
  type: "ADJUST_QUANTITY" | "ADD_REAGENT" | string;
  payload: any;
  timestamp: string;
}

const DB_NAME = "technolab_pwa_db";
const STORE_NAME = "sync_queue";
const DB_VERSION = 1;

export function openSyncQueueDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("IndexedDB not supported"));
      return;
    }
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onerror = () => reject(request.error);
    request.onsuccess = () => resolve(request.result);
    request.onupgradeneeded = (event) => {
      const db = (event.target as IDBOpenDBRequest).result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: "id", autoIncrement: true });
      }
    };
  });
}

export async function queueOfflineAdjustment(item: { type: string; payload: any }): Promise<number> {
  const db = await openSyncQueueDb();
  return new Promise((resolve, reject) => {
    let insertedId = 0;
    const tx = db.transaction(STORE_NAME, "readwrite");
    const store = tx.objectStore(STORE_NAME);
    const request = store.add({
      ...item,
      timestamp: new Date().toISOString(),
    });
    request.onsuccess = () => {
      insertedId = request.result as number;
    };
    request.onerror = () => reject(request.error);
    tx.oncomplete = () => {
      db.close();
      resolve(insertedId);
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error || request.error);
    };
    tx.onabort = () => {
      db.close();
      reject(tx.error || new Error("IndexedDB transaction aborted"));
    };
  });
}

export async function getQueuedAdjustments(): Promise<SyncQueueItem[]> {
  try {
    const db = await openSyncQueueDb();
    return await new Promise((resolve, reject) => {
      let items: SyncQueueItem[] = [];
      const tx = db.transaction(STORE_NAME, "readonly");
      const store = tx.objectStore(STORE_NAME);
      const request = store.getAll();
      request.onsuccess = () => {
        const keysReq = store.getAllKeys();
        keysReq.onsuccess = () => {
          const keys = keysReq.result;
          items = (request.result || []).map((val: any, idx: number) => ({
            ...val,
            id: keys[idx],
          }));
        };
        keysReq.onerror = () => {
          items = request.result || [];
        };
      };
      request.onerror = () => reject(request.error);
      tx.oncomplete = () => {
        db.close();
        resolve(items);
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error || request.error);
      };
      tx.onabort = () => {
        db.close();
        reject(tx.error || new Error("IndexedDB transaction aborted"));
      };
    });
  } catch {
    return [];
  }
}

export async function clearQueueItems(ids: number[]): Promise<void> {
  if (!ids.length) return;
  try {
    const db = await openSyncQueueDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      const store = tx.objectStore(STORE_NAME);
      for (const id of ids) {
        const req = store.delete(id);
        req.onerror = () => reject(req.error);
      }
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error || new Error("IndexedDB delete failed"));
      };
      tx.onabort = () => {
        db.close();
        reject(tx.error || new Error("IndexedDB transaction aborted"));
      };
    });
  } catch {}
}
