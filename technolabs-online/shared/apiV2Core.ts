// Pure Web-Standard Core for TechnoLabs API v2 (OpenAPI 3.1, SLA, Cold-Chain, Inventory, Differential Sync)
// Shared identically by Express (server/apiV2.ts) and Cloudflare Pages Functions (functions/api/v2/[[route]].ts).

export interface SyncChangeRecord {
  cursor: number;
  entityType: "inventory" | "critical_result" | "cold_chain" | "lot_verification" | "kpi";
  entityId: string;
  action: "create" | "update" | "delete" | "read_back";
  actorEmpId: string;
  createdAt: string;
  summary: Record<string, unknown>;
}

const MAX_SYNC_CHANGES = 500;

export function getNextStateVersion(master: Record<string, unknown>): number {
  const raw = Number(master._stateVersion || 0);
  return Number.isFinite(raw) && raw >= 0 ? Math.trunc(raw) + 1 : 1;
}

export function getCurrentStateVersion(master: Record<string, unknown>): number {
  const raw = Number(master._stateVersion || 0);
  return Number.isFinite(raw) && raw >= 0 ? Math.trunc(raw) : 0;
}

export function summarizeInventoryV2(
  items: unknown,
  version: number,
  nowMs = Date.now()
): {
  items: Array<Record<string, unknown>>;
  version: number;
  count: number;
  criticalCount: number;
  expiringSoonCount: number;
} {
  const list = Array.isArray(items) ? (items as Array<Record<string, unknown>>) : [];
  let criticalCount = 0;
  let expiringSoonCount = 0;
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const pack = Math.max(1, Number(item.pack_size || 1));
    const totalCarts =
      Number(item.lab_boxes ?? item.labBoxes ?? 0) * pack +
      Number(item.lab_carts ?? item.labCarts ?? item.quantity ?? 0);
    if (totalCarts <= 1) criticalCount += 1;
    const expStr = String(item.expiry || item.expiryDate || "").trim();
    if (expStr) {
      const expMs = Date.parse(expStr);
      if (Number.isFinite(expMs) && Math.ceil((expMs - nowMs) / 86_400_000) <= 30) {
        expiringSoonCount += 1;
      }
    }
  }
  return {
    items: list,
    version,
    count: list.length,
    criticalCount,
    expiringSoonCount,
  };
}

export function computeCriticalResultSla(
  createdAtIso: string,
  readBackAtIso: string
): { slaSeconds: number; slaBreached: boolean } {
  const start = Date.parse(createdAtIso);
  const end = Date.parse(readBackAtIso);
  if (!Number.isFinite(start) || !Number.isFinite(end)) {
    return { slaSeconds: 0, slaBreached: false };
  }
  const slaSeconds = Math.max(0, Math.round((end - start) / 1000));
  return {
    slaSeconds,
    slaBreached: slaSeconds > 900, // 15-minute CBAHI IPSG.2 SLA
  };
}

export function evaluateColdChainReading(
  tempC: number,
  minC: number,
  maxC: number
): { inRange: boolean; status: "normal" | "warning" | "excursion" } {
  if (!Number.isFinite(tempC) || !Number.isFinite(minC) || !Number.isFinite(maxC) || minC > maxC) {
    return { inRange: false, status: "excursion" };
  }
  if (tempC < minC || tempC > maxC) {
    return { inRange: false, status: "excursion" };
  }
  const margin = Math.min(0.5, (maxC - minC) * 0.1);
  if (tempC - minC <= margin || maxC - tempC <= margin) {
    return { inRange: true, status: "warning" };
  }
  return { inRange: true, status: "normal" };
}

export function appendSyncChange(
  existing: unknown,
  entry: Omit<SyncChangeRecord, "cursor" | "createdAt">,
  nowIso = new Date().toISOString()
): { change: SyncChangeRecord; nextChanges: SyncChangeRecord[] } {
  const list = Array.isArray(existing)
    ? (existing as SyncChangeRecord[]).filter((c) => c && typeof c === "object" && Number.isFinite(Number(c.cursor)))
    : [];
  const lastCursor = list.length > 0 ? Number(list[list.length - 1].cursor) : 0;
  const change: SyncChangeRecord = {
    ...entry,
    cursor: lastCursor + 1,
    createdAt: nowIso,
  };
  const nextChanges = [...list, change].slice(-MAX_SYNC_CHANGES);
  return { change, nextChanges };
}

export function getSyncChangesSince(
  existing: unknown,
  sinceCursor: number,
  limit = 100
): { cursor: number; hasMore: boolean; changes: SyncChangeRecord[] } {
  const list = Array.isArray(existing)
    ? (existing as SyncChangeRecord[]).filter((c) => c && typeof c === "object" && Number.isFinite(Number(c.cursor)))
    : [];
  const safeSince = Number.isFinite(sinceCursor) && sinceCursor >= 0 ? Math.trunc(sinceCursor) : 0;
  const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit || 100)));
  const filtered = list.filter((c) => Number(c.cursor) > safeSince);
  const slice = filtered.slice(0, safeLimit);
  const latestCursor = slice.length > 0 ? Number(slice[slice.length - 1].cursor) : safeSince;
  return {
    cursor: latestCursor,
    hasMore: filtered.length > slice.length,
    changes: slice,
  };
}

export function buildOpenApiV2Spec() {
  return {
    openapi: "3.1.0",
    info: {
      title: "TechnoLabs Clinical Laboratory API v2",
      version: "2.0.0",
      description:
        "Unified REST API v2 for TechnoLabs Web/PWA and Native iOS SwiftUI client with one-time Apple/Google OAuth, persistent rotating mobile sessions, optimistic concurrency, SHA-256 lot verification seals, and differential sync.",
    },
    servers: [{ url: "https://technolabs.online/api/v2" }],
    components: {
      securitySchemes: {
        bearerAuth: { type: "http", scheme: "bearer" },
        sessionCookie: { type: "apiKey", in: "cookie", name: "tl_session" },
      },
    },
    paths: {
      "/health": { get: { summary: "API v2 health & enabled features" } },
      "/openapi.json": { get: { summary: "OpenAPI 3.1.0 specification" } },
      "/auth/oauth": {
        post: {
          summary: "One-time Sign in with Apple or Google (issues 365-day persistent device refresh token)",
        },
      },
      "/auth/refresh": {
        post: { summary: "Silently rotate 365-day persistent device session token" },
      },
      "/auth/logout": { post: { summary: "Revoke current device session and clear cookies" } },
      "/auth/devices": {
        get: { summary: "List saved mobile/desktop devices & linked Apple/Google accounts" },
      },
      "/auth/devices/{sessionId}": {
        delete: { summary: "Revoke a saved device session" },
      },
      "/inventory": {
        get: { summary: "Get live laboratory inventory with version & low-stock counts" },
        post: { summary: "Add reagent/inventory item with optimistic concurrency" },
      },
      "/inventory/{id}": {
        patch: { summary: "Adjust stock/fields with optional expectedVersion optimistic lock" },
      },
      "/critical-results": {
        get: { summary: "List critical lab results and SLA status" },
        post: { summary: "Record a new critical lab result" },
      },
      "/critical-results/{id}/read-back": {
        patch: { summary: "Confirm clinical read-back and compute CBAHI IPSG.2 SLA seconds" },
      },
      "/cold-chain": { get: { summary: "List fridges and recent temperature readings" } },
      "/cold-chain/readings": {
        post: { summary: "Log a fridge/freezer temperature reading and check excursion alerts" },
      },
      "/lot-verifications": {
        get: { summary: "List archived lot-to-lot verifications" },
        post: { summary: "Save lot-to-lot verification sealed with SHA-256" },
      },
      "/quality/kpis": {
        get: { summary: "List Quality KPIs & CAPA summary" },
        post: { summary: "Update Quality KPI record" },
      },
      "/sync/changes": {
        get: { summary: "Differential incremental sync feed (?since=<cursor>&limit=<n>)" },
      },
    },
  };
}
