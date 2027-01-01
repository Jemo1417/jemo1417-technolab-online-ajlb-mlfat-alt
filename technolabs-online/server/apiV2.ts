import express from "express";
import { readStoredDatabase, saveMasterState } from "./stateStore.ts";
import { resolveEffectiveUserAccess } from "./accessGovernance.ts";
import {
  appendSyncChange,
  buildOpenApiV2Spec,
  computeCriticalResultSla,
  evaluateColdChainReading,
  getCurrentStateVersion,
  getNextStateVersion,
  getSyncChangesSince,
  summarizeInventoryV2,
} from "../shared/apiV2Core.ts";
import { computeVerificationSeal } from "../shared/sha256Seal.ts";

export interface ApiV2Deps {
  requireSession: express.RequestHandler;
  handleOAuthLogin: express.RequestHandler;
  handleRefreshSession: express.RequestHandler;
  handleLogout: express.RequestHandler;
  handleListDevices: express.RequestHandler;
  handleRevokeDevice: express.RequestHandler;
  broadcastSyncUpdate?: (info: { versionHash: string; updatedAt: string; reason: string }) => void;
}

export function createApiV2Router(deps: ApiV2Deps): express.Router {
  const router = express.Router();

  const getAuthSession = (req: express.Request) =>
    (req as { authSession?: { empId?: string; role?: string; isAdmin?: boolean } }).authSession || {};

  const getActorEmpId = (req: express.Request): string =>
    String(getAuthSession(req).empId || "unknown");

  const assertCanMutate = (
    req: express.Request,
    res: express.Response,
    master: Record<string, unknown>,
    opts?: { inventory?: boolean }
  ): boolean => {
    const sess = getAuthSession(req);
    if (sess.isAdmin) return true;
    const eff = resolveEffectiveUserAccess(master.accessGovernance, {
      emp_id: sess.empId,
      role: sess.role,
    });
    if (eff.maintenanceBlocked || eff.suspended || eff.globalReadOnly) {
      res.status(403).json({
        success: false,
        error: eff.maintenanceBlocked
          ? eff.maintenanceMessage
          : eff.suspended
            ? "حسابك موقوف مؤقتاً بواسطة الأدمن."
            : eff.globalReadOnlyReason || "النظام في وضع القراءة فقط حالياً.",
      });
      return false;
    }
    const adminControls =
      master.adminControls && typeof master.adminControls === "object"
        ? (master.adminControls as Record<string, unknown>)
        : {};
    if (opts?.inventory && adminControls.lockStaffInventoryEdit === true) {
      res.status(403).json({
        success: false,
        error: "تعديل المخزون مقفل مؤقتاً بواسطة الأدمن.",
      });
      return false;
    }
    return true;
  };

  const emitSync = (saved: { versionHash?: string; updatedAt: string }, reason: string) => {
    deps.broadcastSyncUpdate?.({
      versionHash: saved.versionHash || "",
      updatedAt: saved.updatedAt,
      reason,
    });
  };

  // 1. Public v2 health & OpenAPI 3.1 spec
  router.get("/health", (_req, res) => {
    return res.json({
      ok: true,
      apiVersion: "v2",
      features: [
        "oauth_apple_google",
        "persistent_mobile_sessions",
        "differential_sync",
        "pii_redaction",
        "structured_inventory",
        "critical_results_sla",
        "cold_chain",
        "lot_verifications_sha256",
        "quality_kpis",
      ],
      timestamp: new Date().toISOString(),
    });
  });

  router.get("/openapi.json", (_req, res) => {
    return res.json(buildOpenApiV2Spec());
  });

  // 2. Auth aliases under /api/v2/auth/*
  router.post("/auth/oauth", deps.handleOAuthLogin);
  router.post("/auth/refresh", deps.handleRefreshSession);
  router.post("/auth/logout", deps.handleLogout);
  router.get("/auth/devices", deps.requireSession, deps.handleListDevices);
  router.delete("/auth/devices/:sessionId", deps.requireSession, deps.handleRevokeDevice);

  // 3. Structured Inventory v2 (Single Source of Truth synced with master_state)
  router.get("/inventory", deps.requireSession, (_req, res) => {
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    return res.json({
      success: true,
      ...summarizeInventoryV2(master.inventory, getCurrentStateVersion(master)),
    });
  });

  router.post("/inventory", deps.requireSession, (req, res) => {
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    if (!assertCanMutate(req, res, master, { inventory: true })) return;
    const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
    const expectedVersion = body.expectedVersion;
    const curVersion = getCurrentStateVersion(master);
    if (
      expectedVersion !== undefined &&
      expectedVersion !== null &&
      String(expectedVersion).trim() !== "" &&
      Number(expectedVersion) !== curVersion
    ) {
      return res.status(409).json({
        success: false,
        error: "تعارض في نسخة المخزون؛ يرجى التحديث وإعادة المحاولة.",
        currentVersion: curVersion,
      });
    }
    const items = Array.isArray(master.inventory)
      ? [...(master.inventory as Array<Record<string, unknown>>)]
      : [];
    const id = body.id ?? Date.now();
    const newItem: Record<string, unknown> = {
      ...body,
      id,
      updatedBy: getActorEmpId(req),
      updatedAt: new Date().toISOString(),
    };
    delete newItem.expectedVersion;
    items.unshift(newItem);
    const nextVersion = getNextStateVersion(master);
    const { nextChanges } = appendSyncChange(master._syncChanges, {
      entityType: "inventory",
      entityId: String(id),
      action: "create",
      actorEmpId: getActorEmpId(req),
      summary: { name: newItem.name || "", lot: newItem.lot || "" },
    });
    const saved = saveMasterState(
      { ...master, inventory: items, _stateVersion: nextVersion, _syncChanges: nextChanges },
      { trustedAdmin: true }
    );
    emitSync(saved, "v2_inventory_create");
    return res.status(201).json({ success: true, item: newItem, version: nextVersion });
  });

  router.patch("/inventory/:id", deps.requireSession, (req, res) => {
    const targetId = String(req.params.id || "").trim();
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    if (!assertCanMutate(req, res, master, { inventory: true })) return;
    const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
    const curVersion = getCurrentStateVersion(master);
    if (
      body.expectedVersion !== undefined &&
      body.expectedVersion !== null &&
      String(body.expectedVersion).trim() !== "" &&
      Number(body.expectedVersion) !== curVersion
    ) {
      return res.status(409).json({
        success: false,
        error: "تعارض في نسخة المخزون؛ يرجى التحديث وإعادة المحاولة.",
        currentVersion: curVersion,
      });
    }
    const items = Array.isArray(master.inventory)
      ? [...(master.inventory as Array<Record<string, unknown>>)]
      : [];
    const idx = items.findIndex((it) => String(it?.id ?? "") === targetId);
    if (idx < 0) {
      return res.status(404).json({ success: false, error: "الصنف غير موجود." });
    }
    const patch = { ...body };
    delete patch.expectedVersion;
    delete patch.id;
    const updated: Record<string, unknown> = {
      ...items[idx],
      ...patch,
      updatedBy: getActorEmpId(req),
      updatedAt: new Date().toISOString(),
    };
    items[idx] = updated;
    const nextVersion = getNextStateVersion(master);
    const { nextChanges } = appendSyncChange(master._syncChanges, {
      entityType: "inventory",
      entityId: targetId,
      action: "update",
      actorEmpId: getActorEmpId(req),
      summary: { name: updated.name || "", lab_boxes: updated.lab_boxes, lab_carts: updated.lab_carts },
    });
    const saved = saveMasterState(
      { ...master, inventory: items, _stateVersion: nextVersion, _syncChanges: nextChanges },
      { trustedAdmin: true }
    );
    emitSync(saved, "v2_inventory_update");
    return res.json({ success: true, item: updated, version: nextVersion });
  });

  // 4. Critical Results with automated 15-minute CBAHI IPSG.2 SLA Read-Back tracking
  router.get("/critical-results", deps.requireSession, (_req, res) => {
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    const items = Array.isArray(master.criticalLogs)
      ? master.criticalLogs
      : Array.isArray(master.criticalResults)
        ? master.criticalResults
        : [];
    return res.json({ success: true, items, version: getCurrentStateVersion(master) });
  });

  router.post("/critical-results", deps.requireSession, (req, res) => {
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    if (!assertCanMutate(req, res, master)) return;
    const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
    const nowIso = new Date().toISOString();
    const record: Record<string, unknown> = {
      ...body,
      id: body.id || `crit_${Date.now()}`,
      status: "pending",
      createdAt: nowIso,
      recordedBy: getActorEmpId(req),
    };
    const list = Array.isArray(master.criticalLogs)
      ? [record, ...(master.criticalLogs as Array<Record<string, unknown>>)]
      : Array.isArray(master.criticalResults)
        ? [record, ...(master.criticalResults as Array<Record<string, unknown>>)]
        : [record];
    const nextVersion = getNextStateVersion(master);
    const { nextChanges } = appendSyncChange(master._syncChanges, {
      entityType: "critical_result",
      entityId: String(record.id),
      action: "create",
      actorEmpId: getActorEmpId(req),
      summary: { test: record.test || record.testName || "", status: "pending" },
    });
    const saved = saveMasterState(
      { ...master, criticalLogs: list, _stateVersion: nextVersion, _syncChanges: nextChanges },
      { trustedAdmin: true }
    );
    emitSync(saved, "v2_critical_create");
    return res.status(201).json({ success: true, item: record, version: nextVersion });
  });

  router.patch("/critical-results/:id/read-back", deps.requireSession, (req, res) => {
    const targetId = String(req.params.id || "").trim();
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    if (!assertCanMutate(req, res, master)) return;
    const list = Array.isArray(master.criticalLogs)
      ? [...(master.criticalLogs as Array<Record<string, unknown>>)]
      : Array.isArray(master.criticalResults)
        ? [...(master.criticalResults as Array<Record<string, unknown>>)]
        : [];
    const idx = list.findIndex((r) => String(r?.id ?? "") === targetId);
    if (idx < 0) {
      return res.status(404).json({ success: false, error: "سجل النتيجة الحرجة غير موجود." });
    }
    const readBackAt = new Date().toISOString();
    const createdAt = String(list[idx].createdAt || readBackAt);
    const { slaSeconds, slaBreached } = computeCriticalResultSla(createdAt, readBackAt);
    const updated: Record<string, unknown> = {
      ...list[idx],
      status: "read_back_confirmed",
      readBackAt,
      readBackBy: String(req.body?.readBackBy || getActorEmpId(req)),
      slaSeconds,
      slaBreached,
    };
    list[idx] = updated;
    const nextVersion = getNextStateVersion(master);
    const { nextChanges } = appendSyncChange(master._syncChanges, {
      entityType: "critical_result",
      entityId: targetId,
      action: "read_back",
      actorEmpId: getActorEmpId(req),
      summary: { slaSeconds, slaBreached },
    });
    const saved = saveMasterState(
      { ...master, criticalLogs: list, _stateVersion: nextVersion, _syncChanges: nextChanges },
      { trustedAdmin: true }
    );
    emitSync(saved, "v2_critical_read_back");
    return res.json({ success: true, item: updated, version: nextVersion });
  });

  // 5. Cold-Chain Fridges & Excursion Detection
  router.get("/cold-chain", deps.requireSession, (_req, res) => {
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    return res.json({
      success: true,
      fridges: Array.isArray(master.fridges) ? master.fridges : [],
      readings: master.fridgeHistory && typeof master.fridgeHistory === "object" ? master.fridgeHistory : {},
      version: getCurrentStateVersion(master),
    });
  });

  router.post("/cold-chain/readings", deps.requireSession, (req, res) => {
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    if (!assertCanMutate(req, res, master)) return;
    const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
    const fridgeId = String(body.fridgeId || "").trim();
    const tempC = Number(body.tempC);
    const minC = Number(body.minC ?? 2);
    const maxC = Number(body.maxC ?? 8);
    if (!fridgeId || !Number.isFinite(tempC)) {
      return res.status(400).json({ success: false, error: "fridgeId و tempC مطلوبان." });
    }
    if (!Number.isFinite(minC) || !Number.isFinite(maxC) || minC > maxC) {
      return res.status(400).json({ success: false, error: "نطاق الحرارة minC/maxC غير صالح." });
    }
    const evalResult = evaluateColdChainReading(tempC, minC, maxC);
    const reading = {
      id: `cc_${Date.now()}`,
      fridgeId,
      tempC,
      minC,
      maxC,
      inRange: evalResult.inRange,
      status: evalResult.status,
      recordedBy: getActorEmpId(req),
      recordedAt: new Date().toISOString(),
    };
    const history =
      master.fridgeHistory && typeof master.fridgeHistory === "object"
        ? { ...(master.fridgeHistory as Record<string, unknown[]>) }
        : {};
    const prev = Array.isArray(history[fridgeId]) ? history[fridgeId] : [];
    history[fridgeId] = [reading, ...prev].slice(0, 120);
    const nextVersion = getNextStateVersion(master);
    const { nextChanges } = appendSyncChange(master._syncChanges, {
      entityType: "cold_chain",
      entityId: fridgeId,
      action: "create",
      actorEmpId: getActorEmpId(req),
      summary: { tempC, status: evalResult.status },
    });
    const saved = saveMasterState(
      { ...master, fridgeHistory: history, _stateVersion: nextVersion, _syncChanges: nextChanges },
      { trustedAdmin: true }
    );
    emitSync(saved, "v2_cold_chain_reading");
    return res.status(201).json({ success: true, reading, version: nextVersion });
  });

  // 6. Lot-to-Lot Verifications with Real SHA-256 Digital Seal
  router.get("/lot-verifications", deps.requireSession, (_req, res) => {
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    return res.json({
      success: true,
      items: Array.isArray(master.lotVerifications) ? master.lotVerifications : [],
      version: getCurrentStateVersion(master),
    });
  });

  router.post("/lot-verifications", deps.requireSession, async (req, res) => {
    try {
      const db = readStoredDatabase();
      const master = (db.master_state || {}) as Record<string, unknown>;
      if (!assertCanMutate(req, res, master)) return;
      const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
      const nowIso = new Date().toISOString();
      const id = String(body.id || `lot_${Date.now()}`);
      const verificationSeal = await computeVerificationSeal(
        "TL-LOT",
        JSON.stringify({ id, body, actor: getActorEmpId(req), createdAt: nowIso })
      );
      const record = {
        ...body,
        id,
        verificationSeal,
        verifiedBy: getActorEmpId(req),
        createdAt: nowIso,
      };
      const items = Array.isArray(master.lotVerifications)
        ? [record, ...(master.lotVerifications as unknown[])]
        : [record];
      const nextVersion = getNextStateVersion(master);
      const { nextChanges } = appendSyncChange(master._syncChanges, {
        entityType: "lot_verification",
        entityId: id,
        action: "create",
        actorEmpId: getActorEmpId(req),
        summary: { testName: body.testName || "", verificationSeal },
      });
      const saved = saveMasterState(
        { ...master, lotVerifications: items, _stateVersion: nextVersion, _syncChanges: nextChanges },
        { trustedAdmin: true }
      );
      emitSync(saved, "v2_lot_verification");
      return res.status(201).json({ success: true, item: record, version: nextVersion });
    } catch (err) {
      return res.status(500).json({
        success: false,
        error: err instanceof Error ? err.message : "Failed to save lot verification",
      });
    }
  });

  // 7. Quality KPIs & CAPA summary
  router.get("/quality/kpis", deps.requireSession, (_req, res) => {
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    return res.json({
      success: true,
      kpis: Array.isArray(master.kpis) ? master.kpis : [],
      capaLogs: Array.isArray(master.capaLogs) ? master.capaLogs : [],
      version: getCurrentStateVersion(master),
    });
  });

  router.post("/quality/kpis", deps.requireSession, (req, res) => {
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    if (!assertCanMutate(req, res, master)) return;
    const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
    const nextKpis = Array.isArray(body.kpis) ? body.kpis : Array.isArray(master.kpis) ? master.kpis : [];
    const nextVersion = getNextStateVersion(master);
    const { nextChanges } = appendSyncChange(master._syncChanges, {
      entityType: "kpi",
      entityId: "kpis_batch",
      action: "update",
      actorEmpId: getActorEmpId(req),
      summary: { count: nextKpis.length },
    });
    const saved = saveMasterState(
      { ...master, kpis: nextKpis, _stateVersion: nextVersion, _syncChanges: nextChanges },
      { trustedAdmin: true }
    );
    emitSync(saved, "v2_kpis_update");
    return res.json({ success: true, count: nextKpis.length, version: nextVersion });
  });

  // 8. Differential Incremental Sync Cursor (?since=<cursor>&limit=<n>)
  router.get("/sync/changes", deps.requireSession, (req, res) => {
    const db = readStoredDatabase();
    const master = (db.master_state || {}) as Record<string, unknown>;
    const since = Number(req.query.since || 0);
    const limit = Number(req.query.limit || 100);
    return res.json({
      success: true,
      stateVersion: getCurrentStateVersion(master),
      ...getSyncChangesSince(master._syncChanges, since, limit),
    });
  });

  return router;
}
