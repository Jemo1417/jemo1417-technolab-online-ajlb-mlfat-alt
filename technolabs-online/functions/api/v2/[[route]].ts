// Cloudflare Pages Function at /api/v2/*
// Exact parity with Express server/apiV2.ts (pure Web Standards, zero Node built-ins)

import {
  buildCorsHeaders,
  jsonResponse,
  readMasterStateEdge,
  resolveEffectiveAccessEdge,
  verifySessionEdge,
  writeMasterStateEdge,
  type EdgeEnv,
} from "../_governance";
import { handleEdgeAuthRequest } from "../auth/[[route]]";
import {
  appendSyncChange,
  buildOpenApiV2Spec,
  computeCriticalResultSla,
  evaluateColdChainReading,
  getCurrentStateVersion,
  getNextStateVersion,
  getSyncChangesSince,
  summarizeInventoryV2,
} from "../../../shared/apiV2Core";
import { computeVerificationSeal } from "../../../shared/sha256Seal";

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "GET, POST, PATCH, DELETE, OPTIONS") });

export const onRequest = async (context: {
  request: Request;
  env: EdgeEnv;
  params: { route?: string | string[] };
}) => {
  const { request, env, params } = context;
  const method = request.method.toUpperCase();
  if (method === "OPTIONS") {
    return new Response(null, { status: 204, headers: buildCorsHeaders(request, "GET, POST, PATCH, DELETE, OPTIONS") });
  }

  const segments = Array.isArray(params.route)
    ? params.route
    : typeof params.route === "string"
      ? params.route.split("/").filter(Boolean)
      : [];
  const route = segments.join("/");

  // Public health & OpenAPI 3.1 spec
  if (route === "health" && method === "GET") {
    return jsonResponse(
      {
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
      },
      200,
      request
    );
  }

  if (route === "openapi.json" && method === "GET") {
    return jsonResponse(buildOpenApiV2Spec(), 200, request);
  }

  // Auth aliases delegate to shared Edge auth handler
  if (route.startsWith("auth/")) {
    return handleEdgeAuthRequest(request, env, route.slice("auth/".length));
  }

  // All clinical v2 endpoints require authenticated session
  const session = await verifySessionEdge(env, request);
  if (!session.valid || !session.empId) {
    return jsonResponse({ success: false, error: "يجب تسجيل الدخول أولاً." }, 401, request);
  }
  const actorEmpId = session.empId;
  const assertCanMutateEdge = (
    master: Record<string, unknown>,
    opts?: { inventory?: boolean }
  ): Response | null => {
    if (session.isAdmin) return null;
    const eff = resolveEffectiveAccessEdge(master.accessGovernance, {
      emp_id: actorEmpId,
      role: session.role,
    });
    if (eff.maintenanceBlocked || eff.suspended || eff.globalReadOnly) {
      return jsonResponse(
        {
          success: false,
          error: eff.maintenanceBlocked
            ? eff.maintenanceMessage
            : eff.suspended
              ? "حسابك موقوف مؤقتاً بواسطة الأدمن."
              : eff.globalReadOnlyReason || "النظام في وضع القراءة فقط حالياً.",
        },
        403,
        request
      );
    }
    const adminControls =
      master.adminControls && typeof master.adminControls === "object"
        ? (master.adminControls as Record<string, unknown>)
        : {};
    if (opts?.inventory && adminControls.lockStaffInventoryEdit === true) {
      return jsonResponse({ success: false, error: "تعديل المخزون مقفل مؤقتاً بواسطة الأدمن." }, 403, request);
    }
    return null;
  };

  // Inventory v2
  if (route === "inventory" && method === "GET") {
    const master = await readMasterStateEdge(env);
    return jsonResponse(
      { success: true, ...summarizeInventoryV2(master.inventory, getCurrentStateVersion(master)) },
      200,
      request
    );
  }

  if (route === "inventory" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const blocked = assertCanMutateEdge(master, { inventory: true });
    if (blocked) return blocked;
    const curVersion = getCurrentStateVersion(master);
    if (
      body.expectedVersion !== undefined &&
      body.expectedVersion !== null &&
      String(body.expectedVersion).trim() !== "" &&
      Number(body.expectedVersion) !== curVersion
    ) {
      return jsonResponse(
        { success: false, error: "تعارض في نسخة المخزون؛ يرجى التحديث وإعادة المحاولة.", currentVersion: curVersion },
        409,
        request
      );
    }
    const items = Array.isArray(master.inventory) ? [...(master.inventory as Array<Record<string, unknown>>)] : [];
    const id = body.id ?? Date.now();
    const newItem: Record<string, unknown> = {
      ...body,
      id,
      updatedBy: actorEmpId,
      updatedAt: new Date().toISOString(),
    };
    delete newItem.expectedVersion;
    items.unshift(newItem);
    const nextVersion = getNextStateVersion(master);
    const { nextChanges } = appendSyncChange(master._syncChanges, {
      entityType: "inventory",
      entityId: String(id),
      action: "create",
      actorEmpId,
      summary: { name: newItem.name || "", lot: newItem.lot || "" },
    });
    await writeMasterStateEdge(env, {
      ...master,
      inventory: items,
      _stateVersion: nextVersion,
      _syncChanges: nextChanges,
    });
    return jsonResponse({ success: true, item: newItem, version: nextVersion }, 201, request);
  }

  if (segments.length === 2 && segments[0] === "inventory" && segments[1] && method === "PATCH") {
    const targetId = decodeURIComponent(segments[1]);
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const blocked = assertCanMutateEdge(master, { inventory: true });
    if (blocked) return blocked;
    const curVersion = getCurrentStateVersion(master);
    if (
      body.expectedVersion !== undefined &&
      body.expectedVersion !== null &&
      String(body.expectedVersion).trim() !== "" &&
      Number(body.expectedVersion) !== curVersion
    ) {
      return jsonResponse(
        { success: false, error: "تعارض في نسخة المخزون؛ يرجى التحديث وإعادة المحاولة.", currentVersion: curVersion },
        409,
        request
      );
    }
    const items = Array.isArray(master.inventory) ? [...(master.inventory as Array<Record<string, unknown>>)] : [];
    const idx = items.findIndex((it) => String(it?.id ?? "") === targetId);
    if (idx < 0) return jsonResponse({ success: false, error: "الصنف غير موجود." }, 404, request);
    const patch = { ...body };
    delete patch.expectedVersion;
    delete patch.id;
    const updated: Record<string, unknown> = {
      ...items[idx],
      ...patch,
      updatedBy: actorEmpId,
      updatedAt: new Date().toISOString(),
    };
    items[idx] = updated;
    const nextVersion = getNextStateVersion(master);
    const { nextChanges } = appendSyncChange(master._syncChanges, {
      entityType: "inventory",
      entityId: targetId,
      action: "update",
      actorEmpId,
      summary: { name: updated.name || "", lab_boxes: updated.lab_boxes, lab_carts: updated.lab_carts },
    });
    await writeMasterStateEdge(env, {
      ...master,
      inventory: items,
      _stateVersion: nextVersion,
      _syncChanges: nextChanges,
    });
    return jsonResponse({ success: true, item: updated, version: nextVersion }, 200, request);
  }

  // Critical Results v2
  if (route === "critical-results" && method === "GET") {
    const master = await readMasterStateEdge(env);
    const items = Array.isArray(master.criticalLogs)
      ? master.criticalLogs
      : Array.isArray(master.criticalResults)
        ? master.criticalResults
        : [];
    return jsonResponse({ success: true, items, version: getCurrentStateVersion(master) }, 200, request);
  }

  if (route === "critical-results" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const blocked = assertCanMutateEdge(master);
    if (blocked) return blocked;
    const record: Record<string, unknown> = {
      ...body,
      id: body.id || `crit_${Date.now()}`,
      status: "pending",
      createdAt: new Date().toISOString(),
      recordedBy: actorEmpId,
    };
    const list = Array.isArray(master.criticalLogs)
      ? [record, ...master.criticalLogs]
      : Array.isArray(master.criticalResults)
        ? [record, ...master.criticalResults]
        : [record];
    const nextVersion = getNextStateVersion(master);
    const { nextChanges } = appendSyncChange(master._syncChanges, {
      entityType: "critical_result",
      entityId: String(record.id),
      action: "create",
      actorEmpId,
      summary: { test: record.test || record.testName || "", status: "pending" },
    });
    await writeMasterStateEdge(env, {
      ...master,
      criticalLogs: list,
      _stateVersion: nextVersion,
      _syncChanges: nextChanges,
    });
    return jsonResponse({ success: true, item: record, version: nextVersion }, 201, request);
  }

  if (
    segments.length === 3 &&
    segments[0] === "critical-results" &&
    segments[1] &&
    segments[2] === "read-back" &&
    method === "PATCH"
  ) {
    const targetId = decodeURIComponent(segments[1]);
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const blocked = assertCanMutateEdge(master);
    if (blocked) return blocked;
    const list = Array.isArray(master.criticalLogs)
      ? [...(master.criticalLogs as Array<Record<string, unknown>>)]
      : Array.isArray(master.criticalResults)
        ? [...(master.criticalResults as Array<Record<string, unknown>>)]
        : [];
    const idx = list.findIndex((r) => String(r?.id ?? "") === targetId);
    if (idx < 0) return jsonResponse({ success: false, error: "سجل النتيجة الحرجة غير موجود." }, 404, request);
    const readBackAt = new Date().toISOString();
    const { slaSeconds, slaBreached } = computeCriticalResultSla(String(list[idx].createdAt || readBackAt), readBackAt);
    const updated: Record<string, unknown> = {
      ...list[idx],
      status: "read_back_confirmed",
      readBackAt,
      readBackBy: String(body.readBackBy || actorEmpId),
      slaSeconds,
      slaBreached,
    };
    list[idx] = updated;
    const nextVersion = getNextStateVersion(master);
    const { nextChanges } = appendSyncChange(master._syncChanges, {
      entityType: "critical_result",
      entityId: targetId,
      action: "read_back",
      actorEmpId,
      summary: { slaSeconds, slaBreached },
    });
    await writeMasterStateEdge(env, {
      ...master,
      criticalLogs: list,
      _stateVersion: nextVersion,
      _syncChanges: nextChanges,
    });
    return jsonResponse({ success: true, item: updated, version: nextVersion }, 200, request);
  }

  // Cold-Chain v2
  if (route === "cold-chain" && method === "GET") {
    const master = await readMasterStateEdge(env);
    return jsonResponse(
      {
        success: true,
        fridges: Array.isArray(master.fridges) ? master.fridges : [],
        readings: master.fridgeHistory && typeof master.fridgeHistory === "object" ? master.fridgeHistory : {},
        version: getCurrentStateVersion(master),
      },
      200,
      request
    );
  }

  if (route === "cold-chain/readings" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const fridgeId = String(body.fridgeId || "").trim();
    const tempC = Number(body.tempC);
    const minC = Number(body.minC ?? 2);
    const maxC = Number(body.maxC ?? 8);
    if (!fridgeId || !Number.isFinite(tempC)) {
      return jsonResponse({ success: false, error: "fridgeId و tempC مطلوبان." }, 400, request);
    }
    if (!Number.isFinite(minC) || !Number.isFinite(maxC) || minC > maxC) {
      return jsonResponse({ success: false, error: "نطاق الحرارة minC/maxC غير صالح." }, 400, request);
    }
    const master = await readMasterStateEdge(env);
    const blocked = assertCanMutateEdge(master);
    if (blocked) return blocked;
    const evalResult = evaluateColdChainReading(tempC, minC, maxC);
    const reading = {
      id: `cc_${Date.now()}`,
      fridgeId,
      tempC,
      minC,
      maxC,
      inRange: evalResult.inRange,
      status: evalResult.status,
      recordedBy: actorEmpId,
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
      actorEmpId,
      summary: { tempC, status: evalResult.status },
    });
    await writeMasterStateEdge(env, {
      ...master,
      fridgeHistory: history,
      _stateVersion: nextVersion,
      _syncChanges: nextChanges,
    });
    return jsonResponse({ success: true, reading, version: nextVersion }, 201, request);
  }

  // Lot Verifications v2 (real SHA-256 seal)
  if (route === "lot-verifications" && method === "GET") {
    const master = await readMasterStateEdge(env);
    return jsonResponse(
      {
        success: true,
        items: Array.isArray(master.lotVerifications) ? master.lotVerifications : [],
        version: getCurrentStateVersion(master),
      },
      200,
      request
    );
  }

  if (route === "lot-verifications" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const blocked = assertCanMutateEdge(master);
    if (blocked) return blocked;
    const nowIso = new Date().toISOString();
    const id = String(body.id || `lot_${Date.now()}`);
    const verificationSeal = await computeVerificationSeal(
      "TL-LOT",
      JSON.stringify({ id, body, actor: actorEmpId, createdAt: nowIso })
    );
    const record = { ...body, id, verificationSeal, verifiedBy: actorEmpId, createdAt: nowIso };
    const items = Array.isArray(master.lotVerifications) ? [record, ...master.lotVerifications] : [record];
    const nextVersion = getNextStateVersion(master);
    const { nextChanges } = appendSyncChange(master._syncChanges, {
      entityType: "lot_verification",
      entityId: id,
      action: "create",
      actorEmpId,
      summary: { testName: body.testName || "", verificationSeal },
    });
    await writeMasterStateEdge(env, {
      ...master,
      lotVerifications: items,
      _stateVersion: nextVersion,
      _syncChanges: nextChanges,
    });
    return jsonResponse({ success: true, item: record, version: nextVersion }, 201, request);
  }

  // Quality KPIs v2
  if (route === "quality/kpis" && method === "GET") {
    const master = await readMasterStateEdge(env);
    return jsonResponse(
      {
        success: true,
        kpis: Array.isArray(master.kpis) ? master.kpis : [],
        capaLogs: Array.isArray(master.capaLogs) ? master.capaLogs : [],
        version: getCurrentStateVersion(master),
      },
      200,
      request
    );
  }

  if (route === "quality/kpis" && method === "POST") {
    const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
    const master = await readMasterStateEdge(env);
    const blocked = assertCanMutateEdge(master);
    if (blocked) return blocked;
    const nextKpis = Array.isArray(body.kpis) ? body.kpis : Array.isArray(master.kpis) ? master.kpis : [];
    const nextVersion = getNextStateVersion(master);
    const { nextChanges } = appendSyncChange(master._syncChanges, {
      entityType: "kpi",
      entityId: "kpis_batch",
      action: "update",
      actorEmpId,
      summary: { count: nextKpis.length },
    });
    await writeMasterStateEdge(env, {
      ...master,
      kpis: nextKpis,
      _stateVersion: nextVersion,
      _syncChanges: nextChanges,
    });
    return jsonResponse({ success: true, count: nextKpis.length, version: nextVersion }, 200, request);
  }

  // Differential Incremental Sync Feed (?since=<cursor>&limit=<n>)
  if (route === "sync/changes" && method === "GET") {
    const url = new URL(request.url);
    const since = Number(url.searchParams.get("since") || 0);
    const limit = Number(url.searchParams.get("limit") || 100);
    const master = await readMasterStateEdge(env);
    return jsonResponse(
      {
        success: true,
        stateVersion: getCurrentStateVersion(master),
        ...getSyncChangesSince(master._syncChanges, since, limit),
      },
      200,
      request
    );
  }

  return jsonResponse({ success: false, error: `Unknown API v2 route: /api/v2/${route}` }, 404, request);
};
