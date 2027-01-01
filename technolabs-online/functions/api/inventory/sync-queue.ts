// Cloudflare Pages Function at /api/inventory/sync-queue
// Persists offline PWA reagent adjustments and additions into Cloudflare KV & D1 (Authenticated)

import {
  buildCorsHeaders,
  jsonResponse,
  readMasterStateEdge,
  resolveEffectiveAccessEdge,
  verifySessionEdge,
  writeMasterStateEdge,
  type EdgeEnv,
} from "../_governance";

export const onRequestOptions = async (context: { request: Request }) =>
  new Response(null, { status: 204, headers: buildCorsHeaders(context.request, "POST, OPTIONS") });

export const onRequestPost = async (context: { request: Request; env: EdgeEnv }) => {
  const { request, env } = context;
  const session = await verifySessionEdge(env, request);
  if (!session.valid || !session.empId) {
    return jsonResponse({ error: "يجب تسجيل الدخول أولاً." }, 401, request);
  }

  try {
    const body = (await request.json()) as {
      items?: Array<{ type?: string; payload?: Record<string, unknown> }>;
    };
    const items = body?.items;
    if (!Array.isArray(items)) {
      return jsonResponse({ error: "Invalid items array" }, 400, request);
    }

    const currentMaster = await readMasterStateEdge(env);

    if (!session.isAdmin) {
      const eff = resolveEffectiveAccessEdge(currentMaster.accessGovernance, {
        emp_id: session.empId,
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
                : eff.globalReadOnlyReason,
          },
          403,
          request
        );
      }
    }

    let inventory = Array.isArray(currentMaster.inventory)
      ? [...(currentMaster.inventory as Array<Record<string, unknown>>)]
      : [];

    for (const action of items) {
      if (action?.type === "ADJUST_QUANTITY") {
        const id = action.payload?.id;
        const delta = Number(action.payload?.delta);
        if (!Number.isFinite(delta)) continue;
        inventory = inventory.map((item) => {
          if (String(item.id) === String(id)) {
            const packSize = Math.max(1, Number(item.pack_size || 1));
            const currentQty =
              Number(item.lab_boxes || 0) * packSize + Number(item.lab_carts || 0);
            const nextQty = Math.max(0, currentQty + delta);
            return {
              ...item,
              lab_boxes: Math.floor(nextQty / packSize),
              lab_carts: nextQty % packSize,
              updated_at: new Date().toISOString(),
            };
          }
          return item;
        });
      } else if (action?.type === "ADD_REAGENT") {
        const newItem = action.payload || {};
        if (newItem.id && newItem.name) {
          const entry = {
            id: newItem.id,
            name: newItem.name,
            company: newItem.supplier || newItem.company || "—",
            barcode: newItem.barcode || newItem.lotNumber || newItem.lot || "",
            category: newItem.category || "Biochemistry",
            lot: newItem.lotNumber || newItem.lot || "",
            expiry: newItem.expiryDate || newItem.expiry || "",
            pack_size: Number(newItem.pack_size || 1),
            lab_boxes: Number(newItem.quantity ?? 5),
            lab_carts: 0,
            wh_boxes: 0,
            wh_carts: 0,
            updated_at: new Date().toISOString(),
          };
          const existingIdx = inventory.findIndex((item) => String(item.id) === String(newItem.id));
          if (existingIdx >= 0) {
            inventory[existingIdx] = { ...inventory[existingIdx], ...entry };
          } else {
            inventory.unshift(entry);
          }
        }
      }
    }

    const nextMaster = { ...currentMaster, inventory };
    const serialized = JSON.stringify(nextMaster);
    const updatedAt = new Date().toISOString();

    await writeMasterStateEdge(env, nextMaster);

    return jsonResponse(
      {
        success: true,
        flushedCount: items.length,
        updatedAt,
        versionHash: `edge_${serialized.length}`,
      },
      200,
      request
    );
  } catch (err) {
    return jsonResponse(
      { error: err instanceof Error ? err.message : "Inventory sync failed" },
      500,
      request
    );
  }
};
