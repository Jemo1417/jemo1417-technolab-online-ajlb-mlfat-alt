import { normalizeDateKey } from "./adminReports";

export type AuditStockStatus = "expired" | "expiring" | "low" | "nominal";

export interface NormalizedAuditInventoryRow {
  id: string;
  name: string;
  category: string;
  lotNumber: string;
  barcodeLabel: string;
  supplier: string;
  storageTemp: string;
  quantity: number;
  minThreshold: number;
  unit: string;
  expiryDate: string;
  daysToExpiry: number | null;
  status: AuditStockStatus;
  auditStatusEn: "Expired" | "Expiring Soon" | "Low Stock" | "Nominal";
  recommendedAction: string;
  sourceTag: string;
}

export function classifyInventoryItemForAudit(
  raw: Record<string, unknown>,
  ref: Date,
  fallbackIndex = 0,
  sourceTag = "Inventory Dashboard"
): NormalizedAuditInventoryRow {
  const safeNum = (v: unknown, fallback = 0) => {
    if (v === undefined || v === null || String(v).trim() === "") return fallback;
    const n = Number(v);
    return Number.isFinite(n) ? n : fallback;
  };
  const pack = Math.max(1, safeNum(raw.pack_size, 1));
  const quantity =
    raw.quantity !== undefined && raw.quantity !== null && String(raw.quantity).trim() !== ""
      ? Math.max(0, safeNum(raw.quantity, 0))
      : Math.max(
          0,
          safeNum(raw.lab_boxes, 0) * pack +
            safeNum(raw.lab_carts, 0) +
            safeNum(raw.wh_boxes, 0) * pack
        );

  const minThreshold =
    raw.minThreshold !== undefined && raw.minThreshold !== null && String(raw.minThreshold).trim() !== ""
      ? Math.max(0, safeNum(raw.minThreshold, 2))
      : Math.max(1, safeNum(raw.min_level ?? raw.minLevel, 2));

  const expiryDate = normalizeDateKey(raw.expiryDate ?? raw.expiry) || "—";
  let daysToExpiry: number | null = null;
  if (expiryDate !== "—") {
    const expMs = Date.parse(`${expiryDate}T12:00:00Z`);
    const refMs = Date.UTC(ref.getFullYear(), ref.getMonth(), ref.getDate(), 12, 0, 0);
    if (Number.isFinite(expMs)) {
      daysToExpiry = Math.round((expMs - refMs) / 86400000);
    }
  }

  let status: AuditStockStatus = "nominal";
  let auditStatusEn: NormalizedAuditInventoryRow["auditStatusEn"] = "Nominal";
  let recommendedAction = "Continue routine FEFO monitoring";

  if (daysToExpiry !== null && daysToExpiry < 0) {
    status = "expired";
    auditStatusEn = "Expired";
    recommendedAction = "Quarantine expired lot immediately & verify CAPA disposal log";
  } else if (daysToExpiry !== null && daysToExpiry <= 30) {
    status = "expiring";
    auditStatusEn = "Expiring Soon";
    recommendedAction = `Prioritize FEFO consumption (${daysToExpiry}d remaining) & plan replacement`;
  } else if (quantity <= minThreshold) {
    status = "low";
    auditStatusEn = "Low Stock";
    recommendedAction =
      quantity === 0
        ? "URGENT: Out of stock — issue emergency Purchase Order"
        : "Reorder needed — stock at or below minimum threshold";
  }

  const barcode = String(raw.barcode || "").trim();
  const symbology = String(raw.symbology || "").trim();
  const barcodeLabel = barcode ? (symbology ? `${symbology}: ${barcode}` : barcode) : "—";

  return {
    id: String(raw.id ?? `inv-${fallbackIndex + 1}`),
    name: String(raw.name || "Unnamed Reagent"),
    category: String(raw.category || raw.dept || "Core Lab"),
    lotNumber: String(raw.lotNumber || raw.lot || "—"),
    barcodeLabel,
    supplier: String(raw.supplier || raw.company || "—"),
    storageTemp: String(raw.storageTemp || raw.temp || "2°C - 8°C"),
    quantity,
    minThreshold,
    unit: String(raw.unit || "Kits"),
    expiryDate,
    daysToExpiry,
    status,
    auditStatusEn,
    recommendedAction,
    sourceTag,
  };
}
