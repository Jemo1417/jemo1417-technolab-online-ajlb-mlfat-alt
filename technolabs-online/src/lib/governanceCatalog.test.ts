import test from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_ADMIN_DISPLAY_NAME,
  createDefaultGovernanceConfigClient,
  normalizeGovernanceConfigClient,
  previewEffectiveAccessClient,
  type AccessGovernanceConfig,
} from "./governanceCatalog.ts";

test("normalizeGovernanceConfigClient safely hydrates undefined, empty, and partial payloads", () => {
  const fromNull = normalizeGovernanceConfigClient(null);
  assert.equal(fromNull.globalPolicy.workspaces.technolabs, true);
  assert.equal(fromNull.globalPolicy.screens.inventory, "full");
  assert.equal(fromNull.globalPolicy.screens.adminReports, "hidden");
  assert.equal(fromNull.globalPolicy.features.handover_photo, true);

  const fromEmpty = normalizeGovernanceConfigClient({});
  assert.equal(fromEmpty.globalPolicy.workspaces.kpi, true);
  assert.equal(fromEmpty.rolePresets.staff.features?.delete_records, false);

  const fromPartial = normalizeGovernanceConfigClient({
    globalPolicy: {
      maintenanceMode: { enabled: true },
      workspaces: { lot: false },
    },
    broadcast: { message: "تنبيه تجريبي", tone: "urgent" },
  });
  assert.equal(fromPartial.globalPolicy.maintenanceMode.enabled, true);
  assert.ok(fromPartial.globalPolicy.maintenanceMode.message.length > 0);
  assert.equal(fromPartial.globalPolicy.workspaces.lot, false);
  assert.equal(fromPartial.globalPolicy.workspaces.inventory, true);
  assert.equal(fromPartial.broadcast?.tone, "urgent");
  assert.deepEqual(fromPartial.broadcast?.acknowledgedBy, []);
});

test("previewEffectiveAccessClient never crashes on malformed config missing globalPolicy", () => {
  const broken = {} as unknown as AccessGovernanceConfig;
  const eff = previewEffectiveAccessClient(broken, { role: "staff", emp_id: "1001" });
  assert.equal(eff.workspaces.technolabs, true);
  assert.equal(eff.screens.inventory, "full");
  assert.equal(eff.features.add_records, true);
  assert.equal(eff.adminDisplayName, DEFAULT_ADMIN_DISPLAY_NAME);

  const defaults = createDefaultGovernanceConfigClient();
  defaults.globalPolicy.globalReadOnly.enabled = true;
  const ro = previewEffectiveAccessClient(defaults, { role: "supervisor" });
  assert.equal(ro.screens.inventory, "readonly");
  assert.equal(ro.features.delete_records, false);
});
