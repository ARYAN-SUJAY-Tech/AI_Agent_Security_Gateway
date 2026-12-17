import { describe, expect, it } from "vitest";

import { can, isRole } from "./roles";

describe("role matrix (mirrors the server)", () => {
  it("only owners and admins manage; operators approve; auditors read", () => {
    expect([can.manage("owner"), can.manage("admin"), can.manage("operator"), can.manage("auditor")]).toEqual([
      true, true, false, false,
    ]);
    expect([can.approve("owner"), can.approve("admin"), can.approve("operator"), can.approve("auditor")]).toEqual([
      true, true, true, false,
    ]);
  });

  it("matches the anti-escalation rules for team management", () => {
    expect(can.assignable("owner")).toEqual(["owner", "admin", "operator", "auditor"]);
    expect(can.assignable("admin")).toEqual(["operator", "auditor"]);
    expect(can.assignable("operator")).toEqual([]);
    expect(can.assignable("auditor")).toEqual([]);
  });

  it("restricts exports, team view and agent revocation", () => {
    expect(can.exportAudit("operator")).toBe(false);
    expect(can.exportAudit("auditor")).toBe(true);
    expect(can.viewTeam("operator")).toBe(false);
    expect(can.revokeAgent("admin")).toBe(false);
    expect(isRole("superuser")).toBe(false);
  });
});
