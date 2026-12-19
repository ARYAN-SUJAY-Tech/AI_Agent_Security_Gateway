import { describe, expect, it } from "vitest";

import { explainReason } from "./reasons";

describe("reason text", () => {
  it("explains known codes and leaves others to the raw code", () => {
    expect(explainReason("TOOL_QUARANTINED")).toBe("Blocked: the tool changed and needs review");
    expect(explainReason("SOMETHING_NEW")).toBeNull();
    expect(explainReason("constructor")).toBeNull();
  });
});
