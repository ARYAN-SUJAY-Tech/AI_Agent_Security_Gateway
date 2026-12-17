import { describe, expect, it } from "vitest";

import { describeError } from "./api";

describe("describeError", () => {
  it("reads gateway error codes, with reason codes when present", () => {
    expect(describeError(409, { detail: { code: "DIGEST_MISMATCH" } })).toEqual({
      code: "DIGEST_MISMATCH",
      message: "DIGEST_MISMATCH",
    });
    expect(describeError(422, { detail: { code: "CREDENTIAL_UNRESOLVABLE", reason_code: "SECRET_NOT_FOUND" } })).toEqual({
      code: "CREDENTIAL_UNRESOLVABLE",
      message: "CREDENTIAL_UNRESOLVABLE (SECRET_NOT_FOUND)",
    });
  });

  it("summarises validation errors with the field path", () => {
    expect(describeError(422, { detail: [{ loc: ["body", "reason"], msg: "Field required" }] })).toEqual({
      code: "VALIDATION_ERROR",
      message: "reason: Field required",
    });
  });

  it("handles the request-middleware envelope and unknown bodies", () => {
    expect(describeError(500, { error: { code: "INTERNAL_ERROR" } }).code).toBe("INTERNAL_ERROR");
    expect(describeError(502, null)).toEqual({ code: "HTTP_502", message: "Request failed (502)" });
    expect(describeError(400, "<html>")).toEqual({ code: "HTTP_400", message: "Request failed (400)" });
  });
});
