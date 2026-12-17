// Mirrors the server's role matrix (ADR 0010) to hide actions a user cannot
// take. The server enforces every rule independently; this is only UX.

export type Role = "owner" | "admin" | "operator" | "auditor";

const MANAGE: readonly Role[] = ["owner", "admin"];
const APPROVE: readonly Role[] = ["owner", "admin", "operator"];

export const can = {
  manage: (role: Role) => MANAGE.includes(role),
  approve: (role: Role) => APPROVE.includes(role),
  disable: (role: Role) => APPROVE.includes(role),
  revokeAgent: (role: Role) => role === "owner",
  exportAudit: (role: Role) => role !== "operator",
  viewTeam: (role: Role) => role !== "operator",
  manageTeam: (role: Role) => MANAGE.includes(role),
  /** Roles an actor may grant or change (owners: any; admins: operator/auditor). */
  assignable: (role: Role): Role[] =>
    role === "owner" ? ["owner", "admin", "operator", "auditor"] : role === "admin" ? ["operator", "auditor"] : [],
};

export function isRole(value: unknown): value is Role {
  return value === "owner" || value === "admin" || value === "operator" || value === "auditor";
}
