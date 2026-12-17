import { useState, type FormEvent } from "react";

import { Badge, Empty, ErrorBanner, ReasonAction, Section, useLoad } from "../components";
import { can, type Role } from "../roles";
import { useSession } from "../session";
import type { MembershipRow, Page } from "../types";

export function Team() {
  const { call, current } = useSession();
  const { data, error, reload } = useLoad(
    async () => (await call<Page<MembershipRow>>("GET", "/api/v1/memberships")).data.items,
    [current.organization.id],
  );
  const assignable = can.assignable(current.role);
  const [form, setForm] = useState({ subject: "", email: "", role: assignable.at(-1) ?? "auditor", reason: "" });
  const [formError, setFormError] = useState<unknown>(null);

  async function invite(event: FormEvent) {
    event.preventDefault();
    setFormError(null);
    try {
      await call("POST", "/api/v1/memberships", {
        body: { subject: form.subject, email: form.email || null, role: form.role, reason: form.reason },
      });
      setForm({ ...form, subject: "", email: "", reason: "" });
      reload();
    } catch (failure) {
      setFormError(failure);
    }
  }

  return (
    <>
      <h1>Team</h1>
      <ErrorBanner error={error} />
      <Section title="Administrators">
        {!data ? (
          <p>Loading…</p>
        ) : data.length === 0 ? (
          <Empty>No members.</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Identity</th>
                <th>Role</th>
                <th>Status</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.map((member) => (
                <MemberRow key={member.id} member={member} assignable={assignable} onChange={reload} />
              ))}
            </tbody>
          </table>
        )}
      </Section>
      {assignable.length > 0 && (
        <Section title="Invite an administrator">
          <p className="muted">
            Invite by the exact <code>sub</code> claim your identity provider issues for that person. They can sign in
            immediately.
          </p>
          <form onSubmit={invite} className="stack">
            <label>
              Subject (<code>sub</code> claim)
              <input required value={form.subject} onChange={(e) => setForm({ ...form, subject: e.target.value })} />
            </label>
            <label>
              Email (for display)
              <input type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
            </label>
            <label>
              Role
              <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>
                {assignable.map((role) => (
                  <option key={role}>{role}</option>
                ))}
              </select>
            </label>
            <label>
              Reason
              <input required maxLength={500} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
            </label>
            <button type="submit" className="primary">
              Invite
            </button>
            <ErrorBanner error={formError} />
          </form>
        </Section>
      )}
    </>
  );
}

function MemberRow({ member, assignable, onChange }: { member: MembershipRow; assignable: Role[]; onChange: () => void }) {
  const { call } = useSession();
  const [role, setRole] = useState(member.role);
  const manageable = assignable.includes(member.role as Role);
  const update = (body: Record<string, string>) => async (reason: string) => {
    await call("PATCH", `/api/v1/memberships/${member.id}`, { body: { ...body, reason } });
    onChange();
  };
  return (
    <tr>
      <td>
        {member.display_name ?? member.email ?? member.subject}
        <br />
        <small className="mono muted">{member.subject}</small>
      </td>
      <td>
        {manageable ? (
          <select value={role} onChange={(e) => setRole(e.target.value)}>
            {assignable.map((option) => (
              <option key={option}>{option}</option>
            ))}
          </select>
        ) : (
          member.role
        )}
      </td>
      <td>
        <Badge value={member.status} />
      </td>
      <td className="row">
        {manageable && role !== member.role && <ReasonAction label="Change role" onSubmit={update({ role })} />}
        {manageable && member.status === "active" && (
          <ReasonAction label="Disable" danger onSubmit={update({ status: "disabled" })} confirmText="They lose access on their next request." />
        )}
        {manageable && member.status === "disabled" && <ReasonAction label="Re-enable" onSubmit={update({ status: "active" })} />}
      </td>
    </tr>
  );
}
