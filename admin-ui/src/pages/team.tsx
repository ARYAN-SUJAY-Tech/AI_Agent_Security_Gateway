import { useState, type FormEvent } from "react";

import { useAuth } from "../auth";
import { Badge, Empty, ErrorBanner, ReasonAction, Section, useLoad } from "../components";
import { can, type Role } from "../roles";
import { useSession } from "../session";
import type { MembershipRow, Page } from "../types";

interface Invited extends MembershipRow {
  temporary_password?: string;
}

export function Team() {
  const { mode } = useAuth();
  const local = mode === "local";
  const [invited, setInvited] = useState<Invited | null>(null);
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
      const created = await call<Invited>("POST", "/api/v1/memberships", {
        body: { subject: form.subject, email: form.email || null, role: form.role, reason: form.reason },
      });
      setInvited(created.data.temporary_password ? created.data : null);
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
          {invited && (
            <div className="once">
              <p>
                <strong>Send this temporary password to {invited.subject}. It is shown once.</strong> It works for 7 days,
                and they choose their own password when they first sign in.
              </p>
              <input
                readOnly
                aria-label="Temporary password"
                className="mono"
                value={invited.temporary_password}
                onFocus={(e) => e.target.select()}
              />
              <div className="row">
                <button type="button" onClick={() => setInvited(null)}>
                  Done
                </button>
              </div>
            </div>
          )}
          {!local && (
            <p className="muted">
              Invite by the exact <code>sub</code> claim your identity provider issues for that person. They can sign in
              immediately.
            </p>
          )}
          <form onSubmit={invite} className="stack">
            <label>
              {local ? "Email" : "Subject (sub claim)"}
              <input required type={local ? "email" : "text"} value={form.subject} onChange={(e) => setForm({ ...form, subject: e.target.value })} />
            </label>
            {!local && (
              <label>
                Email (for display)
                <input type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
              </label>
            )}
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
