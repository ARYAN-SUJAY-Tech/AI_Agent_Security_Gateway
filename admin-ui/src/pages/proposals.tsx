import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";

import { Badge, Empty, ErrorBanner, Json, ReasonAction, Section, Time, Untrusted, useLoad } from "../components";
import { explainReason } from "../reasons";
import { can } from "../roles";
import { useSession } from "../session";
import type { DiffEntry, Page, Proposal, ProposalDetail as Detail, Tool } from "../types";

const DANGER_FLAGS = new Set([
  "INSTRUCTION_OVERRIDE",
  "SYSTEM_PROMPT_REFERENCE",
  "CONCEALMENT",
  "CREDENTIAL_EXTRACTION",
  "TOOL_CHAINING_DIRECTIVE",
  "EXFILTRATION",
  "HIDDEN_CHARACTERS",
  "LOOKALIKE_NAME",
  "NAME_COLLISION",
  "DEFINITION_DRIFT",
]);

export function Flags({ flags }: { flags: string[] }) {
  if (flags.length === 0) return <span className="muted">none</span>;
  return (
    <span className="flags">
      {flags.map((flag) => (
        <span key={flag} title={flag} className={`badge ${DANGER_FLAGS.has(flag) ? "bad" : "warn"}`}>
          {explainReason(flag) ?? flag}
        </span>
      ))}
    </span>
  );
}

export function Diff({ entries }: { entries: DiffEntry[] | null | undefined }) {
  if (!entries) return <Empty>Nothing to compare against.</Empty>;
  if (entries.length === 0) return <Empty>No differences.</Empty>;
  return (
    <table className="diff">
      <thead>
        <tr>
          <th>Change</th>
          <th>Path</th>
          <th>Before</th>
          <th>After</th>
        </tr>
      </thead>
      <tbody>
        {entries.map((entry, index) => (
          <tr key={`${entry.path}-${index}`} className={entry.op}>
            <td>{entry.op}</td>
            <td className="mono">{entry.path}</td>
            <td>
              <pre>{entry.before === undefined ? "" : JSON.stringify(entry.before, null, 2)}</pre>
            </td>
            <td>
              <pre>{entry.after === undefined ? "" : JSON.stringify(entry.after, null, 2)}</pre>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Proposals() {
  const { call, current } = useSession();
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "pending";
  const upstream = params.get("upstream");
  const { data, error } = useLoad(async () => {
    const query = new URLSearchParams();
    if (status !== "all") query.set("status", status);
    if (upstream) query.set("upstream_server_id", upstream);
    return (await call<Page<Proposal>>("GET", `/api/v1/tool-proposals?${query}`)).data.items;
  }, [status, upstream, current.organization.id]);

  return (
    <>
      <h1>Tool proposals</h1>
      <p className="muted">
        Definitions discovered from upstream servers, pinned by digest. Review flags and diffs before turning one into
        a tool version.
      </p>
      <div className="row">
        {["pending", "accepted", "rejected", "all"].map((value) => (
          <button
            key={value}
            type="button"
            className={value === status ? "primary" : ""}
            onClick={() => setParams(value === "pending" ? {} : { status: value })}
          >
            {value}
          </button>
        ))}
      </div>
      <ErrorBanner error={error} />
      {!data ? (
        <p>Loading…</p>
      ) : data.length === 0 ? (
        <Empty>No {status === "all" ? "" : status} proposals.</Empty>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Upstream tool</th>
              <th>Status</th>
              <th>Flags</th>
              <th>Digest</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {data.map((proposal) => (
              <tr key={proposal.id}>
                <td>
                  <Link to={`/proposals/${proposal.id}`}>{proposal.upstream_name}</Link>
                </td>
                <td>
                  <Badge value={proposal.status} />
                </td>
                <td>
                  <Flags flags={proposal.flags} />
                </td>
                <td className="mono">{proposal.definition_digest.slice(0, 12)}…</td>
                <td>
                  <Time value={proposal.last_seen_at} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

export function ProposalDetail() {
  const { id = "" } = useParams();
  const { call, current } = useSession();
  const { data, error, reload } = useLoad(async () => {
    const proposal = (await call<Detail>("GET", `/api/v1/tool-proposals/${id}`)).data;
    const tools = (await call<Page<Tool>>("GET", "/api/v1/tools")).data.items.filter(
      (tool) => tool.upstream_server_id === proposal.upstream_server_id && tool.upstream_name === proposal.upstream_name,
    );
    return { proposal, tools };
  }, [id, current.organization.id]);

  if (error) return <ErrorBanner error={error} />;
  if (!data) return <p>Loading…</p>;
  const { proposal, tools } = data;
  return (
    <>
      <p className="crumbs">
        <Link to="/proposals">Proposals</Link> /
      </p>
      <h1>
        {proposal.upstream_name} <Badge value={proposal.status} />
      </h1>
      <dl className="facts">
        <dt>Digest</dt>
        <dd className="mono">{proposal.definition_digest}</dd>
        <dt>Flags</dt>
        <dd>
          <Flags flags={proposal.flags} />
        </dd>
        <dt>First seen</dt>
        <dd>
          <Time value={proposal.first_seen_at} />
        </dd>
        {proposal.decision_reason && (
          <>
            <dt>Decision</dt>
            <dd>{proposal.decision_reason}</dd>
          </>
        )}
      </dl>

      <Section title="Description">
        <Untrusted>{proposal.definition.description}</Untrusted>
      </Section>
      <Section title={`Changes ${proposal.diff_against ? `against the ${proposal.diff_against.replace("_", " ")}` : ""}`}>
        <Diff entries={proposal.diff} />
      </Section>
      <Section title="Input schema">
        <Json value={proposal.definition.inputSchema} />
      </Section>
      {proposal.definition.outputSchema !== null && (
        <Section title="Output schema">
          <Json value={proposal.definition.outputSchema} />
        </Section>
      )}
      {proposal.definition.annotations !== null && (
        <Section title="Annotations (upstream claims, never used for authorization)">
          <Json value={proposal.definition.annotations} />
        </Section>
      )}

      {can.manage(current.role) && proposal.status !== "rejected" && (
        <Section title="Decide">
          {proposal.status === "pending" && (
            <ReasonAction
              label="Reject"
              danger
              onSubmit={async (reason) => {
                await call("POST", `/api/v1/tool-proposals/${id}/reject`, { body: { reason } });
                reload();
              }}
            />
          )}
          <ProposeVersion proposal={proposal} tools={tools} />
        </Section>
      )}
    </>
  );
}

function ProposeVersion({ proposal, tools }: { proposal: Detail; tools: Tool[] }) {
  const { call } = useSession();
  const navigate = useNavigate();
  const [form, setForm] = useState({
    tool_id: tools[0]?.id ?? "",
    public_name: proposal.upstream_name,
    risk_class: "standard",
    operation: `${proposal.upstream_name}.call`,
    resource_type: "",
    resource_id_pointer: "/",
    reason: "",
  });
  const [error, setError] = useState<unknown>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    try {
      let toolId = form.tool_id;
      if (!toolId) {
        const tool = await call<Tool>("POST", "/api/v1/tools", {
          body: {
            upstream_server_id: proposal.upstream_server_id,
            upstream_name: proposal.upstream_name,
            public_name: form.public_name,
            risk_class: form.risk_class,
            reason: form.reason,
          },
        });
        toolId = tool.data.id;
      }
      await call("POST", `/api/v1/tools/${toolId}/versions`, {
        body: {
          proposal_id: proposal.id,
          definition_digest: proposal.definition_digest,
          authorization: {
            operation: form.operation,
            permission_code: "tool.invoke",
            resource_type: form.resource_type,
            resource_id_pointer: form.resource_id_pointer,
          },
          reason: form.reason,
        },
      });
      navigate(`/tools/${toolId}`);
    } catch (failure) {
      setError(failure);
    }
  }

  return (
    <form onSubmit={submit} className="stack">
      <h3>Propose a tool version from this definition</h3>
      <label>
        Tool
        <select value={form.tool_id} onChange={(e) => setForm({ ...form, tool_id: e.target.value })}>
          {tools.map((tool) => (
            <option key={tool.id} value={tool.id}>
              {tool.public_name}
            </option>
          ))}
          <option value="">Create a new tool…</option>
        </select>
      </label>
      {!form.tool_id && (
        <>
          <label>
            Public name (what agents see)
            <input required value={form.public_name} onChange={(e) => setForm({ ...form, public_name: e.target.value })} />
          </label>
          <label>
            Risk class
            <select value={form.risk_class} onChange={(e) => setForm({ ...form, risk_class: e.target.value })}>
              {["low", "standard", "high", "critical"].map((risk) => (
                <option key={risk}>{risk}</option>
              ))}
            </select>
          </label>
        </>
      )}
      <label>
        Operation name
        <input required value={form.operation} onChange={(e) => setForm({ ...form, operation: e.target.value })} />
      </label>
      <label>
        Resource type (what grants are scoped to, e.g. invoice)
        <input required value={form.resource_type} onChange={(e) => setForm({ ...form, resource_type: e.target.value })} />
      </label>
      <label>
        Resource ID location in the arguments (JSON Pointer, e.g. /invoice_id)
        <input required pattern="/.*" value={form.resource_id_pointer} onChange={(e) => setForm({ ...form, resource_id_pointer: e.target.value })} />
      </label>
      <label>
        Reason
        <input required maxLength={500} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
      </label>
      <button type="submit" className="primary">
        Propose version (bound to digest {proposal.definition_digest.slice(0, 12)}…)
      </button>
      <ErrorBanner error={error} />
    </form>
  );
}
