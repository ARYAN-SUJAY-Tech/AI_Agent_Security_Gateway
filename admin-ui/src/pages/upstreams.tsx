import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { ApiError } from "../api";
import { Badge, Empty, ErrorBanner, Json, ReasonAction, Section, Time, useLoad } from "../components";
import { can } from "../roles";
import { useSession } from "../session";
import type { Credential, Page, Upstream } from "../types";

export function Upstreams() {
  const { call, current } = useSession();
  const navigate = useNavigate();
  const { data, error, reload } = useLoad(
    async () => (await call<Page<Upstream>>("GET", "/api/v1/upstream-servers")).data.items,
    [current.organization.id],
  );
  const [form, setForm] = useState({ name: "", endpoint_url: "", reason: "" });
  const [formError, setFormError] = useState<unknown>(null);

  async function create(event: FormEvent) {
    event.preventDefault();
    setFormError(null);
    try {
      const created = await call<Upstream>("POST", "/api/v1/upstream-servers", { body: form });
      navigate(`/upstreams/${created.data.id}`);
    } catch (failure) {
      setFormError(failure);
      reload();
    }
  }

  return (
    <>
      <h1>Upstream MCP servers</h1>
      <ErrorBanner error={error} />
      <Section title="Registered servers">
        {!data ? (
          <p>Loading…</p>
        ) : data.length === 0 ? (
          <Empty>No upstream servers yet.</Empty>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Endpoint</th>
                <th>Status</th>
                <th>Credential</th>
              </tr>
            </thead>
            <tbody>
              {data.map((upstream) => (
                <tr key={upstream.id}>
                  <td>
                    <Link to={`/upstreams/${upstream.id}`}>{upstream.name}</Link>
                  </td>
                  <td className="mono">{upstream.endpoint_url}</td>
                  <td>
                    <Badge value={upstream.status} />
                  </td>
                  <td>{upstream.credential_configured ? "bound" : "none"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
      {can.manage(current.role) && (
        <Section title="Register a server">
          <form onSubmit={create} className="stack">
            <label>
              Name
              <input required maxLength={200} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </label>
            <label>
              Endpoint URL (its origin must be in the gateway&apos;s approved destinations)
              <input
                required
                type="url"
                placeholder="https://mcp.vendor.example/mcp"
                value={form.endpoint_url}
                onChange={(e) => setForm({ ...form, endpoint_url: e.target.value })}
              />
            </label>
            <label>
              Reason
              <input required maxLength={500} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
            </label>
            <button type="submit" className="primary">
              Register (starts disabled)
            </button>
            <ErrorBanner error={formError} />
          </form>
        </Section>
      )}
    </>
  );
}

export function UpstreamDetail() {
  const { id = "" } = useParams();
  const { call, current } = useSession();
  const { data, error, reload } = useLoad(async () => {
    const upstream = (await call<Upstream>("GET", `/api/v1/upstream-servers/${id}`)).data;
    let credential: Credential | null = null;
    try {
      credential = (await call<Credential>("GET", `/api/v1/upstream-servers/${id}/credential`)).data;
    } catch (failure) {
      if (!(failure instanceof ApiError && failure.status === 404)) throw failure;
    }
    return { upstream, credential };
  }, [id, current.organization.id]);
  const [discovery, setDiscovery] = useState<unknown>(null);
  const [discoveryError, setDiscoveryError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  if (error) return <ErrorBanner error={error} />;
  if (!data) return <p>Loading…</p>;
  const { upstream, credential } = data;
  const manage = can.manage(current.role);
  const transition = (action: string) => async (reason: string) => {
    await call("POST", `/api/v1/upstream-servers/${id}/${action}`, { body: { reason }, ifMatch: upstream.revision });
    reload();
  };

  async function discover() {
    setBusy(true);
    setDiscoveryError(null);
    try {
      setDiscovery((await call("POST", `/api/v1/upstream-servers/${id}/discover-tools`)).data);
    } catch (failure) {
      setDiscoveryError(failure);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <p className="crumbs">
        <Link to="/upstreams">Upstreams</Link> /
      </p>
      <h1>
        {upstream.name} <Badge value={upstream.status} />
      </h1>
      <dl className="facts">
        <dt>Endpoint</dt>
        <dd className="mono">{upstream.endpoint_url}</dd>
        <dt>Registered</dt>
        <dd>
          <Time value={upstream.created_at} />
        </dd>
        <dt>Revision</dt>
        <dd>{upstream.revision}</dd>
      </dl>
      {upstream.status !== "revoked" && (
        <div className="row">
          {manage && upstream.status === "disabled" && <ReasonAction label="Enable" onSubmit={transition("enable")} />}
          {can.disable(current.role) && upstream.status === "active" && (
            <ReasonAction label="Disable" danger onSubmit={transition("disable")} confirmText="Calls to this server stop immediately." />
          )}
          {manage && (
            <ReasonAction label="Revoke" danger onSubmit={transition("revoke")} confirmText="Revocation is permanent." />
          )}
        </div>
      )}

      <Section
        title="Tool discovery"
        actions={
          manage &&
          upstream.status !== "revoked" && (
            <button type="button" className="primary" onClick={discover} disabled={busy}>
              {busy ? "Discovering…" : "Discover tools now"}
            </button>
          )
        }
      >
        <p className="muted">
          Discovery records each upstream tool definition as an untrusted proposal for review. It never approves or
          activates anything. If an approved tool changed, its version is quarantined.
        </p>
        <ErrorBanner error={discoveryError} />
        {discovery !== null && (
          <>
            <Json value={discovery} />
            <Link to={`/proposals?upstream=${id}`}>Review proposals →</Link>
          </>
        )}
      </Section>

      <CredentialSection upstream={upstream} credential={credential} onChange={reload} />
    </>
  );
}

function CredentialSection({
  upstream,
  credential,
  onChange,
}: {
  upstream: Upstream;
  credential: Credential | null;
  onChange: () => void;
}) {
  const { call, current } = useSession();
  const [form, setForm] = useState({
    kind: "bearer",
    secret_ref: "",
    header_name: "",
    token_url: "",
    client_id: "",
    scope: "",
    reason: "",
  });
  const [error, setError] = useState<unknown>(null);

  async function bind(event: FormEvent) {
    event.preventDefault();
    setError(null);
    const body: Record<string, unknown> = { kind: form.kind, secret_ref: form.secret_ref.trim(), reason: form.reason };
    if (form.kind === "header") body["header_name"] = form.header_name;
    if (form.kind === "oauth2_client_credentials") {
      body["oauth"] = { token_url: form.token_url, client_id: form.client_id, scope: form.scope || null };
    }
    try {
      await call("PUT", `/api/v1/upstream-servers/${upstream.id}/credential`, { body, ifMatch: upstream.revision });
      setForm({ ...form, secret_ref: "", reason: "" });
      onChange();
    } catch (failure) {
      setError(failure);
    }
  }

  return (
    <Section title="Upstream credential">
      <p className="muted">
        The gateway stores only a reference to a secret in your secret store (for example Vault). Agents never see it.
        References must be under <code>asg/{current.organization.id}/</code>.
      </p>
      {credential ? (
        <dl className="facts">
          <dt>Kind</dt>
          <dd>{credential.kind}</dd>
          <dt>Reference</dt>
          <dd className="mono">{credential.secret_ref}</dd>
          {credential.header_name && (
            <>
              <dt>Header</dt>
              <dd className="mono">{credential.header_name}</dd>
            </>
          )}
          <dt>Bound to</dt>
          <dd className="mono">{credential.destination}</dd>
          <dt>Since</dt>
          <dd>
            <Time value={credential.created_at} />
          </dd>
        </dl>
      ) : (
        <Empty>No credential bound: calls are sent without upstream authentication.</Empty>
      )}
      {can.manage(current.role) && upstream.status !== "revoked" && (
        <>
          {credential && (
            <ReasonAction
              label="Revoke credential"
              danger
              confirmText="The next call stops sending this secret."
              onSubmit={async (reason) => {
                await call("DELETE", `/api/v1/upstream-servers/${upstream.id}/credential`, {
                  body: { reason },
                  ifMatch: upstream.revision,
                });
                onChange();
              }}
            />
          )}
          <form onSubmit={bind} className="stack">
            <h3>{credential ? "Rotate (bind a new reference)" : "Bind a credential"}</h3>
            <label>
              Kind
              <select value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
                <option value="bearer">Bearer token</option>
                <option value="header">API key header</option>
                <option value="oauth2_client_credentials">OAuth 2.0 client credentials</option>
              </select>
            </label>
            <label>
              Secret reference
              <input
                required
                placeholder={`vault:asg/${current.organization.id}/billing#token`}
                value={form.secret_ref}
                onChange={(e) => setForm({ ...form, secret_ref: e.target.value })}
              />
            </label>
            {form.kind === "header" && (
              <label>
                Header name
                <input required placeholder="X-Api-Key" value={form.header_name} onChange={(e) => setForm({ ...form, header_name: e.target.value })} />
              </label>
            )}
            {form.kind === "oauth2_client_credentials" && (
              <>
                <label>
                  Token URL (must be an approved destination)
                  <input required type="url" value={form.token_url} onChange={(e) => setForm({ ...form, token_url: e.target.value })} />
                </label>
                <label>
                  Client ID
                  <input required value={form.client_id} onChange={(e) => setForm({ ...form, client_id: e.target.value })} />
                </label>
                <label>
                  Scope (optional)
                  <input value={form.scope} onChange={(e) => setForm({ ...form, scope: e.target.value })} />
                </label>
              </>
            )}
            <label>
              Reason
              <input required maxLength={500} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
            </label>
            <button type="submit" className="primary">
              Verify and bind
            </button>
            <ErrorBanner error={error} />
          </form>
        </>
      )}
    </Section>
  );
}
