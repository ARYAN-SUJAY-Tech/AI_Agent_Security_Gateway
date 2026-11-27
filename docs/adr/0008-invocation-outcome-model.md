# ADR 0008: Invocation outcome model and bounded upstream responses

- Status: Accepted
- Date: 28 November 2026
- Work packages: WP6.1, WP6.3 (findings M6-F01, F02, F07, F08, F09, F11, F12, F16)

## Context

A tool call can change state upstream even when the gateway fails to record,
or even observe, the result. Before this ADR:

- a timeout or cancellation after the request was sent was recorded as
  `failure`;
- an outcome-write failure after upstream success told the agent the call
  had failed;
- nothing was persisted between the authorization decision and the send.

Separately, upstream responses were fully buffered and parsed before any size
check. The SDK client also replayed `tools/call` when it received an
`input_required` result, which is an automatic retry.

ADR 0002 keeps `audit_events` as the single source of truth for security
events and defers a `tool_invocations` table. This ADR keeps that decision.

## Decision

### Outcome states as append-only events

Each invocation is a sequence of `audit_events` rows that share one
`correlation_id`. No row is ever updated.

| Order | `event_type` | `outcome` | Meaning |
|---|---|---|---|
| 1 | `authorization.decision` | `success` / `denied` | Committed before anything else (I-5) |
| 2 | `tool.dispatch` | `success` | Committed **before** the upstream request is sent |
| 3 | `tool.execution` | `success` / `failure` / `unknown` | Terminal state |

`metadata.execution_state` holds the precise state:

| State | Meaning |
|---|---|
| `succeeded` | The upstream returned a complete result |
| `failed` | Only when non-execution or an upstream error is **established** (see below) |
| `outcome_unknown` | The upstream may have acted (see below) |
| `not_dispatched` | A pre-dispatch failure; no `tool.dispatch` row exists |

Cases where `failed` is established:
- a check refused the call before dispatch;
- the `tools/call` request never reached the upstream (connection refused);
- the upstream returned a well-formed JSON-RPC error;
- the upstream returned an `isError` tool result;
- the upstream returned an `input_required` result.

Cases that are `outcome_unknown`, because the upstream may have acted:
- a timeout, disconnect or cancellation after the request may have arrived;
- a response that was oversized, compressed, redirected or malformed.

Migration `0008` adds `unknown` to `ck_audit_events_outcome`, plus a partial
index on `tool.dispatch` events for the reconciler.

### Failure handling

- **Outcome-write failure.** The agent receives an outcome-unknown error that
  includes the correlation ID. `asg.alert.outcome_write_failed` is logged at
  CRITICAL level.
- **Dispatch-write failure.** The upstream is not called.
- **Cancellation after dispatch.** Recorded as `unknown` inside a shielded,
  time-bounded scope.

### Reconciler

`app/mcp_gateway/reconciler.py` appends a `tool.execution`/`unknown` event
(`RECONCILED_STALE_DISPATCH`) for each `tool.dispatch` that has no terminal
event after `INVOCATION_STALE_AFTER_SECONDS`.
- It runs in the application lifespan every
  `INVOCATION_RECONCILE_INTERVAL_SECONDS`.
- It holds a PostgreSQL transaction-scoped advisory lock, so several replicas
  cannot write duplicates.
- It looks back 7 days and processes batches of 500.

### Retries and idempotency

Calls are never retried. Idempotency keys are not supported until an upstream
declares support for them; that is a separately reviewed extension.

### Bounded responses

The gateway builds its own `httpx2` client and passes it to the SDK through
`streamable_http_client(http_client=...)`; no SDK internals are patched. Its
transport enforces the following:

- `Accept-Encoding: identity` is sent and any encoded body is refused, so
  counted bytes equal decoded bytes;
- body bytes are counted while streaming, for both JSON and SSE, and the
  exchange aborts at `MCP_MAX_RESPONSE_BYTES`;
- `Content-Length` is checked before the body is read, and response headers
  are bounded by `MCP_MAX_RESPONSE_HEADER_BYTES`;
- the SDK also limits each SSE event to the same size.

Deadlines and concurrency:
- one total deadline covers connect, handshake and call;
- waiting for a concurrency slot is bounded by that deadline, and the slot is
  released on every path.

The tool is called with `session.send_request(CallToolRequest)` rather than
`ClientSession.call_tool`. That way:
- the SDK cannot run its `input_required` retry loop;
- the SDK cannot fetch the upstream's own, untrusted output schema with an
  extra `tools/list`;
- an `input_required` result is rejected with a sanitized error.

The gateway validates output against the **approved** schema. A mismatch is
recorded as `succeeded` with reason `RESULT_WITHHELD_OUTPUT_SCHEMA`, and the
result is withheld from the agent.

## Consequences

- Operators can tell success, failure and unknown apart, and must handle
  `unknown` by checking with the upstream owner. The runbook covers this.
- Every result carries `_meta["io.asg/correlationId"]` for support and
  audit lookups.
- An invocation can produce up to three audit rows; storage planning should
  allow for that.
