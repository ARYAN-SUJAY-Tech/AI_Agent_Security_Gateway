# ADR 0010: Control plane and tool definition integrity

- Status: Accepted
- Date: 8 December 2026
- Work packages: WP7.1 (upstream registry), WP7.2 (proposals, approval and
  pinning), WP7.3 (version lifecycle and mappings)

## Context

Before Milestone 7, onboarding a tool needed direct database edits. A tool's
definition (description and schemas) came from its upstream, and nothing
stopped that definition from changing after approval: a "rug pull". Nothing
bound an approval to what was actually reviewed, either. Upstream descriptions
are a known prompt-injection channel, and tool names can be chosen to look
like trusted tools.

## Decision

### Roles

The existing membership roles map onto the specification's governance roles,
so no role migration is needed:

| Role | Governance authority |
|---|---|
| `owner` | Everything below |
| `admin` (security admin) | Register, update and revoke upstreams; discover; create tools; propose and revoke versions; manage grants |
| `operator` (tool approver) | Approve, activate and roll back versions; enable and disable tools; disable an upstream (a restrictive emergency action) |
| `auditor` | Read-only, plus dry-run |

The `test_role_matrix_for_every_route` test encodes this matrix for every
route. Another tenant's identifiers return 404, and a forged
`X-Organization-ID` returns 403.

### Upstream registry

- `/api/v1/upstream-servers` provides create, read, update, enable, disable and
  revoke. Revocation is terminal.
- Destinations are checked against ADR 0007 when written, when enabled, and
  again at connect time.
- An endpoint can change only while the upstream is disabled, so where an
  active tool executes never changes underneath it.
- Mutable records expose `revision` as a strong ETag. Updates need `If-Match`
  (428 if missing, 412 if stale).
- Every change is audited with the actor, the before and after digests of
  the record, the changed fields, and the administrator's required reason.

### Proposals and pinning

- **Proposals.** Discovery (`POST …/discover-tools`, on demand, and a scheduled
  re-check every `TOOL_DRIFT_CHECK_INTERVAL_SECONDS`) follows pagination and
  stores each definition as an untrusted `tool_proposals` row.
- **Digest.** Each row is pinned by SHA-256 over canonical JSON of the name,
  description (NFC normalized, trimmed), input schema, output schema and
  annotations. Fields that are not pinned are ignored and never relayed.
- **Review flags (restrict-only, I-8).** Flags never approve anything:
  - suspicious description patterns: instruction override, system-prompt
    tags, concealment, credential extraction, tool-chaining directives,
    exfiltration, embedded URLs, encoded payloads, hidden or bidi characters;
  - name collisions, and look-alike names (a confusable skeleton with
    Cyrillic and Greek homoglyph folding);
  - non-ASCII names, untrusted annotations, and schemas the gateway would
    refuse.
- **Review view.** It shows the definition as data, with a JSON-pointer diff
  against the active pinned version, or else against the previous proposal.
- **Binding to the exact digest.** Creating a version must quote the
  proposal's digest, and approval must quote it again. A version is created
  only from a proposal of the tool's own upstream and upstream name.
- **Activation pin.** The version's digest must equal the definition the
  upstream was **most recently observed** serving. A changed upstream
  definition therefore can never become active without a new approved
  version. An old version cannot be revived once the upstream has moved on.
- **Drift.** Any change to a pinned field is treated as security-relevant. If
  it hits an active version, or an active tool vanishes from a complete
  listing, that version is quarantined at once. The quarantine is audited
  (system actor when scheduled) and `asg.alert.tool_quarantined` is logged.
  Quarantined versions never execute and cannot be re-activated.
- **Look-alike public names.** A public name that is confusable with an
  existing one is refused, because agents choose tools by name.
- **Annotations** such as `readOnlyHint` are stored and shown for review.
  They are never authorization input.
- **Separation of duties.** `GOVERNANCE_SEPARATE_APPROVER` takes
  `high_risk` (default), `always` or `never`; production refuses `never`. Under
  `high_risk`, the approver must be a different membership from the proposer
  for `high` and `critical` tools.

### Version lifecycle

- **States.** `proposed → approved → active → deprecated | quarantined →
  revoked`. A deprecated version can be re-activated (rollback) if its digest
  is still current.
- **Database enforcement.** The trigger `asg_tool_versions_guard` (migration
  0009) enforces:
  - the allowed transitions;
  - immutability of the pinned definition and the configuration;
  - immutability of an approval once recorded;
  - no deletion.

  The partial unique index `uq_tool_versions_one_active` allows at most one
  `active` version per tool.
- **Concurrency.** Transitions are conditional updates
  (`WHERE state = <expected>`), so concurrent approvals or activations produce
  exactly one winner.
- **Runtime.** It executes only when the tool is active, its upstream is
  active, and its pointer references a version in state `active`. It
  advertises the pinned description, never live upstream text.
- **Mappings.** The configuration is versioned. Each version names an
  `operation`; the mapping `operation → (permission, resource_type)` is stable
  per tool, and a conflicting re-mapping is refused (use a new operation
  name).
- **Resource extraction** is declarative:
  - `resource_id_pointer`, an RFC 6901 JSON Pointer of depth 8 or less, with
    no `-` or empty tokens; or
  - the legacy `resource_id_argument`.

  It must resolve to exactly one non-empty string. Missing, array, object or
  number values deny.
- **Dry run.** `POST /tools/{id}/dry-run` returns the decision, the reason
  code, the operation, the permission and the extracted resource for a given
  agent and arguments.
  - It uses the same evaluator as runtime and never contacts the upstream.
  - It writes one admin `tool.dry_run` audit event and no agent decision
    event.

### Grants

`/api/v1/agents/{id}/grants` creates allowlist or namespace grants, allow or
deny. Removal is `DELETE` with a reason, implemented as immediate expiry so
the record is kept.

## Consequences

- The specification's acceptance flow (register, discover, approve, activate,
  grant, invoke, roll back) runs through the API only:
  `test_admin_completes_the_full_lifecycle_through_apis_only`.
- Pre-0009 versions are backfilled as `active` or `approved` with no digest,
  and are not drift-checked. Once an upstream has been observed, activating
  such a version is refused (`DEFINITION_UNPINNED`). Migrate them by
  discovering and proposing a pinned version.
- Activating a version also enables the tool.
- Proposals accumulate, one per distinct digest, bounded by
  `TOOL_DISCOVERY_MAX_TOOLS` per discovery. Retention is M10 work.
- Discovery is a live outbound call made inside the admin request, bounded by
  the call deadline.
- Review flags are heuristics: they help a reviewer and are not a guarantee.
  M9A adds real content inspection.
- API path alignment with `docs/api-specification.md`:
  - **Matches:** `upstream-servers`, `discover-tools`, `DELETE` grant.
  - **Not implemented:** the planned connection-test endpoint.
  - **Changed:** proposals are readable by every role, because approvers must
    review them; the contract planned admin-only.
