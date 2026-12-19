# ADR 0015: Reports are counted from the audit trail

- Status: Accepted
- Date: 19 December 2026
- Release: 1.2.0

## Context

The audit trail answers "what happened to this call". Administrators also need
"how are our agents doing" in a form they can show to others. NDJSON export
serves log systems, not people.

## Decision

- **One read-only endpoint**, `GET /api/v1/audit-events/summary`, counts audit
  rows with SQL on each request. There are no counters or rollup tables, so a
  report can't disagree with the trail.
- **Three results:** allowed, blocked and held for review. Held for review means
  `TOOL_QUARANTINED`: the refusal ends when someone reviews the tool. Each
  decision is counted once.
- **Bounded:** at most 92 days, tenant-scoped, ten agents and ten tools. The
  existing organization and time index serves the query.
- **Every role may read it**, as with audit search. It returns names and counts,
  never arguments or resource references.
- **The browser makes the PDF.** A print stylesheet turns the page into a
  report. The gateway gains no PDF library to patch, and the console no chart
  library: the charts are plain SVG under the same strict content policy.

## Consequences

- Very large trails make 90-day reports slower. If that matters, add a rollup
  table then.
- Emailing reports on a schedule would need a renderer and a mail server, so it
  is out of scope.
