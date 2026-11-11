# Engineering documentation

The Phase 1 design contract is maintained in these documents:

- [Architecture](architecture.md)
- [Requirements](requirements.md)
- [Security model](security-model.md)
- [Database schema](database-schema.md)
- [API specification](api-specification.md)
- [MCP integration](mcp-integration.md)
- [Phase 1 test plan](phase-1-test-plan.md)

Architecture decisions are recorded under [`adr/`](adr/). If an implementation
requires resolving an open security-sensitive decision, record it in an ADR
before relying on that decision in authorization or execution code.

Milestone 4 request authentication and tenant-scoping rationale: [ADR 0004](adr/0004-authentication-and-tenant-scoping.md).
