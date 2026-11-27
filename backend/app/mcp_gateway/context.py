from __future__ import annotations

from contextvars import ContextVar, Token

from app.auth.principals import AgentPrincipal

_current_principal: ContextVar[AgentPrincipal | None] = ContextVar(
    "asg_mcp_agent_principal", default=None
)


def set_current_principal(principal: AgentPrincipal) -> Token[AgentPrincipal | None]:
    return _current_principal.set(principal)


def reset_current_principal(token: Token[AgentPrincipal | None]) -> None:
    _current_principal.reset(token)


def get_current_principal() -> AgentPrincipal:
    principal = _current_principal.get()
    if principal is None:
        raise RuntimeError("MCP request has no authenticated agent principal")
    return principal
