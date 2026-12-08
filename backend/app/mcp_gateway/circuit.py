"""Per-upstream circuit breaker (WP8.2).

After ``threshold`` consecutive *transport* failures (unreachable, timeout,
cut-off response) an upstream's circuit opens: calls fail fast before any
dispatch with ``UPSTREAM_CIRCUIT_OPEN``. After ``reset_seconds`` one trial
call is let through (half-open); success closes the circuit, failure reopens
it. Tool-level errors (``isError`` results, JSON-RPC errors) are the upstream
answering and never trip the breaker. State is per process.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

TRANSPORT_FAILURES = frozenset(
    {
        "UPSTREAM_NOT_DISPATCHED",
        "UPSTREAM_TIMEOUT",
        "UPSTREAM_RESPONSE_INCOMPLETE",
    }
)


@dataclass
class _State:
    failures: int = 0
    opened_at: float | None = None
    trial_in_flight: bool = False


class CircuitBreaker:
    def __init__(
        self,
        threshold: int,
        reset_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._threshold = threshold
        self._reset = reset_seconds
        self._clock = clock
        self._states: dict[str, _State] = {}

    def allow(self, key: str) -> bool:
        state = self._states.get(key)
        if state is None or state.opened_at is None:
            return True
        if self._clock() - state.opened_at < self._reset or state.trial_in_flight:
            return False
        state.trial_in_flight = True  # half-open: exactly one trial
        return True

    def record(self, key: str, *, transport_failure: bool) -> None:
        state = self._states.setdefault(key, _State())
        state.trial_in_flight = False
        if not transport_failure:
            self._states.pop(key, None)
            return
        state.failures += 1
        if state.opened_at is not None or state.failures >= self._threshold:
            state.opened_at = self._clock()

    def release(self, key: str) -> None:
        """A permitted call ended without reaching the upstream (no signal)."""
        state = self._states.get(key)
        if state is not None:
            state.trial_in_flight = False

    def is_open(self, key: str) -> bool:
        state = self._states.get(key)
        return state is not None and state.opened_at is not None
