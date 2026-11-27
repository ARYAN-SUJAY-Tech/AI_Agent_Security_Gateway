import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

# Only identifiers, codes and counts; never arguments, results, URLs or secrets.
_SAFE_FIELDS = (
    "correlation_id",
    "request_id",
    "method",
    "path",
    "status_code",
    "duration_ms",
    "event",  # operational alert name, e.g. asg.alert.outcome_write_failed
    "reason_code",
    "execution_state",
    "count",
    "tool_id",
    "organization_id",
)


class JsonFormatter(logging.Formatter):
    """Emit compact JSON logs without serializing arbitrary request data."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key in _SAFE_FIELDS:
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        if record.exc_info:
            # Do not include exception messages: they may contain connection strings or secrets.
            payload["exception_type"] = (
                record.exc_info[0].__name__ if record.exc_info[0] else "Exception"
            )
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True)


def configure_logging(level: str) -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)

    # Avoid duplicate/default access logs that may include request details.
    logging.getLogger("uvicorn.access").disabled = True
