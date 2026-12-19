"""One-command demo (``compose.demo.yaml``). For evaluation on one machine only."""

from __future__ import annotations

import os


def require_demo_environment() -> None:
    """The demo ships in the image, so it must refuse to run anywhere else."""
    if os.environ.get("ASG_DEMO") != "1" or os.environ.get("APP_ENV") != "local":
        raise SystemExit(
            "The demo runs only through compose.demo.yaml (ASG_DEMO=1, APP_ENV=local)."
        )
