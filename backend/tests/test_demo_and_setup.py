"""The demo refuses real installations, and setup.sh writes a valid configuration."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from app.core.config import Settings
from app.demo import require_demo_environment

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    "environment",
    [{}, {"ASG_DEMO": "1", "APP_ENV": "production"}, {"APP_ENV": "local"}],
)
def test_demo_refuses_other_environments(
    monkeypatch: pytest.MonkeyPatch, environment: dict[str, str]
) -> None:
    for name in ("ASG_DEMO", "APP_ENV"):
        monkeypatch.delenv(name, raising=False)
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(SystemExit):
        require_demo_environment()


def test_demo_is_published_on_loopback_only() -> None:
    text = (ROOT / "compose.demo.yaml").read_text()
    published = [line for line in text.splitlines() if "ports:" in line]
    assert published == ['    ports: ["127.0.0.1:${ASG_DEMO_PORT:-8090}:8000"]']


def run_setup(directory: Path, answers: str) -> subprocess.CompletedProcess[str]:
    shutil.copy(ROOT / "setup.sh", directory / "setup.sh")
    return subprocess.run(
        ["bash", str(directory / "setup.sh"), "--no-start"],
        input=answers,
        capture_output=True,
        text=True,
        env={"PATH": os.environ["PATH"]},
    )


def read_env(directory: Path) -> dict[str, str]:
    lines = (directory / ".env").read_text().splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def test_setup_writes_a_valid_production_configuration(tmp_path: Path) -> None:
    result = run_setup(
        tmp_path,
        "Gateway.Acme.example\nhttps://mcp.vendor.example/ https://b.example:8443\n"
        "Acme; rm -rf /\nyou@acme.example\n",
    )
    assert result.returncode == 0, result.stderr
    assert "create-owner --organization Acme\\;\\ rm\\ -rf\\ / " in result.stdout
    assert stat.S_IMODE((tmp_path / ".env").stat().st_mode) == 0o600
    env = read_env(tmp_path)
    assert env["COMPOSE_FILE"] == "compose.yaml:compose.tls.yaml"
    assert len(env["POSTGRES_PASSWORD"]) == 64 and env["POSTGRES_PASSWORD"] not in result.stdout
    settings = Settings(
        _env_file=None,
        app_env=env["APP_ENV"],
        admin_login=env["ADMIN_LOGIN"],
        mcp_cursor_secret=env["MCP_CURSOR_SECRET"],
        mcp_allowed_hosts=json.loads(env["MCP_ALLOWED_HOSTS"]),
        mcp_allowed_origins=json.loads(env["MCP_ALLOWED_ORIGINS"]),
        upstream_allowed_destinations=json.loads(env["UPSTREAM_ALLOWED_DESTINATIONS"]),
        upstream_egress_proxy_url="http://egress-proxy:3128",
    )
    assert settings.app_env == "production"
    assert settings.mcp_allowed_hosts == ["gateway.acme.example"]

    before = (tmp_path / ".env").read_text()
    assert run_setup(tmp_path, "\n\nAcme\nyou@acme.example\n").returncode == 1
    assert (tmp_path / ".env").read_text() == before


def test_setup_without_a_domain_stays_local(tmp_path: Path) -> None:
    assert run_setup(tmp_path, "\n\nAcme\nyou@acme.example\n").returncode == 0
    env = read_env(tmp_path)
    assert (env["APP_ENV"], env["COMPOSE_FILE"]) == ("local", "compose.yaml")
    assert env["UPSTREAM_ALLOWED_DESTINATIONS"] == "[]"


@pytest.mark.parametrize(
    "answers",
    [
        "https://gateway.example\n\nAcme\nyou@acme.example\n",
        "\nhttp://plain.example\nAcme\nyou@acme.example\n",
        "\nhttps://a.example/path\nAcme\nyou@acme.example\n",
        '\nhttps://a.example"\nAcme\nyou@acme.example\n',
        "\n\nAcme\nnot-an-email\n",
        "\n\n",
    ],
)
def test_setup_refuses_bad_answers(tmp_path: Path, answers: str) -> None:
    assert run_setup(tmp_path, answers).returncode != 0
    assert not (tmp_path / ".env").exists()
