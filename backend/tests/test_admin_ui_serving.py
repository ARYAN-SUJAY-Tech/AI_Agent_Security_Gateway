"""Admin UI static serving, security headers and configuration (ADR 0012)."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.admin_ui import build_router, content_security_policy
from app.core.config import Settings


@pytest.fixture
def dist(tmp_path):
    root = tmp_path / "dist"
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text("<!doctype html><title>ASG admin</title>")
    (root / "assets" / "app-abc123.js").write_text("console.log('app')")
    (root / "favicon.svg").write_text("<svg/>")
    (tmp_path / "outside.txt").write_text("must never be served")
    return root


def client(dist, **overrides):
    values = {
        "app_env": "test",
        "admin_ui_dist": str(dist),
        "admin_oidc_issuer": "https://idp.example.com/oauth2/default",
        "admin_oidc_audience": "api://asg",
        "admin_oidc_jwks_url": "https://idp.example.com/oauth2/default/v1/keys",
        "admin_ui_client_id": "asg-admin-ui",
    }
    values.update(overrides)
    app = FastAPI()
    app.include_router(build_router(Settings(**values)))
    return TestClient(app)


def test_app_shell_and_client_side_routes(dist):
    c = client(dist)
    for path in ("/admin", "/admin/", "/admin/tools/123", "/admin/callback?code=x"):
        response = c.get(path)
        assert response.status_code == 200, path
        assert "ASG admin" in response.text
        assert response.headers["cache-control"] == "no-cache"


def test_hashed_assets_are_immutable_and_missing_assets_404(dist):
    c = client(dist)
    asset = c.get("/admin/assets/app-abc123.js")
    assert asset.status_code == 200
    assert "immutable" in asset.headers["cache-control"]
    assert c.get("/admin/assets/missing.js").status_code == 404


@pytest.mark.parametrize(
    "path",
    [
        "/admin/../outside.txt",
        "/admin/%2e%2e/outside.txt",
        "/admin/..%2foutside.txt",
        "/admin/assets/../../outside.txt",
    ],
)
def test_path_traversal_never_escapes_the_build(dist, path):
    response = client(dist).get(path)
    assert "must never be served" not in response.text


def test_every_admin_response_is_hardened(dist):
    c = client(dist, admin_ui_connect_sources=["https://oauth2.googleapis.com"])
    for path in ("/admin/", "/admin/assets/app-abc123.js", "/admin/config.json"):
        headers = c.get(path).headers
        csp = headers["content-security-policy"]
        assert "script-src 'self'" in csp and "'unsafe-inline'" not in csp
        assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
        assert "connect-src 'self' https://idp.example.com https://oauth2.googleapis.com" in csp
        assert headers["x-frame-options"] == "DENY"
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["referrer-policy"] == "no-referrer"


def test_ui_configuration_contains_no_secrets(dist):
    body = (
        client(dist, admin_ui_extra_auth_params={"audience": "api://asg"})
        .get("/admin/config.json")
        .json()
    )
    assert body == {
        "configured": True,
        "mode": "oidc",
        "authority": "https://idp.example.com/oauth2/default",
        "client_id": "asg-admin-ui",
        "scope": "openid profile email",
        "token": "access_token",
        "extra_query_params": {"audience": "api://asg"},
        "redirect_path": "/admin/callback",
    }


def test_local_sign_in_needs_no_identity_provider(dist):
    response = client(dist, admin_login="local").get("/admin/config.json")
    assert response.json() == {"configured": True, "mode": "local"}
    assert "connect-src 'self';" in response.headers["content-security-policy"]


def test_unconfigured_ui_explains_itself(dist):
    response = client(dist, admin_ui_client_id=None).get("/admin/config.json")
    assert response.status_code == 503
    assert response.json()["code"] == "ADMIN_UI_NOT_CONFIGURED"


def test_missing_build_returns_404(tmp_path):
    response = client(tmp_path / "nothing").get("/admin/")
    assert response.status_code == 404
    assert response.json() == {"code": "ADMIN_UI_NOT_BUILT"}


def test_csp_ignores_malformed_sources():
    csp = content_security_policy(
        Settings(app_env="test", admin_ui_connect_sources=["javascript:alert(1)", "not a url"])
    )
    assert "javascript" not in csp and "not a url" not in csp
