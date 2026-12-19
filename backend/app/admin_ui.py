"""Serves the admin web UI (static single-page app) at ``/admin`` (ADR 0012).

The UI is a static React build shipped inside the gateway image; there is no
separate UI server. It authenticates administrators with the customer's own
OIDC provider (Authorization Code + PKCE, public client) and calls the same
control-plane API with a bearer token. All authorization stays on the server.

Every ``/admin`` response carries a strict Content-Security-Policy (no inline
scripts or styles, no framing, connections only to the gateway and the
identity provider) and other hardening headers. ``/admin/config.json`` tells
the UI how to reach the identity provider; it contains no secrets.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse, JSONResponse, Response

from app.core.config import Settings

_CANDIDATE_DIRS = (
    Path("/srv/asg/admin-ui"),  # container image
    Path(__file__).resolve().parents[2] / "admin-ui" / "dist",  # source checkout
)


def dist_dir(settings: Settings) -> Path | None:
    candidates = [Path(settings.admin_ui_dist)] if settings.admin_ui_dist else list(_CANDIDATE_DIRS)
    for candidate in candidates:
        if (candidate / "index.html").is_file():
            return candidate.resolve()
    return None


def _origin(url: str | None) -> str | None:
    if not url:
        return None
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}"


def content_security_policy(settings: Settings) -> str:
    # Built-in sign-in talks only to the gateway itself.
    identity_origins = (
        []
        if settings.admin_login == "local"
        else sorted(
            {
                origin
                for origin in [_origin(settings.admin_ui_authority or settings.admin_oidc_issuer)]
                + [_origin(source) for source in settings.admin_ui_connect_sources]
                if origin
            }
        )
    )
    connect = " ".join(["'self'", *identity_origins])
    return (
        "default-src 'none'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        f"connect-src {connect}; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'none'; "
        "object-src 'none'"
    )


def security_headers(settings: Settings) -> dict[str, str]:
    return {
        "Content-Security-Policy": content_security_policy(settings),
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    }


def build_router(settings: Settings) -> APIRouter:
    router = APIRouter(include_in_schema=False)
    headers = security_headers(settings)

    def respond(response: Response) -> Response:
        response.headers.update(headers)
        return response

    @router.api_route("/admin/config.json", methods=["GET", "HEAD"])
    async def ui_config() -> Response:
        if settings.admin_login == "local":
            return respond(
                JSONResponse(
                    {"configured": True, "mode": "local"}, headers={"Cache-Control": "no-store"}
                )
            )
        authority = settings.admin_ui_authority or settings.admin_oidc_issuer
        if not settings.admin_ui_client_id or not authority:
            return respond(
                JSONResponse(
                    {
                        "configured": False,
                        "code": "ADMIN_UI_NOT_CONFIGURED",
                        "hint": "Set ADMIN_LOGIN=local, or ADMIN_OIDC_* and ADMIN_UI_CLIENT_ID",
                    },
                    status_code=503,
                    headers={"Cache-Control": "no-store"},
                )
            )
        body: dict[str, Any] = {
            "configured": True,
            "mode": "oidc",
            "authority": authority,
            "client_id": settings.admin_ui_client_id,
            "scope": settings.admin_ui_scopes,
            "token": settings.admin_ui_token,
            "extra_query_params": settings.admin_ui_extra_auth_params,
            "redirect_path": "/admin/callback",
        }
        return respond(JSONResponse(body, headers={"Cache-Control": "no-store"}))

    @router.api_route("/admin", methods=["GET", "HEAD"])
    @router.api_route("/admin/{path:path}", methods=["GET", "HEAD"])
    async def ui(request: Request, path: str = "") -> Response:
        root = dist_dir(settings)
        if root is None:
            return respond(JSONResponse({"code": "ADMIN_UI_NOT_BUILT"}, status_code=404))
        if path:
            candidate = (root / path).resolve()
            if candidate.is_relative_to(root) and candidate.is_file():
                immutable = candidate.parent.name == "assets"
                return respond(
                    FileResponse(
                        candidate,
                        headers={
                            "Cache-Control": "public, max-age=31536000, immutable"
                            if immutable
                            else "no-cache"
                        },
                    )
                )
            if path.startswith("assets/"):
                return respond(JSONResponse({"code": "NOT_FOUND"}, status_code=404))
        # Client-side routes all serve the app shell.
        return respond(FileResponse(root / "index.html", headers={"Cache-Control": "no-cache"}))

    return router
