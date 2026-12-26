"""ASGI entry point: `uvicorn gateway.app:app --host 0.0.0.0 --port 8000`.

Environment (all required unless noted):
- DATABASE_URL    DSN for role mcp_app (read + insert requests/audit only)
- OAUTH_ISSUER    issuer of the access tokens, e.g. https://your-tenant.eu.auth0.com/
- OAUTH_AUDIENCE  audience the tokens must carry (this API's identifier)
- OAUTH_JWKS_URL  the issuer's public keys, e.g. https://your-tenant.eu.auth0.com/.well-known/jwks.json
- PUBLIC_URL      public URL of the MCP endpoint, e.g. https://mcp.example.com/mcp
- ALLOWED_HOSTS   comma-separated Host values the server receives (DNS-rebinding check);
                  LOCAL=1 instead for a local run only.

Unauthenticated requests get 401 with a pointer to the OAuth protected-resource metadata
(RFC 9728), so MCP clients such as claude.ai can start the sign-in on their own.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping

from mcp.server.auth.routes import (
    build_resource_metadata_url,
    create_protected_resource_routes,
)
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette

from .auth import ALL_SCOPES, SCOPE_READ, JWTVerifier
from .db import Database
from .tools import create_server

logging.getLogger("uvicorn.access").disabled = True


def _require(environ: Mapping[str, str], name: str) -> str:
    value = environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def advertise_scopes(app: Starlette, public_url: str, issuer: str) -> None:
    """List every scope in the protected-resource metadata, not only the mandatory one.

    The SDK publishes `required_scopes` there. MCP clients request what this document lists,
    so with `db:read` alone nobody could ever obtain `orders:request` or `pii:read`.
    Listing a scope grants nothing: the IdP only issues the ones the user is entitled to.
    """
    resource = AnyHttpUrl(public_url)
    path = build_resource_metadata_url(resource).path
    positions = [i for i, r in enumerate(app.router.routes) if getattr(r, "path", None) == path]
    if len(positions) != 1:
        raise RuntimeError(f"expected one metadata route at {path}, found {len(positions)}")
    app.router.routes[positions[0]] = create_protected_resource_routes(
        resource_url=resource, authorization_servers=[AnyHttpUrl(issuer)],
        scopes_supported=ALL_SCOPES)[0]


def build_app(environ: Mapping[str, str] = os.environ, *, verifier=None):
    db = Database(_require(environ, "DATABASE_URL"))
    issuer = _require(environ, "OAUTH_ISSUER")
    audience = _require(environ, "OAUTH_AUDIENCE")
    public_url = _require(environ, "PUBLIC_URL")
    if verifier is None:
        verifier = JWTVerifier(issuer=issuer, audience=audience,
                               jwks_url=_require(environ, "OAUTH_JWKS_URL"))
    auth = AuthSettings(issuer_url=issuer, resource_server_url=public_url,
                        required_scopes=[SCOPE_READ], validate_token_resource=False)

    hosts = [h.strip() for h in environ.get("ALLOWED_HOSTS", "").split(",") if h.strip()]
    if hosts:
        security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=hosts + [f"{h}:*" for h in hosts],
            allowed_origins=[f"https://{h}" for h in hosts] + ["https://claude.ai"],
        )
    elif environ.get("LOCAL") == "1":
        security = None
    else:
        raise RuntimeError("ALLOWED_HOSTS must list the public hostname(s); "
                           "set LOCAL=1 only for a local run.")

    server = create_server(db, auth=auth, token_verifier=verifier)
    app = server.streamable_http_app(stateless_http=True, json_response=True,
                                     transport_security=security)
    advertise_scopes(app, public_url, issuer)
    return app


app = build_app() if os.environ.get("DATABASE_URL") else None
