"""End to end over HTTP: OAuth discovery, 401/403, a real tool call with the user's token."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import jwt
import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from gateway.app import build_app
from gateway.auth import ALL_SCOPES, JWTVerifier

pytestmark = pytest.mark.anyio
ISS = "https://idp.example/"
PUBLIC = "https://mcp.example.com/mcp"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def token(scope="db:read", aud=PUBLIC, sub="alice", kid=None):
    now = int(time.time())
    return jwt.encode({"iss": ISS, "aud": aud, "sub": sub, "iat": now, "exp": now + 600,
                       "azp": "claude", "scope": scope}, KEY, algorithm="RS256",
                      headers={"kid": kid} if kid else None)


def env(db_urls):
    return {"DATABASE_URL": db_urls["app"], "OAUTH_ISSUER": ISS, "OAUTH_AUDIENCE": PUBLIC,
            "OAUTH_JWKS_URL": "https://idp.example/jwks", "PUBLIC_URL": PUBLIC,
            "ALLOWED_HOSTS": "mcp.example.com"}


HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
           "MCP-Protocol-Version": "2025-06-18"}
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}


async def _client(app):
    transport = httpx.ASGITransport(app=app)
    return httpx.AsyncClient(transport=transport, base_url="https://mcp.example.com")


async def test_oauth_flow_end_to_end(fresh_db):
    verifier = JWTVerifier(issuer=ISS, audience=PUBLIC, key_resolver=lambda _t: KEY.public_key())
    app = build_app(env(fresh_db), verifier=verifier)
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            # 1. no token: 401 pointing to the protected-resource metadata (RFC 9728)
            r = await c.post("/mcp", headers=HEADERS, json=INIT)
            assert r.status_code == 401
            assert "resource_metadata=" in r.headers.get("www-authenticate", "")
            meta = await c.get("/.well-known/oauth-protected-resource/mcp")
            assert meta.status_code == 200
            assert meta.json()["authorization_servers"] == [ISS]
            assert meta.json()["resource"] == PUBLIC  # claude.ai needs an exact match
            assert meta.json()["scopes_supported"] == ALL_SCOPES
            # 2. token for another API, or a forged one: 401
            for bad in (token(aud="https://other.example/mcp"), "garbage"):
                r = await c.post("/mcp", headers={**HEADERS, "Authorization": f"Bearer {bad}"},
                                 json=INIT)
                assert r.status_code == 401
            # 3. valid token without the read scope: 403
            r = await c.post("/mcp", headers={**HEADERS,
                                              "Authorization": f"Bearer {token(scope='other')}"},
                             json=INIT)
            assert r.status_code == 403
            # 4. valid token: the tool sees WHO is calling (audit row carries the subject)
            auth = {**HEADERS, "Authorization": f"Bearer {token()}"}
            assert (await c.post("/mcp", headers=auth, json=INIT)).status_code == 200
            r = await c.post("/mcp", headers=auth, json={
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "search_customers", "arguments": {"query": "alpine"}}})
            assert r.status_code == 200 and "Alpine Outdoor GmbH" in r.text
            assert "o***@alpine-outdoor.example" in r.text
    with psycopg.connect(fresh_db["owner"]) as conn:
        assert conn.execute("SELECT actor, client_id, action, outcome FROM audit_log "
                            "ORDER BY id DESC LIMIT 1").fetchone() == \
            ("alice", "claude", "search_customers", "ok")


async def test_keys_fetched_from_the_idp_over_http(fresh_db):
    """The production path: no injected key, the JWKS is downloaded from the IdP."""
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
    body = json.dumps({"keys": [{**jwk, "kid": "k1", "use": "sig", "alg": "RS256"}]}).encode()

    class Jwks(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    idp = ThreadingHTTPServer(("127.0.0.1", 0), Jwks)
    threading.Thread(target=idp.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{idp.server_port}/jwks"
        app = build_app({**env(fresh_db), "OAUTH_JWKS_URL": url})
        async with app.router.lifespan_context(app), await _client(app) as c:
            for kid, status in (("k1", 200), ("unknown", 401)):
                auth = {**HEADERS, "Authorization": f"Bearer {token(kid=kid)}"}
                assert (await c.post("/mcp", headers=auth, json=INIT)).status_code == status
    finally:
        idp.shutdown()
        idp.server_close()


async def test_host_check(fresh_db):
    verifier = JWTVerifier(issuer=ISS, audience=PUBLIC, key_resolver=lambda _t: KEY.public_key())
    app = build_app(env(fresh_db), verifier=verifier)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="https://evil.example") as c:
            r = await c.post("/mcp", headers={**HEADERS, "Authorization": f"Bearer {token()}"},
                             json=INIT)
            assert r.status_code == 421


def test_configuration_is_required(fresh_db):
    e = env(fresh_db)
    for missing in ("DATABASE_URL", "OAUTH_ISSUER", "OAUTH_AUDIENCE", "PUBLIC_URL"):
        with pytest.raises(RuntimeError, match=missing):
            build_app({k: v for k, v in e.items() if k != missing})
    with pytest.raises(RuntimeError, match="ALLOWED_HOSTS"):
        build_app({k: v for k, v in e.items() if k != "ALLOWED_HOSTS"})
