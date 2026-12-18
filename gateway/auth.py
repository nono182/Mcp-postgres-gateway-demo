"""Per-user OAuth for the MCP server (resource-server side).

The server never handles passwords or issues tokens. Users sign in with the client's own
identity provider (Auth0, Keycloak, Entra ID, Okta, ...); the MCP client sends the access
token; this module checks it and turns it into a principal with scopes.

Checks on every request: signature (asymmetric keys from the IdP's JWKS only, so the
"alg=none" and HS/RS key-confusion tricks are refused), issuer, audience (the token must
have been issued for THIS server), expiry, and the presence of a subject.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

import anyio
import jwt
from mcp.server.auth.provider import AccessToken

ASYMMETRIC_ALGS = ("RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA")

# Scopes understood by the tools.
SCOPE_READ = "db:read"            # read business data
SCOPE_PII = "pii:read"            # see full e-mail addresses (masked otherwise)
SCOPE_REQUEST = "orders:request"  # create change requests (never applied without approval)
ALL_SCOPES = [SCOPE_READ, SCOPE_PII, SCOPE_REQUEST]


def parse_scopes(claims: dict[str, Any]) -> list[str]:
    """Scopes from `scope` (space separated, RFC 8693/9068) or `scp` (list or string)."""
    raw = claims.get("scope", claims.get("scp", []))
    if isinstance(raw, str):
        items = raw.split()
    elif isinstance(raw, (list, tuple)):
        items = [s for s in raw if isinstance(s, str)]
    else:
        items = []
    return sorted(set(items))


class JWTVerifier:
    """TokenVerifier for the MCP SDK, backed by PyJWT.

    `key_resolver(token) -> key` is injectable for tests; in production it is the IdP's
    JWKS (fetched and cached by PyJWKClient, refreshed when an unknown key id appears).
    """

    def __init__(self, *, issuer: str, audience: str, jwks_url: str | None = None,
                 key_resolver: Callable[[str], Any] | None = None,
                 algorithms: Sequence[str] = ("RS256", "ES256"), leeway: int = 30):
        bad = [a for a in algorithms if a not in ASYMMETRIC_ALGS]
        if bad:
            raise ValueError(f"only asymmetric algorithms are accepted, not {bad}")
        if key_resolver is None:
            if not jwks_url:
                raise ValueError("jwks_url or key_resolver is required")
            client = jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=3600, timeout=5)
            key_resolver = lambda tok: client.get_signing_key_from_jwt(tok).key
        self.issuer = issuer
        self.audience = audience
        self.algorithms = list(algorithms)
        self.leeway = leeway
        self._resolve = key_resolver

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            key = await anyio.to_thread.run_sync(self._resolve, token)
            claims = jwt.decode(
                token, key, algorithms=self.algorithms, audience=self.audience,
                issuer=self.issuer, leeway=self.leeway,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except (jwt.PyJWTError, ValueError, KeyError):
            return None  # never say why to the caller; the SDK answers 401
        subject = str(claims["sub"]).strip()
        if not subject:
            return None
        client_id = str(claims.get("azp") or claims.get("client_id") or subject)
        return AccessToken(
            token=token, client_id=client_id, scopes=parse_scopes(claims),
            expires_at=int(claims["exp"]), subject=subject, resource=self.audience,
            claims={"iss": claims["iss"]},
        )


@dataclass(frozen=True)
class Principal:
    subject: str
    client_id: str
    scopes: frozenset[str]

    def has(self, scope: str) -> bool:
        return scope in self.scopes


def principal_from_token(token: AccessToken | None) -> Principal | None:
    if token is None or not token.subject:
        return None
    return Principal(token.subject, token.client_id, frozenset(token.scopes))
