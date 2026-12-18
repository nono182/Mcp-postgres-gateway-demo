"""Token checks, without a database."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from gateway.auth import JWTVerifier, parse_scopes, principal_from_token

pytestmark = pytest.mark.anyio
ISS = "https://idp.example/"
AUD = "https://mcp.example/mcp"

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUB = KEY.public_key()
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_token(key=KEY, alg="RS256", **overrides) -> str:
    now = int(time.time())
    claims = {"iss": ISS, "aud": AUD, "sub": "user-1", "iat": now, "exp": now + 600,
              "azp": "claude", "scope": "db:read orders:request"}
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm=alg)


def verifier() -> JWTVerifier:
    return JWTVerifier(issuer=ISS, audience=AUD, key_resolver=lambda _t: PUB)


async def test_valid_token_gives_principal():
    tok = await verifier().verify_token(make_token())
    assert tok is not None and tok.subject == "user-1" and tok.client_id == "claude"
    assert tok.scopes == ["db:read", "orders:request"]
    who = principal_from_token(tok)
    assert who.has("db:read") and not who.has("pii:read")


@pytest.mark.parametrize("overrides", [
    {"aud": "https://other.example/mcp"},           # issued for another API
    {"iss": "https://evil.example/"},               # wrong issuer
    {"exp": int(time.time()) - 3600},               # expired
    {"sub": None},                                  # no subject
    {"sub": "  "},                                  # blank subject
])
async def test_bad_claims_rejected(overrides):
    assert await verifier().verify_token(make_token(**overrides)) is None


async def test_wrong_signature_rejected():
    assert await verifier().verify_token(make_token(key=OTHER_KEY)) is None


async def test_alg_none_rejected():
    now = int(time.time())
    unsigned = jwt.encode({"iss": ISS, "aud": AUD, "sub": "x", "iat": now, "exp": now + 60},
                          None, algorithm="none")
    assert await verifier().verify_token(unsigned) is None


async def test_hmac_with_public_key_rejected():
    """Classic key-confusion attack: sign HS256 with the public key as the secret."""
    pem = PUB.public_bytes(serialization.Encoding.PEM,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    now = int(time.time())
    b64 = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=")
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = b64(json.dumps({"iss": ISS, "aud": AUD, "sub": "x", "iat": now,
                           "exp": now + 60}).encode())
    sig = b64(hmac.new(pem, head + b"." + body, hashlib.sha256).digest())
    forged = (head + b"." + body + b"." + sig).decode()
    v = JWTVerifier(issuer=ISS, audience=AUD, key_resolver=lambda _t: pem)
    assert await v.verify_token(forged) is None


async def test_garbage_and_resolver_errors_rejected():
    assert await verifier().verify_token("not-a-jwt") is None

    def boom(_t):
        raise KeyError("unknown kid")
    v = JWTVerifier(issuer=ISS, audience=AUD, key_resolver=boom)
    assert await v.verify_token(make_token()) is None


def test_symmetric_algorithms_refused_at_setup():
    with pytest.raises(ValueError):
        JWTVerifier(issuer=ISS, audience=AUD, key_resolver=lambda _t: PUB,
                    algorithms=("HS256",))
    with pytest.raises(ValueError):
        JWTVerifier(issuer=ISS, audience=AUD)  # no JWKS and no resolver


def test_scope_formats():
    assert parse_scopes({"scope": "b a a"}) == ["a", "b"]
    assert parse_scopes({"scp": ["db:read", 3, "x"]}) == ["db:read", "x"]
    assert parse_scopes({"scp": "db:read pii:read"}) == ["db:read", "pii:read"]
    assert parse_scopes({}) == [] and parse_scopes({"scope": 5}) == []
