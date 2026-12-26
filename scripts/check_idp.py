"""Preflight for a live sign-in: checks what MCP clients need, without any secret.

    python scripts/check_idp.py https://TENANT.eu.auth0.com/ [http://127.0.0.1:8000 PUBLIC_URL HOST]
"""

from __future__ import annotations

import sys

import httpx


def main(argv: list[str]) -> int:
    failures = 0

    def check(label: str, ok: bool, hint: str = "") -> None:
        nonlocal failures
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {label}" + (f" -> {hint}" if hint and not ok else ""))

    issuer = argv[0]
    try:
        r = httpx.get(issuer.rstrip("/") + "/.well-known/openid-configuration", timeout=10)
        r.raise_for_status()
        meta = r.json()
        keys = httpx.get(meta["jwks_uri"], timeout=10).json()["keys"]
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        check("identity provider reachable", False, f"{type(exc).__name__}: check the domain")
        return 1
    check("issuer matches exactly", meta.get("issuer") == issuer, f"got {meta.get('issuer')!r}")
    check("PKCE S256 advertised", "S256" in meta.get("code_challenge_methods_supported", []))
    check("asymmetric signing key", any(k.get("kty") in ("RSA", "EC") for k in keys))

    if len(argv) == 4:
        local, public_url, host = argv[1:]
        headers = {"Host": host, "Accept": "application/json, text/event-stream"}
        try:
            r = httpx.post(f"{local}/mcp", headers=headers, json={}, timeout=10)
            check("401 without a token", r.status_code == 401, f"got {r.status_code}")
            check("401 points to the metadata",
                  "resource_metadata=" in r.headers.get("www-authenticate", ""))
            prm = httpx.get(f"{local}/.well-known/oauth-protected-resource/mcp",
                            headers=headers, timeout=10).json()
        except (httpx.HTTPError, ValueError) as exc:
            check("server reachable", False, type(exc).__name__)
            return 1
        check("resource equals the public URL", prm.get("resource") == public_url)
        check("issuer listed first", prm.get("authorization_servers", [None])[0] == issuer)
        check("three scopes advertised", len(prm.get("scopes_supported") or []) == 3)
    return 1 if failures else 0


if __name__ == "__main__":
    if len(sys.argv) not in (2, 5):
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
