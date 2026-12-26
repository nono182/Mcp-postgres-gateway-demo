# MCP Postgres gateway — demo

A remote MCP server that lets Claude (or any MCP client) work with a company's Postgres
database **safely**: each person signs in with the company's own identity provider, the
AI can only read what that person's access allows, every call is audited, and any change
waits for a human to approve it.

This is a technical demonstration with fictional data, not a turnkey product. It shows
the pattern I deliver to clients, adapted each time to their schema, identity provider and
hosting.

## What it shows

| Concern | How it is handled |
|---|---|
| Who is calling? | OAuth 2.1 bearer tokens from the client's IdP (Auth0, Keycloak, Entra ID, Okta…). The server publishes its protected-resource metadata (RFC 9728) so MCP clients such as claude.ai can start the sign-in themselves. Tokens are checked for signature (asymmetric keys from the IdP's JWKS only), issuer, audience, expiry and subject. |
| What may they do? | Scopes: `db:read` to read, `pii:read` to see full e-mail addresses (masked otherwise), `orders:request` to file change requests. |
| Can the AI change data? | No. `request_order_status_change` only files a request. A person approves or rejects it with a separate CLI that the AI cannot reach; the requester cannot approve their own request; the order is re-checked at approval time. |
| Defence in depth | The server's database role has no UPDATE/DELETE rights at all; reads also run in READ ONLY transactions with a statement timeout; all SQL is parameterised; at most one open request per order (unique index). |
| Traceability | Append-only `audit_log`: one row per tool call and per decision, with the user's subject, the OAuth client, the arguments and the outcome (ok / denied / invalid / error). |
| Robustness | Strict input validation (types, ranges, allowed values, lengths), row caps and pagination, user wildcards neutralised in searches, clean error messages without internals. |
| Transport | Streamable HTTP, stateless; Host/Origin checks against DNS rebinding. |

## Tools

- `search_customers(query, limit, offset)`
- `get_customer_summary(customer_id)` — counts per status, total spent, last 5 orders
- `list_orders(status?, customer_id?, limit, offset)`
- `request_order_status_change(order_id, new_status, reason)` — files a request, applies nothing
- `get_request_status(request_id)` — only your own requests

Approval (people only):

```bash
python -m gateway.approvals list
python -m gateway.approvals approve 12 --by alice --note "bank confirmed"
python -m gateway.approvals reject 12 --by alice --note "customer asked to wait"
```

## Run it

1. Postgres: run `scripts/roles.sql`, set the two roles' passwords, then `gateway/schema.sql`
   and (optionally) `scripts/seed.sql`.
2. Identity provider: create an API whose identifier is your public MCP URL, with the
   scopes above; note its issuer and JWKS URL.
3. Copy `.env.example` to `.env`, fill it in, then:

```bash
pip install -r requirements.txt
uvicorn gateway.app:app --host 0.0.0.0 --port 8000 --no-access-log
```

A `Dockerfile` is included. Put the server behind HTTPS.

For a temporary live sign-in test from claude.ai in a GitHub Codespace (fictional data),
see `scripts/live_test.sh`; `scripts/check_idp.py` checks the identity provider's metadata.

## Tests

```bash
python -m pytest -q
```

43 tests run against a real, throwaway Postgres cluster (`PG_BIN` points to the Postgres
binaries; database tests are skipped if none are found): token checks (wrong audience,
issuer, expiry, forged `alg=none` and HS256 key-confusion tokens), scopes, masking,
validation, pagination, the database role's missing write rights, the read-only
transactions, the approval flow (self-approval, expiry, order changed meanwhile) and an
end-to-end HTTP test (401 with discovery metadata, 403 without scope, a real tool call
whose audit row carries the signed-in user).

## Limits (on purpose, for a demo)

- The approver's identity (`--by`) is declared, not authenticated: in production the
  approval step goes behind the client's own sign-in (an internal page or a Slack/Teams
  action) and the approver role is restricted.
- One connection per call; use a pool under load.
- Not tested here: a live sign-in from claude.ai against a real IdP (the HTTP flow is
  tested with locally signed tokens).

## Data and licence

All data in `scripts/seed.sql` is fictional. No licence is granted: all rights reserved.
