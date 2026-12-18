"""MCP tools over the demo database.

Rules applied to every tool, in this order:
1. who is calling? (OAuth subject) — anonymous calls are refused;
2. does the token carry the scope this tool needs?
3. inputs validated before any query (types, ranges, lengths, allowed values);
4. bounded results (row caps, pagination), personal data masked unless `pii:read`;
5. one audit line per call, whatever the outcome (ok / denied / invalid / error).

Changes are never applied here: `request_order_status_change` only files a request that a
human approves or rejects with the separate approval CLI (gateway.approvals).
"""

from __future__ import annotations

import datetime as dt
import logging
from collections.abc import Awaitable, Callable
from typing import Annotated, Any

import psycopg
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from psycopg.types.json import Jsonb
from pydantic import Strict

from .auth import SCOPE_PII, SCOPE_READ, SCOPE_REQUEST, Principal, principal_from_token
from .db import Database, insert_audit

log = logging.getLogger("gateway")

ORDER_STATUSES = ("pending", "paid", "shipped", "delivered", "cancelled", "refunded")
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "pending": ("paid", "cancelled"),
    "paid": ("shipped", "refunded"),
    "shipped": ("delivered",),
    "delivered": (),
    "cancelled": (),
    "refunded": (),
}
MAX_LIMIT_CUSTOMERS = 25
MAX_LIMIT_ORDERS = 50
MAX_OFFSET = 1000
MAX_OPEN_REQUESTS_PER_USER = 20

# Strict ints: JSON true/false or "12" are refused instead of being coerced to 1/0/12.
Int = Annotated[int, Strict()]

INSTRUCTIONS = (
    "Read access to a demo customer/orders database, per signed-in user. Amounts are in "
    "cents. Order status changes can only be REQUESTED: a human must approve each request "
    "before anything changes. Never tell the user a change is done until "
    "get_request_status says 'approved'."
)


class InvalidInput(Exception):
    """Bad arguments: shown to the model as-is, logged as outcome 'invalid'."""


def _current_principal() -> Principal | None:
    return principal_from_token(get_access_token())


# --- helpers -------------------------------------------------------------------------

def mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    if not domain:
        return "***"
    return f"{local[:1]}***@{domain}"


def _int(name: str, value: Any, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidInput(f"{name} must be an integer")
    if not lo <= value <= hi:
        raise InvalidInput(f"{name} must be between {lo} and {hi}")
    return value


def _text(name: str, value: Any, lo: int, hi: int) -> str:
    if not isinstance(value, str):
        raise InvalidInput(f"{name} must be text")
    value = " ".join(value.split())
    if not lo <= len(value) <= hi:
        raise InvalidInput(f"{name} must be {lo} to {hi} characters")
    return value


def _like(term: str) -> str:
    """ILIKE pattern with the user's own wildcards neutralised."""
    return "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _audit_args(args: dict[str, Any]) -> dict[str, Any]:
    return {k: (v[:200] if isinstance(v, str) else v) for k, v in args.items()}


def _customer_row(row: dict[str, Any], pii: bool) -> dict[str, Any]:
    return {"id": row["id"], "name": row["name"],
            "email": row["email"] if pii else mask_email(row["email"]),
            "country": row["country"]}


def _order_row(row: dict[str, Any]) -> dict[str, Any]:
    return {"id": row["id"], "customer_id": row["customer_id"], "status": row["status"],
            "total_cents": row["total_cents"], "created_at": row["created_at"].isoformat()}


# --- server factory --------------------------------------------------------------------

def create_server(db: Database, *, principal: Callable[[], Principal | None] = _current_principal,
                  auth: AuthSettings | None = None, token_verifier=None) -> MCPServer:
    mcp = MCPServer("postgres-gateway-demo", instructions=INSTRUCTIONS, version="0.1.0",
                    auth=auth, token_verifier=token_verifier)

    async def guarded(action: str, scope: str, args: dict[str, Any],
                      body: Callable[[Principal], Awaitable[tuple[Any, str]]]) -> Any:
        who = principal()
        actor = who.subject if who else "anonymous"
        client = who.client_id if who else None

        async def audit(outcome: str, detail: str | None = None) -> None:
            try:
                await db.write(lambda c: insert_audit(c, actor=actor, client_id=client,
                                                      action=action, args=_audit_args(args),
                                                      outcome=outcome, detail=detail))
            except Exception:  # audit failure must be visible in logs, never silent
                log.exception("audit write failed for %s", action)
                raise ToolError("Service unavailable (audit log). Nothing was done.") from None

        if who is None:
            await audit("denied", "no authenticated user")
            raise ToolError("Authentication required.")
        if not who.has(scope):
            await audit("denied", f"missing scope {scope}")
            raise ToolError(f"Your access does not include '{scope}'. Ask an administrator.")
        try:
            result, detail = await body(who)
        except InvalidInput as exc:
            await audit("invalid", str(exc))
            raise ToolError(str(exc)) from None
        except ToolError:
            raise
        except Exception:
            log.exception("tool %s failed", action)
            await audit("error", "internal error")
            raise ToolError("The database is unavailable right now. Nothing was changed.") from None
        await audit("ok", detail)
        return result

    @mcp.tool()
    async def search_customers(query: str, limit: Int = 10, offset: Int = 0) -> dict[str, Any]:
        """Find customers by name or e-mail (case-insensitive, partial match).
        E-mails are masked unless your access includes personal data."""
        args = {"query": query, "limit": limit, "offset": offset}

        async def body(who: Principal):
            term = _text("query", query, 2, 60)
            lim = _int("limit", limit, 1, MAX_LIMIT_CUSTOMERS)
            off = _int("offset", offset, 0, MAX_OFFSET)
            rows = await db.fetch(
                "SELECT id, name, email, country FROM customers "
                "WHERE name ILIKE %(p)s OR email ILIKE %(p)s ORDER BY name, id "
                "LIMIT %(lim)s OFFSET %(off)s", {"p": _like(term), "lim": lim + 1, "off": off})
            more = len(rows) > lim
            items = [_customer_row(r, who.has(SCOPE_PII)) for r in rows[:lim]]
            return ({"customers": items, "next_offset": off + lim if more else None},
                    f"{len(items)} rows")

        return await guarded("search_customers", SCOPE_READ, args, body)

    @mcp.tool()
    async def get_customer_summary(customer_id: Int) -> dict[str, Any]:
        """One customer with order counts per status, total spent (paid, shipped and
        delivered orders, in cents) and the 5 most recent orders."""
        args = {"customer_id": customer_id}

        async def body(who: Principal):
            cid = _int("customer_id", customer_id, 1, 2_147_483_647)
            rows = await db.fetch("SELECT id, name, email, country FROM customers WHERE id = %s",
                                  (cid,))
            if not rows:
                raise InvalidInput(f"No customer with id {cid}.")
            counts = await db.fetch(
                "SELECT status, count(*)::int AS n, coalesce(sum(total_cents),0)::bigint AS cents "
                "FROM orders WHERE customer_id = %s GROUP BY status", (cid,))
            recent = await db.fetch(
                "SELECT id, customer_id, status, total_cents, created_at FROM orders "
                "WHERE customer_id = %s ORDER BY created_at DESC, id DESC LIMIT 5", (cid,))
            spent = sum(r["cents"] for r in counts if r["status"] in ("paid", "shipped", "delivered"))
            return ({"customer": _customer_row(rows[0], who.has(SCOPE_PII)),
                     "orders_by_status": {r["status"]: r["n"] for r in counts},
                     "total_spent_cents": int(spent),
                     "recent_orders": [_order_row(r) for r in recent]}, "1 customer")

        return await guarded("get_customer_summary", SCOPE_READ, args, body)

    @mcp.tool()
    async def list_orders(status: str | None = None, customer_id: Int | None = None,
                          limit: Int = 20, offset: Int = 0) -> dict[str, Any]:
        """List orders, newest first, optionally filtered by status and/or customer."""
        args = {"status": status, "customer_id": customer_id, "limit": limit, "offset": offset}

        async def body(who: Principal):
            if status is not None and status not in ORDER_STATUSES:
                raise InvalidInput(f"status must be one of {', '.join(ORDER_STATUSES)}")
            cid = None if customer_id is None else _int("customer_id", customer_id, 1, 2_147_483_647)
            lim = _int("limit", limit, 1, MAX_LIMIT_ORDERS)
            off = _int("offset", offset, 0, MAX_OFFSET)
            rows = await db.fetch(
                "SELECT id, customer_id, status, total_cents, created_at FROM orders "
                "WHERE (%(st)s::text IS NULL OR status = %(st)s) "
                "AND (%(cid)s::int IS NULL OR customer_id = %(cid)s) "
                "ORDER BY created_at DESC, id DESC LIMIT %(lim)s OFFSET %(off)s",
                {"st": status, "cid": cid, "lim": lim + 1, "off": off})
            more = len(rows) > lim
            items = [_order_row(r) for r in rows[:lim]]
            return ({"orders": items, "next_offset": off + lim if more else None},
                    f"{len(items)} rows")

        return await guarded("list_orders", SCOPE_READ, args, body)

    @mcp.tool()
    async def request_order_status_change(order_id: Int, new_status: str,
                                          reason: str) -> dict[str, Any]:
        """Ask for an order's status to change. NOTHING CHANGES NOW: the request waits for
        a human to approve or reject it (it expires after 72 hours). Allowed changes:
        pending→paid/cancelled, paid→shipped/refunded, shipped→delivered."""
        args = {"order_id": order_id, "new_status": new_status, "reason": reason}

        async def body(who: Principal):
            oid = _int("order_id", order_id, 1, 2_147_483_647)
            if new_status not in ORDER_STATUSES:
                raise InvalidInput(f"new_status must be one of {', '.join(ORDER_STATUSES)}")
            why = _text("reason", reason, 10, 500)
            rows = await db.fetch("SELECT id, status FROM orders WHERE id = %s", (oid,))
            if not rows:
                raise InvalidInput(f"No order with id {oid}.")
            current = rows[0]["status"]
            if new_status not in TRANSITIONS[current]:
                allowed = ", ".join(TRANSITIONS[current]) or "none"
                raise InvalidInput(f"Order {oid} is '{current}'; allowed changes: {allowed}.")
            open_rows = await db.fetch(
                "SELECT "
                " count(*) FILTER (WHERE target_id = %(oid)s)::int AS same_order, "
                " count(*) FILTER (WHERE requested_by = %(sub)s)::int AS mine "
                "FROM pending_actions WHERE status = 'pending' AND expires_at > now()",
                {"oid": oid, "sub": who.subject})
            if open_rows[0]["same_order"]:
                raise InvalidInput(f"Order {oid} already has a change request waiting for approval.")
            if open_rows[0]["mine"] >= MAX_OPEN_REQUESTS_PER_USER:
                raise InvalidInput("Too many requests waiting for approval; wait for decisions.")

            async def insert(conn):
                cur = await conn.execute(
                    "INSERT INTO pending_actions (kind, target_id, payload, reason, requested_by,"
                    " requested_client) VALUES ('order_status', %s, %s, %s, %s, %s) "
                    "RETURNING id, expires_at",
                    (oid, _json({"from": current, "to": new_status}), why, who.subject,
                     who.client_id))
                return await cur.fetchone()

            try:
                row = await db.write(insert)
            except psycopg.errors.UniqueViolation:
                raise InvalidInput(f"Order {oid} already has a change request waiting for a "
                                   "decision (an approver must close it first).") from None
            return ({"request_id": row["id"], "status": "pending", "applied": False,
                     "order_id": oid, "from": current, "to": new_status,
                     "expires_at": row["expires_at"].isoformat(),
                     "message": "Not applied. A human must approve this request."},
                    f"request {row['id']}")

        return await guarded("request_order_status_change", SCOPE_REQUEST, args, body)

    @mcp.tool()
    async def get_request_status(request_id: Int) -> dict[str, Any]:
        """Status of one of YOUR change requests (pending, approved, rejected, expired, failed)."""
        args = {"request_id": request_id}

        async def body(who: Principal):
            rid = _int("request_id", request_id, 1, 2**62)
            rows = await db.fetch(
                "SELECT id, target_id, payload, status, created_at, expires_at, decided_at, "
                "decision_note FROM pending_actions WHERE id = %s AND requested_by = %s",
                (rid, who.subject))
            if not rows:  # same answer for "missing" and "someone else's"
                raise InvalidInput(f"No request {rid} found for you.")
            r = rows[0]
            status = r["status"]
            if status == "pending" and r["expires_at"] <= dt.datetime.now(dt.timezone.utc):
                status = "expired"
            return ({"request_id": r["id"], "order_id": r["target_id"],
                     "change": r["payload"], "status": status,
                     "created_at": r["created_at"].isoformat(),
                     "decided_at": r["decided_at"].isoformat() if r["decided_at"] else None,
                     "note": r["decision_note"]}, status)

        return await guarded("get_request_status", SCOPE_READ, args, body)

    return mcp


def _json(value: dict) -> Jsonb:
    return Jsonb(value)
