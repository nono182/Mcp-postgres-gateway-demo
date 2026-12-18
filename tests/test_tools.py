"""Tools against a real Postgres, through the in-memory MCP client."""

from __future__ import annotations

import json

import psycopg
import pytest
from mcp import Client

from gateway.auth import Principal
from gateway.db import Database
from gateway.tools import create_server

pytestmark = pytest.mark.anyio

READER = Principal("alice", "claude", frozenset({"db:read"}))
REQUESTER = Principal("bob", "claude", frozenset({"db:read", "orders:request"}))
PII = Principal("carol", "claude", frozenset({"db:read", "pii:read"}))


async def call(db_urls, who, name, args):
    server = create_server(Database(db_urls["app"]), principal=lambda: who)
    async with Client(server) as client:
        res = await client.call_tool(name, args)
    payload = None if res.is_error else json.loads(res.content[0].text)
    return res, payload


def audit_rows(db_urls):
    with psycopg.connect(db_urls["owner"]) as conn:
        return conn.execute("SELECT actor, action, outcome, detail, args FROM audit_log "
                            "ORDER BY id").fetchall()


def order_status(db_urls, oid):
    with psycopg.connect(db_urls["owner"]) as conn:
        return conn.execute("SELECT status FROM orders WHERE id = %s", (oid,)).fetchone()[0]


# --- access control ------------------------------------------------------------------

async def test_anonymous_refused_and_audited(fresh_db):
    res, _ = await call(fresh_db, None, "search_customers", {"query": "mart"})
    assert res.is_error and "Authentication required" in res.content[0].text
    assert audit_rows(fresh_db)[-1][:3] == ("anonymous", "search_customers", "denied")


async def test_missing_scope_refused_and_audited(fresh_db):
    res, _ = await call(fresh_db, READER, "request_order_status_change",
                        {"order_id": 3, "new_status": "paid", "reason": "customer paid by wire"})
    assert res.is_error and "orders:request" in res.content[0].text
    assert audit_rows(fresh_db)[-1][:3] == ("alice", "request_order_status_change", "denied")
    assert order_status(fresh_db, 3) == "pending"


# --- reads -----------------------------------------------------------------------------

async def test_search_masks_email_without_pii_scope(fresh_db):
    res, data = await call(fresh_db, READER, "search_customers", {"query": "MARTIN"})
    assert not res.is_error
    names = [c["name"] for c in data["customers"]]
    assert names == ["Boulangerie Martin", "Martinez & Sons"]
    assert data["customers"][0]["email"] == "c***@boulangerie-martin.example"
    row = audit_rows(fresh_db)[-1]
    assert row[:4] == ("alice", "search_customers", "ok", "2 rows")


async def test_search_shows_email_with_pii_scope(fresh_db):
    _, data = await call(fresh_db, PII, "search_customers", {"query": "martin"})
    assert data["customers"][0]["email"] == "contact@boulangerie-martin.example"


async def test_search_wildcards_are_literal(fresh_db):
    _, data = await call(fresh_db, READER, "search_customers", {"query": "%%"})
    assert data["customers"] == []
    _, data = await call(fresh_db, READER, "search_customers", {"query": "& s"})
    assert [c["name"] for c in data["customers"]] == ["Martinez & Sons"]


async def test_search_pagination(fresh_db):
    _, page1 = await call(fresh_db, READER, "search_customers", {"query": ".example", "limit": 2})
    assert len(page1["customers"]) == 2 and page1["next_offset"] == 2
    _, last = await call(fresh_db, READER, "search_customers",
                         {"query": ".example", "limit": 2, "offset": 4})
    assert len(last["customers"]) == 1 and last["next_offset"] is None


@pytest.mark.parametrize("args, message", [
    ({"query": "a"}, "query must be 2 to 60"),
    ({"query": "x" * 61}, "query must be 2 to 60"),
    ({"query": "mart", "limit": 26}, "limit must be between 1 and 25"),
    ({"query": "mart", "offset": 5000}, "offset must be between 0 and 1000"),
])
async def test_search_input_validation(fresh_db, args, message):
    res, _ = await call(fresh_db, READER, "search_customers", args)
    assert res.is_error and message in res.content[0].text
    assert audit_rows(fresh_db)[-1][2] == "invalid"


async def test_customer_summary(fresh_db):
    _, data = await call(fresh_db, READER, "get_customer_summary", {"customer_id": 1})
    assert data["customer"]["name"] == "Alpine Outdoor GmbH"
    assert data["orders_by_status"] == {"paid": 1, "shipped": 1}
    assert data["total_spent_cents"] == 174900
    assert [o["id"] for o in data["recent_orders"]] == [2, 1]
    res, _ = await call(fresh_db, READER, "get_customer_summary", {"customer_id": 999})
    assert res.is_error and "No customer with id 999" in res.content[0].text


async def test_list_orders_filters(fresh_db):
    _, data = await call(fresh_db, READER, "list_orders", {"status": "pending"})
    assert [o["id"] for o in data["orders"]] == [8, 5, 3]
    _, data = await call(fresh_db, READER, "list_orders", {"customer_id": 5})
    assert {o["status"] for o in data["orders"]} == {"paid", "pending"}
    res, _ = await call(fresh_db, READER, "list_orders", {"status": "lost"})
    assert res.is_error and "status must be one of" in res.content[0].text


# --- change requests -------------------------------------------------------------------

async def test_request_is_filed_not_applied(fresh_db):
    res, data = await call(fresh_db, REQUESTER, "request_order_status_change",
                           {"order_id": 3, "new_status": "paid",
                            "reason": "Customer sent proof of bank transfer"})
    assert not res.is_error
    assert data["status"] == "pending" and data["applied"] is False
    assert data["from"] == "pending" and data["to"] == "paid"
    assert order_status(fresh_db, 3) == "pending"  # nothing changed
    with psycopg.connect(fresh_db["owner"]) as conn:
        req = conn.execute("SELECT requested_by, requested_client, status FROM pending_actions"
                           ).fetchone()
    assert req == ("bob", "claude", "pending")


async def test_request_rejects_invalid_transition_and_duplicates(fresh_db):
    res, _ = await call(fresh_db, REQUESTER, "request_order_status_change",
                        {"order_id": 4, "new_status": "pending", "reason": "reopen this order please"})
    assert res.is_error and "allowed changes: none" in res.content[0].text
    ok, _ = await call(fresh_db, REQUESTER, "request_order_status_change",
                       {"order_id": 3, "new_status": "cancelled", "reason": "customer cancelled by mail"})
    assert not ok.is_error
    dup, _ = await call(fresh_db, REQUESTER, "request_order_status_change",
                        {"order_id": 3, "new_status": "paid", "reason": "customer paid after all"})
    assert dup.is_error and "already has a change request" in dup.content[0].text
    short, _ = await call(fresh_db, REQUESTER, "request_order_status_change",
                          {"order_id": 7, "new_status": "shipped", "reason": "ok"})
    assert short.is_error and "reason must be 10 to 500" in short.content[0].text


async def test_request_status_only_for_requester(fresh_db):
    _, data = await call(fresh_db, REQUESTER, "request_order_status_change",
                         {"order_id": 7, "new_status": "shipped", "reason": "parcel handed to DHL"})
    rid = data["request_id"]
    _, mine = await call(fresh_db, REQUESTER, "get_request_status", {"request_id": rid})
    assert mine["status"] == "pending" and mine["change"] == {"from": "paid", "to": "shipped"}
    res, _ = await call(fresh_db, READER, "get_request_status", {"request_id": rid})
    assert res.is_error and f"No request {rid} found for you" in res.content[0].text


async def test_bool_and_wrong_types_refused(fresh_db):
    for bad in (True, "1", 1.5):
        res, _ = await call(fresh_db, READER, "get_customer_summary", {"customer_id": bad})
        assert res.is_error, bad


# --- database barriers (independent of the Python checks) -------------------------------

def test_app_role_cannot_modify_business_data(fresh_db):
    with psycopg.connect(fresh_db["app"]) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE orders SET status = 'refunded' WHERE id = 1")
    with psycopg.connect(fresh_db["app"]) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("DELETE FROM audit_log")
    with psycopg.connect(fresh_db["app"]) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE pending_actions SET status = 'approved'")


async def test_reads_run_in_read_only_transaction(fresh_db):
    db = Database(fresh_db["owner"])  # even with a powerful role, fetch() cannot write
    with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        await db.fetch("UPDATE orders SET status = 'paid' WHERE id = 3 RETURNING id")
    assert order_status(fresh_db, 3) == "pending"


async def test_database_down_gives_clean_error(fresh_db):
    server = create_server(Database("host=127.0.0.1 port=1 dbname=x user=y"),
                           principal=lambda: READER)
    async with Client(server) as client:
        res = await client.call_tool("search_customers", {"query": "mart"})
    assert res.is_error
    text = res.content[0].text
    assert "unavailable" in text and "port=1" not in text and "Traceback" not in text


async def test_one_open_request_per_order_even_if_expired(fresh_db):
    with psycopg.connect(fresh_db["owner"], autocommit=True) as conn:
        conn.execute("INSERT INTO pending_actions (kind, target_id, payload, reason, requested_by,"
                     " expires_at) VALUES ('order_status', 3, '{\"from\": \"pending\", "
                     "\"to\": \"paid\"}', 'old request', 'dave', now() - interval '1 hour')")
    res, _ = await call(fresh_db, REQUESTER, "request_order_status_change",
                        {"order_id": 3, "new_status": "cancelled", "reason": "customer cancelled"})
    assert res.is_error and "approver must close it first" in res.content[0].text
    assert audit_rows(fresh_db)[-1][2] == "invalid"
