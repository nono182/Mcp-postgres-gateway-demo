"""Human approval flow, with the approver database role."""

from __future__ import annotations

import psycopg
import pytest

from gateway.approvals import Refused, decide, list_pending, main
from gateway.db import Database

pytestmark = pytest.mark.anyio


def file_request(db_urls, order_id, frm, to, by="bob", expired=False):
    with psycopg.connect(db_urls["owner"], autocommit=True) as conn:
        return conn.execute(
            "INSERT INTO pending_actions (kind, target_id, payload, reason, requested_by, "
            "requested_client, expires_at) VALUES ('order_status', %s, %s, 'because reasons', "
            "%s, 'claude', now() + %s * interval '1 hour') RETURNING id",
            (order_id, psycopg.types.json.Jsonb({"from": frm, "to": to}), by,
             -1 if expired else 72)).fetchone()[0]


def one(db_urls, sql, params=()):
    with psycopg.connect(db_urls["owner"]) as conn:
        return conn.execute(sql, params).fetchone()


async def test_approve_applies_change_and_audits(fresh_db):
    rid = file_request(fresh_db, 3, "pending", "paid")
    db = Database(fresh_db["approver"])
    assert [r["id"] for r in await list_pending(db)] == [rid]
    res = await decide(db, rid, approver="alice", approve=True, note="bank confirmed")
    assert res["status"] == "approved"
    assert one(fresh_db, "SELECT status FROM orders WHERE id = 3")[0] == "paid"
    assert one(fresh_db, "SELECT status, decided_by, decision_note FROM pending_actions "
                         "WHERE id = %s", (rid,)) == ("approved", "alice", "bank confirmed")
    assert one(fresh_db, "SELECT actor, action, outcome FROM audit_log ORDER BY id DESC "
                         "LIMIT 1") == ("alice", "request_approved", "ok")


async def test_reject_leaves_order_untouched(fresh_db):
    rid = file_request(fresh_db, 3, "pending", "cancelled")
    res = await decide(Database(fresh_db["approver"]), rid, approver="alice", approve=False)
    assert res["status"] == "rejected"
    assert one(fresh_db, "SELECT status FROM orders WHERE id = 3")[0] == "pending"


async def test_requester_cannot_self_approve(fresh_db):
    rid = file_request(fresh_db, 3, "pending", "paid", by="bob")
    with pytest.raises(Refused, match="own request"):
        await decide(Database(fresh_db["approver"]), rid, approver="bob", approve=True)
    with pytest.raises(Refused, match="--by is required"):
        await decide(Database(fresh_db["approver"]), rid, approver="  ", approve=True)


async def test_decision_is_final(fresh_db):
    rid = file_request(fresh_db, 3, "pending", "paid")
    db = Database(fresh_db["approver"])
    await decide(db, rid, approver="alice", approve=False)
    with pytest.raises(Refused, match="already rejected"):
        await decide(db, rid, approver="alice", approve=True)
    with pytest.raises(Refused, match="does not exist"):
        await decide(db, 9999, approver="alice", approve=True)


async def test_expired_request_is_not_applied(fresh_db):
    rid = file_request(fresh_db, 3, "pending", "paid", expired=True)
    res = await decide(Database(fresh_db["approver"]), rid, approver="alice", approve=True)
    assert res["status"] == "expired"
    assert one(fresh_db, "SELECT status FROM orders WHERE id = 3")[0] == "pending"


async def test_order_changed_since_request_is_not_applied(fresh_db):
    rid = file_request(fresh_db, 3, "pending", "paid")
    with psycopg.connect(fresh_db["owner"], autocommit=True) as conn:
        conn.execute("UPDATE orders SET status = 'cancelled' WHERE id = 3")
    res = await decide(Database(fresh_db["approver"]), rid, approver="alice", approve=True)
    assert res["status"] == "failed" and "now 'cancelled'" in res["detail"]
    assert one(fresh_db, "SELECT status FROM orders WHERE id = 3")[0] == "cancelled"


def test_cli(fresh_db, monkeypatch, capsys):
    rid = file_request(fresh_db, 7, "paid", "shipped")
    monkeypatch.setenv("APPROVER_DATABASE_URL", fresh_db["approver"])
    assert main(["list"]) == 0
    assert f"#{rid} order 7 paid -> shipped" in capsys.readouterr().out
    assert main(["approve", str(rid), "--by", "bob"]) == 2  # bob filed it
    assert main(["approve", str(rid), "--by", "alice"]) == 0
    assert "approved" in capsys.readouterr().out
