"""Human approval of change requests. Deliberately NOT an MCP tool: the AI can ask,
only a person with the approver database role can decide.

    python -m gateway.approvals list
    python -m gateway.approvals approve 12 --by "alice" [--note "checked with warehouse"]
    python -m gateway.approvals reject 12 --by "alice" --note "customer asked to wait"

Environment: APPROVER_DATABASE_URL (role mcp_approver).
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any

import anyio

from .db import Database, insert_audit
from .tools import TRANSITIONS


class Refused(Exception):
    pass


async def list_pending(db: Database) -> list[dict[str, Any]]:
    return await db.fetch(
        "SELECT id, target_id, payload, reason, requested_by, created_at, expires_at "
        "FROM pending_actions WHERE status = 'pending' ORDER BY id")


async def decide(db: Database, request_id: int, *, approver: str, approve: bool,
                 note: str | None = None) -> dict[str, Any]:
    approver = (approver or "").strip()
    if not approver:
        raise Refused("--by is required (who is deciding)")

    async def tx(conn):
        cur = await conn.execute(
            "SELECT id, kind, target_id, payload, requested_by, status, "
            "expires_at <= now() AS expired FROM pending_actions WHERE id = %s FOR UPDATE",
            (request_id,))
        req = await cur.fetchone()
        if req is None:
            raise Refused(f"request {request_id} does not exist")
        if req["status"] != "pending":
            raise Refused(f"request {request_id} is already {req['status']}")
        if approver == req["requested_by"]:
            raise Refused("the requester cannot approve their own request")

        async def close(status: str, outcome: str, detail: str) -> dict[str, Any]:
            await conn.execute(
                "UPDATE pending_actions SET status = %s, decided_by = %s, decided_at = now(), "
                "decision_note = %s WHERE id = %s", (status, approver, note, request_id))
            await insert_audit(conn, actor=approver, client_id="approval-cli",
                               action=f"request_{status}", args={"request_id": request_id},
                               outcome=outcome, detail=detail)
            return {"request_id": request_id, "status": status, "detail": detail}

        if req["expired"]:
            return await close("expired", "invalid", "request expired before decision")
        if not approve:
            return await close("rejected", "ok", "rejected by approver")

        change = req["payload"]
        cur = await conn.execute("SELECT status FROM orders WHERE id = %s FOR UPDATE",
                                 (req["target_id"],))
        order = await cur.fetchone()
        # The order may have moved since the request: re-check before applying.
        if order is None or order["status"] != change["from"] \
                or change["to"] not in TRANSITIONS.get(order["status"], ()):
            seen = order["status"] if order else "missing"
            return await close("failed", "invalid",
                               f"order is now '{seen}', expected '{change['from']}'; not applied")
        await conn.execute("UPDATE orders SET status = %s, updated_at = now() WHERE id = %s",
                           (change["to"], req["target_id"]))
        return await close("approved", "ok",
                           f"order {req['target_id']}: {change['from']} -> {change['to']}")

    return await db.write(tx)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m gateway.approvals")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    for name in ("approve", "reject"):
        p = sub.add_parser(name)
        p.add_argument("request_id", type=int)
        p.add_argument("--by", required=True)
        p.add_argument("--note")
    args = parser.parse_args(argv)
    db = Database(os.environ.get("APPROVER_DATABASE_URL", ""))

    async def run():
        if args.cmd == "list":
            for r in await list_pending(db):
                print(f"#{r['id']} order {r['target_id']} {r['payload']['from']} -> "
                      f"{r['payload']['to']} | by {r['requested_by']} | {r['reason']}")
            return 0
        try:
            res = await decide(db, args.request_id, approver=args.by,
                               approve=args.cmd == "approve", note=args.note)
        except Refused as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 2
        print(f"#{res['request_id']}: {res['status']} ({res['detail']})")
        return 0

    return anyio.run(run)


if __name__ == "__main__":
    raise SystemExit(main())
