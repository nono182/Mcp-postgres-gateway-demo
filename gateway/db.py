"""Postgres access. One short connection per call (enough for a demo; swap in a pool for load).

- Reads run in a READ ONLY transaction with a statement timeout, on top of the database
  role having no UPDATE/DELETE rights at all (two independent barriers).
- All SQL is parameterised; no string is ever concatenated into a query.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

import psycopg
from psycopg.rows import dict_row

T = TypeVar("T")


class Database:
    def __init__(self, dsn: str, statement_timeout_ms: int = 3000):
        if not dsn:
            raise ValueError("a database DSN is required")
        self.dsn = dsn
        self.timeout_ms = int(statement_timeout_ms)

    async def _connect(self) -> psycopg.AsyncConnection:
        return await psycopg.AsyncConnection.connect(self.dsn, row_factory=dict_row,
                                                     connect_timeout=5)

    async def fetch(self, sql: str, params: tuple | dict = ()) -> list[dict[str, Any]]:
        async with await self._connect() as conn, conn.transaction():
            await conn.execute("SET TRANSACTION READ ONLY")
            await conn.execute(f"SET LOCAL statement_timeout = {self.timeout_ms}")
            cur = await conn.execute(sql, params)
            return await cur.fetchall()

    async def write(self, fn: Callable[[psycopg.AsyncConnection], Awaitable[T]]) -> T:
        """Run `fn(conn)` inside one read-write transaction (committed if fn returns)."""
        async with await self._connect() as conn, conn.transaction():
            await conn.execute(f"SET LOCAL statement_timeout = {self.timeout_ms}")
            return await fn(conn)


async def insert_audit(conn: psycopg.AsyncConnection, *, actor: str, client_id: str | None,
                       action: str, args: dict, outcome: str, detail: str | None = None) -> None:
    await conn.execute(
        "INSERT INTO audit_log (actor, client_id, action, args, outcome, detail) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (actor, client_id, action, psycopg.types.json.Jsonb(args), outcome,
         (detail or "")[:500] or None),
    )
