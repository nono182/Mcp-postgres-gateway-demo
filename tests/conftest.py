"""Tests run against a real, throwaway Postgres cluster (no mocks of SQL or permissions).

Set PG_BIN to the directory holding initdb/pg_ctl (default: /usr/lib/postgresql/16/bin).
Database tests are skipped when Postgres binaries are not available.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import psycopg
import pytest

ROOT = Path(__file__).resolve().parents[1]
PG_BIN = Path(os.environ.get("PG_BIN", "/usr/lib/postgresql/16/bin"))


@pytest.fixture
def anyio_backend():
    return "asyncio"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _as_pg_user(cmd: list[str]) -> list[str]:
    # initdb refuses to run as root; use the 'postgres' system user when we are root.
    if os.geteuid() == 0 and shutil.which("runuser"):
        return ["runuser", "-u", "postgres", "--", *cmd]
    return cmd


@pytest.fixture(scope="session")
def pg():
    if not (PG_BIN / "initdb").exists():
        pytest.skip("Postgres binaries not found (set PG_BIN)")
    tmp = Path(tempfile.mkdtemp(prefix="pgtest-"))
    data = tmp / "data"
    if os.geteuid() == 0:
        shutil.chown(tmp, "postgres")
    port = _free_port()
    subprocess.run(_as_pg_user([str(PG_BIN / "initdb"), "-D", str(data), "-U", "owner",
                                "--auth=trust", "-E", "UTF8"]),
                   check=True, capture_output=True)
    subprocess.run(_as_pg_user([str(PG_BIN / "pg_ctl"), "-D", str(data), "-l", str(tmp / "log"),
                                "-o", f"-p {port} -k {tmp} -c listen_addresses=127.0.0.1",
                                "-w", "start"]), check=True, capture_output=True)
    base = f"host=127.0.0.1 port={port} dbname=postgres"
    try:
        with psycopg.connect(f"{base} user=owner", autocommit=True) as conn:
            conn.execute("CREATE DATABASE demo")
        dsn = f"host=127.0.0.1 port={port} dbname=demo"
        with psycopg.connect(f"{dsn} user=owner", autocommit=True) as conn:
            conn.execute((ROOT / "scripts" / "roles.sql").read_text())
            conn.execute((ROOT / "gateway" / "schema.sql").read_text())
        yield {"owner": f"{dsn} user=owner", "app": f"{dsn} user=mcp_app",
               "approver": f"{dsn} user=mcp_approver"}
    finally:
        subprocess.run(_as_pg_user([str(PG_BIN / "pg_ctl"), "-D", str(data), "-m", "fast",
                                    "stop"]), capture_output=True, check=False)
        shutil.rmtree(tmp, ignore_errors=True)


@pytest.fixture
def fresh_db(pg):
    """Reset data before each test: deterministic ids, timestamps and seed rows."""
    with psycopg.connect(pg["owner"], autocommit=True) as conn:
        conn.execute("TRUNCATE audit_log, pending_actions, orders, customers RESTART IDENTITY")
        conn.execute((ROOT / "scripts" / "seed.sql").read_text())
        # spread order dates so "newest first" is well defined
        conn.execute("UPDATE orders SET created_at = now() - (10 - id) * interval '1 day'")
    return pg


def wait_until(fn, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if fn():
            return True
        time.sleep(0.05)
    return False
