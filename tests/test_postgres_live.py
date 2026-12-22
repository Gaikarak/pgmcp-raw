"""The same guarantees, against a real PostgreSQL server (psycopg executor).

Skipped unless PG_DSN is set. CI runs it against a postgres service container; locally:
    PG_DSN=postgresql://postgres:postgres@localhost:5432/postgres python -m pytest tests/test_postgres_live.py -v
"""

import json
import os

import pytest
from mcp_pg.auth import hash_token
from test_protocol import Client, payload

PG_DSN = os.environ.get("PG_DSN")
pytestmark = pytest.mark.skipif(not PG_DSN, reason="PG_DSN not set (no live Postgres)")


@pytest.fixture
def pg(tmp_path):
    import psycopg

    with psycopg.connect(PG_DSN, autocommit=True) as c:
        c.execute("drop table if exists users, secrets")
        c.execute("create table users(id serial primary key, name text, email text)")
        c.execute("create table secrets(id serial primary key, v text)")
        c.execute("insert into users(name,email) values ('a','a@x'),('b','b@x'),('c','c@x')")
        c.execute("insert into secrets(v) values ('hunter2')")
    cfg = {
        "principals": [
            {
                "name": "reader",
                "token_sha256": hash_token("rt"),
                "scopes": ["schema:read", "db:read"],
                "tables": ["users"],
                "max_rows": 2,
            },
            {
                "name": "writer",
                "token_sha256": hash_token("wt"),
                "scopes": ["schema:read", "db:read", "db:write"],
                "tables": ["users"],
            },
        ]
    }
    (tmp_path / "auth.json").write_text(json.dumps(cfg))
    yield tmp_path
    with psycopg.connect(PG_DSN, autocommit=True) as c:
        c.execute("drop table if exists users, secrets")


def client(env, token):
    return Client(env, token, backend=["--postgres-dsn", PG_DSN])


def test_pg_scoped_reads_allowlist_and_row_cap(pg):
    c = client(pg, "rt")
    assert c.init()["result"]["serverInfo"]["name"] == "pg-mcp-raw"
    assert payload(c.tool("list_tables")) == ["users"]  # 'secrets' exists in the database but is invisible
    desc = payload(c.tool("describe_table", table="users"))
    assert [d["column"] for d in desc] == ["id", "name", "email"]
    res = payload(c.tool("query", sql="select name from users order by id"))
    assert len(res["rows"]) == 2 and res["truncated"] is True
    assert c.tool("query", sql="select * from secrets")["result"]["isError"] is True
    assert c.tool("describe_table", table="secrets")["result"]["isError"] is True
    c.close()


def test_pg_parameters_are_bound_not_interpolated(pg):
    c = client(pg, "rt")
    c.init()
    rows = payload(
        c.tool("query", sql="select * from users where name = %s", params=["a'; drop table users;--"])
    )["rows"]
    assert rows == []
    assert len(payload(c.tool("query", sql="select id from users"))["rows"]) == 2  # table still there
    c.close()


def test_pg_write_path_and_read_only_transaction_boundary(pg):
    from mcp_pg.db import PostgresExecutor

    w = client(pg, "wt")
    w.init()
    assert w.tool("execute", sql="delete from users")["result"]["isError"] is True
    out = payload(w.tool("execute", sql="update users set name=%s where id=%s", params=["z", 1]))
    assert out["rowcount"] == 1
    assert payload(w.tool("query", sql="select name from users where id=1"))["rows"] == [["z"]]
    w.close()
    # even with the SQL guard bypassed, a read-mode call runs in READ ONLY and cannot write
    ex = PostgresExecutor(PG_DSN)
    with pytest.raises(Exception, match="read-only"):
        ex.run("delete from users", [], True, 1000, 10)
    # statement_timeout is enforced by the database
    with pytest.raises(Exception, match="timeout"):
        ex.run("select pg_sleep(2)", [], True, 100, 10)
