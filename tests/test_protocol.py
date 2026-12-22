import json
import os
import sqlite3
import subprocess
import sys
import pathlib
import pytest
from mcp_pg.auth import hash_token

ROOT = pathlib.Path(__file__).resolve().parents[1]


@pytest.fixture
def env(tmp_path):
    db = tmp_path / "t.db"
    c = sqlite3.connect(db)
    c.executescript(
        "create table users(id integer primary key, name text, email text);"
        "create table secrets(id integer primary key, v text);"
        "insert into users(name,email) values('a','a@x'),('b','b@x'),('c','c@x');"
        "insert into secrets(v) values('hunter2');"
    )
    c.commit()
    c.close()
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
    return tmp_path


class Client:
    def __init__(self, env, token, backend=None):
        e = {**os.environ, "PYTHONPATH": str(ROOT), "MCP_TOKEN": token or ""}
        self.p = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "mcp_pg.server",
                "--auth",
                str(env / "auth.json"),
                *(backend or ["--sqlite", str(env / "t.db")]),
                "--audit",
                str(env / "audit.jsonl"),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=e,
            cwd=ROOT,
        )
        self.n = 0

    def raw(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def call(self, method, params=None):
        self.n += 1
        return self.raw(
            json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}})
        )

    def tool(self, name, **args):
        return self.call("tools/call", {"name": name, "arguments": args})

    def init(self):
        r = self.call(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "t", "version": "0"},
            },
        )
        if "result" in r:
            self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
            self.p.stdin.flush()
        return r

    def close(self):
        self.p.stdin.close()
        self.p.wait(5)


def payload(r):
    return json.loads(r["result"]["content"][0]["text"])


def test_handshake_and_bad_auth(env):
    c = Client(env, "rt")
    r = c.init()
    assert (
        r["result"]["serverInfo"]["name"] == "pg-mcp-raw" and r["result"]["protocolVersion"] == "2025-06-18"
    )
    c.close()
    bad = Client(env, "nope")
    r = bad.init()
    assert r["error"]["code"] == -32001
    assert bad.call("tools/list")["error"]["code"] == -32001
    bad.close()


def test_protocol_errors(env):
    c = Client(env, "rt")
    c.init()
    assert c.raw("{not json")["error"]["code"] == -32700
    assert c.raw('{"jsonrpc":"1.0","method":"x"}')["error"]["code"] == -32600
    assert c.call("nope/method")["error"]["code"] == -32601
    assert c.tool("ghost")["error"]["code"] == -32602
    assert c.tool("query", sql="select 1", bogus=1)["error"]["code"] == -32602
    assert c.call("ping")["result"] == {}
    c.close()


def test_scoped_tool_listing_and_forbidden(env):
    r, w = Client(env, "rt"), Client(env, "wt")
    r.init()
    w.init()
    assert {t["name"] for t in r.call("tools/list")["result"]["tools"]} == {
        "list_tables",
        "describe_table",
        "query",
    }
    assert "execute" in {t["name"] for t in w.call("tools/list")["result"]["tools"]}
    assert r.tool("execute", sql="delete from users where id=1")["error"]["code"] == -32002
    r.close()
    w.close()


def test_read_rules_and_table_allowlist(env):
    c = Client(env, "rt")
    c.init()
    assert payload(c.tool("list_tables")) == ["users"]  # 'secrets' invisible
    res = payload(c.tool("query", sql="select name from users order by id"))
    assert len(res["rows"]) == 2 and res["truncated"] is True  # max_rows enforced
    for sql in [
        "select * from secrets",
        "select 1; drop table users",
        "delete from users where id=1",
        "select * from users /* x */ ; select 1",
        "with x as (select * from secrets) select * from x",
        "pragma table_info(users)",
    ]:
        r = c.tool("query", sql=sql)
        assert r["result"]["isError"] is True, sql
    # a trailing comment swallows the "attack": DB sees a harmless SELECT, guard agrees
    assert (
        payload(c.tool("query", sql="select * from users where name='x' -- ' ; drop table users"))["rows"]
        == []
    )
    # injection-looking *data* must not trip the guard
    assert (
        payload(
            c.tool("query", sql="select * from users where name = ?", params=["a'; drop table users;--"])
        )["rows"]
        == []
    )
    assert c.tool("describe_table", table="secrets")["result"]["isError"] is True
    c.close()


def test_write_requires_where_and_persists(env):
    c = Client(env, "wt")
    c.init()
    assert c.tool("execute", sql="delete from users")["result"]["isError"] is True
    assert c.tool("execute", sql="drop table users")["result"]["isError"] is True
    assert (
        payload(c.tool("execute", sql="update users set name=? where id=?", params=["z", 1]))["rowcount"] == 1
    )
    assert payload(c.tool("query", sql="select name from users where id=1"))["rows"] == [["z"]]
    c.close()
    audit = [json.loads(l) for l in (env / "audit.jsonl").read_text().splitlines()]
    assert any(a["outcome"] == "sql_denied" for a in audit) and all(
        a["principal"] for a in audit if a["method"] == "tools/call"
    )


def test_read_tool_cannot_write_even_if_guard_bypassed(env):
    from mcp_pg.db import SqliteExecutor

    ex = SqliteExecutor(str(env / "t.db"))
    with pytest.raises(Exception):
        ex.run("delete from users", [], True, 1000, 10)  # DB-level read-only is the real boundary
