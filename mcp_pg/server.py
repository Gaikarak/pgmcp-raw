"""MCP server over stdio, speaking the protocol directly (spec rev 2025-06-18 subset):
initialize / notifications/initialized / ping / tools/list / tools/call.
Newline-delimited JSON-RPC 2.0. stdout carries ONLY protocol frames; logs go to stderr + audit file."""

import json
import os
import sys
import time

from . import jsonrpc as rpc
from .auth import Authenticator, Principal
from .db import Executor
from .sqlguard import SqlDenied, check

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED = {"2025-06-18", "2025-03-26", "2024-11-05"}

TOOLS = {
    "list_tables": {
        "scope": "schema:read",
        "description": "List tables you may access.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    "describe_table": {
        "scope": "schema:read",
        "description": "Columns of a table.",
        "inputSchema": {
            "type": "object",
            "properties": {"table": {"type": "string"}},
            "required": ["table"],
            "additionalProperties": False,
        },
    },
    "query": {
        "scope": "db:read",
        "description": "Run a read-only SELECT. Use $-free '?'/%s placeholders via params.",
        "inputSchema": {
            "type": "object",
            "properties": {"sql": {"type": "string"}, "params": {"type": "array"}},
            "required": ["sql"],
            "additionalProperties": False,
        },
    },
    "execute": {
        "scope": "db:write",
        "description": "Run INSERT/UPDATE/DELETE (UPDATE/DELETE need WHERE).",
        "inputSchema": {
            "type": "object",
            "properties": {"sql": {"type": "string"}, "params": {"type": "array"}},
            "required": ["sql"],
            "additionalProperties": False,
        },
    },
}


class Server:
    def __init__(self, db: Executor, auth: Authenticator, audit_path: str | None = None):
        self.db, self.auth, self.audit_path = db, auth, audit_path
        self.principal: Principal | None = None
        self.initialized = False

    # ---- audit -----------------------------------------------------------
    def audit(self, **ev):
        ev["ts"] = time.time()
        ev["principal"] = self.principal.name if self.principal else None
        if self.audit_path:
            with open(self.audit_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(ev) + "\n")

    # ---- dispatch --------------------------------------------------------
    def handle_line(self, line: str):
        try:
            msg = rpc.parse(line)
        except rpc.RpcError as e:
            return rpc.err(None, e.code, e.message)
        id_, method, params = msg.get("id"), msg["method"], msg.get("params") or {}
        is_notification = "id" not in msg
        try:
            result = self.dispatch(method, params)
        except rpc.RpcError as e:
            self.audit(method=method, outcome="error", code=e.code, message=e.message)
            return None if is_notification else rpc.err(id_, e.code, e.message, e.data)
        except Exception as e:  # never leak internals / never crash the loop
            self.audit(method=method, outcome="internal", message=type(e).__name__)
            return None if is_notification else rpc.err(id_, rpc.INTERNAL, "internal error")
        return None if is_notification else rpc.ok(id_, result)

    def dispatch(self, method, params):
        if method == "initialize":
            tok = (params.get("_meta") or {}).get("authToken") or os.environ.get("MCP_TOKEN")
            self.principal = self.auth.authenticate(tok)
            if not self.principal:
                self.audit(method=method, outcome="denied")
                raise rpc.RpcError(rpc.UNAUTHORIZED, "authentication required")
            want = params.get("protocolVersion")
            self.audit(method=method, outcome="ok")
            return {
                "protocolVersion": want if want in SUPPORTED else PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "pg-mcp-raw", "version": "0.1.0"},
            }
        if method == "notifications/initialized":
            self.initialized = True
            return None
        if method == "ping":
            return {}
        if not self.principal:
            raise rpc.RpcError(rpc.UNAUTHORIZED, "call initialize with credentials first")
        if method == "tools/list":
            # Least privilege: only advertise tools this principal may call.
            return {
                "tools": [
                    {"name": n, "description": t["description"], "inputSchema": t["inputSchema"]}
                    for n, t in TOOLS.items()
                    if t["scope"] in self.principal.scopes
                ]
            }
        if method == "tools/call":
            return self.call_tool(params.get("name"), params.get("arguments") or {})
        raise rpc.RpcError(rpc.METHOD_NOT_FOUND, f"method not found: {method}")

    # ---- tools -----------------------------------------------------------
    def _text(self, obj, is_error=False):
        return {"content": [{"type": "text", "text": json.dumps(obj, default=str)}], "isError": is_error}

    def call_tool(self, name, args):
        tool = TOOLS.get(name)
        if not tool:
            raise rpc.RpcError(rpc.INVALID_PARAMS, f"unknown tool: {name}")
        p = self.principal
        if tool["scope"] not in p.scopes:
            self.audit(method="tools/call", tool=name, outcome="forbidden")
            raise rpc.RpcError(rpc.FORBIDDEN, f"missing scope {tool['scope']}")
        extra = set(args) - set(tool["inputSchema"]["properties"])
        if extra or any(r not in args for r in tool["inputSchema"].get("required", [])):
            raise rpc.RpcError(rpc.INVALID_PARAMS, "arguments do not match inputSchema")
        allowed = set(p.tables) if p.tables is not None else None
        try:
            if name == "list_tables":
                t = [x for x in self.db.list_tables() if allowed is None or x in allowed]
                self.audit(method="tools/call", tool=name, outcome="ok")
                return self._text(t)
            if name == "describe_table":
                if allowed is not None and args["table"] not in allowed:
                    raise SqlDenied(f"table '{args['table']}' is not permitted for this principal")
                self.audit(method="tools/call", tool=name, outcome="ok", table=args["table"])
                return self._text(self.db.describe(args["table"]))
            mode = "read" if name == "query" else "write"
            tables = check(args["sql"], mode, allowed)
            res = self.db.run(args["sql"], args.get("params") or [], mode == "read", p.timeout_ms, p.max_rows)
            self.audit(method="tools/call", tool=name, outcome="ok", tables=tables, sql=args["sql"][:500])
            return self._text(res)
        except SqlDenied as e:
            # Tool-level failure: reported IN the result so the model can self-correct.
            self.audit(
                method="tools/call",
                tool=name,
                outcome="sql_denied",
                reason=str(e),
                sql=str(args.get("sql", ""))[:500],
            )
            return self._text({"error": str(e)}, is_error=True)

    def serve(self, inp=sys.stdin, out=sys.stdout):
        for line in inp:
            line = line.strip()
            if not line:
                continue
            resp = self.handle_line(line)
            if resp is not None:
                out.write(json.dumps(resp) + "\n")
                out.flush()


def main():
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--auth", required=True, help="principals JSON")
    ap.add_argument("--audit", default=None)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--postgres-dsn")
    g.add_argument("--sqlite")
    a = ap.parse_args()
    if a.postgres_dsn:
        from .db import PostgresExecutor

        db = PostgresExecutor(a.postgres_dsn)
    else:
        from .db import SqliteExecutor

        db = SqliteExecutor(a.sqlite)
    Server(db, Authenticator.from_file(a.auth), a.audit).serve()


if __name__ == "__main__":
    main()
