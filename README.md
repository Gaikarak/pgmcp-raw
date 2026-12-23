# Raw MCP Server for Postgres (no SDK)

[![CI](https://github.com/Gaikarak/pgmcp-raw/actions/workflows/ci.yml/badge.svg)](https://github.com/Gaikarak/pgmcp-raw/actions/workflows/ci.yml)

> **Part of [concord-agent-platform](https://github.com/Gaikarak/concord-agent-platform)**: this component is composed with eight others into one durable, approval-gated agent platform ([live demo](https://concord-agent-platform.onrender.com)).

A Model Context Protocol server written directly against the JSON-RPC 2.0 wire format: stdio, newline-delimited frames, hand-rolled `initialize` / `ping` / `tools/list` / `tools/call`. Scoped auth and permissions on top.

## Architecture

```mermaid
sequenceDiagram
  participant C as Client (LLM host)
  participant S as server.py
  participant G as sqlguard
  participant D as Postgres (read-only tx)
  C->>S: initialize {_meta.authToken}
  S->>S: sha256(token) → principal (scopes, table allowlist, row/time limits)
  S-->>C: capabilities + serverInfo
  C->>S: tools/list
  S-->>C: only tools the principal's scopes allow
  C->>S: tools/call query {sql}
  S->>G: single stmt? SELECT only? tables ⊆ allowlist?
  G-->>S: ok / denied
  S->>D: SET TRANSACTION READ ONLY; statement_timeout; fetchmany(max_rows+1)
  S-->>C: result (isError=true on SQL denial so the model can self-correct)
```

**Permission model**: token → principal → `{scopes: schema:read | db:read | db:write, tables, max_rows, timeout_ms}`. Tokens stored as SHA-256, compared in constant time. Missing scope → JSON-RPC error `-32002`; SQL policy denial → tool result with `isError: true`. Every call is appended to an audit JSONL with the principal.

## What is verified (6 tests, all pass, over a real stdio subprocess)
Handshake and bad-auth · parse/invalid-request/method-not-found/invalid-params codes · scope-filtered `tools/list` · multi-statement, comment-smuggling, CTE-into-forbidden-table, PRAGMA, DELETE-through-read-tool all denied · injection-looking *data* passes as data via bound params · UPDATE/DELETE without `WHERE` blocked · audit records denials.

## Teardown

**What broke / what I learned**
* My first "attack" test (`… where name='x' -- ' ; drop table users`) failed, because the guard was right and my test was wrong: the comment swallows the payload, and the database sees the same harmless SELECT. Lesson: validate what the DB will *parse*, not what the string looks like.
* A regex/tokenizer SQL guard is a **tripwire, not a boundary**. The real boundary is a least-privilege DB role plus `SET TRANSACTION READ ONLY` (tested at the executor level: a write through the read path raises even if the guard is bypassed).

**Costs**: zero LLM spend. Latency is dominated by the DB; the protocol layer is a JSON parse and a hash.

**Scope**: a deliberately small, SDK-free implementation of the tools primitive over stdio. Postgres and SQLite executors sit behind one interface (the suite runs on SQLite locally, and CI also runs it against a real Postgres 16 service); point `--postgres-dsn` at a database with a least-privilege role for production use.

## Run
```
pip install -r requirements.txt && python -m pytest -q
python -m mcp_pg.server --auth principals.json --postgres-dsn postgresql://ro_user@host/db --audit audit.jsonl
```

## Evidence

- CI runs on every push and pull request on Python 3.11 and 3.12 (lint, format check, tests); the full test log is attached to each run. Status: the badge at the top of this page.
- [Recorded local run](docs/proof/test-run.txt) with the environment header: 6 passed, 3 skipped in 2.36s.
- [Log of the CI run](docs/proof/ci-run.txt), where `tests/test_postgres_live.py` runs against a real `postgres:16` service container (scoped reads, bound parameters, write path, the `READ ONLY` transaction boundary and `statement_timeout`). Those three tests skip locally unless `PG_DSN` is set.

<a href="https://github.com/Gaikarak"><img src="https://raw.githubusercontent.com/Gaikarak/relapse/main/docs/images/signature.svg" alt="Designed and developed by Ak" width="260"></a>
