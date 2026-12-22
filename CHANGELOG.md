# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0]

- Raw MCP (JSON-RPC) server over Postgres and SQLite, no MCP SDK.
- Live Postgres tests (`tests/test_postgres_live.py`) run on CI against a `postgres:16` service and are skipped without `PG_DSN`.
- Unclosed file handles in the auth module fixed; recorded CI log in `docs/proof/ci-run.txt`.
- 9 tests in CI. Dependabot, CodeQL, security policy, contributing guide, templates and pre-commit added.
