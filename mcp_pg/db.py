"""Executors. Postgres via psycopg (production); SQLite for hermetic tests/demo."""

from typing import Protocol


class Executor(Protocol):
    def list_tables(self) -> list[str]: ...
    def describe(self, table: str) -> list[dict]: ...
    def run(self, sql: str, params: list, read_only: bool, timeout_ms: int, max_rows: int) -> dict: ...


class PostgresExecutor:
    def __init__(self, dsn: str):
        import psycopg

        self._psycopg = psycopg
        self.dsn = dsn

    def _conn(self):
        return self._psycopg.connect(self.dsn, autocommit=False)

    def list_tables(self):
        with self._conn() as c, c.cursor() as cur:
            cur.execute(
                "select table_name from information_schema.tables where table_schema='public' order by 1"
            )
            return [r[0] for r in cur.fetchall()]

    def describe(self, table):
        with self._conn() as c, c.cursor() as cur:
            cur.execute(
                "select column_name, data_type, is_nullable from information_schema.columns "
                "where table_schema='public' and table_name=%s order by ordinal_position",
                (table,),
            )
            return [{"column": a, "type": b, "nullable": cc == "YES"} for a, b, cc in cur.fetchall()]

    def run(self, sql, params, read_only, timeout_ms, max_rows):
        with self._conn() as c, c.cursor() as cur:
            cur.execute(f"SET LOCAL statement_timeout = {int(timeout_ms)}")
            if read_only:
                cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(sql, params or None)
            if cur.description:
                rows = cur.fetchmany(max_rows + 1)
                cols = [d.name for d in cur.description]
                return {
                    "columns": cols,
                    "rows": [list(r) for r in rows[:max_rows]],
                    "truncated": len(rows) > max_rows,
                }
            return {"rowcount": cur.rowcount}


class SqliteExecutor:
    def __init__(self, path: str):
        import sqlite3

        self._sqlite3, self.path = sqlite3, path

    def _conn(self):
        return self._sqlite3.connect(self.path)

    def list_tables(self):
        with self._conn() as c:
            return [r[0] for r in c.execute("select name from sqlite_master where type='table' order by 1")]

    def describe(self, table):
        with self._conn() as c:
            return [
                {"column": r[1], "type": r[2], "nullable": not r[3]}
                for r in c.execute(f'pragma table_info("{table}")')
            ]

    def run(self, sql, params, read_only, timeout_ms, max_rows):
        c = self._conn()
        try:
            if read_only:
                c.execute("pragma query_only=on")
            cur = c.execute(sql, params or [])
            if cur.description:
                rows = cur.fetchmany(max_rows + 1)
                return {
                    "columns": [d[0] for d in cur.description],
                    "rows": [list(r) for r in rows[:max_rows]],
                    "truncated": len(rows) > max_rows,
                }
            c.commit()
            return {"rowcount": cur.rowcount}
        finally:
            c.close()
