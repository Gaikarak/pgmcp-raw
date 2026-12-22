"""Static SQL guard. DEFENCE IN DEPTH ONLY: the real boundary is a least-privilege
DB role + read-only transaction. This layer gives fast, readable denials and
per-table allowlists before a query ever reaches the database."""

import re

READ_FORBIDDEN = {
    "insert",
    "update",
    "delete",
    "drop",
    "alter",
    "create",
    "truncate",
    "grant",
    "revoke",
    "copy",
    "call",
    "do",
    "vacuum",
    "attach",
    "detach",
    "pragma",
    "set",
    "reset",
    "lock",
    "pg_sleep",
    "pg_read_file",
    "pg_ls_dir",
    "lo_import",
    "lo_export",
    "dblink",
    "into",
}
WRITE_ALLOWED_FIRST = {"insert", "update", "delete"}
ADMIN_FORBIDDEN = {
    "drop",
    "alter",
    "create",
    "truncate",
    "grant",
    "revoke",
    "copy",
    "call",
    "do",
    "attach",
    "detach",
    "pragma",
    "pg_read_file",
    "lo_import",
    "lo_export",
    "dblink",
}


class SqlDenied(Exception):
    pass


def _strip(sql: str) -> str:
    """Remove comments, blank out string/quoted-ident literals. Rejects unterminated ones."""
    out, i, n = [], 0, len(sql)
    while i < n:
        c = sql[i]
        if sql.startswith("--", i):
            j = sql.find("\n", i)
            i = n if j == -1 else j
            out.append(" ")
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            if j == -1:
                raise SqlDenied("unterminated block comment")
            i = j + 2
            out.append(" ")
        elif c in "'\"":
            j = i + 1
            while True:
                j = sql.find(c, j)
                if j == -1:
                    raise SqlDenied("unterminated quoted literal")
                if sql[j + 1 : j + 2] == c:  # doubled quote escape
                    j += 2
                    continue
                break
            out.append(" '' " if c == "'" else " " + sql[i + 1 : j].lower().replace(" ", "_") + " ")
            i = j + 1
        elif c == "$" and re.match(r"\$[A-Za-z_]*\$", sql[i:]):
            raise SqlDenied("dollar-quoting not allowed")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def check(sql: str, mode: str, allowed_tables: set[str] | None) -> list[str]:
    """mode: 'read' | 'write'.  Returns referenced tables. Raises SqlDenied."""
    clean = _strip(sql).strip().rstrip(";").strip()
    if ";" in clean:
        raise SqlDenied("multiple statements not allowed")
    words = re.findall(r"[a-z_][a-z0-9_$.]*", clean.lower())
    if not words:
        raise SqlDenied("empty statement")
    first = words[0]
    if mode == "read":
        if first not in ("select", "with"):
            raise SqlDenied(f"read tool only accepts SELECT/WITH, got {first.upper()}")
        bad = READ_FORBIDDEN.intersection(words)
        if bad:
            raise SqlDenied(f"forbidden keyword in read query: {sorted(bad)[0]}")
    else:
        if first not in WRITE_ALLOWED_FIRST:
            raise SqlDenied(f"write tool only accepts INSERT/UPDATE/DELETE, got {first.upper()}")
        bad = ADMIN_FORBIDDEN.intersection(words)
        if bad:
            raise SqlDenied(f"forbidden keyword: {sorted(bad)[0]}")
        if first in ("update", "delete") and "where" not in words:
            raise SqlDenied(f"{first.upper()} without WHERE is blocked")
    tables = []
    for m in re.finditer(r"\b(?:from|join|into|update)\s+([a-z_][a-z0-9_$.]*)", clean.lower()):
        tables.append(m.group(1).split(".")[-1])
    if allowed_tables is not None:
        for t in tables:
            if t not in allowed_tables:
                raise SqlDenied(f"table '{t}' is not permitted for this principal")
    return tables
