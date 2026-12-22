"""Scoped auth. Tokens are stored as SHA-256 hashes; comparison is constant-time.
Scopes: schema:read, db:read, db:write. Each principal also has a table allowlist."""

import hashlib
import hmac
import json
from dataclasses import dataclass


@dataclass(frozen=True)
class Principal:
    name: str
    scopes: frozenset
    tables: frozenset | None  # None = all tables
    max_rows: int = 500
    timeout_ms: int = 5000


def hash_token(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


class Authenticator:
    def __init__(self, principals: dict[str, Principal]):
        self._by_hash = principals

    @classmethod
    def from_file(cls, path: str) -> "Authenticator":
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
        ps = {}
        for p in cfg["principals"]:
            ps[p["token_sha256"]] = Principal(
                p["name"],
                frozenset(p["scopes"]),
                None if p.get("tables") is None else frozenset(p["tables"]),
                p.get("max_rows", 500),
                p.get("timeout_ms", 5000),
            )
        return cls(ps)

    def authenticate(self, token: str | None) -> Principal | None:
        if not token:
            return None
        h = hash_token(token)
        found = None
        for stored, p in self._by_hash.items():  # no early exit: constant-time-ish
            if hmac.compare_digest(stored, h):
                found = p
        return found
