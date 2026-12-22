"""Minimal JSON-RPC 2.0 framing + error codes. No SDK."""

import json

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL = (
    -32700,
    -32600,
    -32601,
    -32602,
    -32603,
)
UNAUTHORIZED, FORBIDDEN = -32001, -32002  # implementation-defined range


class RpcError(Exception):
    def __init__(self, code: int, message: str, data=None):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data


def ok(id_, result):
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def err(id_, code, message, data=None):
    e = {"code": code, "message": message}
    if data is not None:
        e["data"] = data
    return {"jsonrpc": "2.0", "id": id_, "error": e}


def parse(line: str):
    try:
        msg = json.loads(line)
    except json.JSONDecodeError as e:
        raise RpcError(PARSE_ERROR, f"parse error: {e.msg}") from None
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        raise RpcError(INVALID_REQUEST, "not a JSON-RPC 2.0 request")
    if "params" in msg and not isinstance(msg["params"], (dict, list)):
        raise RpcError(INVALID_REQUEST, "params must be object or array")
    return msg
