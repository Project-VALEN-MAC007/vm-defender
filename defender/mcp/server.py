"""Minimal Model Context Protocol server over STDIO (JSON-RPC 2.0, one message per line).

Only what TRAP needs: ``initialize``, ``ping``, ``tools/list`` and ``tools/call``.
Standard library only, so it runs on the Defender without installing anything.

Everything the caller sends is untrusted. Reading, decoding, parsing, handling
and encoding of each line happen inside one guard, so no input can end the
session without a JSON-RPC error, and nothing the caller wrote is echoed back
except a request id that passed ``valid_id`` (an integer, or a short plain
string the sanitizer leaves unchanged). Replies are strict JSON: no NaN or
Infinity, ASCII only.
"""
from __future__ import annotations

import json
import math
import re
import sys
import traceback
from typing import Callable

from ..rabbit_hole.redact import mask_addresses

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_LINE = 1 << 20
MAX_BATCH = 100
MAX_ID = 2 ** 53 - 1
ID_TEXT = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
INVALID_ID = object()


class ToolError(Exception):
    """A tool refused the call; the message is shown to the model as the result."""


class Tool:
    def __init__(self, name: str, description: str, schema: dict, handler: Callable[[dict], dict],
                 title: str | None = None):
        self.name, self.description, self.schema, self.handler = name, description, schema, handler
        self.title = title or name

    def listing(self) -> dict:
        return {"name": self.name, "title": self.title, "description": self.description,
                "inputSchema": self.schema,
                "annotations": {"title": self.title, "readOnlyHint": True, "destructiveHint": False,
                                "idempotentHint": True, "openWorldHint": False}}


def finite(value):
    """The value with every NaN or infinite float replaced by None (strict JSON)."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(k): finite(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [finite(v) for v in value]
    return value


class Server:
    def __init__(self, name: str, version: str, tools: list, instructions: str = "", sanitize=None):
        self.name, self.version, self.instructions = name, version, instructions
        self.sanitize = sanitize or (lambda value: value)
        self.tools = {tool.name: tool for tool in tools}

    # ---------- ids ----------
    def valid_id(self, ident):
        """The request id to echo, or INVALID_ID. Ids are caller text: only integers and short
        plain strings with no address in them (checked here, whatever sanitizer is set) are echoed."""
        if isinstance(ident, int) and not isinstance(ident, bool) and -MAX_ID <= ident <= MAX_ID:
            return ident
        if isinstance(ident, str) and ID_TEXT.fullmatch(ident) and mask_addresses(ident) == ident \
                and self.sanitize(ident) == ident:
            return ident
        return INVALID_ID

    # ---------- one message ----------
    def handle(self, message) -> dict | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error(None, -32600, "invalid request")
        if "id" not in message:  # notification (initialized, cancelled, ...): no reply
            return None
        ident = self.valid_id(message.get("id"))
        if ident is INVALID_ID:
            return _error(None, -32600, "invalid request id")
        method = message.get("method")
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        if method == "initialize":
            asked = params.get("protocolVersion")
            version = asked if isinstance(asked, str) and asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
            return _result(ident, {"protocolVersion": version,
                                   "capabilities": {"tools": {"listChanged": False}},
                                   "serverInfo": {"name": self.name, "version": self.version},
                                   "instructions": self.instructions})
        if method == "ping":
            return _result(ident, {})
        if method == "tools/list":
            return _result(ident, {"tools": [tool.listing() for tool in self.tools.values()]})
        if method == "tools/call":
            return _result(ident, self.call(params))
        return _error(ident, -32601, "method not found")  # the name is caller text: never echoed

    def call(self, params: dict) -> dict:
        name = params.get("name")
        tool = self.tools.get(name) if isinstance(name, str) else None
        if tool is None:
            return _tool_error("unknown tool")  # the name is caller text: never echoed
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            value = finite(self.sanitize(tool.handler(arguments)))
            text = json.dumps(value, ensure_ascii=True, allow_nan=False, default=str)
        except ToolError as exc:
            return _tool_error(self.sanitize(str(exc)))
        except Exception as exc:  # report, keep serving
            self._log()
            return _tool_error(f"{type(exc).__name__}: internal error")
        return {"content": [{"type": "text", "text": text}], "structuredContent": value, "isError": False}

    def _log(self) -> None:
        try:  # host log: no addresses either
            print(self.sanitize(traceback.format_exc()), file=sys.stderr)
        except Exception:
            pass

    # ---------- one line ----------
    def process(self, line) -> dict | list | None:
        """Decode, parse and answer one line. Never raises."""
        try:
            if isinstance(line, bytes):
                line = line.decode("utf-8", "replace")
            if not line.strip():
                return None
            try:
                message = json.loads(line)
            except (ValueError, RecursionError):
                return _error(None, -32700, "parse error")
            if isinstance(message, list):  # batches are not used by MCP hosts; answer each
                if not message:
                    return _error(None, -32600, "invalid request")  # JSON-RPC: an empty batch is an error
                if len(message) > MAX_BATCH:
                    return _error(None, -32600, "batch too large")  # refused whole, never cut silently
                replies = [r for r in (self.process_message(m) for m in message) if r is not None]
                return replies or None
            return self.process_message(message)
        except Exception:
            self._log()
            return _error(None, -32603, "internal error")

    def process_message(self, message) -> dict | None:
        try:
            return self.handle(message)
        except Exception:
            self._log()
            ident = self.valid_id(message.get("id")) if isinstance(message, dict) else INVALID_ID
            return _error(None if ident is INVALID_ID else ident, -32603, "internal error")

    def encode(self, reply) -> bytes:
        """Strict, ASCII-only JSON. A reply that cannot be encoded becomes an internal error."""
        try:
            return (json.dumps(finite(reply), ensure_ascii=True, allow_nan=False, default=str) + "\n").encode("ascii")
        except Exception:
            self._log()
            return (json.dumps(_error(None, -32603, "internal error")) + "\n").encode("ascii")

    # ---------- STDIO loop ----------
    def serve(self, stdin=None, stdout=None) -> None:
        stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
        reader = getattr(stdin, "buffer", stdin)    # bytes from real stdio, text from tests
        writer = getattr(stdout, "buffer", None)
        while True:
            try:
                line = reader.readline(MAX_LINE + 1)
            except Exception:
                self._log()
                return  # the pipe itself is broken: nothing more can be read
            if not line:
                return
            ending = b"\n" if isinstance(line, bytes) else "\n"
            if len(line) > MAX_LINE and not line.endswith(ending):
                while True:  # skip the rest of the oversized line, then keep serving
                    try:
                        rest = reader.readline(MAX_LINE)
                    except Exception:
                        return
                    if not rest or rest.endswith(ending):
                        break
                reply = _error(None, -32600, "message too large")
            else:
                reply = self.process(line)
            if reply is None:
                continue
            data = self.encode(reply)
            try:
                if writer is not None:
                    writer.write(data)
                    writer.flush()
                else:
                    stdout.write(data.decode("ascii"))
                    stdout.flush()
            except Exception:
                self._log()
                return  # the host closed its end


def _result(ident, value: dict) -> dict:
    return {"jsonrpc": "2.0", "id": ident, "result": value}


def _error(ident, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": message}}


def _tool_error(message: str) -> dict:
    return {"content": [{"type": "text", "text": message}], "isError": True}
