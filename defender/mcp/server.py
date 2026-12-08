"""Minimal Model Context Protocol server over STDIO (JSON-RPC 2.0, one message per line).

Only what TRAP needs: ``initialize``, ``ping``, ``tools/list`` and ``tools/call``.
Standard library only, so it runs on the Defender without installing anything.
"""
from __future__ import annotations

import json
import sys
import traceback
from typing import Callable

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
MAX_LINE = 1 << 20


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


class Server:
    def __init__(self, name: str, version: str, tools: list, instructions: str = "", sanitize=None):
        self.name, self.version, self.instructions = name, version, instructions
        self.sanitize = sanitize or (lambda value: value)
        self.tools = {tool.name: tool for tool in tools}

    # ---------- one message ----------
    def handle(self, message: dict) -> dict | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error(None, -32600, "invalid request")
        method, ident = message.get("method"), message.get("id")
        if ident is None:  # notification (initialized, cancelled, ...): no reply
            return None
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        if method == "initialize":
            asked = params.get("protocolVersion")
            version = asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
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
            value = self.sanitize(tool.handler(arguments))
        except ToolError as exc:
            return _tool_error(self.sanitize(str(exc)))
        except Exception as exc:  # report, keep serving
            print(self.sanitize(traceback.format_exc()), file=sys.stderr)  # host log: no addresses either
            return _tool_error(f"{type(exc).__name__}: internal error")
        return {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False, default=str)}],
                "structuredContent": value, "isError": False}

    def safe_handle(self, message) -> dict | None:
        """handle() that can never end the STDIO session: any failure becomes a JSON-RPC error."""
        try:
            return self.handle(message)
        except Exception:
            print(self.sanitize(traceback.format_exc()), file=sys.stderr)
            ident = message.get("id") if isinstance(message, dict) else None
            return _error(ident if isinstance(ident, (str, int)) and not isinstance(ident, bool) else None,
                          -32603, "internal error")

    # ---------- STDIO loop ----------
    def serve(self, stdin=None, stdout=None) -> None:
        stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
        for line in stdin:
            if not line.strip():
                continue
            if len(line) > MAX_LINE:
                reply = _error(None, -32600, "message too large")
            else:
                try:
                    message = json.loads(line)
                except ValueError:
                    reply = _error(None, -32700, "parse error")
                else:
                    if isinstance(message, list):  # batches are not used by MCP hosts; answer each
                        replies = [r for r in (self.safe_handle(m) for m in message) if r is not None]
                        reply = replies or None
                    else:
                        reply = self.safe_handle(message)
            if reply is not None:
                stdout.write(json.dumps(reply, ensure_ascii=False, default=str) + "\n")
                stdout.flush()


def _result(ident, value: dict) -> dict:
    return {"jsonrpc": "2.0", "id": ident, "result": value}


def _error(ident, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": message}}


def _tool_error(message: str) -> dict:
    return {"content": [{"type": "text", "text": message}], "isError": True}
