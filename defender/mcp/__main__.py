"""Run the TRAP MCP server over STDIO.

    python3 -m defender.mcp --config /etc/trap/trap.json

An MCP host (Claude Desktop, Claude Code, Codex, Cursor, VS Code) starts this
command itself, usually through ``ssh`` to the Defender. See docs/mcp.md.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .server import Server
from .trap_tools import INSTRUCTIONS, TrapData, build_tools

VERSION = "1.0.0"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="TRAP read-only MCP server (STDIO)")
    parser.add_argument("--config", type=Path, default=Path("/etc/trap/trap.json"),
                        help="Dashboard config file (default /etc/trap/trap.json)")
    args = parser.parse_args(argv)
    if not args.config.is_file():
        print(f"missing config: {args.config}", file=sys.stderr)
        return 2
    data = TrapData(args.config)
    Server("trap", VERSION, build_tools(data), INSTRUCTIONS).serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
