"""Run the TRAP MCP server over STDIO.

    /usr/bin/python3 -I /opt/trap/run_mcp.py --config /etc/trap/trap.json   (production, see run_mcp.py)

An MCP host (Claude Desktop, Claude Code, Codex, Cursor, VS Code) starts this
command itself, usually through ``ssh`` to the Defender. See docs/mcp.md.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .server import Server
from .trap_tools import INSTRUCTIONS, TrapData, build_tools, scrub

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
    Server("trap", VERSION, build_tools(data), INSTRUCTIONS, sanitize=scrub).serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
