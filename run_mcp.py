#!/usr/bin/env python3
"""Launcher for the TRAP MCP server (see docs/mcp.md).

Run it as ``/usr/bin/python3 -I /opt/trap/run_mcp.py --config /etc/trap/trap.json``.
``-I`` makes Python ignore PYTHON* variables, the user's site-packages and the
caller's working directory; this file then puts only its own directory (the
root-owned, reviewed /opt/trap) in front of the import path. A ``defender``
folder planted wherever sudo is called from is never imported.
"""
import sys
from pathlib import Path

ROOT = str(Path(__file__).resolve().parent)
sys.path[:] = [ROOT] + [entry for entry in sys.path if entry not in ("", ".", ROOT)]

from defender.mcp.__main__ import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
