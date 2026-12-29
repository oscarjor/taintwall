"""Zero-dependency JSON-RPC 2.0 MCP stdio server and transparent firewall proxy."""

from __future__ import annotations

from taintwall.mcp.proxy import TaintWallMCPProxy
from taintwall.mcp.server import TaintWallMCPServer

__all__ = ["TaintWallMCPProxy", "TaintWallMCPServer"]
