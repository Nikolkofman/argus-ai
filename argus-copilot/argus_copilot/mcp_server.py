"""
Argus Copilot as an MCP server.

Exposes the Copilot's investigation tools over the Model Context Protocol, so any
MCP client (Claude Desktop, Claude Code, ...) can investigate ArgusEDR captures
directly, without going through the Copilot's own agent loop.

    python -m argus_copilot.mcp_server            # stdio transport

Tools: list_captures, list_flagged_processes, get_process_timeline, get_findings,
lookup_attack_technique, search_attack_techniques (when RAG is configured).
Prompt: investigate_process, the Copilot's investigation playbook.

Security: the server is read-only and only opens capture files inside
ARGUS_CAPTURE_DIR (default: this package's data/ folder). Paths are resolved and
checked, so "../" or absolute paths outside that folder are refused.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

try:  # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as _Server

from . import rag, tools
from .events import Capture, parse_file

DEFAULT_CAPTURE_DIR = Path(__file__).resolve().parents[1] / "data"
CAPTURE_SUFFIXES = {".ndjson", ".jsonl"}

mcp = _Server("argus-copilot")

_cache: dict[Path, tuple[float, Capture]] = {}


def capture_dir() -> Path:
    return Path(os.environ.get("ARGUS_CAPTURE_DIR", DEFAULT_CAPTURE_DIR)).resolve()


def _resolve(capture: str) -> Path:
    """Resolve a capture name to a file inside the capture dir, or raise ValueError."""
    root = capture_dir()
    path = (root / capture).resolve()
    if root != path and root not in path.parents:
        raise ValueError("Capture must be inside the capture directory.")
    if path.suffix not in CAPTURE_SUFFIXES or not path.is_file():
        raise ValueError(f"No capture named {capture!r}. Use list_captures.")
    return path


def _load(capture: str) -> Capture:
    path = _resolve(capture)
    mtime = path.stat().st_mtime
    hit = _cache.get(path)
    if hit and hit[0] == mtime:
        return hit[1]
    cap = parse_file(path)
    _cache[path] = (mtime, cap)
    return cap


def _safe(fn, *args: Any, **kwargs: Any) -> dict[str, Any]:
    try:
        return fn(*args, **kwargs)
    except ValueError as e:
        return {"error": str(e)}


@mcp.tool()
def list_captures() -> dict[str, Any]:
    """List the ArgusEDR capture files (NDJSON telemetry) available to investigate."""
    root = capture_dir()
    files = sorted(str(p.relative_to(root)) for p in root.rglob("*")
                   if p.suffix in CAPTURE_SUFFIXES and p.is_file())
    return {"capture_dir": str(root), "captures": files}


@mcp.tool()
def list_flagged_processes(capture: str) -> dict[str, Any]:
    """List the processes ArgusEDR flagged in a capture, worst severity first."""
    return _safe(lambda: {"capture": capture, "flagged": _load(capture).summary()})


@mcp.tool()
def get_process_timeline(capture: str, pid: int) -> dict[str, Any]:
    """Chronological API events for one process, with the injection chain
    (cross-process write, executable allocation, remote thread) already marked."""
    return _safe(lambda: tools.get_process_timeline(_load(capture), pid))


@mcp.tool()
def get_findings(capture: str, pid: int) -> dict[str, Any]:
    """Memory-scanner, YARA and PE-Sieve findings for one process."""
    return _safe(lambda: tools.get_findings(_load(capture), pid))


@mcp.tool()
def lookup_attack_technique(finding_type: str = "", technique_id: str = "") -> dict[str, Any]:
    """Map an ArgusEDR finding type (e.g. FINDING_PE_HOLLOWING) or a technique id
    (e.g. T1055.012) to MITRE ATT&CK, from the Copilot's curated map."""
    return tools.lookup_attack_technique(Capture(), finding_type, technique_id)


@mcp.tool()
def search_attack_techniques(query: str, k: int = 5) -> dict[str, Any]:
    """Semantic search over the full MITRE ATT&CK Enterprise catalogue. Results are
    similarity matches, not verified mappings. Needs ARGUS_RAG_DB_URL or ARGUS_RAG=memory."""
    status = rag.status()
    if not status["available"]:
        return {"available": False, "error": status["reason"]}
    return tools.search_attack_techniques(Capture(), query, k)


@mcp.prompt()
def investigate_process(capture: str, pid: int) -> str:
    """The Copilot's playbook for investigating one flagged process."""
    from .agent import SYSTEM_PROMPT
    return (f"{SYSTEM_PROMPT}\n\nInvestigate pid {pid} in capture {capture!r} using the "
            "argus-copilot tools, then write the report.")


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
