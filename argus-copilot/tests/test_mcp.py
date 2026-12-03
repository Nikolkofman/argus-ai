"""Tests for the MCP server. In-process (no subprocess, no network); skipped if
the `mcp` package is not installed."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from argus_copilot import mcp_server
    HAVE_MCP = True
except ImportError:
    HAVE_MCP = False


def _call(name: str, args: dict) -> dict:
    res = asyncio.run(mcp_server.mcp.call_tool(name, args))
    if hasattr(res, "content"):          # mcp 2.x: CallToolResult
        content = res.content
    elif isinstance(res, tuple):         # mcp 1.x: (content, structured)
        content = res[0]
    else:                                # mcp 1.x: list of content blocks
        content = res
    return json.loads(content[0].text)


@unittest.skipUnless(HAVE_MCP, "mcp not installed")
class TestMcpServer(unittest.TestCase):
    def test_exposes_expected_tools_and_prompt(self):
        tools = {t.name for t in asyncio.run(mcp_server.mcp.list_tools())}
        self.assertEqual(tools, {"list_captures", "list_flagged_processes", "get_process_timeline",
                                 "get_findings", "lookup_attack_technique",
                                 "search_attack_techniques"})
        prompts = {p.name for p in asyncio.run(mcp_server.mcp.list_prompts())}
        self.assertIn("investigate_process", prompts)

    def test_lists_only_capture_files(self):
        out = _call("list_captures", {})
        self.assertIn("remote_thread.ndjson", out["captures"])
        self.assertNotIn("attack_enterprise_techniques.json", out["captures"])

    def test_investigation_tools(self):
        flagged = _call("list_flagged_processes", {"capture": "remote_thread.ndjson"})["flagged"]
        self.assertEqual(flagged[0]["pid"], 4120)
        tl = _call("get_process_timeline", {"capture": "remote_thread.ndjson", "pid": 4120})
        self.assertTrue(tl["chain"]["thread"])
        self.assertTrue(_call("get_findings", {"capture": "remote_thread.ndjson", "pid": 4120})["findings"])

    def test_refuses_paths_outside_capture_dir(self):
        for bad in ("../../README.md", "/etc/passwd", "../pyproject.toml"):
            out = _call("get_findings", {"capture": bad, "pid": 1})
            self.assertIn("error", out, bad)

    def test_lookup_attack_technique(self):
        out = _call("lookup_attack_technique", {"technique_id": "T1055.012"})
        self.assertEqual(out["name"], "Process Injection: Process Hollowing")

    def test_search_reports_when_rag_is_off(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            out = _call("search_attack_techniques", {"query": "process hollowing"})
        self.assertFalse(out["available"])


if __name__ == "__main__":
    unittest.main()
