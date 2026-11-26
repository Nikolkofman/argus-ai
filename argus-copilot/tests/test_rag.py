"""Tests for ATT&CK retrieval (RAG). Offline: hashing embeddings + in-memory store.

The pgvector test runs only when ARGUS_TEST_PG_URL points at a Postgres with the
vector extension (CI starts one as a service container).
"""

from __future__ import annotations

import math
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    import langchain_core  # noqa: F401
    HAVE_LC = True
except ImportError:
    HAVE_LC = False

from argus_copilot import rag  # noqa: E402
from argus_copilot.events import Capture  # noqa: E402
from argus_copilot.rag.attack_data import build_from_stix, document_text, load_techniques  # noqa: E402
from argus_copilot.tools import run_tool, tool_specs  # noqa: E402

HOLLOWING_QUERY = ("process started suspended, its main image unmapped from memory and "
                   "replaced with another executable before the thread resumes")


def _ap(tid, name, **extra):
    return {"type": "attack-pattern", "name": name,
            "external_references": [{"source_name": "mitre-attack", "external_id": tid,
                                      "url": f"https://attack.mitre.org/techniques/{tid}/"}],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "stealth"}],
            **extra}


class TestAttackData(unittest.TestCase):
    def test_build_from_stix_filters_and_names(self):
        bundle = {"objects": [
            {"type": "x-mitre-collection", "x_mitre_version": "99.0"},
            _ap("T1055", "Process Injection", description="Inject code. (Citation: Foo)"),
            _ap("T1055.012", "Process Hollowing", x_mitre_is_subtechnique=True,
                description="See [Process Injection](https://attack.mitre.org/techniques/T1055)."),
            _ap("T9999", "Old", revoked=True),
            _ap("T9998", "Deprecated", x_mitre_deprecated=True),
            {"type": "malware", "name": "not a technique"},
        ]}
        data = build_from_stix(bundle)
        self.assertEqual(data["attack_version"], "99.0")
        ids = [t["id"] for t in data["techniques"]]
        self.assertEqual(ids, ["T1055", "T1055.012"])
        hol = data["techniques"][1]
        self.assertEqual(hol["name"], "Process Injection: Process Hollowing")
        self.assertEqual(hol["description"], "See Process Injection.")
        self.assertEqual(data["techniques"][0]["description"], "Inject code.")
        self.assertIn("T1055.012", document_text(hol))

    def test_cached_catalogue_is_present(self):
        techniques = load_techniques()
        self.assertGreater(len(techniques), 500)
        by_id = {t["id"]: t for t in techniques}
        self.assertEqual(by_id["T1055.012"]["name"], "Process Injection: Process Hollowing")


@unittest.skipUnless(HAVE_LC, "langchain-core not installed")
class TestRetrieval(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from argus_copilot.rag.embeddings import HashingEmbeddings
        from argus_copilot.rag.store import index_techniques, open_store
        cls.emb = HashingEmbeddings()
        cls.store = open_store(cls.emb)
        index_techniques(cls.store, load_techniques())

    def test_hashing_embeddings_are_deterministic_and_normalised(self):
        a = self.emb.embed_query("remote thread injection")
        b = self.emb.embed_query("remote thread injection")
        self.assertEqual(a, b)
        self.assertAlmostEqual(math.sqrt(sum(x * x for x in a)), 1.0, places=6)

    def test_search_finds_hollowing(self):
        from argus_copilot.rag.store import search
        res = search(self.store, HOLLOWING_QUERY, k=3)
        self.assertEqual(res[0]["technique_id"], "T1055.012")
        self.assertGreaterEqual(res[0]["similarity"], res[-1]["similarity"])

    def test_tool_offered_only_when_configured(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertFalse(rag.status()["available"])
        with mock.patch.dict(os.environ, {"ARGUS_RAG": "memory"}, clear=True):
            self.assertTrue(rag.status()["available"])
        names = [t["name"] for t in tool_specs(include_rag=True)]
        self.assertIn("search_attack_techniques", names)
        self.assertNotIn("search_attack_techniques",
                         [t["name"] for t in tool_specs()])

    def test_tool_via_dispatch(self):
        rag.set_store(self.store)
        try:
            out = run_tool("search_attack_techniques",
                           {"query": HOLLOWING_QUERY, "k": 2}, Capture())
        finally:
            rag.set_store(None)
        self.assertEqual(len(out["results"]), 2)
        self.assertEqual(out["results"][0]["technique_id"], "T1055.012")
        self.assertIn("not a verified mapping", out["note"])

    def test_tool_rejects_empty_query(self):
        out = run_tool("search_attack_techniques", {"query": "  "}, Capture())
        self.assertIn("error", out)

    def test_mock_agent_uses_search_when_offered(self):
        from argus_copilot.agent import analyze_process
        from argus_copilot.events import parse_file
        from argus_copilot.llm import MockBackend
        cap = parse_file(Path(__file__).resolve().parents[1] / "data" / "remote_thread.ndjson")
        rag.set_store(self.store)
        try:
            with mock.patch.dict(os.environ, {"ARGUS_RAG": "memory"}):
                res = analyze_process(MockBackend(), cap, 4120)
        finally:
            rag.set_store(None)
        self.assertIn("search_attack_techniques", [t.name for t in res.tool_trace])
        self.assertIn("Related techniques (retrieved", res.report)
        self.assertEqual(res.classification["classification"], "malicious")


@unittest.skipUnless(HAVE_LC and os.environ.get("ARGUS_TEST_PG_URL"),
                     "set ARGUS_TEST_PG_URL to run against pgvector")
class TestPgvector(unittest.TestCase):
    def test_index_and_search(self):
        from argus_copilot.rag.embeddings import HashingEmbeddings
        from argus_copilot.rag.store import index_techniques, open_store, search
        store = open_store(HashingEmbeddings(), os.environ["ARGUS_TEST_PG_URL"], rebuild=True)
        self.assertGreater(index_techniques(store, load_techniques()), 500)
        res = search(store, HOLLOWING_QUERY, k=3)
        self.assertEqual(res[0]["technique_id"], "T1055.012")
        self.assertTrue(-1.0 <= res[0]["similarity"] <= 1.0)


if __name__ == "__main__":
    unittest.main()
