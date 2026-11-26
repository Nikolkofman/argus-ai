"""
Retrieval over MITRE ATT&CK (RAG) for Argus Copilot.

The curated map in `mitre.py` covers the EDR's own finding types. This package
adds semantic search over the full ATT&CK Enterprise catalogue, so the agent can
look up the technique that best matches behaviour the curated map does not name.

Configuration (environment):
  ARGUS_RAG_DB_URL   postgresql+psycopg://user:pass@host/db  → pgvector store
  ARGUS_RAG=memory   build an in-memory index on first use (no database)
  ARGUS_EMBEDDINGS   fastembed (default) | hashing

With neither ARGUS_RAG_DB_URL nor ARGUS_RAG set, retrieval is off and the agent
is not offered the search tool.
"""

from __future__ import annotations

import os
from typing import Any, Optional

_STORE: Any = None


def status() -> dict[str, Any]:
    url = os.environ.get("ARGUS_RAG_DB_URL")
    mode = "pgvector" if url else ("memory" if os.environ.get("ARGUS_RAG") == "memory" else None)
    if mode is None:
        return {"available": False, "reason": "Set ARGUS_RAG_DB_URL or ARGUS_RAG=memory."}
    try:
        import langchain_core  # noqa: F401
        if mode == "pgvector":
            import langchain_postgres  # noqa: F401
    except ImportError as e:
        return {"available": False, "reason": f"Missing dependency: {e.name}. "
                                              "pip install -e '.[rag]'"}
    return {"available": True, "mode": mode,
            "embeddings": os.environ.get("ARGUS_EMBEDDINGS", "fastembed")}


def get_store() -> Any:
    """The configured store, opened (and for in-memory mode, built) once."""
    global _STORE
    if _STORE is None:
        from .attack_data import load_techniques
        from .embeddings import make_embeddings
        from .store import index_techniques, open_store
        emb = make_embeddings()
        url = os.environ.get("ARGUS_RAG_DB_URL")
        store = open_store(emb, url)
        if not url:
            index_techniques(store, load_techniques())
        _STORE = store
    return _STORE


def set_store(store: Optional[Any]) -> None:
    """Inject a store (tests) or reset with None."""
    global _STORE
    _STORE = store


def search_techniques(query: str, k: int = 5) -> list[dict[str, Any]]:
    from .store import search
    return search(get_store(), query, k=k)
