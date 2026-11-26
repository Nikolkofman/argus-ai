"""
Vector store for ATT&CK techniques: pgvector in production, in-memory for
tests and quick local runs. Both go through LangChain's `VectorStore` API, so
the agent tool does not care which one is behind it.
"""

from __future__ import annotations

from typing import Any, Optional

from langchain_core.documents import Document
from langchain_core.embeddings import Embeddings
from langchain_core.vectorstores import InMemoryVectorStore, VectorStore

from .attack_data import document_text
from .embeddings import embeddings_name

COLLECTION_PREFIX = "attack_techniques"


def collection_name(emb: Embeddings) -> str:
    # one collection per embedding model: vectors from different models are not comparable
    return f"{COLLECTION_PREFIX}__{embeddings_name(emb)}".replace("-", "_").replace(".", "_")


def to_documents(techniques: list[dict[str, Any]]) -> list[Document]:
    return [Document(
        page_content=document_text(t),
        metadata={"technique_id": t["id"], "name": t["name"], "url": t["url"],
                  "tactics": t["tactics"], "platforms": t["platforms"]},
        id=t["id"],
    ) for t in techniques]


def open_store(emb: Embeddings, db_url: Optional[str] = None,
               rebuild: bool = False) -> VectorStore:
    """pgvector when `db_url` is given (postgresql+psycopg://...), else in-memory."""
    if not db_url:
        return InMemoryVectorStore(emb)
    from langchain_postgres import PGVector  # optional dependency
    return PGVector(embeddings=emb, collection_name=collection_name(emb),
                    connection=db_url, use_jsonb=True,
                    pre_delete_collection=rebuild)


def index_techniques(store: VectorStore, techniques: list[dict[str, Any]],
                     batch_size: int = 128) -> int:
    docs = to_documents(techniques)
    for i in range(0, len(docs), batch_size):
        batch = docs[i:i + batch_size]
        store.add_documents(batch, ids=[d.id for d in batch])
    return len(docs)


def search(store: VectorStore, query: str, k: int = 5) -> list[dict[str, Any]]:
    """Top-k techniques for `query`, best first, with a similarity in [-1, 1]."""
    hits = store.similarity_search_with_score(query, k=k)
    is_distance = type(store).__name__ == "PGVector"   # pgvector returns cosine distance
    out = []
    for doc, score in hits:
        sim = 1.0 - score if is_distance else score
        md = doc.metadata
        out.append({"technique_id": md["technique_id"], "name": md["name"],
                    "tactics": md.get("tactics", []), "url": md.get("url", ""),
                    "similarity": round(float(sim), 4),
                    "excerpt": doc.page_content[:300]})
    return out
