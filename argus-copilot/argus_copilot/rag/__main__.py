"""
python -m argus_copilot.rag fetch                       # refresh data/attack_enterprise_techniques.json
python -m argus_copilot.rag index  --db URL [--rebuild]  # embed techniques into pgvector
python -m argus_copilot.rag search "query" [--db URL] [-k 5]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .attack_data import DATA_PATH, fetch_and_save, load_techniques
from .embeddings import embeddings_name, make_embeddings
from .store import collection_name, index_techniques, open_store, search


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m argus_copilot.rag")
    p.add_argument("--embeddings", choices=["fastembed", "hashing"],
                   default=os.environ.get("ARGUS_EMBEDDINGS", "fastembed"))
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("fetch", help="download ATT&CK STIX and rebuild the cached technique list")

    pi = sub.add_parser("index", help="embed all techniques into pgvector")
    pi.add_argument("--db", default=os.environ.get("ARGUS_RAG_DB_URL"), required=False)
    pi.add_argument("--rebuild", action="store_true", help="drop and recreate the collection")

    ps = sub.add_parser("search", help="query the index")
    ps.add_argument("query")
    ps.add_argument("--db", default=os.environ.get("ARGUS_RAG_DB_URL"))
    ps.add_argument("-k", type=int, default=5)

    a = p.parse_args(argv)

    if a.cmd == "fetch":
        data = fetch_and_save()
        print(f"ATT&CK v{data['attack_version']}: {len(data['techniques'])} techniques → {DATA_PATH}")
        return 0

    emb = make_embeddings(a.embeddings)

    if a.cmd == "index":
        if not a.db:
            p.error("index needs --db or ARGUS_RAG_DB_URL")
        t0 = time.time()
        store = open_store(emb, a.db, rebuild=a.rebuild)
        n = index_techniques(store, load_techniques())
        print(f"Indexed {n} techniques with {embeddings_name(emb)} into "
              f"collection {collection_name(emb)} in {time.time() - t0:.1f}s")
        return 0

    store = open_store(emb, a.db)
    if not a.db:
        index_techniques(store, load_techniques())
    print(json.dumps(search(store, a.query, k=a.k), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
