"""
Retrieval eval for the ATT&CK technique search (RAG).

    python evals/run_retrieval_evals.py                          # fastembed, in-memory
    python evals/run_retrieval_evals.py --embeddings hashing     # offline baseline (CI)
    python evals/run_retrieval_evals.py --db $ARGUS_RAG_DB_URL   # against the pgvector index

Reports hit@1, hit@k (recall@k for single-answer queries) and MRR, and exits
non-zero if hit@k falls below --min-hit-at-k.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from argus_copilot.rag.attack_data import load_techniques  # noqa: E402
from argus_copilot.rag.embeddings import embeddings_name, make_embeddings  # noqa: E402
from argus_copilot.rag.store import index_techniques, open_store, search  # noqa: E402

CASES = Path(__file__).with_name("retrieval_cases.json")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--embeddings", choices=["fastembed", "hashing"], default="fastembed")
    p.add_argument("--db", default=None, help="pgvector URL; omit for an in-memory index")
    p.add_argument("-k", type=int, default=5)
    p.add_argument("--min-hit-at-k", type=float, default=0.0)
    p.add_argument("--out", default=None, help="write per-case results to this JSON file")
    a = p.parse_args()

    cases = json.loads(CASES.read_text(encoding="utf-8"))["cases"]
    emb = make_embeddings(a.embeddings)
    t0 = time.time()
    store = open_store(emb, a.db)
    if not a.db:
        index_techniques(store, load_techniques())
    t_index = time.time() - t0

    rows, hit1, hitk, rr = [], 0, 0, 0.0
    for c in cases:
        res = search(store, c["query"], k=a.k)
        ids = [r["technique_id"] for r in res]
        rank = next((i + 1 for i, t in enumerate(ids) if t in c["expected"]), None)
        hit1 += rank == 1
        hitk += rank is not None
        rr += 1.0 / rank if rank else 0.0
        rows.append({"id": c["id"], "expected": c["expected"], "rank": rank, "top": ids})
        print(f"{c['id']:<18} expected {','.join(c['expected']):<18} "
              f"rank {rank if rank else '-':<3} top: {', '.join(ids[:3])}")

    n = len(cases)
    summary = {"embeddings": embeddings_name(emb), "store": "pgvector" if a.db else "memory",
               "k": a.k, "n": n, "hit@1": round(hit1 / n, 3), f"hit@{a.k}": round(hitk / n, 3),
               "mrr": round(rr / n, 3), "index_seconds": round(t_index, 1)}
    print("\n" + json.dumps(summary))
    if a.out:
        Path(a.out).write_text(json.dumps({"summary": summary, "cases": rows}, indent=1))
    ok = hitk / n >= a.min_hit_at_k
    print("PASS" if ok else f"FAIL: hit@{a.k} below {a.min_hit_at_k}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
