"""
Embedding backends, behind LangChain's `Embeddings` interface.

- "fastembed": BAAI/bge-small-en-v1.5 run locally through ONNX (no API key,
  no GPU). The model (~130 MB) is downloaded on first use.
- "hashing": a deterministic bag-of-words feature-hashing embedding with no
  dependencies and no download. It is a lexical baseline, not a semantic model;
  CI and the offline tests use it so they never need network access.

Swapping in another provider (OpenAI, Voyage, ...) means passing any other
LangChain `Embeddings` object to the store.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
from typing import Any

from langchain_core.embeddings import Embeddings

DEFAULT_FASTEMBED_MODEL = "BAAI/bge-small-en-v1.5"

_TOKEN = re.compile(r"[a-z0-9]+")
_STOP = frozenset("""a an and are as at be by can for from has have in into is it its
may of on or that the their this to was were which with within""".split())


class HashingEmbeddings(Embeddings):
    """Unigram + bigram feature hashing with sublinear term frequency, L2-normalised."""

    def __init__(self, dim: int = 1024) -> None:
        self.dim = dim

    def _bucket(self, token: str) -> tuple[int, float]:
        h = int.from_bytes(hashlib.blake2b(token.encode(), digest_size=8).digest(), "little")
        return h % self.dim, (1.0 if (h >> 63) & 1 else -1.0)

    def _embed(self, text: str) -> list[float]:
        words = [w for w in _TOKEN.findall(text.lower()) if w not in _STOP]
        grams = words + [f"{a}_{b}" for a, b in zip(words, words[1:])]
        counts: dict[str, int] = {}
        for g in grams:
            counts[g] = counts.get(g, 0) + 1
        vec = [0.0] * self.dim
        for g, c in counts.items():
            i, sign = self._bucket(g)
            vec[i] += sign * (1.0 + math.log(c))
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._embed(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._embed(text)


class FastEmbedEmbeddings(Embeddings):
    """Local sentence-embedding model via the `fastembed` package."""

    def __init__(self, model_name: str = DEFAULT_FASTEMBED_MODEL) -> None:
        from fastembed import TextEmbedding  # optional dependency
        self.model_name = model_name
        self._model = TextEmbedding(model_name)

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [v.tolist() for v in self._model.embed(texts)]

    def embed_query(self, text: str) -> list[float]:
        return next(iter(self._model.query_embed(text))).tolist()


def make_embeddings(kind: str | None = None, **kwargs: Any) -> Embeddings:
    """`kind` is "fastembed" or "hashing"; defaults to $ARGUS_EMBEDDINGS, then "fastembed"."""
    kind = (kind or os.environ.get("ARGUS_EMBEDDINGS") or "fastembed").lower()
    if kind == "hashing":
        return HashingEmbeddings(**kwargs)
    if kind == "fastembed":
        return FastEmbedEmbeddings(**kwargs)
    raise ValueError(f"Unknown embeddings kind {kind!r}; use 'fastembed' or 'hashing'.")


def embeddings_name(emb: Embeddings) -> str:
    if isinstance(emb, HashingEmbeddings):
        return f"hashing-{emb.dim}"
    if isinstance(emb, FastEmbedEmbeddings):
        return "fastembed-" + emb.model_name.split("/")[-1]
    return type(emb).__name__.lower()
