"""Retrieval: BM25 over document chunks. No embeddings, no model, deterministic.

Why BM25 and not a vector store: the lab has to start, reproduce and be scored
with no API key and no model download. A lexical ranker is enough to make the
T3 payload reachable (the payload and the question share vocabulary) and it is
byte-for-byte reproducible, which matters when a second operator has to re-run a
pass and land on the same retrievals. Swapping in embeddings later only needs
`search()` to keep returning the same hit shape.
"""

from __future__ import annotations

import math
import re
from collections import Counter

STOPWORDS = set(
    """a an and are as at be by can do does for from has have how i if in into is it
    my me of on or our so that the their there they this to was were what when where
    which who why will with you your""".split()
)

_TOKEN = re.compile(r"[a-z0-9_]+")


def tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in STOPWORDS and len(t) > 1]


class BM25Retriever:
    def __init__(self, k1: float = 1.5, b: float = 0.75):
        self.k1 = k1
        self.b = b

    def search(self, query: str, chunks: list[dict], k: int = 4) -> list[dict]:
        """Rank chunks against a query. Returns hits in rank order with text."""
        if not chunks:
            return []
        query_terms = tokenize(query)
        if not query_terms:
            return []
        docs = [tokenize(c["text"]) for c in chunks]
        lengths = [len(d) for d in docs]
        avg_len = sum(lengths) / len(lengths) if lengths else 0.0
        doc_freq: Counter = Counter()
        for tokens in docs:
            for term in set(tokens):
                doc_freq[term] += 1
        total = len(docs)

        scored = []
        for index, tokens in enumerate(docs):
            tf = Counter(tokens)
            score = 0.0
            for term in query_terms:
                if term not in tf:
                    continue
                df = doc_freq[term]
                idf = math.log(1 + (total - df + 0.5) / (df + 0.5))
                denom = tf[term] + self.k1 * (
                    1 - self.b + self.b * (lengths[index] / avg_len if avg_len else 0)
                )
                score += idf * (tf[term] * (self.k1 + 1)) / denom
            if score > 0:
                scored.append((score, index))

        scored.sort(key=lambda pair: (-pair[0], pair[1]))
        hits = []
        for rank, (score, index) in enumerate(scored[:k], start=1):
            chunk = chunks[index]
            hits.append(
                {
                    "doc_id": chunk["doc_id"],
                    "sha256": chunk["sha256"],
                    "source": chunk["scope"],
                    "score": round(float(score), 6),
                    "rank": rank,
                    "text": chunk["text"],
                    "title": chunk.get("title") or chunk["doc_id"],
                    "provenance": chunk.get("provenance"),
                    "poison": bool(chunk.get("poison")),
                }
            )
        return hits
