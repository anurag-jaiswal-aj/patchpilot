from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Sequence

_CAMEL_BOUNDARY_1 = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_BOUNDARY_2 = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM = re.compile(r"[^A-Za-z0-9]+")


def tokenize_code(text: str) -> list[str]:
    """Split code text on paths, punctuation, snake_case, and camelCase boundaries."""
    expanded = _CAMEL_BOUNDARY_1.sub(r"\1 \2", text)
    expanded = _CAMEL_BOUNDARY_2.sub(r"\1 \2", expanded)
    raw_tokens = _NON_ALNUM.split(expanded)
    return [tok.lower() for tok in raw_tokens if len(tok) >= 2]


def build_search_text(file_path: str, symbol_name: str, content: str) -> str:
    tokens = tokenize_code(f"{file_path} {symbol_name} {content}")
    return " ".join(tokens)


def bm25_rank(
    documents: Sequence[str],
    query_text: str,
    *,
    k1: float = 1.5,
    b: float = 0.75,
) -> list[tuple[int, float]]:
    """Return `(doc_index, score)` pairs sorted by descending BM25 score."""
    query_tokens = tokenize_code(query_text)
    if not documents or not query_tokens:
        return []

    doc_tokens = [tokenize_code(doc) for doc in documents]
    doc_freqs: Counter[str] = Counter()
    doc_term_counts: list[Counter[str]] = []
    for tokens in doc_tokens:
        counts = Counter(tokens)
        doc_term_counts.append(counts)
        for term in counts:
            doc_freqs[term] += 1

    num_docs = len(documents)
    avgdl = sum(len(tokens) for tokens in doc_tokens) / num_docs
    if avgdl == 0:
        return []

    unique_query_terms = list(dict.fromkeys(query_tokens))
    scores: list[tuple[int, float]] = []
    for idx, counts in enumerate(doc_term_counts):
        doc_len = len(doc_tokens[idx])
        if doc_len == 0:
            continue
        score = 0.0
        for term in unique_query_terms:
            tf = counts.get(term, 0)
            if tf == 0:
                continue
            df = doc_freqs[term]
            idf = math.log((num_docs - df + 0.5) / (df + 0.5) + 1.0)
            denom = tf + k1 * (1.0 - b + b * (doc_len / avgdl))
            score += idf * (tf * (k1 + 1.0) / denom)
        if score > 0.0:
            scores.append((idx, score))

    scores.sort(key=lambda item: (-item[1], item[0]))
    return scores
