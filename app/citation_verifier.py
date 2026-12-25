"""Deterministic span-grounded citation verifier for RAG provenance (zero LLM overhead).

Compares answer content tokens (with IDF weighting + numeric/time specificity boost)
against retrieved page chunks to correct small-model page-number drift (e.g., citing [1]
when the grounded fact lives on Page 2 or Page 3).
"""

from __future__ import annotations

import math
import re
from collections import Counter

_TOKEN_RE = re.compile(r"\b\d{1,2}:\d{2}\b|\b[a-z0-9]+(?:-[a-z0-9]+)*\b", re.IGNORECASE)
_REDACT_RE = re.compile(r"\[REDACTED:[A-Z0-9_]+\]")

_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "been", "being", "by", "can",
        "could", "do", "does", "did", "each", "for", "from", "had", "has", "have",
        "how", "if", "in", "into", "is", "it", "its", "may", "might", "more", "must",
        "no", "not", "of", "on", "only", "or", "other", "should", "such", "than",
        "that", "the", "their", "them", "then", "there", "these", "this", "those",
        "to", "up", "was", "were", "what", "when", "where", "which", "who", "will",
        "with", "within", "would", "page", "pages", "excerpt", "document", "uploaded",
        "guide", "manual", "handbook", "pdf", "states", "state", "says", "mentions",
        "according", "listed", "found", "contains", "contain", "information", "note",
        "notes", "synthetic", "fictional", "test", "redacted", "value", "answer",
    }
)


def _norm_tok(tok: str) -> str:
    low = tok.lower()
    if len(low) > 4 and low.endswith("ies"):
        return low[:-3] + "y"
    if len(low) > 3 and low.endswith("s") and not low.endswith("ss"):
        return low[:-1]
    return low


def _extract_tokens(text: str) -> list[str]:
    clean = _REDACT_RE.sub(" ", text or "")
    out: list[str] = []
    for raw in _TOKEN_RE.findall(clean):
        tok = _norm_tok(raw)
        if len(tok) <= 1 and not tok.isdigit():
            continue
        if tok in _STOPWORDS:
            continue
        out.append(tok)
    return out


def verify_and_ground_citations(
    answer: str,
    model_pages: list[int],
    retrieved_chunks: list[tuple[int, str]],
) -> tuple[list[int], bool]:
    """Verify model-reported pages against retrieved chunk overlap.

    Returns (final_cited_pages, was_corrected).
    """
    if not answer or not retrieved_chunks:
        return model_pages, False

    page_tokens: dict[int, set[str]] = {}
    for page, text in retrieved_chunks:
        page_tokens.setdefault(page, set()).update(_extract_tokens(text))

    valid_model = sorted(p for p in model_pages if p in page_tokens)
    ans_toks = list(dict.fromkeys(_extract_tokens(answer)))  # unique substantive tokens
    if not ans_toks:
        return valid_model, False

    n_pages = len(page_tokens)
    df: Counter[str] = Counter()
    for toks in page_tokens.values():
        df.update(toks)

    weights: dict[str, float] = {}
    for t in ans_toks:
        idf = math.log((1.0 + n_pages) / (1.0 + df.get(t, 0))) + 1.0
        # Boost numeric/time tokens (hours, temperatures, days, fees, limits) because they anchor exact pages.
        boost = 1.8 if any(ch.isdigit() for ch in t) else 1.0
        weights[t] = idf * boost

    total_w = sum(weights.values())
    if total_w <= 0.0:
        return valid_model, False

    # Coverage per page and raw weighted hit sets.
    page_hits: dict[int, set[str]] = {}
    page_cov: dict[int, float] = {}
    for page, toks in page_tokens.items():
        hits = {t for t in ans_toks if t in toks}
        page_hits[page] = hits
        page_cov[page] = sum(weights[t] for t in hits) / total_w

    best_page = max(page_cov, key=lambda p: (page_cov[p], -p))
    best_cov = page_cov[best_page]
    if best_cov < 0.25:
        return valid_model, False

    # Also compute exact distinctive-token coverage (tokens appearing on only 1 retrieved page).
    unique_hits: dict[int, int] = {
        p: sum(1 for t in hits if df.get(t, 0) == 1)
        for p, hits in page_hits.items()
    }

    # Keep model's single page when it is already well-grounded (avoids gratuitous churn).
    if len(valid_model) == 1:
        mp = valid_model[0]
        if page_cov[mp] >= best_cov - 0.12 and not (unique_hits[mp] == 0 and unique_hits[best_page] >= 2):
            return valid_model, False

    # Check if model cited extra unsupported pages alongside a strong page (e.g., [1, 2] when [1] covers all facts).
    if len(valid_model) >= 2:
        ranked = sorted(valid_model, key=lambda p: (-page_cov[p], p))
        primary = ranked[0]
        covered = set(page_hits[primary])
        kept = [primary]
        for p in ranked[1:]:
            extra_unique = {t for t in page_hits[p] if t not in covered and df.get(t, 0) == 1}
            extra_w = sum(weights[t] for t in page_hits[p] if t not in covered) / total_w
            if len(extra_unique) >= 1 and extra_w >= 0.12:
                kept.append(p)
                covered.update(page_hits[p])
        # If the model's multi-page choice missed best_page entirely, fall through to greedy grounding below.
        if page_cov[primary] >= best_cov - 0.12 and not (unique_hits[primary] == 0 and unique_hits[best_page] >= 2):
            kept_sorted = sorted(kept)
            return kept_sorted, (kept_sorted != valid_model)

    # Greedy minimal set cover starting from best_page (handles genuinely multi-page summaries too).
    chosen = [best_page]
    covered_toks = set(page_hits[best_page])
    rem_pages = [p for p in page_cov if p != best_page]
    while rem_pages:
        nxt = max(
            rem_pages,
            key=lambda p: (sum(weights[t] for t in page_hits[p] if t not in covered_toks), -p),
        )
        gain_unique = sum(1 for t in page_hits[nxt] if t not in covered_toks and df.get(t, 0) == 1)
        gain_w = sum(weights[t] for t in page_hits[nxt] if t not in covered_toks) / total_w
        if gain_unique >= 1 and gain_w >= 0.15:
            chosen.append(nxt)
            covered_toks.update(page_hits[nxt])
            rem_pages.remove(nxt)
        else:
            break

    chosen_sorted = sorted(chosen)
    return chosen_sorted, (chosen_sorted != valid_model)
