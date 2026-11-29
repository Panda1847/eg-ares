"""Offline evaluation helpers for Ares research quality.

Input cases can contain `relevant_urls` and optional `required_terms`.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence


def evaluate_ranked(results: Sequence[Dict[str, Any]], relevant_urls: Iterable[str], k: int = 5) -> Dict[str, float]:
    expected = {str(url) for url in relevant_urls}
    ranked = list(results)[:max(1, k)]
    found = {str(row.get("url")) for row in ranked}
    hits = len(found & expected)
    precision = hits / len(ranked) if ranked else 0.0
    recall = hits / len(expected) if expected else 0.0
    evidence = sum(1 for row in ranked if row.get("evidence")) / len(ranked) if ranked else 0.0
    return {"precision_at_k": round(precision, 4), "recall_at_k": round(recall, 4), "evidence_coverage": round(evidence, 4), "hits": hits, "k": len(ranked)}


def evaluate_terms(results: Sequence[Dict[str, Any]], required_terms: Iterable[str], k: int = 5) -> Dict[str, float]:
    terms = [str(term).lower() for term in required_terms if str(term).strip()]
    ranked = list(results)[:max(1, k)]
    if not terms or not ranked:
        return {"term_coverage": 0.0, "k": len(ranked)}
    matched = set()
    for row in ranked:
        matched.update(str(x).lower() for x in row.get("matched_terms", []))
    return {"term_coverage": round(sum(1 for term in terms if term in matched) / len(terms), 4), "k": len(ranked)}


def evaluate_case(case: Dict[str, Any]) -> Dict[str, Any]:
    results = case.get("results") or []
    metrics = evaluate_ranked(results, case.get("relevant_urls") or [], int(case.get("k", 5)))
    metrics.update(evaluate_terms(results, case.get("required_terms") or [], int(case.get("k", 5))))
    return {"name": case.get("name", "unnamed"), **metrics}


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: python -m ares_pkg.evaluation cases.json")
        return 2
    cases = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    reports = [evaluate_case(case) for case in cases]
    print(json.dumps({"cases": reports, "average_precision_at_k": round(sum(r["precision_at_k"] for r in reports) / max(len(reports), 1), 4)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
