"""Deterministic research planning and evidence utilities for Ares.

The crawler can use this module without an LLM. It turns an operator request
into an explicit intent, scores pages against that intent, extracts supporting
passages, groups corroborating pages, and produces a citation-ready brief.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Sequence
from urllib.parse import urlparse

STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "find", "get", "in", "into", "is", "it",
    "of", "on", "or", "that", "the", "their", "this", "to", "what", "when", "where", "who", "with", "about",
    "show", "tell", "me", "look", "like", "please", "want", "need", "using", "use", "public", "information",
}
SYNONYMS = {
    "hospital": ["healthcare", "medical center", "clinic", "health system"],
    "ransomware": ["extortion", "encrypting malware", "data-encryption attack"],
    "breach": ["compromise", "intrusion", "incident", "data exposure"],
    "person": ["individual", "researcher", "operator", "author"],
    "company": ["organization", "business", "vendor", "enterprise"],
    "location": ["country", "city", "region", "address"],
    "report": ["study", "analysis", "briefing", "advisory", "bulletin"],
    "price": ["cost", "fee", "amount", "value"],
}
DATE_RE = re.compile(r"\b(?:19|20)\d{2}\b|\b(?:0?[1-9]|1[0-2])[/.-](?:0?[1-9]|[12]\d|3[01])[/.-](?:19|20)?\d{2}\b")
ENTITY_RE = re.compile(r"\b[A-Z][A-Za-z0-9&.-]{2,}(?:\s+[A-Z][A-Za-z0-9&.-]{2,}){0,3}\b")
TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9'_-]{1,}", re.I)


def clean_tokens(text: str) -> List[str]:
    return [t.lower() for t in TOKEN_RE.findall(text or "") if t.lower() not in STOPWORDS and len(t) > 2]


def unique(items: Iterable[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for item in items:
        value = " ".join(str(item).lower().split()).strip()
        if value and value not in seen:
            out.append(value)
            seen.add(value)
    return out


@dataclass
class ResearchIntent:
    question: str
    must_include: List[str] = field(default_factory=list)
    synonyms: Dict[str, List[str]] = field(default_factory=dict)
    exclude: List[str] = field(default_factory=list)
    entities: List[str] = field(default_factory=list)
    output: str = "evidence-backed research brief"
    date_constraints: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @property
    def search_terms(self) -> List[str]:
        terms = list(self.must_include)
        for values in self.synonyms.values():
            terms.extend(values)
        return unique(terms)

    @classmethod
    def from_request(cls, question: str, keywords: Sequence[str] = (), goals: Sequence[str] = ()) -> "ResearchIntent":
        question = " ".join((question or "").split()).strip()
        combined = " ".join([question, *goals, *keywords])
        tokens = clean_tokens(combined)
        must = unique([*keywords, *[t for t in tokens if len(t) >= 4]])[:24]
        synonym_map: Dict[str, List[str]] = {}
        for term in must:
            if term in SYNONYMS:
                synonym_map[term] = SYNONYMS[term]
        dates = unique(DATE_RE.findall(combined))
        entities = unique(ENTITY_RE.findall(question))[:12]
        excluded: List[str] = []
        for marker in ("exclude:", "excluding:", "not:"):
            if marker in question.lower():
                excluded.extend(question.lower().split(marker, 1)[1].split())
        output = "entity and source list" if any(x in question.lower() for x in ("who", "which", "list", "identify")) else "evidence-backed research brief"
        return cls(question=question, must_include=must, synonyms=synonym_map, exclude=unique(excluded)[:16], entities=entities, output=output, date_constraints=dates)


def expand_queries(intent: ResearchIntent, limit: int = 6) -> List[str]:
    base = intent.question or " ".join(intent.must_include)
    queries = [base]
    if intent.must_include:
        queries.append('"' + ' '.join(intent.must_include[:4]) + '"')
    for term, synonyms in list(intent.synonyms.items())[:3]:
        for synonym in synonyms[:2]:
            queries.append(" ".join([term, synonym, *intent.must_include[:2]]))
    if intent.date_constraints:
        queries.append(" ".join([*intent.must_include[:4], intent.date_constraints[0]]))
    return unique(queries)[:limit]


def _field_counts(intent: ResearchIntent, fields: Dict[str, str]) -> Dict[str, int]:
    counts = Counter()
    for name, text in fields.items():
        blob = (text or "").lower()
        for term in intent.must_include:
            if term.lower() in blob:
                counts[f"{name}:{term.lower()}"] += 1
        for term, synonyms in intent.synonyms.items():
            for synonym in synonyms:
                if synonym.lower() in blob:
                    counts[f"{name}:{synonym.lower()}"] += 1
    return counts


def extract_evidence(intent: ResearchIntent, result: Any, limit: int = 5) -> List[Dict[str, Any]]:
    text = " ".join([result.title or "", result.meta_description or "", *result.headings, result.text_preview or ""])
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text) if len(s.strip()) >= 35]
    terms = intent.search_terms
    scored = []
    for sentence in sentences:
        low = sentence.lower()
        hits = [term for term in terms if term.lower() in low]
        dates = DATE_RE.findall(sentence)
        if hits or dates:
            scored.append((len(set(hits)) * 2 + len(dates), sentence, unique(hits + dates)))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [{"quote": sentence[:500], "matches": matches, "source_url": result.url} for _, sentence, matches in scored[:limit]]


def score_page(intent: ResearchIntent, result: Any) -> Dict[str, Any]:
    fields = {
        "title": result.title or "",
        "metadata": result.meta_description or "",
        "headings": " ".join(result.headings or []),
        "content": result.text_preview or "",
        "url": result.url or "",
    }
    counts = _field_counts(intent, fields)
    matched_terms = sorted({key.split(":", 1)[1] for key in counts})
    required_coverage = len({term.lower() for term in intent.must_include if any(term.lower() in k for k in counts)}) / max(len(intent.must_include), 1)
    title_hits = sum(v for k, v in counts.items() if k.startswith("title:"))
    heading_hits = sum(v for k, v in counts.items() if k.startswith("headings:"))
    content_hits = sum(v for k, v in counts.items() if k.startswith("content:"))
    excluded_hits = sum(1 for term in intent.exclude if term.lower() in fields["content"].lower())
    date_hits = len(DATE_RE.findall(fields["content"] + " " + fields["title"]))
    evidence_score = min(20.0, len(getattr(result, "emails", []) or []) * 0.5 + len(getattr(result, "document_links", []) or []) * 0.7 + min(len(result.text_preview or "") / 280, 4) + date_hits * 0.8)
    relevance = min(100.0, required_coverage * 42 + title_hits * 8 + heading_hits * 4 + min(content_hits, 12) * 1.8 + date_hits * 2 + evidence_score * 1.2 - excluded_hits * 12)
    reasons = []
    if matched_terms:
        reasons.append("matched " + ", ".join(matched_terms[:8]))
    if required_coverage >= 0.75:
        reasons.append(f"covers {required_coverage:.0%} of required terms")
    if date_hits:
        reasons.append(f"contains {date_hits} date signal{'s' if date_hits != 1 else ''}")
    if getattr(result, "document_links", None):
        reasons.append(f"contains {len(result.document_links)} document link{'s' if len(result.document_links) != 1 else ''}")
    if excluded_hits:
        reasons.append(f"excluded-term penalty ×{excluded_hits}")
    return {"relevance_score": round(max(0.0, relevance), 2), "evidence_score": round(evidence_score, 2), "matched_terms": matched_terms[:20], "match_reasons": reasons}


def apply_research_score(intent: ResearchIntent, result: Any) -> Any:
    scored = score_page(intent, result)
    result.relevance_score = scored["relevance_score"]
    result.evidence_score = scored["evidence_score"]
    result.matched_terms = scored["matched_terms"]
    result.match_reasons = scored["match_reasons"]
    result.evidence = extract_evidence(intent, result)
    result.info_score = round(result.info_score * 0.35 + result.relevance_score * 0.65, 2)
    return result


def corroborate(results: Sequence[Any]) -> List[Any]:
    groups: Dict[str, List[Any]] = defaultdict(list)
    for result in results:
        title_tokens = clean_tokens(result.title or "")[:6]
        entities = unique([*(result.emails or [])[:2], *(result.crypto_addrs or [])[:2]])
        key = "|".join(sorted(entities or title_tokens or [urlparse(result.url).netloc]))
        groups[key].append(result)
    for members in groups.values():
        urls = unique([m.url for m in members])
        for member in members:
            member.corroboration_key = next((k for k, v in groups.items() if member in v), "")
            member.corroboration_count = len(urls)
            if len(urls) > 1:
                member.match_reasons = unique([*(member.match_reasons or []), f"corroborated by {len(urls)} sources"])
                member.relevance_score = round(min(100.0, member.relevance_score + min(12.0, len(urls) * 3)), 2)
                member.info_score = round(member.info_score + min(4.0, len(urls)), 2)
    return list(results)


def build_answer(intent: ResearchIntent, results: Sequence[Any], max_sources: int = 8) -> Dict[str, Any]:
    ranked = sorted(results, key=lambda r: (getattr(r, "relevance_score", 0), getattr(r, "evidence_score", 0)), reverse=True)
    useful = [r for r in ranked if not r.error and getattr(r, "evidence", None)]
    if not useful:
        return {"question": intent.question, "summary": "Insufficient direct evidence was found for this request.", "citations": [], "limitations": ["No crawled page contained a strong match with extractable evidence."], "generated_at": datetime.now(timezone.utc).isoformat()}
    citations = []
    for result in useful[:max_sources]:
        citations.append({"url": result.url, "title": result.title, "score": result.relevance_score, "evidence": result.evidence[:3], "corroboration_count": getattr(result, "corroboration_count", 1)})
    summary = f"Found {len(useful)} pages with direct evidence for: {intent.question or 'the requested research topic'}. The strongest source scored {useful[0].relevance_score:.1f}/100 and matched {', '.join(useful[0].matched_terms[:6]) or 'the request context'}."
    limitations = []
    if len(useful) < 3:
        limitations.append("Fewer than three directly relevant sources were found; treat the result as preliminary.")
    if not any(getattr(r, "corroboration_count", 1) > 1 for r in useful):
        limitations.append("No independent corroboration group was detected.")
    return {"question": intent.question, "summary": summary, "citations": citations, "limitations": limitations, "generated_at": datetime.now(timezone.utc).isoformat()}
