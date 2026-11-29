import unittest
from types import SimpleNamespace

from ares_pkg.research import ResearchIntent, apply_research_score, build_answer, corroborate, expand_queries


def page(url, title, text, headings=None):
    return SimpleNamespace(
        url=url, title=title, meta_description="", headings=headings or [], text_preview=text,
        emails=[], crypto_addrs=[], document_links=[], image_links=[], links=[], info_score=5.0,
        error=None, relevance_score=0.0, evidence_score=0.0, matched_terms=[], match_reasons=[],
        evidence=[], corroboration_key="", corroboration_count=1,
    )


class ResearchTests(unittest.TestCase):
    def test_intent_and_expansion_are_deterministic(self):
        intent = ResearchIntent.from_request("Find hospital ransomware incidents in 2025", ["hospital"])
        self.assertIn("hospital", intent.must_include)
        self.assertTrue(any("hospital" in q.lower() for q in expand_queries(intent)))
        self.assertEqual(intent.as_dict()["question"], "Find hospital ransomware incidents in 2025")

    def test_relevant_page_scores_above_unrelated_page(self):
        intent = ResearchIntent.from_request("hospital ransomware incidents in 2025")
        relevant = page("http://a.onion/report", "Hospital ransomware incident 2025", "A hospital ransomware incident was disclosed in 2025. The medical center published a report.")
        unrelated = page("http://b.onion/forum", "Cooking recipes", "A collection of recipes and kitchen notes from 2025.")
        apply_research_score(intent, relevant)
        apply_research_score(intent, unrelated)
        self.assertGreater(relevant.relevance_score, unrelated.relevance_score)
        self.assertTrue(relevant.evidence)
        self.assertTrue(relevant.match_reasons)

    def test_corroboration_and_answer_include_citations(self):
        intent = ResearchIntent.from_request("hospital ransomware incident")
        a = page("http://a.onion/report", "Hospital ransomware incident", "The hospital reported a ransomware incident affecting systems.")
        b = page("http://b.onion/report", "Hospital ransomware incident", "The hospital reported a ransomware incident affecting systems.")
        for item in (a, b):
            apply_research_score(intent, item)
        corroborate([a, b])
        self.assertEqual(a.corroboration_count, 2)
        answer = build_answer(intent, [a, b])
        self.assertEqual(len(answer["citations"]), 2)
        self.assertIn("hospital ransomware incident", answer["summary"].lower())


if __name__ == "__main__":
    unittest.main()
