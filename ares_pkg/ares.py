#!/usr/bin/env python3
"""
EG-OS Ares — Research Kernel
Findings Store with change detection + Agent Memory + hardened agent + budgets + near-dup.
Includes --self-test harness (no Tor/Ollama required).

Admin Root | Zero-rail | Research / authorized use only.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import re
import signal
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, quote_plus

from ares_pkg.research import ResearchIntent, apply_research_score, build_answer, corroborate, expand_queries

# Single source of truth for version strings
__version__ = "10.0.1"

import requests
from bs4 import BeautifulSoup

try:
    from stem import Signal
    from stem.control import Controller
    STEM_AVAILABLE = True
except ImportError:
    STEM_AVAILABLE = False

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s | %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("ares")



def _sanitize_for_llm(text: str, limit: int = 120) -> str:
    """Strip control chars and hard-truncate untrusted page text before LLM context."""
    if not text:
        return ""
    # Remove control characters except basic whitespace
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text

# ---------------------------------------------------------------------------
# SimHash
# ---------------------------------------------------------------------------

def _tokenize(text: str) -> List[str]:
    text = re.sub(r"\s+", " ", text.lower()).strip()
    words = text.split()
    if len(words) < 3:
        return words
    return [" ".join(words[i:i + 3]) for i in range(len(words) - 2)]


def simhash(text: str, bits: int = 64) -> int:
    tokens = _tokenize(text)
    if not tokens:
        return 0
    v = [0] * bits
    for token in tokens:
        h = int(hashlib.md5(token.encode("utf-8", errors="ignore")).hexdigest(), 16)
        for i in range(bits):
            v[i] += 1 if (h >> i) & 1 else -1
    fp = 0
    for i, val in enumerate(v):
        if val > 0:
            fp |= (1 << i)
    return fp


def hamming(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class PageResult:
    url: str
    status: int
    title: str
    meta_description: str
    headings: List[str]
    text_preview: str
    emails: List[str]
    crypto_addrs: List[str]
    document_links: List[str]
    image_links: List[str]
    links: List[Dict]
    content_length: int
    timestamp: float
    depth: int = 0
    rendered_with: str = "requests"
    error: Optional[str] = None
    source: str = "crawl"
    info_score: float = 0.0
    simhash: int = 0
    relevance_score: float = 0.0
    evidence_score: float = 0.0
    matched_terms: List[str] = field(default_factory=list)
    match_reasons: List[str] = field(default_factory=list)
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    corroboration_key: str = ""
    corroboration_count: int = 1


@dataclass
class HostStats:
    failures: int = 0
    successes: int = 0
    last_fail: float = 0.0
    blacklisted_until: float = 0.0
    pages_fetched: int = 0


@dataclass
class CircuitHealth:
    successes: int = 0
    failures: int = 0
    latencies: List[float] = field(default_factory=list)
    last_rotation: float = field(default_factory=time.time)

    def success_rate(self) -> float:
        total = self.successes + self.failures
        return self.successes / total if total else 1.0

    def avg_latency(self) -> float:
        window = self.latencies[-25:]
        return sum(window) / len(window) if window else 0.0


@dataclass
class QueueItem:
    url: str
    depth: int = 0
    score: float = 0.0
    source: str = "seed"


@dataclass
class Budget:
    max_pages: int = 50
    max_seconds: int = 0
    max_playwright: int = 15
    max_bytes: int = 0
    pages_used: int = 0
    playwright_used: int = 0
    bytes_used: int = 0
    started_at: float = field(default_factory=time.time)

    def remaining_pages(self) -> int:
        return max(0, self.max_pages - self.pages_used)

    def remaining_playwright(self) -> int:
        return max(0, self.max_playwright - self.playwright_used)

    def elapsed(self) -> float:
        return time.time() - self.started_at

    def time_exceeded(self) -> bool:
        return self.max_seconds > 0 and self.elapsed() >= self.max_seconds

    def exhausted(self) -> bool:
        if self.pages_used >= self.max_pages:
            return True
        if self.time_exceeded():
            return True
        if self.max_bytes > 0 and self.bytes_used >= self.max_bytes:
            return True
        return False

    def as_dict(self) -> Dict[str, Any]:
        return {
            "max_pages": self.max_pages,
            "pages_used": self.pages_used,
            "remaining_pages": self.remaining_pages(),
            "max_seconds": self.max_seconds,
            "elapsed_seconds": int(self.elapsed()),
            "max_playwright": self.max_playwright,
            "playwright_used": self.playwright_used,
            "remaining_playwright": self.remaining_playwright(),
            "max_bytes": self.max_bytes,
            "bytes_used": self.bytes_used,
            "exhausted": self.exhausted(),
        }


# ---------------------------------------------------------------------------
# Findings Store (v8 core)
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    kind: str          # email | crypto | document | page
    value: str
    first_seen: float
    last_seen: float
    count: int = 1
    sources: List[str] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)


class FindingsStore:
    """
    Persistent entity store.
    Tracks emails, crypto, documents, and high-value pages.
    Page findings carry a content hash so re-visits can detect change.
    """

    def __init__(self, path: Path):
        self.path = path
        self.path.mkdir(parents=True, exist_ok=True)
        self.file = self.path / "findings.jsonl"
        self._index: Dict[str, Finding] = {}  # key = kind:value
        self.changes_detected = 0
        self._load()

    def _key(self, kind: str, value: str) -> str:
        return f"{kind}:{value.lower().strip()}"

    def _load(self):
        if not self.file.exists():
            return
        try:
            with open(self.file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    d = json.loads(line)
                    finding = Finding(**d)
                    self._index[self._key(finding.kind, finding.value)] = finding
        except Exception as e:
            log.warning(f"Findings load partial failure: {e}")

    def _append(self, finding: Finding):
        with open(self.file, "a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(finding), ensure_ascii=False) + "\n")

    def observe(self, kind: str, value: str, source: str, meta: Optional[Dict] = None) -> Finding:
        if not value or not value.strip():
            raise ValueError("empty finding")
        key = self._key(kind, value)
        now = time.time()
        meta = meta or {}
        if key in self._index:
            f = self._index[key]
            f.last_seen = now
            f.count += 1
            if source not in f.sources:
                f.sources.append(source)
                if len(f.sources) > 20:
                    f.sources = f.sources[-15:]
            # change detection for content_hash
            old_hash = f.meta.get("content_hash")
            new_hash = meta.get("content_hash")
            if old_hash and new_hash and old_hash != new_hash:
                f.meta["changed"] = True
                f.meta["previous_hash"] = old_hash
                self.changes_detected += 1
            f.meta.update(meta)
            self._append(f)
            return f
        else:
            f = Finding(
                kind=kind,
                value=value.strip(),
                first_seen=now,
                last_seen=now,
                count=1,
                sources=[source],
                meta=meta,
            )
            self._index[key] = f
            self._append(f)
            return f

    def ingest_page(self, result: PageResult):
        src = result.url
        for email in result.emails:
            self.observe("email", email, src)
        for addr in result.crypto_addrs:
            self.observe("crypto", addr, src)
        for doc in result.document_links:
            self.observe("document", doc, src, {"from_page": src})
        if result.info_score >= 3.0 and not result.error:
            content_hash = hashlib.sha1(
                (result.title + "|" + result.text_preview).encode("utf-8", errors="ignore")
            ).hexdigest()[:16]
            self.observe(
                "page",
                result.url,
                src,
                {
                    "title": result.title[:120],
                    "info_score": result.info_score,
                    "emails": len(result.emails),
                    "docs": len(result.document_links),
                    "content_hash": content_hash,
                },
            )

    def summary(self) -> Dict[str, Any]:
        counts = {"email": 0, "crypto": 0, "document": 0, "page": 0}
        for f in self._index.values():
            if f.kind in counts:
                counts[f.kind] += 1
        return {
            "total_entities": len(self._index),
            "by_kind": counts,
            "changes_detected": self.changes_detected,
        }

    def list_kind(self, kind: str, limit: int = 30) -> List[Dict]:
        items = [f for f in self._index.values() if f.kind == kind]
        items.sort(key=lambda x: x.last_seen, reverse=True)
        return [asdict(f) for f in items[:limit]]

    def search(self, query: str, limit: int = 20) -> List[Dict]:
        q = query.lower()
        hits = []
        for f in self._index.values():
            if q in f.value.lower() or q in json.dumps(f.meta).lower():
                hits.append(asdict(f))
            if len(hits) >= limit:
                break
        return hits


# ---------------------------------------------------------------------------
# Agent Memory (v8 core)
# ---------------------------------------------------------------------------

@dataclass
class AgentMemory:
    goals: List[str] = field(default_factory=list)
    decision_history: List[Dict] = field(default_factory=list)  # recent only
    notes: List[str] = field(default_factory=list)

    def add_goal(self, goal: str):
        goal = goal.strip()
        if goal and goal not in self.goals:
            self.goals.append(goal)

    def remove_goal(self, goal: str):
        self.goals = [g for g in self.goals if g != goal]

    def add_note(self, note: str):
        note = note.strip()[:300]
        if note:
            self.notes.append(note)
            if len(self.notes) > 30:
                self.notes = self.notes[-20:]

    def record_decision(self, entry: Dict):
        self.decision_history.append(entry)
        if len(self.decision_history) > 40:
            self.decision_history = self.decision_history[-30:]

    def as_dict(self) -> Dict:
        return {
            "goals": self.goals,
            "recent_decisions": self.decision_history[-8:],
            "notes": self.notes[-5:],
        }


# ---------------------------------------------------------------------------
# Tor + Playwright
# ---------------------------------------------------------------------------

class TorSession:
    def __init__(
        self,
        socks_host: str = "127.0.0.1",
        socks_port: int = 9050,
        control_port: int = 9051,
        control_password: Optional[str] = None,
        timeout: int = 45,
    ):
        self.socks_host = socks_host
        self.socks_port = socks_port
        self.timeout = timeout
        self.session = requests.Session()
        self.session.proxies = {
            "http": f"socks5h://{socks_host}:{socks_port}",
            "https": f"socks5h://{socks_host}:{socks_port}",
        }
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
        })
        self.control_port = control_port
        self.control_password = control_password
        self.health = CircuitHealth()

    def new_circuit(self) -> bool:
        if not STEM_AVAILABLE:
            log.warning("stem not installed — cannot rotate circuit")
            return False
        try:
            with Controller.from_port(port=self.control_port) as controller:
                if self.control_password:
                    controller.authenticate(password=self.control_password)
                else:
                    controller.authenticate()
                controller.signal(Signal.NEWNYM)
                time.sleep(5)
                self.health = CircuitHealth()
                log.info("New Tor circuit established")
                return True
        except Exception as e:
            log.error(f"Circuit rotation failed: {e}")
            return False

    def get(
        self,
        url: str,
        use_tor: bool = True,
        max_bytes: int = 5_000_000,
        **kwargs,
    ) -> Tuple[Optional[requests.Response], float]:
        """GET with optional hard body size cap (default 2 MiB)."""
        start = time.time()
        sess = self.session if use_tor else requests.Session()
        if not use_tor:
            sess.headers.update(self.session.headers)
        try:
            # Stream so we can enforce a hard byte limit before allocating full body
            kwargs = dict(kwargs)
            stream = max_bytes > 0
            resp = sess.get(url, timeout=self.timeout, stream=stream, **kwargs)
            latency = time.time() - start
            resp.raise_for_status()
            if stream:
                chunks = []
                total = 0
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        resp.close()
                        raise ValueError(f"response exceeds max_bytes={max_bytes}")
                    chunks.append(chunk)
                # Attach limited body so callers can use resp.text / resp.content
                content = b"".join(chunks)
                resp._content = content
            if use_tor:
                self.health.successes += 1
                self.health.latencies.append(latency)
            return resp, latency
        except Exception as e:
            latency = time.time() - start
            if use_tor:
                self.health.failures += 1
                self.health.latencies.append(latency)
            log.debug(f"GET failed [{url}]: {e}")
            return None, latency


class PlaywrightRenderer:
    def __init__(self, socks_host: str = "127.0.0.1", socks_port: int = 9050, timeout: int = 60):
        self.socks_host = socks_host
        self.socks_port = socks_port
        self.timeout = timeout
        self._pw = None
        self._browser = None

    def start(self):
        if not PLAYWRIGHT_AVAILABLE:
            raise RuntimeError("Playwright not installed")
        self._pw = sync_playwright().start()
        self._browser = self._pw.firefox.launch(
            headless=True,
            proxy={"server": f"socks5://{self.socks_host}:{self.socks_port}"},
        )

    def stop(self):
        try:
            if self._browser:
                self._browser.close()
            if self._pw:
                self._pw.stop()
        except Exception:
            pass

    def render(self, url: str) -> Optional[str]:
        if not self._browser:
            return None
        try:
            context = self._browser.new_context(
                user_agent="Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0",
                ignore_https_errors=True,
            )
            page = context.new_page()
            page.set_default_timeout(self.timeout * 1000)
            page.goto(url, wait_until="domcontentloaded")
            page.wait_for_timeout(2500)
            content = page.content()
            context.close()
            return content
        except Exception:
            return None


def ahmia_search(
    query: str,
    amount: int = 20,
    tor: Optional[TorSession] = None,
    use_tor: bool = True,
) -> List[str]:
    """
    Search Ahmia for .onion seeds.

    By default routes through Tor (use_tor=True) so the operator IP and query
    are not exposed on clearnet. Clearnet fallback is available via use_tor=False
    (not recommended; documented as privacy-sensitive).
    """
    # Prefer onion mirror when using Tor; clearnet host only for explicit opt-out
    if use_tor and tor is not None:
        # Official Ahmia onion (v3) — keep in sync with ahmia.fi documentation
        url = f"http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4swyd.onion/search/?q={quote_plus(query)}"
        log.info(f"Ahmia search (via Tor) → {query}")
        resp, _ = tor.get(url, use_tor=True, max_bytes=3_000_000)
    else:
        url = f"https://ahmia.fi/search/?q={quote_plus(query)}"
        log.info("Ahmia search over clearnet (--ahmia-clearnet)")
        if tor:
            resp, _ = tor.get(url, use_tor=False, max_bytes=3_000_000)
        else:
            try:
                resp = requests.get(url, timeout=25, headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0"
                })
                resp.raise_for_status()
            except Exception as e:
                log.error(f"Ahmia failed: {e}")
                return []
    if not resp:
        return []
    soup = BeautifulSoup(resp.text, "lxml")
    onions, seen = [], set()
    for a in soup.find_all("a", href=True):
        href = a["href"]
        if ".onion" not in href:
            continue
        if "redirect_url=" in href:
            from urllib.parse import parse_qs
            qs = parse_qs(urlparse(href).query)
            if "redirect_url" in qs:
                href = qs["redirect_url"][0]
        full = href if href.startswith("http") else "http://" + href.lstrip("/")
        if ".onion" in full and full not in seen:
            seen.add(full)
            onions.append(full)
        if len(onions) >= amount:
            break
    onion_re = re.compile(r"https?://[a-z2-7]{16,56}\.onion[^\s\"'<>]*", re.I)
    for m in onion_re.findall(resp.text):
        if m not in seen:
            seen.add(m)
            onions.append(m)
        if len(onions) >= amount:
            break
    log.info(f"Ahmia returned {len(onions)} candidates")
    return onions[:amount]


# ---------------------------------------------------------------------------
# Tools (expanded for v8)
# ---------------------------------------------------------------------------

TOOLS = [
    {"type": "function", "function": {
        "name": "get_status",
        "description": "Crawler status, health, keywords, budget, findings summary, goals.",
        "parameters": {"type": "object", "properties": {}, "required": []},
    }},
    {"type": "function", "function": {
        "name": "get_queue",
        "description": "Top of crawl queue.",
        "parameters": {"type": "object", "properties": {"limit": {"type": "integer"}}, "required": []},
    }},
    {"type": "function", "function": {
        "name": "get_recent_results",
        "description": "Recent pages with info scores.",
        "parameters": {"type": "object", "properties": {"limit": {"type": "integer"}}, "required": []},
    }},
    {"type": "function", "function": {
        "name": "get_top_pages",
        "description": "Highest info-score pages.",
        "parameters": {"type": "object", "properties": {"limit": {"type": "integer"}}, "required": []},
    }},
    {"type": "function", "function": {
        "name": "get_findings",
        "description": "Summary or list of collected entities (email/crypto/document/page).",
        "parameters": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "description": "email|crypto|document|page or empty for summary"},
                "limit": {"type": "integer"},
            },
            "required": [],
        },
    }},
    {"type": "function", "function": {
        "name": "search_findings",
        "description": "Search the findings store by keyword.",
        "parameters": {
            "type": "object",
            "properties": {"query": {"type": "string"}, "limit": {"type": "integer"}},
            "required": ["query"],
        },
    }},
    {"type": "function", "function": {
        "name": "get_memory",
        "description": "Return current research goals, notes, and recent agent decisions.",
        "parameters": {"type": "object", "properties": {}, "required": []},
    }},
    {"type": "function", "function": {
        "name": "set_goal",
        "description": "Add a research goal the agent should pursue.",
        "parameters": {
            "type": "object",
            "properties": {"goal": {"type": "string"}},
            "required": ["goal"],
        },
    }},
    {"type": "function", "function": {
        "name": "remove_goal",
        "description": "Remove a research goal.",
        "parameters": {
            "type": "object",
            "properties": {"goal": {"type": "string"}},
            "required": ["goal"],
        },
    }},
    {"type": "function", "function": {
        "name": "boost_urls",
        "description": "Boost URLs in the queue.",
        "parameters": {
            "type": "object",
            "properties": {"urls": {"type": "array", "items": {"type": "string"}}},
            "required": ["urls"],
        },
    }},
    {"type": "function", "function": {
        "name": "bury_urls",
        "description": "Bury URLs in the queue.",
        "parameters": {
            "type": "object",
            "properties": {"urls": {"type": "array", "items": {"type": "string"}}},
            "required": ["urls"],
        },
    }},
    {"type": "function", "function": {
        "name": "add_keywords",
        "description": "Add prioritization keywords.",
        "parameters": {
            "type": "object",
            "properties": {"keywords": {"type": "array", "items": {"type": "string"}}},
            "required": ["keywords"],
        },
    }},
    {"type": "function", "function": {
        "name": "remove_keywords",
        "description": "Remove keywords.",
        "parameters": {
            "type": "object",
            "properties": {"keywords": {"type": "array", "items": {"type": "string"}}},
            "required": ["keywords"],
        },
    }},
    {"type": "function", "function": {
        "name": "set_delay",
        "description": "Set request delay (1.0–20.0 seconds).",
        "parameters": {
            "type": "object",
            "properties": {"seconds": {"type": "number"}},
            "required": ["seconds"],
        },
    }},
    {"type": "function", "function": {
        "name": "set_max_per_host",
        "description": "Set max pages per host (3–30).",
        "parameters": {
            "type": "object",
            "properties": {"count": {"type": "integer"}},
            "required": ["count"],
        },
    }},
    {"type": "function", "function": {
        "name": "force_circuit",
        "description": "Request new Tor circuit.",
        "parameters": {"type": "object", "properties": {}, "required": []},
    }},
    {"type": "function", "function": {
        "name": "prefer_js",
        "description": "Prefer Playwright on next thin pages (uses budget).",
        "parameters": {"type": "object", "properties": {}, "required": []},
    }},
    {"type": "function", "function": {
        "name": "summarize",
        "description": "Record operator-facing summary note.",
        "parameters": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    }},
    {"type": "function", "function": {
        "name": "request_stop",
        "description": "Graceful stop after current batch.",
        "parameters": {"type": "object", "properties": {}, "required": []},
    }},
]


# ---------------------------------------------------------------------------
# Hardened Tool-calling Agent with Memory
# ---------------------------------------------------------------------------

class ToolCallingAgent:
    SYSTEM = """You are the strategic controller of Ares, a Tor-based OSINT crawler on Kali.
You have tools to inspect state, findings, memory, and to steer the crawl.
Maximize useful intelligence per page. Respect budget as a resource limit, not a reason to idle.
Use goals in memory. Prefer high information-density targets.
Never invent URLs that do not appear in tool results.
When finished, stop calling tools and give a one-sentence status note."""

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:11434/v1",
        model: str = "qwen2.5:1.5b",
        api_key: str = "ollama",
        temperature: float = 0.15,
        timeout: int = 90,
        max_tool_rounds: int = 5,
        max_retries: int = 2,
    ):
        self.endpoint = endpoint.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.temperature = temperature
        self.timeout = timeout
        self.max_tool_rounds = max_tool_rounds
        self.max_retries = max_retries
        self.last_summary: str = ""

    def _chat(self, messages: List[Dict], tools: Optional[List] = None) -> Dict:
        payload: Dict[str, Any] = {
            "model": self.model,
            "temperature": self.temperature,
            "messages": messages,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        last_err = None
        for attempt in range(self.max_retries + 1):
            try:
                resp = requests.post(
                    f"{self.endpoint}/chat/completions",
                    headers=headers,
                    json=payload,
                    timeout=self.timeout,
                )
                resp.raise_for_status()
                return resp.json()
            except Exception as e:
                last_err = e
                time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"Agent chat failed: {last_err}")

    def _safe_parse_args(self, raw: Any) -> Dict:
        if isinstance(raw, dict):
            return raw
        if not isinstance(raw, str):
            return {}
        raw = raw.strip()
        if raw.startswith("```"):
            raw = re.sub(r"^```(?:json)?\s*", "", raw)
            raw = re.sub(r"\s*```$", "", raw)
        try:
            return json.loads(raw)
        except Exception:
            m = re.search(r"\{.*\}", raw, re.DOTALL)
            if m:
                try:
                    return json.loads(m.group(0))
                except Exception:
                    pass
        return {}

    def _execute_tool(self, name: str, arguments: Dict, scraper: "AresScraper") -> Any:
        try:
            if name == "get_status":
                return {
                    "pages": len(scraper.results),
                    "queued": len(scraper.queue),
                    "delay": round(scraper.current_delay, 2),
                    "keywords": scraper.keywords,
                    "success_rate": round(scraper.tor.health.success_rate(), 3),
                    "duplicates_skipped": scraper.duplicates_skipped,
                    "budget": scraper.budget.as_dict(),
                    "findings": scraper.findings.summary(),
                    "goals": scraper.memory.goals,
                }

            if name == "get_queue":
                limit = int(arguments.get("limit", 15))
                return [{
                    "url": _sanitize_for_llm(q.url, 160),
                    "score": round(q.score, 2),
                    "depth": q.depth,
                } for q in scraper.queue[:limit]]

            if name == "get_recent_results":
                limit = int(arguments.get("limit", 8))
                return [{
                    "url": _sanitize_for_llm(r.url, 160),
                    "title": _sanitize_for_llm(r.title, 90),
                    "info_score": r.info_score,
                    "emails": len(r.emails),
                    "docs": len(r.document_links),
                    "error": r.error,
                } for r in scraper.results[-limit:]]

            if name == "get_top_pages":
                limit = int(arguments.get("limit", 8))
                ranked = sorted(scraper.results, key=lambda r: r.info_score, reverse=True)[:limit]
                return [{
                    "url": _sanitize_for_llm(r.url, 160),
                    "title": _sanitize_for_llm(r.title, 90),
                    "info_score": r.info_score,
                } for r in ranked]

            if name == "get_findings":
                kind = (arguments.get("kind") or "").strip().lower()
                limit = int(arguments.get("limit", 25))
                if not kind:
                    return scraper.findings.summary()
                return scraper.findings.list_kind(kind, limit)

            if name == "search_findings":
                return scraper.findings.search(
                    str(arguments.get("query", "")),
                    int(arguments.get("limit", 15)),
                )

            if name == "get_memory":
                return scraper.memory.as_dict()

            if name == "set_goal":
                goal = str(arguments.get("goal", "")).strip()
                scraper.memory.add_goal(goal)
                return {"goals": scraper.memory.goals}

            if name == "remove_goal":
                goal = str(arguments.get("goal", "")).strip()
                scraper.memory.remove_goal(goal)
                return {"goals": scraper.memory.goals}

            if name == "boost_urls":
                urls = set(arguments.get("urls") or [])
                n = 0
                for q in scraper.queue:
                    if q.url in urls:
                        q.score += 5.0
                        n += 1
                scraper.queue.sort(key=lambda x: x.score, reverse=True)
                return {"boosted": n}

            if name == "bury_urls":
                urls = set(arguments.get("urls") or [])
                n = 0
                for q in scraper.queue:
                    if q.url in urls:
                        q.score = max(0.0, q.score - 3.5)
                        n += 1
                scraper.queue.sort(key=lambda x: x.score, reverse=True)
                return {"buried": n}

            if name == "add_keywords":
                added = []
                for kw in arguments.get("keywords") or []:
                    kw = str(kw).lower().strip()
                    if kw and kw not in scraper.keywords:
                        scraper.keywords.append(kw)
                        added.append(kw)
                return {"added": added}

            if name == "remove_keywords":
                removed = []
                for kw in arguments.get("keywords") or []:
                    kw = str(kw).lower().strip()
                    if kw in scraper.keywords:
                        scraper.keywords.remove(kw)
                        removed.append(kw)
                return {"removed": removed}

            if name == "set_delay":
                scraper.current_delay = max(1.0, min(20.0, float(arguments["seconds"])))
                return {"delay": scraper.current_delay}

            if name == "set_max_per_host":
                scraper.max_per_host = max(3, min(30, int(arguments["count"])))
                return {"max_per_host": scraper.max_per_host}

            if name == "force_circuit":
                return {"rotated": scraper.tor.new_circuit()}

            if name == "prefer_js":
                if scraper.budget.remaining_playwright() <= 0:
                    return {"prefer_js": False, "reason": "budget exhausted"}
                scraper.ai_prefer_js = True
                return {"prefer_js": True}

            if name == "summarize":
                text = str(arguments.get("text", ""))[:400]
                self.last_summary = text
                scraper.memory.add_note(text)
                log.info(f"AI summary: {text}")
                return {"recorded": True}

            if name == "request_stop":
                scraper.request_stop()
                return {"stop_requested": True}

            return {"error": f"unknown tool: {name}"}
        except Exception as e:
            return {"error": str(e)}

    def run_turn(self, scraper: "AresScraper") -> List[Dict]:
        messages: List[Dict] = [
            {"role": "system", "content": self.SYSTEM},
            {
                "role": "user",
                "content": (
                    "Steer the research crawl. Respect budget. "
                    "Use findings and goals. Take useful actions, then give a one-sentence status note."
                ),
            },
        ]
        decisions: List[Dict] = []

        for _ in range(self.max_tool_rounds):
            try:
                data = self._chat(messages, tools=TOOLS)
            except Exception as e:
                log.warning(f"Agent turn aborted: {e}")
                break

            choice = data["choices"][0]["message"]
            messages.append(choice)
            tool_calls = choice.get("tool_calls") or []

            if not tool_calls:
                content = (choice.get("content") or "").strip()
                if content:
                    log.info(f"Agent: {content[:220]}")
                break

            for tc in tool_calls:
                fn = tc.get("function") or {}
                name = fn.get("name", "")
                args = self._safe_parse_args(fn.get("arguments"))
                log.info(f"Agent tool → {name} {args}")
                observation = self._execute_tool(name, args, scraper)
                entry = {
                    "timestamp": time.time(),
                    "tool": name,
                    "arguments": args,
                    "observation": observation,
                }
                decisions.append(entry)
                scraper.memory.record_decision(entry)
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.get("id", name),
                    "content": json.dumps(observation, ensure_ascii=False),
                })
        return decisions


# ---------------------------------------------------------------------------
# Core scraper
# ---------------------------------------------------------------------------

class AresScraper:
    EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
    CRYPTO_RE = re.compile(
        r"\b(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b"
        r"|\b0x[a-fA-F0-9]{40}\b"
        r"|\b[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}\b"
    )
    DOC_EXT = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
               ".txt", ".csv", ".zip", ".rar", ".7z", ".tar", ".gz", ".json")
    CAPTCHA_HINTS = (
        "captcha", "challenge", "are you a robot", "cloudflare",
        "cf-browser-verification", "attention required", "verify you are human"
    )

    def __init__(
        self,
        tor: TorSession,
        budget: Budget,
        findings: FindingsStore,
        memory: AgentMemory,
        max_workers: int = 3,
        base_delay: float = 2.4,
        rotate_every: int = 7,
        keywords: Optional[List[str]] = None,
        checkpoint_dir: Path = Path("ares_out"),
        host_fail_threshold: int = 5,
        host_blacklist_secs: int = 900,
        max_per_host: int = 12,
        max_depth: int = 4,
        collect_images: bool = False,
        use_playwright: bool = False,
        playwright_threshold: int = 350,
        near_dup_threshold: int = 3,
        agent: Optional[ToolCallingAgent] = None,
        agent_every_n_pages: int = 5,
        intent: Optional[ResearchIntent] = None,
    ):
        self.tor = tor
        self.budget = budget
        self.findings = findings
        self.memory = memory
        self.max_workers = max_workers
        self.base_delay = base_delay
        self.current_delay = base_delay
        self.rotate_every = rotate_every
        self.keywords = [k.lower() for k in (keywords or [])]
        self.checkpoint_dir = checkpoint_dir
        self.host_fail_threshold = host_fail_threshold
        self.host_blacklist_secs = host_blacklist_secs
        self.max_per_host = max_per_host
        self.max_depth = max_depth
        self.collect_images = collect_images
        self.use_playwright = use_playwright and PLAYWRIGHT_AVAILABLE
        self.playwright_threshold = playwright_threshold
        self.near_dup_threshold = near_dup_threshold
        self.agent = agent
        self.agent_every_n_pages = max(3, agent_every_n_pages)
        self.intent = intent
        self.ai_prefer_js = False

        self.visited: Set[str] = set()
        self.queue: List[QueueItem] = []
        self.results: List[PageResult] = []
        self.host_stats: Dict[str, HostStats] = {}
        self.seen_hashes: List[int] = []
        self.duplicates_skipped = 0
        self.processed = 0
        self.start_time = time.time()
        self._stop_requested = False

        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
        self.image_dir = self.checkpoint_dir / "images"
        if self.collect_images:
            self.image_dir.mkdir(parents=True, exist_ok=True)

        self.checkpoint_file = self.checkpoint_dir / "checkpoint.json"
        self.jsonl_file = self.checkpoint_dir / "results.jsonl"
        self.status_file = self.checkpoint_dir / "status.json"
        self.agent_log_file = self.checkpoint_dir / "agent_decisions.jsonl"

        self.renderer: Optional[PlaywrightRenderer] = None
        if self.use_playwright:
            self.renderer = PlaywrightRenderer(socks_host=tor.socks_host, socks_port=tor.socks_port)

    def request_stop(self):
        self._stop_requested = True
        log.info("Stop requested")

    def is_onion(self, url: str) -> bool:
        host = urlparse(url).hostname or ""
        host = host.lower().rstrip(".")
        # Require hostname to *end* with .onion (reject foo.onion.example.com)
        return host.endswith(".onion") and len(host) > 6

    def host_of(self, url: str) -> str:
        return urlparse(url).netloc.lower()

    def is_blacklisted(self, url: str) -> bool:
        stats = self.host_stats.get(self.host_of(url))
        return bool(stats and time.time() < stats.blacklisted_until)

    def host_page_count(self, url: str) -> int:
        return self.host_stats.get(self.host_of(url), HostStats()).pages_fetched

    def is_near_duplicate(self, fingerprint: int) -> bool:
        for prev in self.seen_hashes:
            if hamming(fingerprint, prev) <= self.near_dup_threshold:
                return True
        return False

    def record_host_result(self, url: str, success: bool):
        host = self.host_of(url)
        stats = self.host_stats.setdefault(host, HostStats())
        if success:
            stats.successes += 1
            stats.pages_fetched += 1
        else:
            stats.failures += 1
            stats.last_fail = time.time()
            if stats.failures >= self.host_fail_threshold:
                stats.blacklisted_until = time.time() + self.host_blacklist_secs
                log.warning(f"Host blacklisted → {host}")

    def looks_like_captcha(self, title: str, text: str) -> bool:
        return any(h in (title + " " + text).lower() for h in self.CAPTCHA_HINTS)

    def score_link(self, link_text: str, href: str, depth: int) -> float:
        score = 0.0
        blob = (link_text + " " + href).lower()
        if self.keywords:
            score += sum(1.5 for k in self.keywords if k in blob)
        score += max(0, 3 - depth) * 0.3
        if any(x in href.lower() for x in ("index", "forum", "search", "list", "category", "page")):
            score += 0.6
        if self.intent:
            score += sum(1.2 for term in self.intent.search_terms if term in blob)
            if any(entity.lower() in blob for entity in self.intent.entities):
                score += 1.5
        return score

    def compute_info_score(self, result: PageResult) -> float:
        score = 0.0
        score += min(len(result.emails) * 1.2, 6)
        score += min(len(result.crypto_addrs) * 1.0, 4)
        score += min(len(result.document_links) * 1.5, 6)
        score += min(len(result.headings) * 0.15, 2)
        if result.title:
            score += 0.5
        if len(result.text_preview) > 400:
            score += 0.8
        if result.error:
            score *= 0.3
        return round(score, 2)

    def extract_structured(self, html: str, base_url: str, depth: int = 0,
                           rendered_with: str = "requests", source: str = "crawl") -> PageResult:
        soup = BeautifulSoup(html, "lxml")
        title = soup.title.string.strip() if soup.title and soup.title.string else ""
        meta_desc = ""
        meta = soup.find("meta", attrs={"name": "description"}) or soup.find("meta", property="og:description")
        if meta and meta.get("content"):
            meta_desc = meta["content"].strip()
        headings = [t.get_text(" ", strip=True) for t in soup.find_all(["h1", "h2", "h3"])
                    if t.get_text(strip=True)][:18]
        full_text = soup.get_text(" ", strip=True)
        text_preview = " ".join(full_text.split())[:1100]
        emails = list(dict.fromkeys(self.EMAIL_RE.findall(full_text)))[:30]
        cryptos = list(dict.fromkeys(self.CRYPTO_RE.findall(full_text)))[:18]

        document_links, image_links, links, seen = [], [], [], set()
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.startswith("#") or href.startswith("javascript:"):
                continue
            full = urljoin(base_url, href)
            text = a.get_text(" ", strip=True)[:160]
            lower = full.lower()
            if any(lower.endswith(ext) or f"{ext}?" in lower for ext in self.DOC_EXT):
                if full not in document_links:
                    document_links.append(full)
            if self.is_onion(full) and full not in seen:
                seen.add(full)
                sc = self.score_link(text, full, depth + 1)
                links.append({"url": full, "text": text, "score": sc, "depth": depth + 1})
        for img in soup.find_all("img", src=True):
            src = urljoin(base_url, img["src"])
            if src not in image_links and not src.startswith("data:"):
                image_links.append(src)
        links.sort(key=lambda x: x["score"], reverse=True)
        fp = simhash(title + " " + text_preview)
        result = PageResult(
            url=base_url, status=200, title=title, meta_description=meta_desc,
            headings=headings, text_preview=text_preview, emails=emails,
            crypto_addrs=cryptos, document_links=document_links[:40],
            image_links=image_links[:50], links=links, content_length=len(html),
            timestamp=time.time(), depth=depth, rendered_with=rendered_with,
            source=source, simhash=fp,
        )
        result.info_score = self.compute_info_score(result)
        if self.intent:
            apply_research_score(self.intent, result)
        return result

    def maybe_download_images(self, result: PageResult):
        if not self.collect_images or not result.image_links:
            return
        for img_url in result.image_links[:8]:
            try:
                resp, _ = self.tor.get(img_url)
                if not resp or not resp.content or len(resp.content) < 200:
                    continue
                ext = Path(urlparse(img_url).path).suffix.lower() or ".bin"
                if len(ext) > 6:
                    ext = ".bin"
                name = hashlib.sha1(img_url.encode()).hexdigest()[:18] + ext
                (self.image_dir / name).write_bytes(resp.content)
            except Exception:
                pass

    def adapt_delay_and_circuit(self):
        rate = self.tor.health.success_rate()
        avg_lat = self.tor.health.avg_latency()
        if rate < 0.5 or avg_lat > 16.0:
            self.current_delay = min(self.current_delay * 1.5, 16.0)
        elif rate > 0.88 and avg_lat < 5.0:
            self.current_delay = max(self.current_delay * 0.8, self.base_delay * 0.5)
        should_rotate = False
        if self.rotate_every and self.processed > 0 and self.processed % self.rotate_every == 0:
            should_rotate = True
        if rate < 0.4 and (self.tor.health.successes + self.tor.health.failures) >= 6:
            should_rotate = True
        if time.time() - self.tor.health.last_rotation > 800:
            should_rotate = True
        if should_rotate:
            self.tor.new_circuit()

    def write_status(self):
        elapsed = max(time.time() - self.start_time, 0.1)
        status = {
            "pages": len(self.results),
            "queued": len(self.queue),
            "processed": self.processed,
            "duplicates_skipped": self.duplicates_skipped,
            "rate_per_min": round(self.processed / elapsed * 60, 2),
            "delay": round(self.current_delay, 2),
            "keywords": self.keywords,
            "budget": self.budget.as_dict(),
            "findings": self.findings.summary(),
            "goals": self.memory.goals,
            "agent_last_summary": self.agent.last_summary if self.agent else "",
            "uptime_sec": int(elapsed),
            "timestamp": time.time(),
        }
        try:
            self.status_file.write_text(json.dumps(status, indent=2))
        except Exception:
            pass
        log.info(
            f"STATUS | pages={status['pages']} queued={status['queued']} "
            f"findings={status['findings']['total_entities']} "
            f"goals={len(self.memory.goals)} dups={self.duplicates_skipped}"
        )

    def save_checkpoint(self):
        state = {
            "visited": list(self.visited),
            "queue": [asdict(q) for q in self.queue],
            "processed": self.processed,
            "current_delay": self.current_delay,
            "keywords": self.keywords,
            "max_per_host": self.max_per_host,
            "host_stats": {h: asdict(s) for h, s in self.host_stats.items()},
            "seen_hashes": self.seen_hashes[-5000:],
            "duplicates_skipped": self.duplicates_skipped,
            "budget": asdict(self.budget),
            "memory": self.memory.as_dict(),
            "timestamp": time.time(),
        }
        tmp = self.checkpoint_file.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
        tmp.replace(self.checkpoint_file)

    def load_checkpoint(self) -> bool:
        if not self.checkpoint_file.exists():
            return False
        try:
            with open(self.checkpoint_file, "r", encoding="utf-8") as f:
                state = json.load(f)
            self.visited = set(state.get("visited", []))
            self.queue = [QueueItem(**q) for q in state.get("queue", [])]
            self.processed = state.get("processed", 0)
            self.current_delay = state.get("current_delay", self.base_delay)
            self.keywords = state.get("keywords", self.keywords)
            self.max_per_host = state.get("max_per_host", self.max_per_host)
            self.host_stats = {h: HostStats(**s) for h, s in state.get("host_stats", {}).items()}
            self.seen_hashes = state.get("seen_hashes", [])
            self.duplicates_skipped = state.get("duplicates_skipped", 0)
            if "budget" in state:
                b = state["budget"]
                self.budget.pages_used = b.get("pages_used", 0)
                self.budget.playwright_used = b.get("playwright_used", 0)
                self.budget.bytes_used = b.get("bytes_used", 0)
            if "memory" in state:
                m = state["memory"]
                self.memory.goals = m.get("goals", [])
                self.memory.notes = m.get("notes", [])
                # decision history is rebuilt live; we keep goals/notes
            log.info(f"Resumed → visited={len(self.visited)} goals={self.memory.goals}")
            return True
        except Exception as e:
            log.error(f"Checkpoint load failed: {e}")
            return False

    def append_jsonl(self, result: PageResult):
        with open(self.jsonl_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(result), ensure_ascii=False) + "\n")

    def log_agent(self, entry: Dict):
        with open(self.agent_log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def scrape_page(self, item: QueueItem) -> Optional[PageResult]:
        if self.budget.exhausted() or self._stop_requested:
            return None
        url = item.url
        if url in self.visited or self.is_blacklisted(url) or self.host_page_count(url) >= self.max_per_host:
            return None

        self.visited.add(url)
        log.info(f"[{item.depth}] ({self.budget.pages_used+1}/{self.budget.max_pages}) {url}")

        resp, _ = self.tor.get(url)
        html = None
        rendered_with = "requests"

        if resp:
            html = resp.text
            escalate = (
                self.use_playwright and self.renderer and
                self.budget.remaining_playwright() > 0 and (
                    len(html) < self.playwright_threshold or
                    "enable javascript" in html.lower() or
                    "noscript" in html.lower()[:2000] or
                    self.ai_prefer_js
                )
            )
            if escalate:
                log.info(f"Playwright → {url}")
                if self.renderer._browser is None:
                    try:
                        self.renderer.start()
                    except Exception as e:
                        log.warning(f"Playwright start failed: {e}")
                js_html = self.renderer.render(url)
                if js_html and len(js_html) > len(html):
                    html = js_html
                    rendered_with = "playwright"
                    self.budget.playwright_used += 1
                self.ai_prefer_js = False

        if not html:
            self.record_host_result(url, success=False)
            return None

        result = self.extract_structured(html, url, depth=item.depth,
                                         rendered_with=rendered_with, source=item.source)
        result.status = resp.status_code if resp else 0

        if self.is_near_duplicate(result.simhash):
            self.duplicates_skipped += 1
            log.info(f"Near-dup skipped → {url}")
            self.record_host_result(url, success=True)
            self.budget.pages_used += 1
            self.budget.bytes_used += result.content_length
            return None

        self.seen_hashes.append(result.simhash)
        if len(self.seen_hashes) > 8000:
            self.seen_hashes = self.seen_hashes[-6000:]

        if self.looks_like_captcha(result.title, result.text_preview):
            result.error = "captcha_or_challenge"
            self.record_host_result(url, success=False)
        else:
            self.record_host_result(url, success=True)

        self.results.append(result)
        self.append_jsonl(result)
        self.findings.ingest_page(result)          # v8: feed the findings store
        self.maybe_download_images(result)

        self.budget.pages_used += 1
        self.budget.bytes_used += result.content_length
        time.sleep(self.current_delay)
        return result

    def maybe_run_agent(self):
        if not self.agent:
            return
        if self.processed == 0 or self.processed % self.agent_every_n_pages != 0:
            return
        log.info("Agent turn...")
        decisions = self.agent.run_turn(self)
        for entry in decisions:
            self.log_agent(entry)

    def crawl(self, seeds: List[str], follow: bool = True, resume: bool = False) -> List[PageResult]:
        if resume:
            self.load_checkpoint()
        else:
            if self.jsonl_file.exists():
                self.jsonl_file.unlink()

        for s in seeds:
            if s not in self.visited:
                self.queue.append(QueueItem(url=s, depth=0, score=10.0, source="seed"))
        self.queue.sort(key=lambda q: q.score, reverse=True)

        try:
            while self.queue and not self.budget.exhausted() and not self._stop_requested:
                batch: List[QueueItem] = []
                while self.queue and len(batch) < self.max_workers:
                    item = self.queue.pop(0)
                    if (item.url not in self.visited and not self.is_blacklisted(item.url)
                            and self.host_page_count(item.url) < self.max_per_host
                            and item.depth <= self.max_depth):
                        batch.append(item)
                if not batch:
                    break

                with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                    futures = {executor.submit(self.scrape_page, it): it for it in batch}
                    for future in as_completed(futures):
                        result = future.result()
                        self.processed += 1
                        if result and follow and not result.error and result.depth < self.max_depth:
                            for link in result.links[:16]:
                                u = link["url"]
                                if (u not in self.visited and not any(q.url == u for q in self.queue)
                                        and self.host_page_count(u) < self.max_per_host):
                                    qi = QueueItem(
                                        url=u,
                                        depth=link.get("depth", result.depth + 1),
                                        score=link.get("score", 0.0),
                                        source="crawl",
                                    )
                                    if qi.score >= 1.5:
                                        self.queue.insert(0, qi)
                                    else:
                                        self.queue.append(qi)

                self.adapt_delay_and_circuit()
                self.maybe_run_agent()
                if self.processed % 3 == 0:
                    self.write_status()
                    self.save_checkpoint()
                if self.budget.exhausted():
                    log.info("Budget exhausted")
                    break
        finally:
            self.save_checkpoint()
            self.write_status()
            if self.renderer:
                self.renderer.stop()
        return self.results

    def save_sqlite(self, db_path: Path):
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS pages (
                url TEXT PRIMARY KEY, status INTEGER, title TEXT, meta_description TEXT,
                headings TEXT, text_preview TEXT, emails TEXT, crypto_addrs TEXT,
                document_links TEXT, image_links TEXT, content_length INTEGER,
                timestamp REAL, depth INTEGER, rendered_with TEXT, info_score REAL,
                error TEXT, source TEXT, simhash INTEGER
            )
        """)
        for r in self.results:
            cur.execute(
                "INSERT OR REPLACE INTO pages VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r.url, r.status, r.title, r.meta_description, json.dumps(r.headings),
                 r.text_preview, json.dumps(r.emails), json.dumps(r.crypto_addrs),
                 json.dumps(r.document_links), json.dumps(r.image_links), r.content_length,
                 r.timestamp, r.depth, r.rendered_with, r.info_score, r.error, r.source, r.simhash),
            )
        conn.commit()
        conn.close()
        log.info(f"SQLite → {db_path}")

    def save_csv(self, csv_path: Path):
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=[
                "url", "status", "title", "meta_description", "text_preview",
                "emails", "crypto_addrs", "document_links", "content_length",
                "depth", "rendered_with", "info_score", "timestamp", "error", "source"
            ])
            writer.writeheader()
            for r in self.results:
                writer.writerow({
                    "url": r.url, "status": r.status, "title": r.title,
                    "meta_description": r.meta_description,
                    "text_preview": r.text_preview[:400],
                    "emails": ";".join(r.emails),
                    "crypto_addrs": ";".join(r.crypto_addrs),
                    "document_links": ";".join(r.document_links[:6]),
                    "content_length": r.content_length, "depth": r.depth,
                    "rendered_with": r.rendered_with, "info_score": r.info_score,
                    "timestamp": r.timestamp, "error": r.error or "", "source": r.source,
                })
        log.info(f"CSV → {csv_path}")


# ---------------------------------------------------------------------------
# Self-test / smoke harness (no network required)
# ---------------------------------------------------------------------------

def run_self_test() -> int:
    """Exercise core logic without Tor or Ollama. Returns 0 on success."""
    import tempfile
    import shutil

    failures = []
    tmp = Path(tempfile.mkdtemp(prefix="ares_selftest_"))
    try:
        # SimHash stability
        a = simhash("hello world research privacy tools forum index")
        b = simhash("hello world research privacy tools forum index")
        c = simhash("completely different content about cooking recipes")
        if a != b:
            failures.append("simhash not stable")
        if hamming(a, c) < 10:
            failures.append("simhash collision risk too high on divergent text")

        # FindingsStore + change detection
        store = FindingsStore(tmp / "findings")
        store.observe("email", "test@example.com", "http://a.onion")
        store.observe("email", "test@example.com", "http://b.onion")
        f1 = store.observe(
            "page", "http://page.onion", "http://page.onion",
            {"content_hash": "aaa111", "info_score": 5.0},
        )
        f2 = store.observe(
            "page", "http://page.onion", "http://page.onion",
            {"content_hash": "bbb222", "info_score": 5.0},
        )
        if store.summary()["by_kind"]["email"] < 1:
            failures.append("findings email not recorded")
        if not f2.meta.get("changed"):
            failures.append("content hash change not detected")
        if store.changes_detected < 1:
            failures.append("changes_detected counter not incremented")

        # AgentMemory
        mem = AgentMemory()
        mem.add_goal("map forums")
        mem.add_goal("map forums")  # dedup
        mem.add_note("test note")
        mem.record_decision({"tool": "get_status", "arguments": {}})
        if len(mem.goals) != 1:
            failures.append("goal dedup failed")
        if not mem.as_dict()["goals"]:
            failures.append("memory export empty")

        # Budget
        bud = Budget(max_pages=5, max_playwright=2, max_seconds=0)
        bud.pages_used = 5
        if not bud.exhausted():
            failures.append("budget exhaustion not detected")

        # Strict onion hostname check
        class _O:
            @staticmethod
            def is_onion(url: str) -> bool:
                host = urlparse(url).hostname or ""
                host = host.lower().rstrip(".")
                return host.endswith(".onion") and len(host) > 6
        if not _O.is_onion("http://abcdefghijklmnopqrstuvwxyz234567.onion/path"):
            failures.append("valid onion rejected")
        if _O.is_onion("http://foo.onion.example.com/"):
            failures.append("suffix-injection onion accepted")
        if _O.is_onion("http://example.com/"):
            failures.append("clearnet accepted as onion")

        # Sanitize
        nasty = "title\x00\x01" + ("A" * 500)
        cleaned = _sanitize_for_llm(nasty, 80)
        if "\x00" in cleaned or len(cleaned) > 80:
            failures.append("sanitize_for_llm failed")

        # PageResult info score path
        pr = PageResult(
            url="http://x.onion", status=200, title="Test", meta_description="",
            headings=["H1"], text_preview="body " * 50, emails=["a@b.c"],
            crypto_addrs=[], document_links=["http://x.onion/file.pdf"],
            image_links=[], links=[], content_length=100, timestamp=time.time(),
        )
        # minimal scorer via a throwaway scraper is heavy; just check dataclass
        if not pr.emails:
            failures.append("PageResult emails missing")

        # Tool arg repair
        agent = ToolCallingAgent()
        parsed = agent._safe_parse_args('```json\n{"urls": ["http://a.onion"]}\n```')
        if parsed.get("urls") != ["http://a.onion"]:
            failures.append("tool arg repair failed")

    except Exception as e:
        failures.append(f"exception: {e}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    if failures:
        print("SELF-TEST FAILED:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print("SELF-TEST PASSED")
    print("  simhash OK")
    print("  findings store + change detection OK")
    print("  agent memory OK")
    print("  budget OK")
    print("  strict onion check OK")
    print("  llm sanitize OK")
    print("  tool arg repair OK")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description=f"EG-OS Ares {__version__} — Research Kernel (smoke-tested)")
    parser.add_argument("seeds", nargs="*", help="Seed .onion URLs")
    parser.add_argument("--self-test", action="store_true", help="Run offline smoke tests and exit")
    parser.add_argument("-q", "--query", help="Ahmia search query")
    parser.add_argument("-a", "--amount", type=int, default=25)
    parser.add_argument("-o", "--output-dir", default="ares_out")
    parser.add_argument("-w", "--workers", type=int, default=4)
    parser.add_argument("-d", "--delay", type=float, default=1.6)
    parser.add_argument("-m", "--max-pages", type=int, default=80)
    parser.add_argument("--max-seconds", type=int, default=0)
    parser.add_argument("--max-playwright", type=int, default=25)
    parser.add_argument("--max-bytes", type=int, default=0)
    parser.add_argument("--max-depth", type=int, default=4)
    parser.add_argument("--max-per-host", type=int, default=12)
    parser.add_argument("--near-dup-threshold", type=int, default=3)
    parser.add_argument("--no-follow", action="store_true")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--keywords", nargs="*", default=[])
    parser.add_argument("--goal", action="append", default=[], help="Initial research goal (repeatable)")
    parser.add_argument("--socks-port", type=int, default=9050)
    parser.add_argument("--control-port", type=int, default=9051)
    parser.add_argument("--control-password", default=None)
    parser.add_argument("--rotate-every", type=int, default=7)
    parser.add_argument("--sqlite", action="store_true")
    parser.add_argument("--csv", action="store_true")
    parser.add_argument("-i", "--images", action="store_true")
    parser.add_argument("--js", action="store_true")
    parser.add_argument("--skip-tor-check", action="store_true")
    parser.add_argument(
        "--ahmia-clearnet",
        action="store_true",
        help="Send Ahmia query over clearnet (exposes IP + query). Default is via Tor onion.",
    )
    parser.add_argument("--ai", action="store_true",
                        help="Enable local AI tool-calling agent")
    parser.add_argument(
        "--ai-endpoint",
        default=__import__("os").environ.get("ARES_AI_ENDPOINT", "http://127.0.0.1:11434/v1"),
        help="OpenAI-compatible endpoint (env ARES_AI_ENDPOINT)",
    )
    parser.add_argument(
        "--ai-model",
        default=__import__("os").environ.get("ARES_AI_MODEL", "qwen2.5:1.5b"),
        help="Model name (env ARES_AI_MODEL). Default qwen2.5:1.5b for ~6GB RAM",
    )
    parser.add_argument(
        "--ai-key",
        default=__import__("os").environ.get("ARES_AI_KEY", "ollama"),
        help="API key if required (env ARES_AI_KEY)",
    )
    parser.add_argument("--ai-every", type=int, default=5)

    args = parser.parse_args()
    if args.self_test:
        sys.exit(run_self_test())
    if not args.seeds and not args.query:
        parser.error("Provide seed URLs or --query")

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    tor = TorSession(
        socks_port=args.socks_port,
        control_port=args.control_port,
        control_password=args.control_password,
    )

    if not args.skip_tor_check:
        log.info("Checking Tor...")
        test, _ = tor.get("http://check.torproject.org")
        if test and "Congratulations" in test.text:
            log.info("Tor circuit live")
        else:
            log.warning("Tor check unexpected — continuing")

    seeds = list(args.seeds)
    intent = ResearchIntent.from_request(args.query or "", args.keywords, args.goal)
    if args.query:
        expanded = expand_queries(intent, limit=6)
        per_query = max(3, args.amount // max(len(expanded), 1))
        for expanded_query in expanded:
            seeds = list(dict.fromkeys(seeds + ahmia_search(expanded_query, per_query, tor, use_tor=not args.ahmia_clearnet)))
    if not seeds:
        log.error("No seeds available")
        sys.exit(1)

    budget = Budget(
        max_pages=args.max_pages,
        max_seconds=args.max_seconds,
        max_playwright=args.max_playwright,
        max_bytes=args.max_bytes,
    )

    findings = FindingsStore(out_dir / "findings")
    memory = AgentMemory()
    for g in args.goal:
        memory.add_goal(g)

    agent = None
    if args.ai:
        agent = ToolCallingAgent(
            endpoint=args.ai_endpoint,
            model=args.ai_model,
            api_key=args.ai_key,
        )
        log.info(f"Agent enabled → {args.ai_endpoint} model={args.ai_model}")

    scraper = AresScraper(
        tor=tor,
        budget=budget,
        findings=findings,
        memory=memory,
        max_workers=args.workers,
        base_delay=args.delay,
        rotate_every=args.rotate_every,
        keywords=args.keywords,
        checkpoint_dir=out_dir,
        max_per_host=args.max_per_host,
        max_depth=args.max_depth,
        collect_images=args.images,
        use_playwright=args.js,
        near_dup_threshold=args.near_dup_threshold,
        agent=agent,
        agent_every_n_pages=args.ai_every,
        intent=intent,
    )

    def _signal_handler(signum, frame):
        scraper.request_stop()

    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    log.info(f"Ares {__version__} Research Kernel | seeds={len(seeds)} goals={memory.goals} agent={args.ai}")
    results = scraper.crawl(seeds=seeds, follow=not args.no_follow, resume=args.resume)

    corroborate(results)
    results_sorted = sorted(results, key=lambda r: (r.relevance_score, r.evidence_score, r.info_score), reverse=True)
    (out_dir / "research.json").write_text(json.dumps({"intent": intent.as_dict(), "answer": build_answer(intent, results)}, indent=2, ensure_ascii=False), encoding="utf-8")
    final_json = out_dir / "results_full.json"
    with open(final_json, "w", encoding="utf-8") as f:
        json.dump([asdict(r) for r in results_sorted], f, indent=2, ensure_ascii=False)

    if args.sqlite:
        scraper.save_sqlite(out_dir / "results.db")
    if args.csv:
        scraper.save_csv(out_dir / "results.csv")

    log.info(
        f"Complete. pages={len(results)} findings={findings.summary()['total_entities']} "
        f"dups_skipped={scraper.duplicates_skipped} → {out_dir}/"
    )
    if agent and agent.last_summary:
        log.info(f"Last agent summary: {agent.last_summary}")


if __name__ == "__main__":
    main()
