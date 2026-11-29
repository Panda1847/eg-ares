"""Background job manager for Ares web UI — no UI code in the crawler."""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from dataclasses import dataclass, field, asdict
from pathlib import Path
from queue import Queue
from typing import Any, Dict, List, Optional

from ares_pkg.research import ResearchIntent, build_answer, corroborate, expand_queries

log = logging.getLogger("ares.web.jobs")


@dataclass
class Job:
    id: str
    status: str = "queued"
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    finished_at: Optional[float] = None
    params: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    output_dir: Optional[str] = None
    pages: int = 0
    findings: Dict[str, Any] = field(default_factory=dict)
    intent: Dict[str, Any] = field(default_factory=dict)
    answer: Dict[str, Any] = field(default_factory=dict)
    feedback: List[Dict[str, Any]] = field(default_factory=list)
    log_lines: List[str] = field(default_factory=list)
    _log_q: Queue = field(default_factory=Queue, repr=False)
    _thread: Optional[threading.Thread] = field(default=None, repr=False)
    _stop: threading.Event = field(default_factory=threading.Event, repr=False)

    def to_public(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "params": self.params,
            "error": self.error,
            "output_dir": self.output_dir,
            "pages": self.pages,
            "findings": self.findings,
            "intent": self.intent,
            "answer": self.answer,
            "feedback": self.feedback[-50:],
            "log_tail": self.log_lines[-80:],
        }


class _QueueHandler(logging.Handler):
    def __init__(self, job: Job):
        super().__init__()
        self.job = job

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            self.job.log_lines.append(msg)
            if len(self.job.log_lines) > 2000:
                self.job.log_lines = self.job.log_lines[-1500:]
            self.job._log_q.put(msg)
        except Exception:
            pass


class JobManager:
    def __init__(self, base_out: Path):
        self.base_out = base_out
        self.base_out.mkdir(parents=True, exist_ok=True)
        self.jobs: Dict[str, Job] = {}
        self._lock = threading.Lock()

    def list_jobs(self) -> List[Dict[str, Any]]:
        with self._lock:
            jobs = sorted(self.jobs.values(), key=lambda j: j.created_at, reverse=True)
            return [j.to_public() for j in jobs]

    def get(self, job_id: str) -> Optional[Job]:
        return self.jobs.get(job_id)

    def create(self, params: Dict[str, Any]) -> Job:
        job_id = uuid.uuid4().hex[:12]
        out = self.base_out / f"job_{job_id}"
        out.mkdir(parents=True, exist_ok=True)
        job = Job(id=job_id, params=params, output_dir=str(out))
        with self._lock:
            self.jobs[job_id] = job
        t = threading.Thread(target=self._run, args=(job,), daemon=True)
        job._thread = t
        t.start()
        return job

    def cancel(self, job_id: str) -> bool:
        job = self.jobs.get(job_id)
        if not job or job.status not in ("queued", "running"):
            return False
        job._stop.set()
        job.status = "cancelled"
        job.finished_at = time.time()
        job._log_q.put("[cancelled by operator]")
        return True

    def _run(self, job: Job) -> None:
        job.status = "running"
        job.started_at = time.time()
        handler = _QueueHandler(job)
        handler.setFormatter(
            logging.Formatter("[%(asctime)s] %(levelname)s | %(message)s", "%H:%M:%S")
        )
        root = logging.getLogger("ares")
        root.addHandler(handler)
        root.setLevel(logging.INFO)
        try:
            self._execute_crawl(job)
            if job.status != "cancelled":
                job.status = "completed"
        except Exception as e:
            job.status = "failed"
            job.error = str(e)
            job._log_q.put(f"ERROR: {e}")
            log.exception("job %s failed", job.id)
        finally:
            job.finished_at = time.time()
            root.removeHandler(handler)
            job._log_q.put("__EOF__")

    def _execute_crawl(self, job: Job) -> None:
        params = job.params
        out = Path(job.output_dir or self.base_out / job.id)

        from ares_pkg.ares import (
            TorSession,
            Budget,
            FindingsStore,
            AgentMemory,
            AresScraper,
            ToolCallingAgent,
            ahmia_search,
        )

        question = (params.get("question") or params.get("query") or "").strip()
        intent = ResearchIntent.from_request(question, params.get("keywords") or [], params.get("goals") or [])
        job.intent = intent.as_dict()
        job._log_q.put(f"Research plan: required={intent.must_include[:8]} exclusions={intent.exclude[:5]}")

        tor = TorSession(
            socks_port=int(params.get("socks_port", 9050)),
            control_port=int(params.get("control_port", 9051)),
            control_password=params.get("control_password") or None,
        )

        if not params.get("skip_tor_check"):
            job._log_q.put("Checking Tor...")
            test, _ = tor.get("http://check.torproject.org")
            ok = False
            if test is not None:
                body = getattr(test, "text", None) or ""
                if not body and getattr(test, "content", None):
                    try:
                        body = test.content.decode("utf-8", errors="ignore")
                    except Exception:
                        body = ""
                ok = "Congratulations" in body
            job._log_q.put("Tor circuit live" if ok else "Tor check unexpected — continuing")

        seeds: List[str] = list(params.get("seeds") or [])
        query = (params.get("query") or params.get("question") or "").strip()
        if query:
            use_tor = not bool(params.get("ahmia_clearnet"))
            queries = expand_queries(intent, limit=6)
            per_query = max(3, int(params.get("amount", 25)) // max(len(queries), 1))
            for expanded_query in queries:
                job._log_q.put(f"Ahmia search: {expanded_query} (tor={use_tor})")
                found = ahmia_search(expanded_query, amount=per_query, tor=tor, use_tor=use_tor)
                seeds = list(dict.fromkeys(seeds + found))

        if not seeds:
            raise ValueError("No seeds available — provide seeds or a query")

        if job._stop.is_set():
            return

        budget = Budget(
            max_pages=int(params.get("max_pages", 80)),
            max_seconds=int(params.get("max_seconds", 0)),
            max_playwright=int(params.get("max_playwright", 25)),
            max_bytes=int(params.get("max_bytes", 0)),
        )
        findings = FindingsStore(out / "findings")
        memory = AgentMemory()
        for g in params.get("goals") or []:
            if g:
                memory.add_goal(str(g))

        agent = None
        if params.get("ai"):
            agent = ToolCallingAgent(
                endpoint=params.get("ai_endpoint") or "http://127.0.0.1:11434/v1",
                model=params.get("ai_model") or "qwen2.5:1.5b",
                api_key=params.get("ai_key") or "ollama",
            )
            job._log_q.put(f"AI agent enabled model={params.get('ai_model')}")

        scraper = AresScraper(
            tor=tor,
            budget=budget,
            findings=findings,
            memory=memory,
            max_workers=int(params.get("workers", 4)),
            base_delay=float(params.get("delay", 1.6)),
            rotate_every=int(params.get("rotate_every", 7)),
            keywords=list(params.get("keywords") or []),
            checkpoint_dir=out,
            max_per_host=int(params.get("max_per_host", 12)),
            max_depth=int(params.get("max_depth", 4)),
            collect_images=bool(params.get("images")),
            use_playwright=bool(params.get("js")),
            near_dup_threshold=int(params.get("near_dup_threshold", 3)),
            agent=agent,
            agent_every_n_pages=int(params.get("ai_every", 5)),
            intent=intent,
        )

        def _watch_cancel():
            while not job._stop.is_set() and job.status == "running":
                time.sleep(0.5)
            if job._stop.is_set():
                scraper.request_stop()

        threading.Thread(target=_watch_cancel, daemon=True).start()

        results = scraper.crawl(
            seeds=seeds,
            follow=not bool(params.get("no_follow")),
            resume=bool(params.get("resume")),
        )
        job.pages = len(results)
        job.findings = findings.summary()

        corroborate(results)
        job.answer = build_answer(intent, results)
        ranked = sorted(results, key=lambda r: (r.relevance_score, r.evidence_score, r.info_score), reverse=True)
        final = out / "results_full.json"
        with open(final, "w", encoding="utf-8") as f:
            json.dump([asdict(r) for r in ranked], f, indent=2, ensure_ascii=False)
        (out / "research.json").write_text(json.dumps({"intent": intent.as_dict(), "answer": job.answer}, indent=2, ensure_ascii=False), encoding="utf-8")
        if params.get("sqlite"):
            scraper.save_sqlite(out / "results.db")
        if params.get("csv"):
            scraper.save_csv(out / "results.csv")
        job._log_q.put(f"Done. pages={job.pages} findings={job.findings} direct_evidence={len(job.answer.get('citations', []))}")
