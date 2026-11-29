"""
Ares Web UI — FastAPI server.
Localhost dark console for the research crawler.
CLI remains untouched; this only calls the same core.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
from pathlib import Path
from queue import Empty
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ares_pkg.web.jobs import JobManager
from ares_pkg.web.capture import CaptureManager

log = logging.getLogger("ares.web")

BASE = Path(__file__).resolve().parent
STATIC = BASE / "static"
OUT = Path.cwd() / "ares_web_jobs"

manager = JobManager(OUT)
capture = CaptureManager()

app = FastAPI(title="Ares", version="10.0.1", docs_url="/api/docs")

if STATIC.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC)), name="static")


class ScanRequest(BaseModel):
    query: Optional[str] = None
    question: Optional[str] = None
    seeds: List[str] = Field(default_factory=list)
    amount: int = 25
    max_pages: int = 80
    max_seconds: int = 0
    max_playwright: int = 25
    max_bytes: int = 0
    workers: int = 4
    delay: float = 1.6
    max_depth: int = 4
    max_per_host: int = 12
    rotate_every: int = 7
    near_dup_threshold: int = 3
    keywords: List[str] = Field(default_factory=list)
    goals: List[str] = Field(default_factory=list)
    ai: bool = False
    ai_endpoint: str = "http://127.0.0.1:11434/v1"
    ai_model: str = "qwen2.5:1.5b"
    ai_key: str = "ollama"
    ai_every: int = 5
    js: bool = False
    images: bool = False
    sqlite: bool = True
    csv: bool = True
    no_follow: bool = False
    resume: bool = False
    ahmia_clearnet: bool = False
    skip_tor_check: bool = False
    socks_port: int = 9050
    control_port: int = 9051
    control_password: Optional[str] = None


class CaptureRequest(BaseModel):
    interface: Optional[str] = None
    bpf: str = "ip"
    max_packets: int = 200


class FeedbackRequest(BaseModel):
    url: str
    label: str
    note: str = ""


@app.get("/", response_class=HTMLResponse)
def index():
    index_path = STATIC / "index.html"
    if not index_path.exists():
        return HTMLResponse("<h1>Ares UI missing static/index.html</h1>", status_code=500)
    return HTMLResponse(index_path.read_text(encoding="utf-8"))


@app.get("/api/health")
def health():
    return {"ok": True, "service": "ares-web", "jobs": len(manager.jobs), "capture": capture.status()}


@app.get("/api/capture/interfaces")
def capture_interfaces():
    return {"interfaces": capture.interfaces()}


@app.get("/api/capture/status")
def capture_status():
    return capture.snapshot()


@app.post("/api/capture/start")
def capture_start(body: CaptureRequest):
    return capture.start(body.interface, body.bpf, body.max_packets)


@app.post("/api/capture/stop")
def capture_stop():
    return capture.stop()


@app.get("/api/capture/stream")
async def capture_stream():
    async def event_gen():
        yield f"data: {json.dumps({'type': 'snapshot', **capture.snapshot()})}\n\n"
        while True:
            try:
                event = capture.queue.get_nowait()
                yield f"data: {json.dumps(event)}\n\n"
                if event.get("type") == "status" and not capture.running:
                    yield f"data: {json.dumps({'type': 'snapshot', **capture.snapshot()})}\n\n"
                    break
            except Empty:
                if not capture.running:
                    await asyncio.sleep(0.5)
                    continue
                await asyncio.sleep(0.2)
    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.get("/api/defaults")
def defaults():
    return ScanRequest().model_dump()


@app.post("/api/scan")
def start_scan(body: ScanRequest):
    if not body.query and not body.seeds:
        raise HTTPException(status_code=400, detail="Provide query and/or seeds")
    job = manager.create(body.model_dump())
    return {"job_id": job.id, "status": job.status, "output_dir": job.output_dir}


@app.get("/api/jobs")
def list_jobs():
    return {"jobs": manager.list_jobs()}


@app.get("/api/jobs/{job_id}")
def get_job(job_id: str):
    job = manager.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    return job.to_public()


@app.get("/api/jobs/{job_id}/research")
def get_research(job_id: str):
    job = manager.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    return {"intent": job.intent, "answer": job.answer, "feedback": job.feedback[-50:]}


@app.post("/api/jobs/{job_id}/feedback")
def add_feedback(job_id: str, body: FeedbackRequest):
    job = manager.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    if body.label not in {"relevant", "important", "not_relevant", "ignore"}:
        raise HTTPException(status_code=400, detail="label must be relevant, important, not_relevant, or ignore")
    entry = {"url": body.url, "label": body.label, "note": body.note[:500]}
    job.feedback.append(entry)
    Path(job.output_dir or "").joinpath("feedback.json").write_text(json.dumps(job.feedback, indent=2), encoding="utf-8")
    return {"ok": True, "feedback": job.feedback[-50:]}


@app.post("/api/jobs/{job_id}/cancel")
def cancel_job(job_id: str):
    if not manager.cancel(job_id):
        raise HTTPException(status_code=400, detail="Cannot cancel job")
    return {"ok": True}


@app.get("/api/jobs/{job_id}/stream")
async def stream_logs(job_id: str):
    job = manager.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")

    async def event_gen():
        for line in list(job.log_lines):
            yield f"data: {json.dumps({'line': line})}\n\n"
        while True:
            try:
                line = job._log_q.get_nowait()
            except Empty:
                if job.status in ("completed", "failed", "cancelled"):
                    # drain then eof
                    drained = False
                    while True:
                        try:
                            line = job._log_q.get_nowait()
                            drained = True
                            if line == "__EOF__":
                                break
                            yield f"data: {json.dumps({'line': line})}\n\n"
                        except Empty:
                            break
                    yield f"data: {json.dumps({'eof': True, 'status': job.status})}\n\n"
                    break
                await asyncio.sleep(0.35)
                continue
            if line == "__EOF__":
                yield f"data: {json.dumps({'eof': True, 'status': job.status})}\n\n"
                break
            yield f"data: {json.dumps({'line': line})}\n\n"

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.get("/api/jobs/{job_id}/results")
def job_results(job_id: str, sort: str = "info_score", order: str = "desc"):
    job = manager.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    path = Path(job.output_dir or "") / "results_full.json"
    if not path.exists():
        return {"results": [], "status": job.status}
    data = json.loads(path.read_text(encoding="utf-8"))
    feedback = {entry.get("url"): entry.get("label") for entry in job.feedback}
    boosts = {"relevant": 10, "important": 20, "not_relevant": -40, "ignore": -100}
    for row in data:
        label = feedback.get(row.get("url"))
        if label:
            row["feedback_label"] = label
            row["relevance_score"] = max(0, float(row.get("relevance_score") or row.get("info_score") or 0) + boosts.get(label, 0))
    reverse = order != "asc"
    key = sort if sort in ("info_score", "title", "url", "depth", "timestamp") else "info_score"
    try:
        data.sort(key=lambda r: r.get(key) or 0, reverse=reverse)
    except Exception:
        pass
    return {"results": data, "status": job.status, "pages": len(data)}


@app.get("/api/jobs/{job_id}/export")
def export_job(job_id: str, fmt: str = Query("json", pattern="^(json|csv)$")):
    job = manager.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    path = Path(job.output_dir or "") / "results_full.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail="No results yet")
    data = json.loads(path.read_text(encoding="utf-8"))
    if fmt == "json":
        return JSONResponse(data)
    buf = io.StringIO()
    fields = ["url", "title", "info_score", "status", "depth", "emails", "document_links", "error"]
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for row in data:
        w.writerow({
            "url": row.get("url"),
            "title": row.get("title"),
            "info_score": row.get("info_score"),
            "status": row.get("status"),
            "depth": row.get("depth"),
            "emails": ";".join(row.get("emails") or []),
            "document_links": ";".join((row.get("document_links") or [])[:6]),
            "error": row.get("error") or "",
        })
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=ares_{job_id}.csv"},
    )


def main():
    import uvicorn
    logging.basicConfig(level=logging.INFO)
    uvicorn.run(
        "ares_pkg.web.app:app",
        host="127.0.0.1",
        port=8787,
        reload=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
