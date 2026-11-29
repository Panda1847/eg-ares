# Ares Web UI — MacBlue Monitor

A local Firefox interface for EG-OS Ares. The crawler core and CLI remain unchanged; this page calls the same FastAPI job API used by the web server.

## Run on Kali / Linux

From the Ares project root:

```bash
pip install -r requirements-web.txt
export PYTHONPATH="$(pwd):${PYTHONPATH:-}"
python -m ares_pkg.web
```

Open **http://127.0.0.1:8787** in Firefox. The web server is localhost-only by default, so the interface and the Ares process stay on the same machine.

The dashboard is styled like the supplied MacBlue reference and provides:

- Launch controls for query/seeds, crawl budgets, workers, delay, depth, keywords, goals, Tor, AI, JS, SQLite, and CSV.
- Live job metrics, queue status, threat-style posture gauge, animated research map, and findings totals.
- Real-time Ares logs over Server-Sent Events.
- Job cancellation, ranked results, and JSON/CSV export.
- Optional local packet capture using Scapy, with interface selection, a BPF filter, live packet rows, and a topology graph derived from observed IP edges.
- Intent-driven research planning: the request is expanded into required terms, synonyms, exclusions, and date signals before discovery.
- Explainable relevance scoring, evidence excerpts, source corroboration, a citation-backed research brief, and Relevant/Important/Not Relevant feedback controls.

### How result quality works

The crawler preserves the original information score but adds a research score that evaluates coverage of the interpreted request, title/heading matches, date signals, evidence density, excluded terms, and corroboration. Results include `matched_terms`, `match_reasons`, `evidence`, `relevance_score`, `evidence_score`, and `corroboration_count`. If direct evidence is weak, the brief explicitly reports that limitation instead of presenting unrelated pages as an answer.

To measure quality against a labeled case file:

```bash
python -m ares_pkg.evaluation tests/evaluation_cases.json
```

### Packet capture permissions

Packet capture is off by default. Click **START CAPTURE** in the dashboard only when you are authorized to monitor the selected interface. Install Scapy with `pip install -r requirements-web.txt`; on Kali, raw packet capture may require running the web process with the appropriate capture capability or `sudo`. The dashboard shows a clear error if the operating system denies capture.

## API

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/api/scan` | Start crawl job |
| GET | `/api/jobs` | Job list |
| GET | `/api/jobs/{id}` | Job status |
| POST | `/api/jobs/{id}/cancel` | Cancel |
| GET | `/api/jobs/{id}/stream` | SSE live logs |
| GET | `/api/jobs/{id}/results` | Ranked results JSON |
| GET | `/api/jobs/{id}/export?fmt=json\|csv` | Download |
| GET | `/api/capture/interfaces` | List capture interfaces |
| POST | `/api/capture/start` | Start optional local packet capture |
| POST | `/api/capture/stop` | Stop packet capture |
| GET | `/api/capture/stream` | SSE packet and topology stream |

Tor must be running for live onion crawls. AI is optional via Ollama on the host. Use only on systems and sources you are authorized to research.
