# EG-OS Ares

Ares is a local-first Tor-aware OSINT research crawler with deterministic research planning, evidence scoring, findings persistence, an optional local AI agent, and a localhost web console. It is designed for authorized research on systems and sources you are permitted to access.

## Features

- Tor-routed `.onion` discovery and crawling, with an explicit clearnet opt-out.
- Bounded crawling with page, time, byte, depth, host, worker, and JavaScript budgets.
- Near-duplicate detection, findings change detection, JSON/CSV/SQLite output, and resumable runs.
- Deterministic intent expansion, relevance scoring, evidence excerpts, corroboration, and research briefs.
- Optional Playwright rendering, Ollama-compatible local AI, and authorized local packet capture.
- Local FastAPI dashboard with live job logs, ranked results, exports, and feedback controls.

## Requirements

- Python 3.9 or newer.
- Tor for live onion crawling; the offline self-test and research-quality tests do not require Tor.
- Optional: Playwright plus a browser for JavaScript-heavy pages, Ollama for the local AI agent, and Scapy with appropriate privileges for packet capture.

## Installation

### Generic Linux, macOS, or Termux

```bash
chmod +x install.sh
./install.sh --skip-ollama
```

Add `--js` on a desktop Linux/macOS host when JavaScript rendering is needed. On Termux/Android, use the generic installer and omit `--js`.

### Kali Linux / Debian

```bash
chmod +x install-kali.sh
./install-kali.sh --skip-ollama --no-js
```

Use `./install-kali.sh --help` to view options without installing anything. The installer may install system packages, configure Tor, create `.venv/`, and write the local-only `ares.env` file. Runtime configuration and generated results are intentionally ignored by Git.

### Manual package installation

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[test]'
# Optional web console and packet capture:
python -m pip install -e '.[web]'
```

## Quick start

Run the offline smoke test:

```bash
./ares --self-test
# or, after activating a virtualenv:
python -m ares_pkg --self-test
```

Run an authorized crawl from a seed:

```bash
./ares 'http://example.onion' \
  --max-pages 25 \
  --no-follow \
  --skip-tor-check \
  --csv --sqlite \
  --output-dir run1
```

Run a query through the Tor-routed Ahmia onion endpoint:

```bash
./ares --query 'privacy tools' \
  --amount 10 \
  --max-pages 25 \
  --goal 'map high-value public sources' \
  --output-dir run2
```

Only use `--ahmia-clearnet` when you explicitly accept exposing the query and source IP on clearnet.

## Web console

Install the web extra and start the localhost-only server:

```bash
python -m pip install -e '.[web]'
python -m ares_pkg.web
```

Open <http://127.0.0.1:8787>. The API documentation is available at <http://127.0.0.1:8787/api/docs>.

The web UI supports scan jobs, live logs, ranked results, evidence-backed briefs, JSON/CSV exports, and optional authorized packet capture. Packet capture is disabled until explicitly started and may require elevated capture permissions.

For a shell launcher that opens Firefox when available:

```bash
./ares-web.sh
```

Set `ARES_WEB_PORT` to use another local port.

## Testing and evaluation

```bash
python -m unittest discover -s tests -v
python -m pytest -q                 # after installing .[test]
python -m ares_pkg.evaluation tests/evaluation_cases.json
python -m compileall -q ares_pkg tests
```

The repository CI workflow runs the unit tests, offline self-test, evaluation fixture, and syntax compilation on supported Python versions.

## Configuration

The installer writes `ares.env` for local defaults such as `ARES_AI_ENDPOINT`, `ARES_AI_MODEL`, and `ARES_AI_KEY`. Do not commit this file. You can instead provide configuration through environment variables or CLI options. Never place production credentials in source, fixtures, logs, or issue reports.

Generated artifacts are written to the selected output directory or `ares_web_jobs/`; these paths are ignored by Git. Review output before sharing it because crawl results can contain sensitive material from authorized sources.

## Responsible use

Operate Ares only against systems, networks, and sources you own or are explicitly authorized to research. Respect applicable law, terms of service, privacy requirements, rate limits, and data-retention rules. See [SECURITY.md](SECURITY.md) for reporting security issues and operational guidance.

## License

See [LICENSE](LICENSE) and [NOTICE.txt](NOTICE.txt). This project is intended for research and authorized OSINT use only.
