# Security Policy

## Authorized use

Ares is intended only for systems, networks, and public or private sources that the operator owns or is explicitly authorized to research. Operators are responsible for complying with applicable laws, contracts, terms of service, privacy requirements, and data-retention policies.

The packet-capture feature is opt-in and local. Enable it only on interfaces and networks where monitoring is authorized. The web server binds to `127.0.0.1` by default; do not expose it publicly without adding authentication and an appropriate access-control layer.

## Secrets and sensitive output

Do not commit API keys, Tor control passwords, Ollama credentials, `ares.env`, logs, databases, CSV exports, crawl output, or captured findings. The repository ignores common runtime artifacts, but operators should still review `git status` and `git diff --cached` before every push.

Use environment variables or local untracked configuration for credentials. If a secret is committed, revoke or rotate it immediately, remove it from the repository history, and report the incident privately.

## Reporting a vulnerability

Please do not open a public issue for an exploitable vulnerability. Contact the repository owner privately with:

- A concise description and affected version or commit.
- Reproduction steps using only synthetic or authorized data.
- Impact assessment and any suggested mitigation.
- Logs or screenshots with credentials and sensitive findings removed.

Do not include real target data, private keys, access tokens, or unauthorized-source content in a report.
