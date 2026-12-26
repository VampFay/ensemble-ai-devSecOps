# Ensemble AI

[![CI](https://github.com/VampFay/ensemble-ai-devSecOps/actions/workflows/ensemble-ai.yml/badge.svg)](https://github.com/VampFay/ensemble-ai-devSecOps/actions/workflows/ensemble-ai.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-16%20passed-brightgreen.svg)](tests/)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED.svg?logo=docker&logoColor=white)](Dockerfile)

Autonomous DevSecOps multi-agent pipeline that triages SAST findings, proves exploitability, patches vulnerable code, and audits fixes across PHP, Python, and Node.js targets.
It streams encrypted remediation telemetry over WebSockets to a React Command & Control (C2) dashboard with WAF virtual patching, compliance reporting, and a human-in-the-loop approval gate.

## Architecture

```mermaid
flowchart LR
    A["SAST Trigger"] --> B["Triage Agent"]
    B --> C["Red Team Exploit"]
    C --> D["Patch Developer"]
    D --> E["Security Auditor & WAF"]
    E --> F["Human-in-the-Loop C2 Dashboard"]
```

## Quick Start: No-Credential Dashboard Replay

Use this path for local evaluation without external agent credentials or LLM API keys.

```bash
git clone https://github.com/VampFay/ensemble-ai-devSecOps.git
cd ensemble-ai-devsecops
uv sync
ENSEMBLE_ALLOW_UNAUTH_LOCAL=1 uv run python app.py
```

In a second terminal:

```bash
ENSEMBLE_ALLOW_UNAUTH_LOCAL=1 uv run python demo_replay.py --scenario php
```

Open `http://localhost:8501`.

Available scenarios:

```bash
ENSEMBLE_ALLOW_UNAUTH_LOCAL=1 uv run python demo_replay.py --scenario php
ENSEMBLE_ALLOW_UNAUTH_LOCAL=1 uv run python demo_replay.py --scenario ssrf
ENSEMBLE_ALLOW_UNAUTH_LOCAL=1 uv run python demo_replay.py --scenario bola
```

The replay writes the same SQLite telemetry shape used by the live agents, so the dashboard exercises the real WebSocket server, timeline, logs, code diff, WAF artifact, and compliance-report path.

By default, `demo_replay.py` auto-approves the release step so reviewers are never blocked by a second terminal or browser click. To exercise the human approval gate, run:

```bash
ENSEMBLE_ALLOW_UNAUTH_LOCAL=1 uv run python demo_replay.py --scenario php --interactive-approval
```

Then click **Approve** or **Reject** in the dashboard before the approval timeout expires.

## Full 5-Agent Swarm (Live Mode)

Use this path to run the live Band-coordinated CrewAI swarm against real LLM endpoints:

```bash
cp .env.example .env
cp agent_config.yaml.example agent_config.yaml
```

Configure:

- `GOOGLE_API_KEY` in `.env` (supports comma-separated keys for round-robin rotation)
- Five Band External Agent IDs and API keys in `agent_config.yaml`
- Optional hardening vars: `ENSEMBLE_ENCRYPTION_KEY` (Fernet key) and `ENSEMBLE_ADMIN_API_KEY` (admin REST + `/ws` auth)

Launch the stack:

```bash
./start.sh
```

Create a Band chat room, invite all five agents, and mention the Triage Agent with one of the prompts in [reproduce.md](reproduce.md).

## Agent Roles

1. **Triage Agent** maps vulnerability reports and SAST triggers to the affected file and code context.
2. **Red Team Agent** writes and executes exploit proofs of concept before and after patching.
3. **Patch Developer** applies targeted line-level fixes and performs syntax validation.
4. **Rigor Auditor** runs deterministic Semgrep SAST scans and adversarial review before sign-off.
5. **Release Manager** generates a ModSecurity WAF virtual patch and HMAC-signed compliance report for human approval.

## Supported Vulnerability Scenarios

| Scenario | Stack | Vulnerability | Target |
| --- | --- | --- | --- |
| Legacy PHP | WordPress-style plugin | PHP object injection via `unserialize()` | `mock_app/legacy_php/plugin_vulnerable.php` |
| Cloud Python | FastAPI service | SSRF to internal metadata endpoints | `mock_app/cloud_python/invoice_service.py` |
| Regulated Node | Express API | BOLA / IDOR on medical records | `mock_app/regulated_node/patient_api.js` |

## Testing & Verification

Run the linter and deterministic test suite (no external API keys required):

```bash
ruff check app.py demo_replay.py run_agents.py ensemble_ai tests
pytest -v
```

## Technical Highlights

- **Fail-closed encryption at rest**: Fernet encryption for diffs, root causes, and security impact fields, with key-mismatch redaction on read.
- **Hardened C2 API & WebSockets**: Constant-time `X-API-Key` enforcement on admin/trigger endpoints, sanitized 400 error responses, CSP/frame security headers, and per-IP WebSocket rate limiting.
- **Deterministic replay & SAST webhook**: `/api/trigger` ingests Semgrep JSON reports with CWE/CVSS enrichment and race-free SQLite deduplication.
- **Observability**: Prometheus-compatible `/metrics` endpoint, `/health` probe, SOC2 `audit_log` trail, optional syslog SIEM forwarding, and Slack alerts.
- **Container ready**: Non-root `appuser` Docker image with pinned `uv` and pre-built React frontend (`frontend/dist/`).

## Repository Layout

```text
.
├── app.py                         # FastAPI dashboard, REST API, and WebSocket server
├── demo_replay.py                 # Credential-free deterministic replay
├── run_agents.py                  # Live Band/CrewAI agent runner
├── ensemble_ai/
│   ├── agents.py                  # Agent roles, prompts, and tool bindings
│   ├── tools.py                   # Async-safe agent tools
│   ├── workflow.py                # Shared telemetry, SAST ingestion, and approval transitions
│   ├── db.py                      # SQLite state, logs, metrics, audit trail
│   ├── crypto.py                  # Fail-closed Fernet encryption helpers
│   └── cve_mapping.py             # CWE/CVSS enrichment helpers
├── tests/                         # Deterministic pytest suite
├── frontend/                      # React + Vite dashboard
├── mock_app/                      # Intentionally vulnerable sample applications
├── waf_rules/                     # Generated virtual patch rules
├── Dockerfile                     # Non-root production container
├── SECURITY.md                    # Vulnerability reporting and runtime boundaries
├── reproduce.md                   # Detailed demo and live-swarm guide
└── RUNBOOK.md                     # Production-hardening notes
```

Known production-hardening paths (Docker-isolated exploit execution, Postgres, multi-tenancy, and SSO/RBAC) are documented in [RUNBOOK.md](RUNBOOK.md). See [SECURITY.md](SECURITY.md) for vulnerability reporting.
