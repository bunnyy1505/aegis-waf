# 🛡️ AegisWAF

An asynchronous, agentic AI Web Application Firewall and predictive threat-remediation dashboard built on FastAPI.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![RAG + LLM](https://img.shields.io/badge/AI-Hybrid%20RAG%20%2B%20LLM-7c3aed.svg)](./intelligence/rag_advisor.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED.svg?logo=docker&logoColor=white)](./docker-compose.yml)

---

## Overview

Most lightweight firewalls rely on static regex lists that attackers easily bypass with encoding, multi-turn prompt framing, or slow reconnaissance. **AegisWAF** combines:

1. **Concurrent Multi-Agent Inspection** — Every incoming HTTP request is evaluated across specialized security agents (payload signatures, ML n-gram/entropy scoring, JWT security checks, honeypot traps, multi-dimensional rate limiting, bot fingerprinting, and statistical anomaly detection).
2. **Predictive Risk & Attack-Chain Forecasting** — Correlates live firewall telemetry, targeted endpoints, and configuration posture to score potential risks (`0–100`), map CWE/OWASP classifications, and predict each attacker's likely next move.
3. **Hybrid RAG + LLM Remediation Advisor** — Retrieves grounded remediation playbooks (`KB-001`–`KB-014`) via TF-IDF cosine + BM25 search and pairs them with OpenAI, Anthropic, Gemini, local Ollama, or zero-key **Local RAG Synthesis** to generate step-by-step fix instructions, copyable code patches, and verification commands.

---

## Architecture

```
                         ┌───────────────────────────┐
                         │   Incoming HTTP Request   │
                         └─────────────┬─────────────┘
                                       │
                                       ▼
                         ┌───────────────────────────┐
                         │   AIFirewallMiddleware    │
                         │ (IP, Headers, Body, Path) │
                         └─────────────┬─────────────┘
                                       │
         ┌──────────────┬──────────────┼──────────────┬──────────────┐
         ▼              ▼              ▼              ▼              ▼
  ThreatAnalyzer  MLThreatAgent    JWTAgent     HoneypotAgent   RateLimiter
  (SQLi/XSS/RCE)  (N-gram/Entropy) (alg:none)   (Decoy Traps)  & BotDetector
         │              │              │              │              │
         └──────────────┴──────────────┼──────────────┴──────────────┘
                                       │
                                       ▼
                         ┌───────────────────────────┐
                         │   Risk Score Aggregator   │
                         └──┬──────────┬──────────┬──┘
                            │          │          │
                            ▼          ▼          ▼
                          ALLOW    CHALLENGE    BLOCK
                          (200)      (429)      (403)
                                       │
                                       ▼
                ┌────────────────────────────────────────────┐
                │   Telemetry Store + Predictive RAG Engine  │
                │  • Live Dashboard (/dashboard)             │
                │  • Attack-Chain Forecasting & Risk Scoring │
                │  • Hybrid TF-IDF/BM25 Playbook Retrieval   │
                │  • LLM / Local RAG Remediation & Copilot   │
                └────────────────────────────────────────────┘
```

---

## Key Capabilities

### 🛡️ Defense & Detection Modules
- **Payload & Exploit Inspection (`ThreatAnalyzerAgent` & `ThreatIntelDB`)**: Detects SQL injection, XSS, path traversal, OS command injection, SSRF, and CSRF with multi-pass decoding.
- **Zero-Dependency ML Ensemble (`MLThreatAgent`)**: Combines character 3-gram cosine anomaly scoring, Shannon entropy classification, and an 18-feature weighted linear classifier with async online feedback updates.
- **JWT Security Auditing (`JWTSecurityAgent`)**: Flags `alg:none` bypasses, RS256/HS256 algorithm confusion hints, claim privilege escalation (`admin: true`, `is_superuser: true`), oversized JWT bombs, missing `exp`/`iat`, and injected claim characters.
- **Active Honeypot Traps (`HoneypotAgent`)**: Monitors decoy endpoints (`/.env`, `/wp-admin`, `/.git/config`, `/phpMyAdmin`, `/actuator`, `/.aws/credentials`) and escalates future risk scores for probing IPs.
- **6-Dimensional Rate Limiting (`AdvancedRateLimiterAgent`)**: Enforces sliding-window limits per IP, per IP+path, per User-Agent group, global traffic, burst spikes (`>15 req / 2s`), and slow-drip bots.
- **Client Fingerprinting & IP Reputation**: Detects `sqlmap`, `nikto`, `nmap`, headless scrapers, timing regularity, Tor exit nodes, and datacenter CIDRs.
- **Prompt & Data Protection**: Guards LLM/API routes against prompt injection, jailbreaks, SSN/credit-card PII leaks, and exposed API tokens.

### 🤖 Predictive Potential Risks & RAG / LLM Dashboard
Open **`http://localhost:8000/dashboard`** for the self-contained dark-theme operations console:
- **Overall Risk Posture Strip**: Displays aggregate Risk Score (`0–100`), Posture Grade (`A`–`F`), active attack chains, and LLM/RAG mode (`LLM + RAG` or `LOCAL RAG SYNTHESIS`).
- **In-Detail Potential Risks & Predictions**:
  - Filterable by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) with CWE, OWASP, CVSS, attack-chain stage, affected endpoints, and source IPs.
  - Shows **Predicted Next Vector**, probability %, and estimated time horizon.
  - **Deep-Dive Remediation Modal**: Displays root cause, observed evidence, step-by-step fix checklist, copyable Python/FastAPI/config patches, `curl` verification commands, RAG playbook citations with similarity %, and **one-click Auto-Mitigate** (blacklists unblocked attacker IPs).
- **LLM + RAG Security Advisor (3 Tabs)**:
  - **💬 AI Copilot**: Ask natural-language security questions grounded in live telemetry and retrieved playbooks.
  - **🔬 Predict Scenario**: Test any endpoint, HTTP method, payload, or architecture note to forecast risks and generate fixes before deploying.
  - **📚 RAG Playbooks**: Search all 14 indexed CWE/OWASP playbooks (`KB-001`–`KB-014`) with live hybrid similarity scores.
- **Live Threat Simulator & Controls**: Trigger preset attack simulations (`jwt_none`, `sqli`, `rag_poison`, `ssrf`, `honeypot`, `cmdi`), block/whitelist IPs, inspect agent latency, and export JSON snapshots.

---

## Quick Start

### 1. Local Python (Windows PowerShell)

```powershell
git clone https://github.com/bunnyy1505/aegis-waf.git
cd aegis-waf

# Create virtual environment (use `py` on Windows or `python3` on Linux/macOS)
py -m venv .venv

# Install dependencies
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# Start the live server (automatically opens http://localhost:8000/dashboard)
.\.venv\Scripts\python.exe main.py --server
```

On **Linux / macOS**:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py --server
```

> **Tip:** Run `python main.py` (without `--server`) to execute the 6 built-in end-to-end demonstration checks in the terminal. Pass `--no-browser` with `--server` if you don't want the browser opened automatically.

### 2. Docker Compose (Full Stack: WAF + Redis + Prometheus + Grafana)

```bash
cp .env.example .env
docker compose up -d --build
```

Once running:
- **Dashboard:** `http://localhost:8000/dashboard`
- **Swagger API Docs:** `http://localhost:8000/docs`
- **Prometheus:** `http://localhost:9090`
- **Grafana:** `http://localhost:3000` (credentials configured in `.env`)

---

## Configuring LLM + RAG Providers

AegisWAF runs **out-of-the-box with zero API keys** using `local_rag_synthesis` over its hybrid TF-IDF + BM25 knowledge store (`KB-001`–`KB-014`). To pair retrieved RAG chunks with an LLM, copy `.env.example` to `.env` and configure one provider:

| Mode | Environment Variables |
|---|---|
| **Offline RAG Synthesis (Default)** | `FIREWALL_LLM_PROVIDER=local` *(no key needed)* |
| **OpenAI** | `FIREWALL_LLM_PROVIDER=openai`, `FIREWALL_LLM_API_KEY=sk-...`, `FIREWALL_LLM_MODEL=gpt-4o-mini` |
| **Google Gemini** | `FIREWALL_LLM_PROVIDER=gemini`, `FIREWALL_LLM_API_KEY=AIza...`, `FIREWALL_LLM_MODEL=gemini-2.0-flash` |
| **Anthropic Claude** | `FIREWALL_LLM_PROVIDER=anthropic`, `FIREWALL_LLM_API_KEY=sk-ant-...`, `FIREWALL_LLM_MODEL=claude-3-5-sonnet-latest` |
| **Local Ollama (OpenAI-compatible)** | `FIREWALL_LLM_PROVIDER=openai`, `FIREWALL_LLM_BASE_URL=http://localhost:11434/v1`, `FIREWALL_LLM_MODEL=llama3.2` |

If an external LLM call fails or times out, AegisWAF automatically falls back to Local RAG Synthesis so the dashboard never breaks.

---

## Adding Middleware to Your Own FastAPI App

```python
from fastapi import FastAPI
from firewall.engine import FirewallEngine
from middleware.fastapi_middleware import AIFirewallMiddleware

app = FastAPI()
engine = FirewallEngine(
    allow_threshold=0.3,
    challenge_threshold=0.6,
    block_threshold=0.8,
)
app.add_middleware(AIFirewallMiddleware, firewall_engine=engine)
```

Every response includes diagnostic headers: `X-Firewall-Score`, `X-Firewall-Action`, and `X-Request-ID`.

---

## CLI Management

[`cli.py`](./cli.py) uses only the Python standard library to manage a running AegisWAF instance:

```bash
python cli.py start --port 8000          # Start uvicorn server
python cli.py demo                       # Run built-in demo checks
python cli.py status                     # Check /api/health
python cli.py stats                      # Print traffic & block stats table
python cli.py events --limit 20 --action BLOCK
python cli.py agents                     # Show agent health table
python cli.py block 198.51.100.42 --reason "SQLi scanner"
python cli.py unblock 198.51.100.42
python cli.py whitelist 10.0.0.1
python cli.py test-attack --type all     # Send synthetic attack probes
python cli.py report --hours 24          # Generate JSON/Markdown report
```

---

## API Reference

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/` | Redirects to `/dashboard` |
| `GET` | `/dashboard` | Serves the live HTML Security & RAG Risk Dashboard |
| `GET` | `/dashboard/stats` | Aggregate blocked, allowed, challenged counts, block rate, top IPs & threats |
| `GET` | `/dashboard/events` | Recent inspected traffic events (filterable by `action`, `threat_type`, `client_ip`) |
| `POST` | `/dashboard/events/simulate` | Simulate preset attacks (`sqli`, `rag_poison`, `ssrf`, `jwt_none`, `honeypot`, `cmdi`) |
| `GET` | `/dashboard/agents/health` | Status, latency, and detection tallies for registered agents |
| `GET` | `/dashboard/risks` | In-detail potential risks, posture score, and predicted attack chains |
| `POST` | `/dashboard/risks/{risk_id}/remediate` | Generate RAG/LLM remediation plan (+ optional `auto_mitigate` IP blocking) |
| `POST` | `/dashboard/risks/predict` | Predict potential risks & fixes for a custom endpoint/payload scenario |
| `POST` | `/dashboard/rag/ask` | Interactive LLM + RAG Security Copilot Q&A |
| `GET` | `/dashboard/rag/knowledge-base` | Browse or search indexed RAG security playbooks (`?q=...`) |
| `POST` | `/dashboard/blacklist` | Immediately block an IP address |
| `DELETE` | `/dashboard/blacklist/{ip}` | Unblock an IP address |
| `POST` | `/dashboard/whitelist` | Whitelist an IP or CIDR network |
| `DELETE` | `/dashboard/whitelist/{ip}` | Remove an IP or CIDR from whitelist |
| `GET` | `/dashboard/threats/live` | Server-Sent Events (SSE) live threat stream |
| `WS` | `/dashboard/ws` | Full-duplex WebSocket event stream |
| `GET` | `/api/health` | Bypassed health check |
| `GET` | `/api/users` | Sample protected `GET` route |
| `POST` | `/api/data` | Sample protected `POST` route |

---

## Core Configuration

See [`.env.example`](./.env.example) for the complete annotated configuration reference:

| Variable | Default | Description |
|---|---|---|
| `FIREWALL_HOST` | `0.0.0.0` | Server bind host |
| `FIREWALL_PORT` | `8000` | Server listen port |
| `FIREWALL_BLOCK_THRESHOLD` | `0.80` | Score threshold for `403 BLOCK` |
| `FIREWALL_CHALLENGE_THRESHOLD` | `0.60` | Score threshold for `429 CHALLENGE` |
| `FIREWALL_ALLOW_THRESHOLD` | `0.30` | Score ceiling for `ALLOW` |
| `FIREWALL_RATE_LIMIT_REQUESTS` | `120` | Requests allowed per window |
| `FIREWALL_RATE_LIMIT_WINDOW` | `60` | Sliding window duration in seconds |
| `FIREWALL_REDIS_URL` | `redis://localhost:6379/0` | Redis URI for distributed state |
| `FIREWALL_SLACK_WEBHOOK_URL` | `""` | Slack webhook for threat alerts |
| `FIREWALL_DISCORD_WEBHOOK_URL` | `""` | Discord webhook for threat alerts |
| `FIREWALL_GEO_BLOCKED_COUNTRIES` | `""` | Comma-separated ISO country codes |
| `FIREWALL_LLM_PROVIDER` | `auto` | `auto`, `openai`, `anthropic`, `gemini`, or `local` |

---

## Testing

```bash
# Run the RAG, risk prediction & dashboard integration test suite
pytest tests/test_rag_risk_dashboard.py -v

# Run the full test suite
pytest tests/ -v

# Run the built-in demonstration flow
python main.py
```

---

## Project Layout

```
aegis-waf/
├── agents/
│   ├── core_agents.py              # ThreatAnalyzer, RateLimiter, AnomalyDetector, GeoBlock, BotDetector
│   ├── ml_threat_agent.py          # N-gram, Shannon entropy & 18-feature ML scorer
│   ├── jwt_agent.py                # JWT alg:none, confusion & claim tamper checks
│   ├── advanced_rate_limiter.py    # 6-dimensional sliding window + burst/slow-drip detection
│   └── honeypot_agent.py           # Decoy path traps & persistent IP escalation
├── intelligence/
│   ├── rag_advisor.py              # Hybrid TF-IDF/BM25 RAG store, RiskPredictor & LLMSecurityAdvisor
│   ├── threat_intel.py             # SQLi, XSS, LFI, command injection regex DB
│   ├── fingerprinting.py           # Browser/bot header & timing fingerprinting
│   └── ip_reputation.py            # Tor exit, datacenter classification & reputation decay
├── firewall/
│   ├── engine.py                   # Async concurrent agent orchestrator & aggregator
│   └── redis_cache.py              # Redis decision cache & distributed rate state
├── middleware/
│   └── fastapi_middleware.py       # Drop-in Starlette/FastAPI inspection middleware
├── dashboard/
│   ├── api.py                      # Telemetry, risks, RAG/LLM & WebSocket/SSE routes
│   └── static/index.html           # Live operations & AI remediation web dashboard
├── alerting/
│   └── webhook_alerts.py           # Async Slack, Discord & generic webhook alerter
├── reports/
│   └── threat_reporter.py          # Scheduled JSON & Markdown threat reports
├── monitoring/
│   ├── metrics.py                  # Stdlib Prometheus text-format metrics exporter
│   └── prometheus.yml              # Prometheus scrape config
├── config/settings.py              # Pydantic settings (`FIREWALL_*` env vars)
├── tests/
│   ├── test_firewall.py            # Agent, engine & middleware tests
│   └── test_rag_risk_dashboard.py  # RAG retrieval, risk prediction & dashboard API tests
├── main.py                         # FastAPI app factory, demo mode & uvicorn runner
├── cli.py                          # Stdlib management CLI
├── Dockerfile                      # Multi-stage production container build
├── docker-compose.yml              # AegisWAF + Redis + Prometheus + Grafana stack
├── requirements.txt
└── LICENSE
```

---

## Contributing

1. Fork the repository and create a feature branch: `git checkout -b feat/your-feature`
2. Make your changes and run the test suite: `pytest tests/ -v`
3. Open a pull request describing the change clearly.

---

## License

This project is licensed under the **MIT License** — you are free to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the software, provided the copyright notice and permission notice remain included.

See [`LICENSE`](./LICENSE) for the full license text.

---

Built by [bunnyy1505](https://github.com/bunnyy1505)
