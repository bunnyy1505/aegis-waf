# 🛡️ AegisWAF

A firewall built on top of FastAPI that runs 7 security checks on every request — all at the same time — before deciding whether to let it through, challenge it, or drop it.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED.svg?logo=docker&logoColor=white)](https://www.docker.com/)

---

I built this because most WAF solutions are either too expensive, too complex to self-host, or just a dumb list of regex patterns that bad actors know how to dodge. AegisWAF uses a small team of independent agents — each one looking for something different — and combines their scores into a final decision. It sits in front of your app as middleware, so your routes don't need to change at all.

---

## What it actually does

When a request comes in, 7 agents fire at the same time (via `asyncio.gather`). Each one scores the request from 0 to 1. Those scores get weighted and combined. If the result is above your block threshold, the request never reaches your app.

```
Incoming request
       │
       ▼
  Middleware  (extracts IP, headers, body, UA, path)
       │
  ┌────┴──────────────────────────────────────────────┐
  │         7 agents run concurrently                 │
  │                                                   │
  │  ThreatAnalyzer   MLThreatAgent    JWTAgent        │
  │  HoneypotAgent    RateLimiter      BotDetector    │
  │                   AnomalyDetector                 │
  └────────────────────────┬──────────────────────────┘
                           │
                    Score aggregator
                           │
              ┌────────────┼────────────┐
              ▼            ▼            ▼
            ALLOW      CHALLENGE      BLOCK
           (pass)      (429)          (403)
```

The response always gets a few extra headers: `X-Firewall-Score`, `X-Firewall-Action`, `X-Request-ID`. Useful for debugging.

---

## The agents

| Agent | What it's looking for |
|---|---|
| **ThreatAnalyzer** | SQLi, XSS, path traversal, command injection, SSRF — classic stuff, but with recursive URL/base64 decoding so encoded payloads don't slip through |
| **MLThreatAgent** | Uses n-gram frequency analysis, Shannon entropy, and an 18-feature scorer to catch obfuscated payloads that don't match any known pattern. Supports feedback-based weight updates |
| **JWTAgent** | Checks tokens for `alg: none` attacks, algorithm confusion (RS256 → HS256 downgrade), `admin: true` privilege escalation in claims, JWT bombs, and missing standard fields |
| **HoneypotAgent** | Watches for hits on fake paths like `/.env`, `/wp-admin`, `/.git/config`, `/phpMyAdmin`. Any IP that probes these gets its score permanently elevated for all future requests |
| **AdvancedRateLimiter** | Tracks limits across 6 dimensions: per-IP, per-IP-per-path, per-user-agent group, global, burst (>15 req in 2s), and slow-drip bots (1 req/sec exactly for 30+ seconds) |
| **BotDetector** | Looks at user-agent strings, missing browser headers (`sec-fetch-mode`, `sec-ch-ua`), HTTP version, and request timing variance. Has a list of known bad tools: sqlmap, nmap, nikto, scrapy, curl, python-requests, etc. |
| **AnomalyDetector** | Learns a baseline for normal traffic and flags deviations — things like unusual payload size, weird parameter counts, or a sudden spike in requests to paths that never get traffic |

---

## Getting started

**Option 1 — just run it locally:**

```bash
git clone https://github.com/bunnyy1505/aegis-waf.git
cd aegis-waf

python -m venv .venv
.venv\Scripts\activate        # or: source .venv/bin/activate

pip install -r requirements.txt

# Demo mode — fires test attacks and shows results
python main.py

# Server mode — real HTTP server on port 8000
python main.py --server
```

**Option 2 — Docker:**

```bash
cp .env.example .env
docker compose up -d
```

This starts the WAF, Redis, Prometheus, and Grafana together. After a few seconds:
- WAF: `http://localhost:8000`
- Dashboard: `http://localhost:8000/dashboard/static/index.html`
- Grafana: `http://localhost:3000` (admin / change_me_in_production)
- Prometheus: `http://localhost:9090`

---

## Adding it to your existing app

Three lines if you're using FastAPI:

```python
from fastapi import FastAPI
from middleware.fastapi_middleware import AIFirewallMiddleware
from firewall.engine import FirewallEngine

app = FastAPI()
engine = FirewallEngine()
app.add_middleware(AIFirewallMiddleware, firewall_engine=engine)
```

Every request is now inspected. Routes you want to skip (like `/health`) can be added to the bypass list in your `.env`.

---

## CLI

There's a CLI for managing things without touching the API directly:

```bash
python cli.py start                   # start the server
python cli.py stats                   # print traffic stats as a table
python cli.py events --action BLOCK   # see what got blocked recently
python cli.py block 1.2.3.4           # immediately ban an IP
python cli.py whitelist 10.0.0.1      # trust an IP
python cli.py test-attack --type all  # fire sample attacks and check detection
python cli.py report --hours 24       # generate a threat report
```

---

## Configuration

Copy `.env.example` to `.env` and change what you need. The main ones:

| Variable | Default | What it does |
|---|---|---|
| `FIREWALL_PORT` | `8000` | Port the server listens on |
| `FIREWALL_BLOCK_THRESHOLD` | `0.80` | Scores above this get a 403 |
| `FIREWALL_CHALLENGE_THRESHOLD` | `0.60` | Scores above this get a 429 |
| `FIREWALL_RATE_LIMIT_REQUESTS` | `120` | Max requests per window per IP |
| `FIREWALL_RATE_LIMIT_WINDOW` | `60` | Window size in seconds |
| `FIREWALL_REDIS_URL` | `redis://localhost:6379/0` | Redis for distributed rate limiting |
| `FIREWALL_SLACK_WEBHOOK_URL` | — | Slack alerts on high-severity blocks |
| `FIREWALL_DISCORD_WEBHOOK_URL` | — | Same but Discord |
| `FIREWALL_WHITELIST_IPS` | — | Comma-separated IPs that bypass everything |
| `FIREWALL_GEO_BLOCKED_COUNTRIES` | — | ISO country codes to block entirely |

The full list is in `.env.example` with explanations for each one.

---

## Dashboard

There's a live web dashboard at `/dashboard/static/index.html`. It auto-refreshes every few seconds and shows:

- Request counts, block rate, current threats
- A live feed of blocked requests with IPs, paths, and scores
- Per-agent health and response times
- Threat type breakdown
- Quick-action buttons to block/whitelist IPs from the browser

No build step needed — it's plain HTML/CSS/JS.

---

## API endpoints

| Method | Path | What it does |
|---|---|---|
| `GET` | `/api/health` | Health check — bypasses the firewall |
| `GET` | `/api/users` | Example protected route |
| `POST` | `/api/data` | Example data endpoint |
| `GET` | `/dashboard/stats` | Traffic stats (blocked, allowed, block rate) |
| `GET` | `/dashboard/events` | Recent events, filterable by action |
| `GET` | `/dashboard/agents/health` | Per-agent status and latency |
| `POST` | `/dashboard/blacklist` | Block an IP immediately |
| `DELETE` | `/dashboard/blacklist/{ip}` | Unblock an IP |
| `POST` | `/dashboard/whitelist` | Trust an IP |
| `GET` | `/dashboard/threats/live` | SSE stream of live threat events |
| `WS` | `/dashboard/ws` | WebSocket event stream for the dashboard |
| `GET` | `/metrics` | Prometheus metrics |

---

## Testing

```bash
pip install pytest pytest-asyncio httpx pytest-cov

# Run everything
pytest tests/ -v

# With coverage
pytest tests/ --cov=. --cov-report=term-missing

# Just the agent tests
pytest tests/test_firewall.py::TestThreatAnalyzerAgent -v
```

There's also a built-in demo that runs without needing pytest:

```bash
python main.py  # runs 6 test cases automatically
```

---

## What gets detected

| Attack type | Which agents catch it | Severity |
|---|---|---|
| SQL injection | ThreatAnalyzer, MLThreatAgent | 🔴 Critical |
| Command injection | ThreatAnalyzer, MLThreatAgent | 🔴 Critical |
| `alg:none` JWT bypass | JWTAgent | 🔴 Critical |
| Prompt injection | MLThreatAgent, AnomalyDetector | 🔴 Critical |
| XSS | ThreatAnalyzer, MLThreatAgent | 🟠 High |
| Path traversal / LFI | ThreatAnalyzer, HoneypotAgent | 🟠 High |
| Obfuscated payloads | MLThreatAgent, AnomalyDetector | 🟠 High |
| Credential stuffing | RateLimiter, BotDetector | 🟠 High |
| DDoS / HTTP flood | RateLimiter, AnomalyDetector | 🟠 High |
| Scraper / headless bot | BotDetector, RateLimiter | 🟡 Medium |
| `.env` / `.git` probing | HoneypotAgent | 🟡 Medium → auto-ban |
| Expired/tampered JWT | JWTAgent | 🟡 Medium |

---

## Monitoring

If you use the docker-compose setup, Prometheus scrapes `/metrics` automatically and Grafana has a pre-wired datasource. The metrics include request counts by decision, per-agent detection counts, inspection latency histograms, and active ban counts.

For Slack/Discord alerts, just add your webhook URLs to `.env`. Alerts are deduplicated — if the same IP triggers the same rule twice within 60 seconds, you only get one notification.

---

## Project layout

```
aegis-waf/
├── agents/
│   ├── core_agents.py          # ThreatAnalyzer, BotDetector, AnomalyDetector, GeoBlock
│   ├── ml_threat_agent.py      # ML ensemble scorer with online learning
│   ├── jwt_agent.py            # JWT security checks
│   ├── advanced_rate_limiter.py
│   └── honeypot_agent.py
├── firewall/
│   ├── engine.py               # Runs all agents, aggregates scores
│   └── redis_cache.py          # Distributed caching and rate limit state
├── middleware/
│   └── fastapi_middleware.py   # Drop-in FastAPI/Starlette middleware
├── intelligence/
│   ├── threat_intel.py         # SQLi/XSS/etc. pattern database
│   ├── fingerprinting.py       # Browser/bot fingerprinting
│   └── ip_reputation.py        # IP reputation tracking
├── dashboard/
│   ├── api.py                  # Dashboard REST + WebSocket API
│   └── static/index.html       # Live web dashboard
├── alerting/
│   └── webhook_alerts.py       # Slack/Discord notifications
├── reports/
│   └── threat_reporter.py      # JSON + Markdown report generation
├── monitoring/
│   ├── metrics.py              # Prometheus exporter
│   └── prometheus.yml
├── config/settings.py
├── main.py
├── cli.py
├── Dockerfile
├── docker-compose.yml
└── tests/
```

---

## Contributing

If you want to add a new agent, add detection patterns, or fix something — go for it. Open an issue first if it's a bigger change so we can talk through the approach. For small fixes, just open a PR directly.

```bash
git checkout -b your-feature
# make changes
pytest tests/ -v       # make sure nothing broke
git push origin your-feature
```

---

## License

This project is licensed under the **MIT License** — which basically means you can use it, copy it, modify it, sell it, include it in your own projects, whatever. The only thing you need to do is keep the copyright notice in there.

See the [`LICENSE`](./LICENSE) file for the full text.

---

> Built by [bunnyy1505](https://github.com/bunnyy1505)
