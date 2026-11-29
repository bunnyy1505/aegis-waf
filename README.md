# 🛡️ AegisWAF

**Production-grade WAF powered by 7 concurrent AI agents**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://makeapullrequest.com)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED.svg?logo=docker&logoColor=white)](https://www.docker.com/)

AegisWAF is an asynchronous, low-latency Web Application Firewall designed for modern Python APIs and microservices. Every incoming HTTP request is fanned out concurrently across seven specialized detection agents—combining deterministic signatures, machine learning classification, JWT security auditing, active honeypot traps, sliding-window Redis rate limiting, bot fingerprinting, and behavioral anomaly detection—before a central aggregator issues a sub-10ms enforcement decision.

---

## ✨ Features

- 🧠 **7 Concurrent AI & Heuristic Agents**: Executes all inspection engines in parallel via `asyncio.gather()` so total inspection latency stays bounded by the slowest single agent.
- 🔍 **Deep Payload Inspection (`ThreatAnalyzer`)**: Detects SQLi, XSS, SSTI, OS command injection, XXE, SSRF, and path traversal across headers, query params, cookies, and JSON/form bodies.
- 🤖 **ML-Driven Classification (`MLThreatAgent`)**: Scores obfuscated, encoded, and zero-day payloads using lightweight TF-IDF + gradient-boosted/ONNX inference without external LLM round-trips.
- 🔐 **Zero-Trust Token Auditing (`JWTAgent`)**: Validates `Authorization: Bearer` tokens against `alg=none` bypasses, weak HMAC secrets, expired claims, `kid` injection, and replay attempts.
- 🍯 **Active Deception Traps (`HoneypotAgent`)**: Exposes configurable decoy endpoints (e.g., `/.env`, `/wp-admin`, `/phpMyAdmin`, `/actuator/env`) that immediately fingerprint and auto-ban reconnaissance scanners.
- ⏱️ **Distributed Sliding-Window Throttling (`AdvancedRateLimiter`)**: Enforces per-IP, per-API-key, and per-route burst/sustained quotas backed by atomic Redis Lua scripts.
- 🕵️ **Multi-Signal Bot Mitigation (`BotDetector`)**: Identifies headless browsers, scrapers, credential-stuffing tools, and spoofed crawlers via TLS/header order, User-Agent entropy, and behavioral signals.
- 📈 **Baseline Drift & Anomaly Detection (`AnomalyDetector`)**: Tracks statistical deviations in payload size, URI entropy, parameter counts, and request cadence to catch novel abuse.
- ⚖️ **Weighted Risk Aggregator**: Combines per-agent confidence scores, severity weights, and dynamic policies into deterministic `ALLOW`, `CHALLENGE`, `BLOCK`, or `TRAP` verdicts.
- 🚦 **Monitor, Challenge & Enforce Modes**: Run safely in `shadow` (audit-only) mode during rollout before switching to active `block` enforcement.
- 🖥️ **Live Operations Dashboard**: Built-in real-time HTML/JS console at `/dashboard/static/index.html` with live attack streams, agent breakdowns, and geo/IP telemetry.
- ⚡ **Redis-Backed State & Caching**: Persists distributed rate-limit counters, dynamic IP blocklists/allowlists, JWT revocation sets, and shared reputation caches.
- 🔌 **Drop-In Framework Integrations**: Native middleware adapters for **FastAPI/Starlette**, **Django**, and **Flask/WSGI**, plus standalone reverse-proxy mode.
- 🚨 **Real-Time Incident Alerting**: Dispatches structured, severity-filtered alerts with payload redaction and deduplication cooldowns to **Slack** and **Discord** webhooks.
- 📊 **Prometheus & Grafana Observability**: Exports native `/metrics` histograms and counters paired with a pre-built Grafana dashboard for latency, RPS, and threat trends.
- 🧪 **Built-In Attack Simulation CLI**: Includes `aegiswaf test-attack` to fire safe synthetic SQLi, XSS, JWT, bot, and flood probes against local or staging deployments.
- 🛡️ **Configurable Fail-Open / Fail-Closed Circuit Breaker**: Guarantees upstream application availability even if Redis or an inference backend experiences transient degradation.
- 🔒 **Automatic PII & Secret Redaction**: Masks passwords, Bearer tokens, API keys, and credit card patterns before persisting forensic logs or sending webhook alerts.
- 🐳 **Container-Native Stack**: Ships with a hardened multi-stage `Dockerfile` and full-stack `docker-compose.yml` (AegisWAF + Redis + Prometheus + Grafana).
- 🧩 **Hot-Reloadable Dynamic Rules & IP Lists**: Add or remove custom CIDR bans, allowlists, and regex overrides at runtime through the REST API without restarting workers.
- 📝 **Structured JSON Audit Logging**: Emits correlation-ID-tagged ECS/JSON logs ready for ELK, Loki, Datadog, or Splunk ingestion.

---

## 🏗️ Architecture

                        ┌─────────────────────────────┐
                        │    Incoming HTTP Request    │
                        └──────────────┬──────────────┘
                                       │
                                       ▼
                        ┌─────────────────────────────┐
                        │     AegisWAF Middleware     │
                        │ (Normalize, Decode, Extract)│
                        └──────────────┬──────────────┘
                                       │
         ┌──────────────┬──────────────┼──────────────┬──────────────┬──────────────┬──────────────┐
         │              │              │              │              │              │              │
         ▼              ▼              ▼              ▼              ▼              ▼              ▼
 ┌──────────────┐┌──────────────┐┌──────────────┐┌──────────────┐┌──────────────┐┌──────────────┐┌──────────────┐
 │ThreatAnalyzer││MLThreatAgent ││   JWTAgent   ││HoneypotAgent ││AdvancedRate- ││ BotDetector  ││AnomalyDetect │
 │ (Signatures) ││ (ONNX / ML)  ││(Token Audit) ││(Decoy Traps) ││Limiter(Redis)││(Fingerprints)││ (Drift/Stats)│
 └──────┬───────┘└──────┬───────┘└──────┬───────┘└──────┬───────┘└──────┬───────┘└──────┬───────┘└──────┬───────┘
        │               │               │               │               │               │               │
        └───────────────┴───────────────┴───────┬───────┴───────────────┴───────────────┴───────────────┘
                                                │
                                                ▼
                        ┌──────────────────────────────────────────────┐
                        │           Risk Aggregator & Policy           │
                        │   (Weighted Score + Rule Overrides + Mode)   │
                        └───────────────────────┬──────────────────────┘
                                                │
                       ┌────────────────────────┼────────────────────────┐
                       │                        │                        │
                       ▼                        ▼                        ▼
               ┌───────────────┐        ┌───────────────┐        ┌───────────────┐
               │     ALLOW     │        │   CHALLENGE   │        │ BLOCK / TRAP  │
               │ Forward to App│        │429 / Verification│     │ 403 + AutoBan │
               └───────┬───────┘        └───────┬───────┘        └───────┬───────┘
                       │                        │                        │
                       └────────────────────────┼────────────────────────┘
                                                │
                                                ▼
                        ┌──────────────────────────────────────────────┐
                        │      Telemetry, State & Alerting Pipeline    │
                        │  Redis │ Prometheus │ Dashboard │ Slack/Disc │
                        └──────────────────────────────────────────────┘

---

## 🤖 Agent Roster

| Agent | Purpose | Threats Detected |
| :--- | :--- | :--- |
| **`ThreatAnalyzer`** | Deterministic multi-layer parser with recursive URL/Base64/Unicode normalization and signature engine | SQLi, XSS, OS Command Injection, SSTI, XXE, Path Traversal (LFI/RFI), SSRF |
| **`MLThreatAgent`** | Lightweight ML classifier evaluating character n-grams, token entropy, and structural features | Obfuscated payloads, polyglot injections, mutated XSS, zero-day exploit strings |
| **`JWTAgent`** | Stateless & stateful cryptographic auditor for Bearer tokens and session cookies | `alg=none` bypass, weak/leaked signing keys, `kid` SQLi/path injection, expired or replayed tokens |
| **`HoneypotAgent`** | Active deception layer serving convincing fake responses on sensitive decoy routes | Automated vulnerability scanners, directory brute-forcers, `.env`/`.git` harvesters, admin probes |
| **`AdvancedRateLimiter`** | Distributed Redis Lua sliding-window and token-bucket traffic governor | HTTP floods, L7 DDoS bursts, credential stuffing, OTP/password-reset abuse |
| **`BotDetector`** | Client fingerprinting via header ordering, JA3/JA4 metadata hints, UA consistency, and behavioral cadence | Headless Chrome/Playwright scrapers, curl/python-requests bots, AI crawlers, spoofed Googlebots |
| **`AnomalyDetector`** | Statistical baseline engine comparing live requests against per-endpoint rolling distributions | Parameter pollution, unexpected JSON depth/size spikes, anomalous HTTP methods, data exfiltration probes |

---

## ⚡ Quick Start

### 1. Local Python (`pip` + `python`)

# Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install AegisWAF with all optional integrations
pip install "aegiswaf[all]"

# Start the AegisWAF proxy / API server
export AEGIS_MODE=block
export AEGIS_UPSTREAM_URL=http://localhost:8001
aegiswaf serve --host 0.0.0.0 --port 8080 --workers 4

Verify the server and open the live dashboard:

curl http://localhost:8080/health
# Open http://localhost:8080/dashboard/static/index.html in your browser

### 2. Docker One-Liner

docker run -d \
  --name aegiswaf \
  -p 8080:8080 \
  -e AEGIS_MODE=block \
  -e AEGIS_UPSTREAM_URL=http://host.docker.internal:8001 \
  -e AEGIS_BLOCK_THRESHOLD=0.75 \
  ghcr.io/aegiswaf/aegiswaf:latest

### 3. Full Stack with `docker-compose`

Includes **AegisWAF**, **Redis**, **Prometheus**, and **Grafana**:

git clone https://github.com/aegiswaf/aegiswaf.git
cd aegiswaf
cp .env.example .env
docker-compose up -d

Once running:
- **WAF Proxy & API**: `http://localhost:8080`
- **Live Dashboard**: `http://localhost:8080/dashboard/static/index.html`
- **Prometheus**: `http://localhost:9090`
- **Grafana**: `http://localhost:3000` (default credentials: `admin` / `aegiswaf`)

---

## 🖥️ Dashboard

AegisWAF includes a zero-build, real-time HTML operations console served directly at:

http://<host>:<port>/dashboard/static/index.html

Key capabilities of the live dashboard:
- **Real-Time Threat Stream**: WebSocket/SSE-powered feed displaying blocked, challenged, and trapped requests with source IP, HTTP method, URI, risk score, and triggering agents.
- **Per-Agent Telemetry Breakdown**: Live radar and bar charts comparing detections, confidence distributions, and p95 latency across all 7 agents.
- **KPI & Traffic Overview**: Instant counters for Total Requests, Block Rate (%), Active Honeypot Bans, Rate-Limited Clients, and Mean Inspection Latency.
- **Forensic Payload Inspector**: Click any event to inspect sanitized headers, matched rules, ML probability scores, and JWT audit findings.
- **Runtime Controls**: Toggle between `shadow` and `block` modes, manage the IP allowlist/blocklist, and clear Redis rate-limit buckets in one click.

---

## ⚙️ Configuration

All settings are configured via environment variables (or a `.env` file):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AEGIS_MODE` | `block` | Enforcement mode: `block`, `challenge`, or `shadow` (log-only) |
| `AEGIS_HOST` | `0.0.0.0` | Bind address for standalone server mode |
| `AEGIS_PORT` | `8080` | Bind port for standalone server mode |
| `AEGIS_UPSTREAM_URL` | `http://localhost:8000` | Backend origin URL when running as a reverse proxy |
| `AEGIS_BLOCK_THRESHOLD` | `0.75` | Aggregated risk score (`0.0`–`1.0`) required to block a request |
| `AEGIS_CHALLENGE_THRESHOLD` | `0.50` | Aggregated risk score required to issue a challenge (`429`/`403`) |
| `AEGIS_AGENT_TIMEOUT_MS` | `25` | Per-agent async execution timeout in milliseconds |
| `AEGIS_FAIL_OPEN` | `true` | Allow traffic through if an internal error or timeout occurs |
| `AEGIS_REDIS_URL` | `redis://localhost:6379/0` | Redis connection URI for rate limits, bans, and shared state |
| `AEGIS_RATE_LIMIT_REQUESTS` | `120` | Maximum requests allowed per client within the sliding window |
| `AEGIS_RATE_LIMIT_WINDOW_SEC` | `60` | Sliding rate-limit window duration in seconds |
| `AEGIS_RATE_LIMIT_BAN_SEC` | `900` | Temporary auto-ban duration after repeated rate-limit violations |
| `AEGIS_JWT_SECRET` | `""` | HMAC verification secret or path to public key PEM for `JWTAgent` |
| `AEGIS_JWT_ALGORITHMS` | `RS256,ES256,HS256` | Comma-separated list of permitted JWT signing algorithms |
| `AEGIS_ML_MODEL_PATH` | `models/aegis_v2.onnx` | Path to the ONNX payload classification model |
| `AEGIS_ML_THRESHOLD` | `0.70` | Confidence threshold above which `MLThreatAgent` flags a payload |
| `AEGIS_HONEYPOT_ENABLED` | `true` | Enable active decoy routes in `HoneypotAgent` |
| `AEGIS_HONEYPOT_PATHS` | `/.env,/.git/config,/wp-login.php,/phpmyadmin` | Comma-separated decoy routes that trigger immediate traps |
| `AEGIS_HONEYPOT_BAN_TTL_SEC` | `86400` | Auto-ban duration in seconds when a client hits a honeypot route |
| `AEGIS_BOT_BLOCK_HEADLESS` | `true` | Block known automation/headless browser signatures |
| `AEGIS_ANOMALY_ZSCORE` | `3.0` | Standard-deviation threshold for `AnomalyDetector` alerts |
| `AEGIS_MAX_BODY_BYTES` | `1048576` | Maximum request body size (`1 MB`) buffered for deep inspection |
| `AEGIS_TRUSTED_PROXIES` | `127.0.0.1,10.0.0.0/8` | CIDRs trusted for `X-Forwarded-For` client IP extraction |
| `AEGIS_DASHBOARD_ENABLED` | `true` | Serve the live dashboard at `/dashboard/static/index.html` |
| `AEGIS_DASHBOARD_TOKEN` | `""` | Optional bearer token protecting dashboard and admin API endpoints |
| `AEGIS_PROMETHEUS_ENABLED` | `true` | Expose Prometheus metrics at `/metrics` |
| `AEGIS_SLACK_WEBHOOK_URL` | `""` | Slack Incoming Webhook URL for real-time threat alerts |
| `AEGIS_DISCORD_WEBHOOK_URL` | `""` | Discord Webhook URL for real-time threat alerts |
| `AEGIS_ALERT_MIN_SEVERITY` | `high` | Minimum severity (`low`, `medium`, `high`, `critical`) to notify |
| `AEGIS_ALERT_COOLDOWN_SEC` | `60` | Per-IP/rule deduplication cooldown between webhook alerts |
| `AEGIS_LOG_LEVEL` | `INFO` | Logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |

---

## 🔌 Integration

### FastAPI

from fastapi import FastAPI
from aegiswaf import AegisConfig
from aegiswaf.integrations.fastapi import AegisWAFMiddleware

app = FastAPI(title="Protected Service")

config = AegisConfig(
    mode="block",
    redis_url="redis://localhost:6379/0",
    block_threshold=0.75,
    slack_webhook_url="https://hooks.slack.com/services/T000/B000/XXXX",
)

# Attach AegisWAF as ASGI middleware
app.add_middleware(AegisWAFMiddleware, config=config)


@app.get("/api/users")
async def list_users():
    return {"users": ["alice", "bob"]}

### Django

Add the middleware to `settings.py` (place it near the top so malicious requests are dropped before reaching views or ORM logic):

# settings.py
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "aegiswaf.integrations.django.AegisWAFMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    # ...
]

AEGISWAF = {
    "MODE": "block",
    "REDIS_URL": "redis://localhost:6379/0",
    "BLOCK_THRESHOLD": 0.75,
    "HONEYPOT_ENABLED": True,
    "TRUSTED_PROXIES": ["10.0.0.0/8", "172.16.0.0/12"],
    "EXEMPT_PATHS": ["/healthz", "/static/"],
}

### Flask

from flask import Flask, jsonify
from aegiswaf import AegisConfig
from aegiswaf.integrations.flask import AegisWAF

app = Flask(__name__)

AegisWAF(
    app,
    config=AegisConfig(
        mode="block",
        redis_url="redis://localhost:6379/0",
        rate_limit_requests=100,
        rate_limit_window_sec=60,
    ),
)


@app.route("/api/orders", methods=["POST"])
def create_order():
    return jsonify({"status": "created"}), 201


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

---

## 📡 API Reference

| Method | Endpoint | Description | Auth |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Liveness probe returning service status and version | Public |
| `GET` | `/ready` | Readiness probe verifying Redis, ML model, and agent pool health | Public |
| `GET` | `/metrics` | Prometheus text-format metrics exposition endpoint | Public / Internal |
| `GET` | `/dashboard/static/index.html` | Interactive live HTML operations dashboard | Optional Token |
| `POST` | `/api/v1/inspect` | Evaluate an arbitrary HTTP payload JSON against all 7 agents (dry-run or enforce) | Bearer Token |
| `GET` | `/api/v1/stats` | Aggregated traffic, block rate, and latency statistics | Bearer Token |
| `GET` | `/api/v1/events` | Paginated recent security events with filter by `severity`, `agent`, or `ip` | Bearer Token |
| `GET` | `/api/v1/agents` | Health, weight, timeout budget, and detection counts for all 7 agents | Bearer Token |
| `GET` | `/api/v1/rules` | List active custom signature rules and exclusions | Bearer Token |
| `POST` | `/api/v1/rules` | Dynamically register a custom regex/header rule at runtime | Bearer Token |
| `DELETE` | `/api/v1/rules/{rule_id}` | Remove a dynamic rule by ID | Bearer Token |
| `GET` | `/api/v1/blocklist` | List currently banned IPs/CIDRs with expiration TTLs | Bearer Token |
| `POST` | `/api/v1/blocklist` | Manually ban an IP or CIDR block (`{"ip": "203.0.113.5", "ttl": 3600}`) | Bearer Token |
| `DELETE` | `/api/v1/blocklist/{ip}` | Unban an IP address immediately | Bearer Token |
| `GET` | `/api/v1/allowlist` | List trusted IPs/CIDRs bypassing inspection | Bearer Token |
| `POST` | `/api/v1/allowlist` | Add a trusted IP or CIDR to the allowlist | Bearer Token |
| `PATCH` | `/api/v1/config` | Hot-update runtime mode (`shadow`/`block`) or thresholds | Bearer Token |
| `WS` | `/ws/telemetry` | Live WebSocket stream powering the dashboard event feed | Optional Token |

---

## 🧪 Testing

### Running the Test Suite (`pytest`)

# Run all unit and agent tests
pytest

# Run with verbose output and coverage report
pytest -v --cov=aegiswaf --cov-report=term-missing

# Run only async integration and middleware tests
pytest tests/integration -v -m asyncio

# Run benchmark tests
pytest tests/benchmarks --benchmark-only

### Attack Simulation CLI (`test-attack`)

AegisWAF ships with a built-in attack simulator to verify agent detections end-to-end against a running instance:

# Run the full multi-vector attack verification suite
aegiswaf test-attack --target http://localhost:8080 --suite all

# Test SQL Injection & XSS detection (ThreatAnalyzer + MLThreatAgent)
aegiswaf test-attack --target http://localhost:8080/api/search --vector sqli --vector xss

# Test JWT algorithm-none and tampered signature rejection (JWTAgent)
aegiswaf test-attack --target http://localhost:8080/api/profile --vector jwt-none

# Test honeypot decoy trap and auto-ban behavior (HoneypotAgent)
aegiswaf test-attack --target http://localhost:8080 --vector honeypot --path /.env

# Test burst rate limiting (AdvancedRateLimiter)
aegiswaf test-attack --target http://localhost:8080/api/login --vector flood --requests 200 --concurrency 25

# Test headless bot & scraper detection (BotDetector)
aegiswaf test-attack --target http://localhost:8080 --vector bot --user-agent "python-requests/2.31.0"

---

## 🐳 Docker Deployment

AegisWAF provides a production-ready `docker-compose.yml` that orchestrates the WAF engine, Redis state store, Prometheus scraper, and Grafana visualizer.

services:
  aegiswaf:
    image: ghcr.io/aegiswaf/aegiswaf:latest
    ports:
      - "8080:8080"
    env_file: .env
    environment:
      AEGIS_REDIS_URL: redis://redis:6379/0
    depends_on:
      redis:
        condition: service_healthy
    restart: unless-stopped

  redis:
    image: redis:7-alpine
    command: ["redis-server", "--appendonly", "yes", "--maxmemory", "512mb"]
    volumes:
      - redis_data:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 5s
      timeout: 3s
      retries: 5

  prometheus:
    image: prom/prometheus:v2.54.0
    volumes:
      - ./deploy/prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - prom_data:/prometheus
    ports:
      - "9090:9090"

  grafana:
    image: grafana/grafana:11.2.0
    volumes:
      - ./deploy/grafana/provisioning:/etc/grafana/provisioning:ro
      - grafana_data:/var/lib/grafana
    ports:
      - "3000:3000"
    depends_on:
      - prometheus

volumes:
  redis_data:
  prom_data:
  grafana_data:

Lifecycle commands:

# Start the full stack in detached mode
docker-compose up -d

# Tail live WAF logs
docker-compose logs -f aegiswaf

# Scale stateless WAF workers behind a load balancer
docker-compose up -d --scale aegiswaf=3

# Tear down containers while preserving volumes
docker-compose down

---

## 📊 Monitoring (Prometheus + Grafana)

### 1. Prometheus Scrape Configuration

Add AegisWAF to `deploy/prometheus/prometheus.yml`:

global:
  scrape_interval: 15s

scrape_configs:
  - job_name: "aegiswaf"
    metrics_path: "/metrics"
    static_configs:
      - targets: ["aegiswaf:8080"]

### 2. Key Exported Metrics

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `aegiswaf_requests_total` | Counter | `decision`, `method`, `status` | Total HTTP requests evaluated by decision (`allow`, `block`, `challenge`, `trap`) |
| `aegiswaf_threats_detected_total` | Counter | `agent`, `threat_type`, `severity` | Threats flagged per agent and attack category |
| `aegiswaf_inspection_duration_seconds` | Histogram | `decision` | End-to-end middleware inspection latency distribution |
| `aegiswaf_agent_duration_seconds` | Histogram | `agent` | Per-agent execution latency distribution |
| `aegiswaf_risk_score` | Histogram | `mode` | Distribution of aggregated request risk scores (`0.0`–`1.0`) |
| `aegiswaf_active_bans` | Gauge | `reason` | Number of currently active IP bans stored in Redis |

### 3. Grafana Setup

1. Open Grafana at `http://localhost:3000`.
2. Verify the auto-provisioned **Prometheus** datasource (`http://prometheus:9090`).
3. Import `deploy/grafana/dashboards/aegiswaf-overview.json` via **Dashboards → Import** to view RPS, block rate, p99 latency, top malicious IPs, and per-agent hit rates.

---

## 🚨 Alerting (Slack & Discord)

Configure real-time notifications by setting your webhook URLs and minimum severity:

# Slack Incoming Webhook
export AEGIS_SLACK_WEBHOOK_URL="https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX"

# Discord Webhook
export AEGIS_DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/123456789012345678/abcdef..."

# Alert filtering & noise control
export AEGIS_ALERT_MIN_SEVERITY="high"   # low | medium | high | critical
export AEGIS_ALERT_COOLDOWN_SEC="60"     # Deduplicate repeated alerts per IP + rule

Example alert payload delivered on a `CRITICAL` detection:

🚨 [AegisWAF] CRITICAL Threat Blocked
• Decision: BLOCK (HTTP 403) | Risk Score: 0.96
• Source IP: 198.51.100.42 | Target: POST /api/v1/auth/login
• Triggered Agents: ThreatAnalyzer (SQLi), MLThreatAgent (0.94), BotDetector
• Request ID: req_01JDF9X8K2M7P4

Sensitive headers (`Authorization`, `Cookie`, `X-API-Key`) and password fields are automatically redacted before dispatch.

---

## 🎯 Threat Coverage

| Threat / Attack Vector | Detecting Agent(s) | Severity |
| :--- | :--- | :--- |
| **SQL Injection (SQLi / Blind / Union)** | `ThreatAnalyzer`, `MLThreatAgent` | 🔴 Critical |
| **Remote Code / OS Command Injection** | `ThreatAnalyzer`, `MLThreatAgent` | 🔴 Critical |
| **JWT `alg=none` & Signature Forgery** | `JWTAgent` | 🔴 Critical |
| **Server-Side Template Injection (SSTI)** | `ThreatAnalyzer`, `MLThreatAgent` | 🔴 Critical |
| **Server-Side Request Forgery (SSRF)** | `ThreatAnalyzer`, `AnomalyDetector` | 🔴 Critical |
| **XML External Entity (XXE)** | `ThreatAnalyzer` | 🔴 Critical |
| **Cross-Site Scripting (XSS / Polyglot)** | `ThreatAnalyzer`, `MLThreatAgent` | 🟠 High |
| **Path Traversal & LFI / RFI** | `ThreatAnalyzer`, `HoneypotAgent` | 🟠 High |
| **Zero-Day / Obfuscated Payloads** | `MLThreatAgent`, `AnomalyDetector` | 🟠 High |
| **Credential Stuffing & Brute Force** | `AdvancedRateLimiter`, `BotDetector` | 🟠 High |
| **Reconnaissance & Vulnerability Scanners** | `HoneypotAgent`, `BotDetector` | 🟠 High |
| **L7 HTTP Flood / DDoS Burst** | `AdvancedRateLimiter`, `AnomalyDetector` | 🟠 High |
| **JWT Replay / Expired Token Abuse** | `JWTAgent` | 🟡 Medium |
| **Headless Scrapers & Automated Bots** | `BotDetector`, `AdvancedRateLimiter` | 🟡 Medium |
| **HTTP Parameter Pollution & Payload Drift** | `AnomalyDetector`, `ThreatAnalyzer` | 🟡 Medium |
| **Sensitive File Probing (`/.env`, `/.git`)** | `HoneypotAgent` | 🟢 Low → Auto-Ban |

---

## 📈 Performance

Because all seven agents execute concurrently in a single non-blocking `asyncio` event loop (with zero external LLM network calls on the hot path), total inspection overhead equals the slowest active agent rather than the sum of all seven.

### Target Benchmark Profile

*Reference environment: 4 vCPU, 8 GB RAM, Python 3.11 + `uvloop`, local Redis 7, 4 workers.*

| Workload Profile | Throughput (RPS) | p50 Overhead | p95 Overhead | p99 Overhead |
| :--- | :--- | :--- | :--- | :--- |
| **Clean API Traffic (All 7 Agents)** | 6,400 RPS | 1.8 ms | 4.2 ms | 7.9 ms |
| **Mixed Traffic (15% Malicious Payloads)** | 5,850 RPS | 2.1 ms | 5.1 ms | 9.4 ms |
| **Heavy JSON Body Inspection (64 KB)** | 3,200 RPS | 3.9 ms | 8.6 ms | 14.2 ms |
| **Redis-Cached Allowlist / Ban Hit** | 14,500 RPS | 0.4 ms | 0.9 ms | 1.6 ms |

Performance optimizations built into the hot path:
- **Zero-copy request normalization** and early short-circuiting on trusted allowlists or active Redis bans.
- **Pipelined Redis Lua scripts** reducing rate-limit evaluation to a single network round-trip.
- **Pre-compiled regex automata & quantized ONNX inference** keeping per-worker RSS memory under ~180 MB.

---

## 🤝 Contributing

Contributions, bug reports, and new detection signatures are warmly welcomed!

1. **Fork** the repository and create a feature branch: `git checkout -b feat/my-improvement`.
2. **Install** dev dependencies: `pip install -e ".[dev]" && pre-commit install`.
3. **Write tests** covering your agent, rule, or integration change under `tests/`.
4. **Verify** formatting, types, and tests pass:
   ```bash
   ruff check .
   mypy aegiswaf
   pytest -v
   ```
5. **Open a Pull Request** describing the threat model or engineering change clearly.

---

## 📄 License

Distributed under the **MIT License**.

MIT License

Copyright (c) 2026 AegisWAF Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.