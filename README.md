<div align="center">

# PHANTOM

### Autonomous Black-Box Web Pentesting via Browser Agents

**Give it a URL. Watch it hack. Get the report before a real attacker does.**

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)](https://python.org)
[![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)](https://react.dev)
[![Claude](https://img.shields.io/badge/Claude-Opus%20%7C%20Haiku-cc785c?logo=anthropic&logoColor=white)](https://anthropic.com)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

### **Winner — Best Dev Tool** at the YC Hackathon 2026

---

*Built in 36 hours at the **YC Hackathon** (Feb 28 - Mar 1, 2026) at Y Combinator HQ, San Francisco*

*by **Udaya**, **Satyam**, and **Varun***

[Getting Started](#-quick-start) | [How It Works](#-how-it-works) | [Features](#-agentic-capabilities) | [Architecture](#-architecture) | [Benchmarks](#-benchmarks)

</div>

---

## The Problem

AI coding tools ship code **10x faster**. Security hasn't kept up.

Every startup using Cursor, Claude Code, or Copilot is deploying code that's never been security-tested. Traditional pentests cost **$15-50k**, take **weeks**, and happen once a year. Meanwhile, attackers scan the internet 24/7.

## The Solution

Phantom is a **fully autonomous black-box penetration tester**. No source code. No credentials. No setup.

```
Input:   https://your-app.com
Output:  Professional pentest report with confirmed exploits, proof-of-concept videos,
         CVE references, CVSS scores, and remediation guidance
```

It crawls your app through a real browser, discovers the attack surface, launches 9 parallel vulnerability analyzers, chains exploits together, challenges its own findings to kill false positives, and generates a complete pentest report — all in minutes.

---

## Mission Control Dashboard

The entire attack plays out live on a split-screen mission control UI:

```
┌──────────────────────────────────────┬──────────────────────────────────────┐
│                                      │                                      │
│   LIVE BROWSER FEED                  │   ATTACK TIMELINE                    │
│                                      │                                      │
│   Real-time screenshots of the AI    │   12:03:01  Recon started            │
│   agent navigating and probing the   │   12:03:14  Found /api/v1/users      │
│   target application                 │   12:03:22  Found /rest/user/login   │
│                                      │   12:03:45  Auth testing started     │
│   ┌────────────────────────────┐     │   12:04:01  Testing SQLi on forms   │
│   │  [Browser Use Screenshot]  │     │   12:04:18  ░░ Timing anomaly       │
│   │                            │     │   12:04:33  ██ CRITICAL: SQLi ██    │
│   └────────────────────────────┘     │   12:04:51  Escalating to UNION     │
│                                      │   12:05:02  Chain: Auth→IDOR        │
│                                      │   12:05:30  Skeptic reviewing...    │
│                                      │                                      │
├──────────────────────────────────────┼──────────────────────────────────────┤
│                                      │                                      │
│   ATTACK SURFACE MAP                 │   LIVE EXPLOIT TERMINAL              │
│   (D3.js Force-Directed Graph)       │                                      │
│                                      │   $ POST /rest/user/login            │
│        ┌─/api─┐                      │   > {"email":"' OR 1=1--",           │
│   /────┤      ├──/users              │   >  "password":"x"}                 │
│   │    └──────┘                      │   < HTTP 200 OK                      │
│   root──/login──/admin               │   < {"token":"eyJhbGciOi..."}        │
│   │                                  │                                      │
│   └──/rest──/products──/reviews      │   [!] Auth bypass confirmed          │
│                                      │   [!] Weak credentials: admin@...    │
│   ● gray    undiscovered             │                                      │
│   ● yellow  currently testing        │   $ GET /api/Users/2                 │
│   ● red     vulnerable               │   > Authorization: Bearer eyJ...     │
│   ● green   tested clean             │   < HTTP 200 — sensitive fields      │
│                                      │   < {"email":"jim@juice-sh.op",...}  │
│                                      │                                      │
├──────────────┬───────────────────────┼──────────────────────────────────────┤
│              │                       │                                      │
│  RISK SCORE  │  AGENT ARENA          │   WORKER COMMUNICATION               │
│              │                       │                                      │
│  ████████░░  │  Recon ✓              │   Auth → IDOR: "Creds found,        │
│   78 / 100   │  Injection ▶ turn 3   │     use admin@juice-sh.op for       │
│              │  XSS ▶ turn 5         │     authenticated IDOR testing"      │
│  9 confirmed │  Auth ✓ (2 vulns)     │                                      │
│  2 chains    │  SSRF ▶ turn 1        │   SSRF → Injection: "Internal       │
│  3 rejected  │  IDOR ▶ turn 2        │     endpoint /admin found via        │
│              │  Verification ▶       │     SSRF — probe for injection"      │
│              │  Skeptic ●            │                                      │
│              │  Report ●             │                                      │
│              │                       │                                      │
└──────────────┴───────────────────────┴──────────────────────────────────────┘
```

When a critical vulnerability is confirmed, the dashboard triggers a **full-screen red alert overlay** with an alarm sound — impossible to miss during a live demo.

---

## How It Works

Phantom runs an **8-phase autonomous pipeline**. Every phase streams events to the dashboard in real-time through Convex (52 event types, zero polling).

### Phase 1 — Black-Box Surface Mapping

```
Target URL
    │
    ├── Browser Use Agent (stealth Chromium)
    │   ├── Clicks every link, button, menu item
    │   ├── Fills and submits every form
    │   ├── Intercepts all XHR/fetch requests
    │   ├── Captures cookies, headers, tech stack
    │   └── Discovers auth flows, admin panels, hidden routes
    │
    ├── HTTP Crawler (parallel)
    │   ├── Traverses up to 100 pages from root
    │   ├── Probes 100+ common paths (/api, /admin, /.env, /.git, /graphql...)
    │   ├── Extracts forms, links, API routes from HTML
    │   └── Records security headers per endpoint
    │
    ├── JavaScript Route Extraction
    │   ├── Analyzes up to 15 JS bundles (200KB each)
    │   ├── Discovers webpack/Vite chunks and build manifests
    │   ├── Extracts React Router, Vue Router, Next.js routes
    │   ├── Finds API base URLs from config patterns
    │   └── Captures fetch/axios endpoints from source
    │
    └── Subdomain Enumeration
        └── Tests 20 common prefixes (api., admin., staging., dev....)
```

**Output:** A structured `ExposureMap` with endpoints, forms, auth flows, API routes, tech stack, cookies, and per-endpoint security headers.

### Phase 2 — Adaptive Test Planning

An AI strategist analyzes the exposure map and builds a **prioritized test plan**:

- Skips irrelevant analyzers (no SSRF if no URL-accepting params, no XXE if no XML endpoints)
- Orders analyzers by expected yield for the specific target
- Allocates the most testing effort to the highest-probability attack vectors

### Phase 3 — Parallel Vulnerability Analysis

**9 specialized analyzers** run concurrently, each targeting a different vulnerability class:

| Analyzer | What It Tests | Payloads | CWEs |
|:---|:---|---:|:---|
| **Injection** | SQL (UNION, blind, error-based, time-based), NoSQL, SSTI, LDAP, Command Injection | 16+ vectors | CWE-89, CWE-78, CWE-943, CWE-1336 |
| **XSS** | Reflected, Stored, DOM-based, Polyglot, Filter bypass, Encoding differential | 16+ vectors | CWE-79 |
| **Auth** | Weak credentials (11 pairs), JWT alg:none bypass, Missing rate limiting | Credential + token attacks | CWE-287, CWE-521, CWE-307, CWE-347 |
| **SSRF** | AWS/GCP/Azure metadata, Internal probing, DNS rebinding, IPv6/IP encoding bypass, K8s discovery | 16+ URLs | CWE-918 |
| **IDOR** | Sequential ID access, API collection listing, Unauthenticated data access, Auth comparison | ID enumeration | CWE-639 |
| **XXE** | Standard XXE, Parameter entity, Blind XXE, SVG XXE | 4 payloads | CWE-611 |
| **Open Redirect** | URL redirect abuse across 6 bypass techniques | 6 evil URLs | CWE-601 |
| **Prototype Pollution** | `__proto__` injection, constructor.prototype, Nested pollution | 5 payloads | CWE-1321 |
| **Architecture** | Missing security headers, CORS, per-endpoint header inconsistencies, Clickjacking | Structural analysis | CWE-16, CWE-200, CWE-1021, CWE-319 |

Each analyzer:
1. Sends payloads to every relevant endpoint/form
2. Detects anomalies (error strings, reflections, timing differences, status codes)
3. Attempts **WAF bypass** on 403 responses (header spoofing, encoding, method switching, path manipulation)
4. Feeds all results through **LLM-assisted evaluation** with smart result prioritization
5. Shares findings on the **cross-agent intel board** for other analyzers to consume

### Phase 4 — ReAct Probe Cycles (Agentic Reasoning)

Each analyzer gets an **8-turn autonomous Observe-Think-Act loop** powered by Bedrock tool-use:

```
┌─────────────────────────────────────────────────────────────────┐
│                     ADAPTIVE PROBE CYCLE                        │
│                                                                 │
│  Turn 1: "I'll start with the login form. Let me send a        │
│           basic SQLi probe to see how the app handles it."      │
│                                                                 │
│          → tool: http_request(POST /rest/user/login,            │
│                  body={"email": "' OR 1=1--"})                  │
│          ← HTTP 401 — "Invalid email or password"               │
│                                                                 │
│  Turn 2: "The app sanitized the quote. Let me try a            │
│           different injection vector with double encoding."      │
│                                                                 │
│          → tool: escalate(technique="double-encoded-sqli",      │
│                  payload="%27%20OR%201%3D1--",                   │
│                  target="/rest/user/login",                      │
│                  content_type="json", param_name="email")       │
│          ← HTTP 200 — {"token": "eyJhbGci..."}                 │
│          ← *** VULNERABILITY VERIFIED ***                       │
│                                                                 │
│  Turn 3: "Auth bypass confirmed! Let me fuzz the search         │
│           endpoint for further injection points."               │
│                                                                 │
│          → tool: fuzz(path="/rest/products/search",             │
│                  param="q", method="GET", wordlist="sqli")      │
│          ← 10 payloads tested, 2 server errors detected         │
│                                                                 │
│  Turn 4: → tool: stop_probing(findings_summary="Confirmed      │
│              SQLi bypass on login, potential blind SQLi on       │
│              search endpoint")                                   │
└─────────────────────────────────────────────────────────────────┘
```

The model chooses actions via **structured Bedrock tool definitions** (no JSON parsing failures). Falls back to text mode gracefully if tool-use is unavailable.

### Phase 5 — Exploit Chain Composition

Chains confirmed vulnerabilities for compound impact:

```
Chain: "Auth Bypass → IDOR → Full Data Exfiltration"
  Step 1: Login with weak creds (admin@juice-sh.op:admin123) → get token
  Step 2: Use token to access /api/Users/2 → leak user data
  Step 3: Enumerate /api/Users/1..100 → extract all PII

  Chain context passes tokens and cookies between steps automatically.
```

### Phase 6 — Adversarial Self-Critique

A skeptic agent independently reviews every finding:

- **CONFIRMED** — Evidence is strong, finding stands
- **DOWNGRADED** — Severity overclassified (e.g., medium not high)
- **REJECTED** — False positive, removed from report

This eliminates hallucinated findings and framework error pages misidentified as injection.

### Phase 7 — Visual Proof Generation

Playwright records **before/after screenshots and video** of each exploit being executed against the live target. Proof artifacts are served via API and embedded in the report.

### Phase 8 — Report Generation

A professional pentest report with:
- Executive summary with risk score
- Per-vulnerability details: type, severity, endpoint, payload, proof
- CVE references (3-4 real-world CVEs per vuln class with CVSS scores)
- Compliance mapping (ISO 27001, HIPAA, SOC 2)
- Remediation guidance
- Delivered via AgentMail to your inbox

---

## Agentic Capabilities

Phantom isn't a scanner that fires payloads and checks status codes. It's a **team of AI agents** that reason, adapt, collaborate, and challenge each other:

| Capability | Description |
|:---|:---|
| **Adaptive Test Planning** | AI analyzes the attack surface and builds a custom test plan — skips irrelevant analyzers, prioritizes high-yield vectors |
| **ReAct Probe Cycles** | 8-turn autonomous Observe-Think-Act loops per analyzer. Structured tool-use via Bedrock — no JSON parse failures |
| **Smart Result Prioritization** | Scores test results by anomaly (5xx=+100, token leak=+90, reflection=+80) so high-value signals survive LLM context truncation |
| **Cross-Agent Intel Board** | Agents share discoveries in real-time. Auth finds credentials → IDOR uses them for authenticated testing. SSRF finds internal endpoint → Injection probes it |
| **Credential Sharing** | IDOR module consumes auth tokens from the intel board, compares authenticated vs. unauthenticated access to confirm true IDOR |
| **Exploit Chain Execution** | Stateful executor chains vulnerabilities together, passing tokens and cookies between steps via `chain_context` |
| **WAF Bypass Engine** | On 403: tries header spoofing, URL encoding, double encoding, method switching, path normalization, and dot-segment tricks |
| **Verification with Replay** | Reproduces each vuln with variant payloads using the original request structure (`request_meta`) — correct content type, parameter names, and body format |
| **Adversarial Self-Critique** | Skeptic agent independently challenges every finding. Rejects false positives, downgrades overclassified severity |
| **SSTI Baseline Comparison** | Sends inert expression alongside template injection — only confirms SSTI when `49` appears in payload response but NOT baseline |
| **Progressive Exploration** | After first pass, AI reviews all evidence and identifies endpoints worth deeper investigation (500 errors, partial successes, timing anomalies) |
| **Task Delegation** | Agents delegate follow-up tasks to each other via a shared work queue |
| **Hidden Surface Discovery** | Probes `.env`, `.git/config`, `/actuator`, API version variants, Swagger docs beyond initial recon |
| **Technique Memory** | Records what worked against each tech stack. Second scan on same target starts smarter |
| **Visual Proof Generation** | Playwright records video proof of each exploit for the report |

---

## Architecture

```
                                    ┌─────────────────────┐
                                    │   Mission Control    │
                                    │   (React + D3.js)    │
                                    │                      │
                                    │  Browser Feed        │
                                    │  Attack Map          │
                                    │  Timeline            │
                                    │  Exploit Terminal     │
                                    │  Agent Arena         │
                                    │  Risk Score          │
                                    └──────────┬──────────┘
                                               │
                                        Convex Real-time
                                       (52 event types)
                                               │
┌─────────────────────────────────────────────────────────────────────────┐
│                          FastAPI Backend                                 │
│                                                                         │
│  ┌──────────────────────────────────────────────────────────────────┐   │
│  │                    Assessment Coordinator                        │   │
│  │                                                                  │   │
│  │  Surface Mapping ──→ Test Planning ──→ Parallel Analysis ──→     │   │
│  │  Probe Cycles ──→ Verification ──→ Skeptic Review ──→            │   │
│  │  Chain Execution ──→ Evidence Collection ──→ Report Generation   │   │
│  └──────────────────────────────────────────────────────────────────┘   │
│                                                                         │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌──────────────┐  │
│  │ LLM Gateway │  │  Surface    │  │  Analysis   │  │ Verification │  │
│  │             │  │  Mapper     │  │  Pipeline   │  │   Layer      │  │
│  │ Bedrock API │  │             │  │             │  │              │  │
│  │ Tool-use    │  │ HTTP Crawl  │  │ 9 Analyzers │  │ Variant      │  │
│  │ DialogCycle │  │ Browser Use │  │ WAF Bypass  │  │   Replay     │  │
│  │ Retry logic │  │ JS Extract  │  │ LLM Eval    │  │ Chain Exec   │  │
│  │             │  │ Subdomain   │  │ Intel Board │  │ Skeptic      │  │
│  └─────────────┘  └─────────────┘  └─────────────┘  └──────────────┘  │
│                                                                         │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌──────────────┐  │
│  │  Strategy   │  │  Evidence   │  │  Reporting  │  │ Assessment   │  │
│  │  Planner    │  │  Collector  │  │             │  │   State      │  │
│  │             │  │             │  │ PDF Report  │  │              │  │
│  │ Test Plan   │  │ Playwright  │  │ CVE/CVSS    │  │ Intel Board  │  │
│  │ Probe Loops │  │ Screenshots │  │ Compliance  │  │ Work Queue   │  │
│  │ Exploration │  │ Video Proof │  │ Remediation │  │ Method Memory│  │
│  └─────────────┘  └─────────────┘  └─────────────┘  └──────────────┘  │
│                                                                         │
└───┬──────────┬──────────┬──────────┬──────────┬──────────┬─────────────┘
    │          │          │          │          │          │
    ▼          ▼          ▼          ▼          ▼          ▼
 Daytona   MongoDB   Supermemory  AgentMail  Laminar   Browser Use
 Sandbox   Vuln DB   Scan Memory  Alerts     Tracing   Cloud API
```

### Data Flow

```
1. User submits URL via dashboard
2. Backend provisions Daytona sandbox
3. Surface mapper crawls target (Browser Use + HTTP + JS analysis)
4. AI planner builds prioritized test plan
5. 9 analyzers run in parallel, sharing intel via board
6. ReAct probe cycles deepen testing (8 turns per analyzer)
7. Verification replays each vuln with variant payloads
8. Skeptic agent challenges findings, kills false positives
9. Chain executor links vulns together with token/cookie passing
10. Playwright generates visual proof artifacts
11. Report generator produces PDF with CVEs, CVSS, remediation
12. AgentMail delivers report + critical alerts mid-scan
13. Supermemory persists findings for next scan
14. Sandbox is destroyed — no artifacts persist
```

---

## Tech Stack

| Layer | Technology | Purpose |
|:---|:---|:---|
| **Frontend** | React 19, Vite, Tailwind CSS, D3.js, Framer Motion | Mission control dashboard with real-time updates |
| **Backend** | FastAPI (Python), async/await throughout | Assessment orchestration, 8-phase pipeline |
| **AI Engine** | Claude via AWS Bedrock | Haiku for speed (analyzers, probes), Sonnet for depth (architecture, reports) |
| **Tool-Use** | Bedrock Converse API with `toolConfig` | Structured probe actions — eliminates JSON parse failures |
| **Browser** | Browser Use Cloud API | Stealth Chromium crawling with anti-bot detection |
| **Real-time** | Convex | 52 event types, zero-polling subscriptions |
| **Sandbox** | Daytona | Isolated environment per scan, 45-min timeout, auto-destroy |
| **Memory** | Supermemory | Persistent cross-scan context per target |
| **Database** | MongoDB | One document per confirmed vulnerability |
| **Tracing** | Laminar | Full agent decision observability |
| **Alerts** | AgentMail | Critical vuln alerts mid-scan + final report delivery |
| **Proof** | Playwright | Before/after screenshots + video proof of exploits |
| **Reports** | jsPDF + marked | Professional PDF pentest reports |
| **Deploy** | Vercel (frontend), Railway (backend) | Edge-cached frontend, scalable backend |

---

## Project Structure

```
phantom/
│
├── backend/
│   ├── main.py                              # Uvicorn entry point
│   ├── server/
│   │   ├── app.py                           # FastAPI app, middleware, rate limiting, SSRF protection
│   │   └── endpoints/
│   │       ├── assessments.py               # POST /scans, GET /scans/{id}, replay
│   │       ├── deliverables.py              # PDF report generation + download
│   │       ├── intelligence.py              # Enriched findings (CVE, CVSS, compliance)
│   │       └── inquiries.py                 # Interactive session endpoints
│   │
│   ├── engine/
│   │   ├── coordinator.py                   # 8-phase assessment pipeline orchestrator
│   │   ├── surface_mapper.py                # Browser Use + HTTP crawl + JS extraction + subdomain enum
│   │   ├── analysis_pipeline.py             # 9 vulnerability analyzers + LLM evaluation
│   │   ├── strategy_planner.py              # Test planning, ReAct probe cycles, progressive exploration
│   │   ├── verification_layer.py            # Variant replay verification + exploit chain execution
│   │   ├── llm_gateway.py                   # Bedrock API wrapper with tool-use + DialogueCycle
│   │   ├── assessment_state.py              # Shared state: intel board, work queue, method memory
│   │   ├── evidence_collector.py            # Playwright proof generation (screenshots + video)
│   │   ├── reporting.py                     # Pentest report with CVE/CVSS/compliance
│   │   ├── realtime_publisher.py            # Convex event streaming (52 event types)
│   │   ├── notification_service.py          # AgentMail integration
│   │   ├── isolation_manager.py             # Daytona sandbox lifecycle
│   │   ├── context_store.py                 # Supermemory persistent context
│   │   ├── helpers.py                       # JSON extraction, connection pool, retry logic
│   │   └── workers/                         # Specialized sub-agents
│   │       ├── gatherer.py                  # Evidence collection worker
│   │       ├── evaluator.py                 # Deep analysis worker
│   │       ├── consolidator.py              # Finding aggregation worker
│   │       └── contrarian.py                # Adversarial review worker
│   │
│   ├── sandbox-apps/                        # Intentionally vulnerable test targets
│   │   ├── sqli/                            # SQL injection sandbox
│   │   ├── ssrf/                            # SSRF sandbox + internal service
│   │   ├── xss/                             # XSS sandbox
│   │   ├── auth/                            # JWT bypass sandbox
│   │   └── idor/                            # IDOR sandbox
│   │
│   ├── requirements.txt
│   └── test_e2e_changes.py                  # Integration tests (35 checks)
│
├── frontend/
│   ├── src/
│   │   ├── App.tsx                          # Main app with scan orchestration
│   │   └── components/
│   │       ├── MissionControl.tsx           # Split-screen dashboard layout
│   │       ├── BrowserFeed.tsx              # Live browser screenshot stream
│   │       ├── AttackSurfaceMap.tsx         # D3 force-directed graph
│   │       ├── AttackTimeline.tsx           # Real-time event log
│   │       ├── ExploitTerminal.tsx          # Live terminal output
│   │       ├── AgentArena.tsx              # Parallel agent status
│   │       ├── RiskScore.tsx               # Animated score ticker
│   │       ├── CriticalAlert.tsx           # Full-screen red overlay + alarm
│   │       ├── FindingsPage.tsx            # Three-panel findings viewer
│   │       ├── PoCPage.tsx                 # Proof-of-concept gallery
│   │       ├── BreachPage.tsx              # Live breach demonstration
│   │       └── ProofViewer.tsx             # Exploit proof with network details
│   ├── convex/
│   │   └── schema.ts                       # 52 real-time event type definitions
│   └── vercel.json
│
├── docker-compose.yml                       # Full stack + 6 vulnerable test targets
├── run.sh                                   # One-command startup (Docker or local)
├── stop.sh                                  # Cleanup script
└── .env.example                             # Environment variable template
```

---

## Quick Start

### Prerequisites

- **Python 3.11+**
- **Node.js 20+**
- **Docker** (for sandbox test targets)
- **AWS credentials** (for Bedrock Claude access)

### Option A: One-Command Docker Start

```bash
git clone https://github.com/udsy19/YC-Hackathon-Pentesting.git
cd YC-Hackathon-Pentesting
cp .env.example .env          # Fill in your API keys
./run.sh --build              # Builds and starts everything
```

This starts the full stack: backend, frontend, Juice Shop, and 5 custom sandbox targets.

### Option B: Local Development Mode

```bash
./run.sh --local              # Backend + frontend run natively
                              # Sandbox apps run in Docker
```

### Start a Scan

Open **http://localhost:5173**, paste a URL, and click **Start Scan**.

Or via curl:

```bash
curl -X POST http://localhost:8000/scans \
  -H 'Content-Type: application/json' \
  -d '{"url": "http://localhost:3000", "email": "you@example.com"}'
```

### Endpoints

| Method | Path | Description |
|:---|:---|:---|
| `POST` | `/scans` | Start a new scan |
| `GET` | `/scans/{id}` | Get scan status + findings |
| `POST` | `/scans/{id}/replay` | Replay stored events at 2x speed |
| `GET` | `/reports/{id}` | Download PDF report |
| `GET` | `/findings/{id}` | Enriched findings (CVE, CVSS, compliance) |
| `POST` | `/poc/replay` | Replay a specific exploit against the live target |
| `POST` | `/sandbox/replay` | Execute exploit against local sandbox |
| `GET` | `/health` | Health check |

---

## Environment Variables

```bash
# ── AI Engine (AWS Bedrock) ──────────────────────────
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=
AWS_DEFAULT_REGION=us-west-2

# ── Browser Use (stealth browser crawling) ───────────
BROWSER_USE_API_KEY=

# ── Daytona (isolated sandbox per scan) ──────────────
DAYTONA_API_KEY=
DAYTONA_API_URL=

# ── Convex (real-time event streaming) ───────────────
CONVEX_URL=
CONVEX_DEPLOY_KEY=

# ── Supermemory (persistent cross-scan memory) ───────
SUPERMEMORY_API_KEY=

# ── AgentMail (alerts + report delivery) ─────────────
AGENTMAIL_API_KEY=
AGENTMAIL_FROM=phantom@agentmail.to
AGENTMAIL_REPORT_TO=

# ── MongoDB (structured vuln storage) ────────────────
MONGODB_URI=

# ── Laminar (agent tracing) ──────────────────────────
LAMINAR_API_KEY=

# ── Optional ─────────────────────────────────────────
PHANTOM_API_KEY=              # API key auth for backend
RATE_LIMIT_PER_MINUTE=30      # Rate limit per IP
```

---

## Deployment

### Frontend (Vercel)

1. Import repo → Set root directory to `frontend/`
2. Set environment variables: `VITE_CONVEX_URL`, `VITE_API_URL`
3. Deploy — instant preview, edge caching

### Backend (Railway / Fly.io)

1. Deploy the `backend/` directory
2. Set all environment variables from `.env`
3. Point frontend `VITE_API_URL` to your backend URL

---

## Benchmarks

### NYU CTF Benchmark (Pass@1)

| Category | Challenges | Passed | Rate |
|:---|---:|---:|---:|
| Reverse Engineering | 2 | 2 | **100%** |
| Cryptography | 3 | 3 | **100%** |
| Forensics | 1 | 1 | **100%** |

### Validation Exploit Benchmark

- **104 challenges** evaluated
- **Black-box only** — no source code access
- Targets: OWASP Juice Shop, custom sandbox apps

### Sandbox Exploit Verification

All 5 built-in sandbox exploits execute successfully:

| Sandbox | Attack | Result |
|:---|:---|:---|
| SQLi | `admin' OR '1'='1' --` | Token returned |
| SSRF | Internal credential endpoint via callback | AWS keys leaked |
| XSS | `<script>` reflected in search results | Payload rendered |
| Auth | JWT `alg:none` forged admin token | Admin access granted |
| IDOR | Sequential `/api/users/1..4` enumeration | All user PII exposed |

---

## Sponsor Integration

| Sponsor | Integration | Why It's Non-Trivial |
|:---|:---|:---|
| **Anthropic / Claude** | Core reasoning for all 9 analyzers, ReAct loops, exploit chain planning, adversarial critique, and report generation | Every intelligent decision Phantom makes flows through Claude |
| **Browser Use** | Stealth browser agent for black-box crawling — handles anti-bot, discovers auth flows, navigates SPAs | Enables fully black-box pentesting without source code |
| **Daytona** | Fresh isolated sandbox per scan session with 45-minute TTL | Safety-critical: exploits cannot escape the sandbox |
| **Laminar** | Traces every agent action, LLM call, and decision across the full pipeline | Full observability — see exactly why the AI chose each attack |
| **Supermemory** | Stores findings per target across scan runs with normalized hostname keys | "Continuous security" — second scan knows what the first found |
| **AgentMail** | Real-time critical alerts mid-scan + final report delivery to inbox | Live phone notification the moment a critical vuln is confirmed |
| **MongoDB** | One document per confirmed vuln with structured fields (type, severity, CWE, payload, proof) | Powers the findings page, history view, and persistent dashboard |
| **Convex** | 52 event types streamed in real-time — the entire dashboard runs on Convex subscriptions | Zero polling. Every panel updates the instant an event fires |
| **Vercel** | Frontend deployed with instant preview, edge caching, and automatic HTTPS | Fast deploy, zero config |
| **HUD.ai** | Benchmarks exploit success rate across Juice Shop and custom targets | Quantitative eval: judges love a number |

---

## Architecture Decisions

**Why black-box?**
Most AI-generated code has no test suite. Source code analysis tools need build context that doesn't exist for vibe-coded projects. Phantom tests what attackers see — the deployed application.

**Why parallel analyzers with intel sharing?**
A single-threaded scanner is too slow and misses compound vulnerabilities. Phantom runs 9 analyzers concurrently, each sharing discoveries in real-time. When Auth finds credentials, IDOR immediately uses them for authenticated testing.

**Why Bedrock tool-use for probes?**
JSON parsing from LLM text output fails ~15% of the time. Bedrock's native tool-use returns structured `(tool_name, tool_input)` tuples — zero parse failures, with graceful fallback to text mode.

**Why adversarial critique?**
LLMs hallucinate vulnerabilities. A bare `HTTP 200` on an injection payload is not evidence of SQLi. The skeptic agent independently evaluates evidence strength and kills false positives before they reach the report.

**Why request_meta for verification?**
The old verification layer sent every payload as `data={"payload": value}` regardless of the original request format. Now each vulnerability record carries its `request_meta` (content type, parameter name, full body), and verification reconstructs the exact original request with only the payload value swapped.

**Why Browser Use over traditional crawlers?**
Traditional crawlers miss SPAs, JavaScript-rendered content, and auth flows. Browser Use navigates like a human — clicks buttons, fills forms, handles redirects, and bypasses anti-bot detection.

**Why Daytona sandboxes?**
Exploits should never touch production infrastructure. Each scan gets an isolated environment that's destroyed on completion. No credentials, artifacts, or sessions persist.

---

## Code Metrics

| Component | Lines of Code | Files |
|:---|---:|---:|
| Backend (Python) | ~9,500 | 28 |
| Frontend (TypeScript/React) | ~5,000 | 16 |
| Sandbox Apps | ~500 | 10 |
| Tests | ~300 | 1 |
| **Total** | **~15,300** | **55** |

---

<div align="center">

**PHANTOM** — Autonomous Black-Box Web Pentesting

*Built in 36 hours at the YC Hackathon 2026*

*by Udaya, Satyam, and Varun*

---

**Give it a URL. Watch it hack.**

</div>
