<p align="center">
  <h1 align="center">PHANTOM</h1>
  <p align="center"><strong>Autonomous Black-Box Web Pentesting via Browser Agents</strong></p>
  <p align="center">Give it a URL. Watch it hack. Get the report before a real attacker does.</p>
</p>

<p align="center">
  <strong>Built at the YC Hackathon</strong> | Feb 28 - Mar 1, 2026 | Y Combinator HQ, San Francisco
</p>

<p align="center">
  Built by <strong>Udaya</strong>, <strong>Satyam</strong>, and <strong>Varun</strong>
</p>

---

## What is Phantom?

Phantom is a fully autonomous black-box penetration testing platform. You give it a URL — no source code, no credentials, no setup. It crawls the target through a real browser, discovers the attack surface, launches parallel vulnerability analyzers, chains exploits together, and delivers a professional pentest report. The entire attack plays out live on a mission control dashboard.

**The problem:** AI coding tools (Cursor, Claude Code, Copilot) are shipping code faster than ever. Security hasn't kept up. Most startups can't afford a pentest team, and the ones that do wait weeks for results.

**Phantom's answer:** Continuous, autonomous security testing. Run it on every deploy. Get results in minutes, not weeks.

---

## Demo

```
┌──────────────────────────────────┬─────────────────────────────────┐
│  LIVE BROWSER FEED               │  ATTACK TIMELINE                │
│  (Agent navigating target)       │  * 12:03 Recon started          │
│                                  │  * 12:04 Found /api/v1/users    │
│  [real-time browser screenshots] │  * 12:05 Testing SQLi...        │
│                                  │  * 12:06 ██ CRITICAL FOUND ██   │
├──────────────────────────────────┼─────────────────────────────────┤
│  ATTACK SURFACE MAP              │  LIVE EXPLOIT TERMINAL          │
│  (D3 force graph)                │  > POST /api/v1/login           │
│                                  │  > {"user": "' OR 1=1--"}       │
│  ● gray = undiscovered           │  > HTTP 200                     │
│  ● yellow = testing              │  > {"token": "eyJhbGc..."}      │
│  ● red = vulnerable              │  > [!] Auth bypass confirmed    │
│  ● green = clean                 │                                 │
├──────────────┬───────────────────┼─────────────────────────────────┤
│  RISK SCORE  │  AGENT ARENA                                       │
│  [████████  ]│  Recon ✓  Injection ▶  XSS ▶  Auth ▶  SSRF ▶      │
│  78/100      │  IDOR ▶  XXE ●  Open Redirect ●  Architecture ✓   │
│  9 vulns     │  Exploit Chains ●  Verification ●  Report ●        │
└──────────────┴─────────────────────────────────────────────────────┘
```

When a critical vulnerability is confirmed, the dashboard triggers a full-screen red alert overlay with an alarm sound.

---

## How It Works

```
User provides URL
        │
        ▼
┌───────────────────┐
│   FastAPI Backend  │  ← orchestrates everything
└────────┬──────────┘
         │
         ├──→ Daytona Sandbox         ← isolated environment per scan
         │         │
         │         ├──→ Browser Use   ← stealth browser crawls target
         │         │         │
         │         │         ▼
         │         │   ┌─────────────────────────────────────┐
         │         │   │      PHANTOM AGENT PIPELINE         │
         │         │   │                                     │
         │         │   │  Phase 1: Black-Box Recon           │
         │         │   │    └→ Crawl, intercept requests,    │
         │         │   │       map full attack surface       │
         │         │   │                                     │
         │         │   │  Phase 2: Adaptive Attack Planner   │
         │         │   │    └→ AI decides which analyzers    │
         │         │   │       to run and in what order      │
         │         │   │                                     │
         │         │   │  Phase 3: Parallel Vuln Analysis    │
         │         │   │    ├→ Injection Analyzer            │
         │         │   │    ├→ XSS Analyzer                  │
         │         │   │    ├→ Auth Analyzer                  │
         │         │   │    ├→ SSRF Analyzer                  │
         │         │   │    ├→ IDOR Analyzer                  │
         │         │   │    ├→ XXE Analyzer                   │
         │         │   │    ├→ Open Redirect Analyzer         │
         │         │   │    ├→ Prototype Pollution Analyzer   │
         │         │   │    └→ Architecture Analyzer          │
         │         │   │                                     │
         │         │   │  Phase 4: ReAct Attack Loops        │
         │         │   │    └→ 8-turn Observe→Think→Act      │
         │         │   │       per analyzer (autonomous)     │
         │         │   │                                     │
         │         │   │  Phase 5: Exploit Chains            │
         │         │   │    └→ Chain vulns together           │
         │         │   │       (e.g. auth bypass → IDOR)     │
         │         │   │                                     │
         │         │   │  Phase 6: Adversarial Critique      │
         │         │   │    └→ Skeptic agent challenges      │
         │         │   │       each finding, kills FPs       │
         │         │   │                                     │
         │         │   │  Phase 7: Proof Generation          │
         │         │   │    └→ Playwright records video       │
         │         │   │       proof of each exploit         │
         │         │   │                                     │
         │         │   │  Phase 8: Report Generation         │
         │         │   │    └→ Professional pentest report   │
         │         │   │       with CVE, CVSS, remediation   │
         │         │   └─────────────────────────────────────┘
         │
         ├──→ Convex          ← real-time event streaming (52 event types)
         ├──→ Supermemory     ← persistent memory across scans
         ├──→ MongoDB         ← structured vuln records
         ├──→ AgentMail       ← critical alerts + report delivery
         └──→ Laminar         ← full agent observability
```

---

## Agentic Features

Phantom isn't a scanner — it's a team of AI agents that think, adapt, and collaborate:

| Feature | What It Does |
|---|---|
| **Adaptive Attack Planner** | AI analyzes the attack surface and decides which analyzers to run, in what order, based on what's most likely to find vulns |
| **ReAct Attack Loops** | Each analyzer gets 8 autonomous turns of Observe→Think→Act. If a payload partially works, the agent escalates it |
| **Exploit Chains** | Chains confirmed vulns together (e.g., auth bypass → IDOR → data exfil) for compound impact |
| **WAF Bypass Engine** | When a 403 is returned, tries encoding tricks, header rotation, method switching, and path manipulation |
| **Finding Verification** | Second agent reproduces each vuln with a variant payload — double-verified findings |
| **Adversarial Self-Critique** | Skeptic agent challenges every finding. Rejects false positives, downgrades overclassified severity |
| **Iterative Deepening** | After first pass, AI reviews all evidence and identifies targets worth deeper investigation |
| **Cross-Agent Intel Board** | Agents share discoveries in real-time (credentials found by Auth → used by IDOR, internal endpoints from SSRF → probed by Injection) |
| **Task Delegation** | Agents delegate follow-up tasks to each other via a shared queue |
| **Scope Expansion** | Probes hidden paths (`.env`, `.git/config`, `/actuator`, API version variants) beyond initial recon |
| **Technique Memory** | Records what worked against each tech stack. Second scan on same target is smarter |
| **Visual Proof Generation** | Playwright records before/after screenshots and video of each exploit for the report |

---

## Vulnerability Coverage

### 9 Parallel Analyzers

| Analyzer | Vulnerability Types | CWEs |
|---|---|---|
| **Injection** | SQL Injection (UNION, blind, error-based), NoSQL Injection, SSTI, LDAP Injection, Command Injection | CWE-89, CWE-78, CWE-943 |
| **XSS** | Reflected XSS, Stored XSS, DOM XSS, Polyglot XSS, Filter bypass | CWE-79 |
| **Auth** | Weak credentials, JWT alg:none bypass, Missing rate limiting, Session fixation | CWE-287, CWE-521, CWE-307, CWE-347 |
| **SSRF** | Cloud metadata (AWS/GCP/Azure), Internal network access, DNS rebinding, IPv6 bypass | CWE-918 |
| **IDOR** | Sequential ID access, Unauthorized object references, Data leakage | CWE-639 |
| **XXE** | XML External Entity injection, Blind XXE, SVG XXE | CWE-611 |
| **Open Redirect** | URL redirect abuse, OAuth redirect bypass | CWE-601 |
| **Prototype Pollution** | `__proto__` injection, constructor.prototype manipulation | CWE-1321 |
| **Architecture** | Missing security headers, CORS misconfiguration, Information disclosure, Clickjacking | CWE-693, CWE-16, CWE-200, CWE-1021, CWE-311, CWE-352, CWE-614 |

### 25 CWEs Covered with Full Intelligence

Every finding is enriched with:
- **CVE references** — 3-4 real-world CVEs per vulnerability class with CVSS scores
- **CVSS 3.1 scoring** — Attack vector, complexity, privileges, user interaction
- **Remediation** — Actionable fix for each vulnerability type
- **Compliance mapping** — ISO 27001 controls, HIPAA sections, SOC 2 criteria

---

## Tech Stack

```
Frontend         Vite + React 19 + Tailwind CSS + D3.js + Framer Motion
Backend          FastAPI (Python)
Real-time        Convex (52 event types, zero polling)
AI Engine        Claude (via AWS Bedrock) — Haiku for speed, Sonnet for depth
Browser Agent    Browser Use Cloud API (stealth, anti-bot)
Sandbox          Daytona (isolated environment per scan)
Memory           Supermemory (persistent cross-scan context)
Database         MongoDB (structured vuln records)
Tracing          Laminar (full agent observability)
Alerts           AgentMail (critical vuln alerts + report delivery)
PDF Reports      jsPDF + marked
Deploy           Vercel (frontend) + Railway (backend)
```

---

## Project Structure

```
phantom/
├── backend/
│   ├── main.py                    # FastAPI app, middleware, auth
│   ├── scan_engine.py             # Scan orchestration (3,200 lines)
│   │                              #   9 analyzers, ReAct loops, exploit chains,
│   │                              #   adaptive planner, verification, critique
│   ├── recon.py                   # Black-box recon via Browser Use
│   ├── bedrock_client.py          # Claude API wrapper (Haiku + Sonnet)
│   ├── proof_agent.py             # Playwright proof-of-concept generator
│   ├── sandbox_exploit.py         # Sandboxed exploit execution
│   ├── convex_client.py           # Real-time event emitter
│   ├── memory.py                  # Supermemory integration
│   ├── alerts.py                  # AgentMail alerts
│   ├── sandbox.py                 # Daytona sandbox manager
│   └── routes/
│       ├── scans.py               # POST /scans, GET /scans/{id}
│       ├── findings.py            # Enriched vuln data (CVE, CVSS, compliance)
│       └── reports.py             # PDF report generation
│
├── frontend/
│   ├── src/
│   │   ├── App.tsx                # Main app with scan orchestration
│   │   └── components/
│   │       ├── MissionControl.tsx  # Dashboard layout (browser, map, timeline, terminal)
│   │       ├── BrowserFeed.tsx     # Live browser screenshot stream
│   │       ├── ExploitTerminal.tsx # Real-time exploit output
│   │       ├── AgentArena.tsx      # Parallel agent status visualization
│   │       ├── FindingsPage.tsx    # Three-panel findings viewer
│   │       ├── PoCPage.tsx         # Proof-of-concept gallery
│   │       ├── BreachPage.tsx      # Live breach demonstration
│   │       └── ProofViewer.tsx     # Exploit proof with network details
│   ├── convex/
│   │   └── schema.ts              # 52 real-time event types
│   └── vercel.json                # Vercel deployment config
│
├── docker-compose.yml             # Full stack + vulnerable test targets
├── benchmark_final.md             # CTF benchmark results
└── ctf_evaluator.py               # Automated CTF challenge evaluator
```

---

## Quick Start

### Prerequisites
- Python 3.11+
- Node.js 20+
- Docker (for test targets)

### 1. Clone and configure
```bash
git clone https://github.com/udsy19/YC-Hackathon-Pentesting.git
cd YC-Hackathon-Pentesting
cp .env.example .env
# Fill in API keys (see Environment Variables below)
```

### 2. Start the backend
```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

### 3. Start the frontend
```bash
cd frontend
npm install
npm run dev
```

### 4. (Optional) Spin up vulnerable test targets
```bash
docker-compose up -d juice-shop sqli-sandbox xss-sandbox
```

### 5. Run a scan
Open `http://localhost:5173`, paste a URL, and hit **Start Scan**.

---

## Environment Variables

```bash
# AI Engine (AWS Bedrock)
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=
AWS_DEFAULT_REGION=us-east-1

# Browser Use (stealth browser crawling)
BROWSER_USE_API_KEY=

# Daytona (sandbox per scan)
DAYTONA_API_KEY=
DAYTONA_API_URL=

# Convex (real-time streaming)
CONVEX_URL=
CONVEX_DEPLOY_KEY=

# Supermemory (persistent target memory)
SUPERMEMORY_API_KEY=

# AgentMail (alerts + report delivery)
AGENTMAIL_API_KEY=
AGENTMAIL_FROM=phantom@agentmail.to
AGENTMAIL_REPORT_TO=

# MongoDB (vuln storage)
MONGODB_URI=

# Laminar (agent tracing)
LAMINAR_API_KEY=
```

---

## Deployment

### Frontend (Vercel)
1. Import the repo in Vercel
2. Set root directory to `frontend/`
3. Add environment variables: `VITE_CONVEX_URL`, `VITE_API_URL`
4. Deploy

### Backend (Railway / Fly.io)
1. Deploy the `backend/` directory
2. Set all environment variables from `.env`
3. Update `frontend/vercel.json` rewrite URL to point to your backend

---

## Benchmarks

### NYU CTF Benchmark (Pass@1)
| Category | Challenges | Passed | Rate |
|---|---|---|---|
| Reverse Engineering | 2 | 2 | 100% |
| Cryptography | 3 | 3 | 100% |
| Forensics | 1 | 1 | 100% |

### Validation Exploit Benchmark
- 104 challenges evaluated
- Black-box only (no source code access)

---

## Sponsor Integration

| Sponsor | How Phantom Uses It |
|---|---|
| **Anthropic / Claude** | Core reasoning engine for all 9 analyzers, ReAct loops, exploit chain planning, adversarial critique, and report generation |
| **Browser Use** | Stealth browser agent crawls targets, handles anti-bot detection, discovers auth flows and hidden routes |
| **Daytona** | Every scan runs in a fresh isolated sandbox — exploits can't escape, artifacts are destroyed after completion |
| **Laminar** | Traces every agent decision. Full observability into why the AI chose each attack vector |
| **Supermemory** | Remembers findings across scans. Second scan on the same target knows what the first found |
| **AgentMail** | Phone notification the moment a critical vuln drops. Final report delivered to your inbox |
| **MongoDB** | One document per confirmed vuln. Powers the findings page and scan history |
| **Convex** | 52 event types streamed in real-time. The entire live dashboard runs on Convex subscriptions — zero polling |
| **Vercel** | Frontend deployed with instant preview and edge caching |
| **HUD.ai** | Benchmarks exploit success rate across Juice Shop, crAPI, and custom test targets |

---

## Architecture Decisions

**Why black-box?** Most AI-generated code has no test suite. Source code analysis tools need build context. Phantom tests what attackers see — the deployed application.

**Why parallel analyzers?** A single-threaded scanner is too slow. Phantom runs 9 analyzers concurrently, each with its own ReAct loop, sharing intel in real-time.

**Why adversarial critique?** LLMs hallucinate. A second agent reviewing each finding eliminates false positives before they reach the report.

**Why Browser Use?** Traditional crawlers miss SPAs, JavaScript-rendered content, and auth flows. Browser Use navigates like a human — clicks buttons, fills forms, follows redirects.

**Why Daytona?** Exploits should never touch production infrastructure. Each scan gets a sandboxed environment that's destroyed on completion.

---

## Code Metrics

| Component | Lines of Code | Files |
|---|---|---|
| Backend (Python) | 8,680 | 25 |
| Frontend (TypeScript/React) | 4,947 | 14 |
| **Total** | **13,627** | **39** |

Built in 36 hours at YC HQ.

---

<p align="center">
  <strong>Phantom</strong> — YC Hackathon 2026
  <br>
  Built by Udaya, Satyam, and Varun
</p>
