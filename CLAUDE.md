# PHANTOM — Autonomous Black-Box Web Pentesting via Browser Agents

> YC Hackathon - Built by Udaya, Satyam, Varun

> **One-sentence pitch:** Give it a URL. Watch it hack. Get the report before a real attacker does.

Phantom is a fully autonomous black-box pentester with real-time mission control UI, isolated sandboxes, and continuous memory across scans.

---

## Project Overview

Phantom is a fully autonomous black-box pentester:

- Input: just a URL
- Output: professional pentest report delivered to your inbox, with a live attack stream the whole way through
- Zero source code needed
- Runs injection, XSS, SSRF, auth bypass — discovered dynamically through browser agent crawling

**Target users:** Any developer shipping with Claude Code, Cursor, or any AI coding tool who wants continuous security without a pentest team.

**The angle:** Vibe coding created a security gap. Phantom closes it.

---

## Architecture

```
User provides URL
        |
        v
+-------------------+
|  FastAPI Backend  |  <- orchestrates everything
+--------+----------+
         |
         +---> Daytona Sandbox  <- isolated environment per scan session
         |         |
         |         +---> Browser Use Agent  <- crawls target, maps attack surface
         |         |         |
         |         |         +---> Phantom Agent Pipeline
         |         |                   +-- Recon Agent
         |         |                   +-- Vuln Analysis Agents (parallel)
         |         |                   +-- Exploit Agents (parallel)
         |         |                   +-- Report Agent
         |         |
         |         +---> Laminar  <- traces every agent step, evals exploit quality
         |
         +---> Convex  <- real-time event streaming to frontend dashboard
         |
         +---> Supermemory  <- stores findings per target across scan runs
         |
         +---> MongoDB  <- structured vuln records, scan history
         |
         +---> AgentMail  <- critical vuln alerts mid-scan + final report delivery

Frontend (Vite + React + Tailwind, deployed on Vercel)
         |
         +-- Live browser screenshot feed (agent navigating target)
         +-- Attack surface map (D3 force graph, nodes light up as endpoints found)
         +-- Attack timeline (real-time log of agent actions)
         +-- Live exploit output terminal (curl commands, responses)
         +-- Risk score ticker (0-100, climbs as vulns confirmed)
         +-- Critical vuln alert overlay (full-screen red flash on confirmed exploit)
```

---

## Sponsor Integration Map

| Sponsor                | Role                                                      | Why It's Non-Trivial                                        |
| ---------------------- | --------------------------------------------------------- | ----------------------------------------------------------- |
| **Anthropic / Claude** | Core reasoning engine for all agents                      | Core AI powering all agent reasoning                        |
| **Browser Use**        | Black-box crawling + exploit execution via browser        | Enables fully black-box pentesting with no source code      |
| **Daytona**            | Isolated sandbox per scan session                         | Safety-critical: exploits cannot escape the sandbox         |
| **Laminar**            | Trace every agent action + eval exploit quality           | Full observability; show judges the agent's reasoning chain |
| **Supermemory**        | Persistent memory across scan runs per target             | "Continuous security" -- second scan knows what first found |
| **AgentMail**          | Real-time critical alerts + final report delivery         | Mid-demo phone notification when a vuln drops               |
| **MongoDB**            | Structured vuln storage + scan history queries            | Powers the history view and persistent dashboard            |
| **Convex**             | Real-time event streaming to dashboard                    | The entire live UI -- attack map, timeline, terminal        |
| **Vercel**             | Frontend deployment                                       | Fast deploy, instant preview                                |
| **HUD.ai**             | Benchmark exploit success rate across runs                | Quantitative eval -- judges love a number                   |
| **Dedalus Labs (MCP)** | Connect agents to external security tools via MCP         | Extendable tool layer -- nmap, subfinder, sqlmap            |

---

## Core Components

### 1. Browser Use Crawl Agent (black-box recon)

Phantom uses a Browser Use agent for reconnaissance that:

- Navigates the target URL from scratch
- Clicks through every visible link, button, and form
- Intercepts all network requests to map the full API surface
- Handles anti-bot detection automatically (Browser Use stealth browsers)
- Discovers auth flows, login pages, admin panels, hidden routes
- Extracts form structures, input fields, API parameter patterns
- Outputs a structured `AttackSurface` object

```typescript
// src/agents/recon/black-box-recon.ts
interface AttackSurface {
  endpoints: Endpoint[];
  authFlows: AuthFlow[];
  forms: Form[];
  apiRoutes: APIRoute[];
  techStack: TechStack;
  cookiesAndHeaders: Record<string, string>;
}

async function blackBoxRecon(
  url: string,
  scanId: string,
): Promise<AttackSurface> {
  // 1. Spin up Browser Use cloud browser
  // 2. Navigate to URL, full crawl
  // 3. Intercept network requests for API discovery
  // 4. Emit endpoint_discovered events to Convex as nodes are found
  // 5. Return AttackSurface for downstream agents
}
```

### 2. Mission Control Dashboard

Split-screen real-time UI. The visual centerpiece of the demo.

```
+----------------------------------+---------------------------------+
|  LIVE BROWSER FEED               |  ATTACK TIMELINE                |
|  (Browser Use screenshot stream) |  * 12:03 Recon started          |
|                                  |  * 12:04 Found /api/v1/users    |
|  [renders agent's browser view]  |  * 12:05 Testing SQLi...        |
|                                  |  * 12:06 CRITICAL FOUND         |
+----------------------------------+---------------------------------+
|  ATTACK SURFACE MAP              |  LIVE EXPLOIT TERMINAL          |
|  (D3 force graph)                |  > POST /api/v1/login           |
|  nodes = endpoints               |  > {"user": "' OR 1=1--"}       |
|  edges = navigational links      |  > HTTP 200                     |
|  gray = undiscovered             |  > {"token": "eyJhbGc..."}      |
|  yellow = testing                |  > [!] Auth bypass confirmed    |
|  red = vulnerable                |                                 |
|  green = clean                   |                                 |
+----------------------+-----------+---------------------------------+
|  RISK SCORE          |  SCAN HISTORY (Supermemory)                 |
|  [||||||    ] 61/100 |  Last scan Feb 21: 3 vulns found            |
|  6 vulns confirmed   |  New since last scan: /api/v2/admin         |
+----------------------+---------------------------------------------+
```

**Critical vuln alert:** Full-screen red overlay with vuln name + severity when an exploit is confirmed. Plays an alert sound. Unmissable during demo.

**Attack surface map behavior:**

- Starts as a single node (the target URL)
- New nodes animate in as Browser Use discovers endpoints
- Node color transitions: gray -> yellow (being tested) -> red (vulnerable) or green (clean)
- Edges drawn as the agent follows navigation paths

**Implementation:** Convex streams events from the backend. Frontend subscribes and updates every pane in real time. Zero polling.

```typescript
// convex/schema.ts
export const scanEvents = defineTable({
  scanId: v.string(),
  type: v.union(
    v.literal("endpoint_discovered"),
    v.literal("exploit_attempt"),
    v.literal("vuln_confirmed"),
    v.literal("screenshot"),
    v.literal("agent_thought"),
    v.literal("scan_complete"),
  ),
  payload: v.any(),
  timestamp: v.number(),
});

// convex/queries.ts -- frontend subscribes to this
export const getScanEvents = query({
  args: { scanId: v.string() },
  handler: async (ctx, { scanId }) => {
    return ctx.db
      .query("scanEvents")
      .filter((q) => q.eq(q.field("scanId"), scanId))
      .order("asc")
      .collect();
  },
});
```

### 3. Daytona Sandbox Manager

Every scan runs in a fresh isolated Daytona sandbox. Safety-critical and a strong architectural talking point.

```python
# backend/sandbox.py
class DaytonaSandboxManager:
    async def create_scan_sandbox(self, scan_id: str) -> Sandbox:
        """
        Spin up isolated environment for this scan session.
        - Fresh network namespace
        - Pre-loaded with pentest tools (nmap, sqlmap, curl)
        - Browser Use browser instance
        - Max lifetime: 45 minutes
        - Destroyed after scan completes
        """

    async def execute_in_sandbox(self, sandbox_id: str, command: str) -> str:
        """Run an exploit command inside the isolated sandbox."""

    async def destroy_sandbox(self, sandbox_id: str):
        """
        Clean up after scan.
        No exploit artifacts, credentials, or sessions persist.
        """
```

### 4. Supermemory Continuous Context

Between scan runs on the same target, Supermemory gives Phantom a persistent memory:

```python
# backend/memory.py
class ScanMemory:
    def __init__(self, supermemory_api_key: str):
        self.client = Supermemory(api_key=supermemory_api_key)

    async def load_target_context(self, url: str) -> TargetContext:
        """
        Retrieves from previous scans:
        - Confirmed vulnerabilities (skip re-testing these)
        - Attack surface from last scan (diff against new crawl)
        - Auth credentials that worked before
        - Endpoints confirmed clean (deprioritize)
        - New endpoints to prioritize (highest value targets)
        """

    async def save_scan_findings(self, url: str, findings: ScanFindings):
        """Persist findings for next scan run."""
```

### 5. AgentMail Integration

Two distinct alert types:

**Mid-scan critical alert** -- fires the moment a vuln is confirmed during exploitation phase.

**Final report** -- end of scan, full markdown pentest report.

### 6. Laminar Tracing

Wrap every agent with Laminar spans for complete observability:

```python
# backend/tracing.py
from laminar import trace, span

@trace("phantom_scan")
async def run_full_scan(url: str, scan_id: str):

    with span("black_box_recon", metadata={"url": url, "scan_id": scan_id}):
        attack_surface = await black_box_recon(url, scan_id)

    with span("parallel_vuln_analysis"):
        analyses = await asyncio.gather(
            span("injection_analysis")(analyze_injection)(attack_surface),
            span("xss_analysis")(analyze_xss)(attack_surface),
            span("ssrf_analysis")(analyze_ssrf)(attack_surface),
            span("auth_analysis")(analyze_auth)(attack_surface),
        )

    with span("parallel_exploitation"):
        exploits = await asyncio.gather(
            *[span(f"exploit_{a.vuln_type}")(exploit)(a) for a in analyses]
        )

    with span("report_generation"):
        report = await generate_report(exploits)

    return report
```

### 7. HUD.ai Benchmarking

Run Phantom against a fixed set of intentionally vulnerable apps and track exploit success rate:

```python
# benchmark/run.py
BENCHMARK_TARGETS = [
    {"name": "OWASP Juice Shop", "url": "http://juice-shop:3000", "known_vulns": 20},
    {"name": "OWASP crAPI",      "url": "http://crapi:8888",      "known_vulns": 15},
    {"name": "c{api}tal API",    "url": "http://capital:8080",    "known_vulns": 15},
]

# Push results to HUD.ai
# Target: >80% fully black-box (no source code)
```

---

## Demo Flow (2 minutes 30 seconds)

| Time | Action                                         | What Judges See                                    |
| ---- | ---------------------------------------------- | -------------------------------------------------- |
| 0:00 | "This is Phantom." Show dashboard              | Clean mission control UI, waiting                  |
| 0:10 | Paste Juice Shop URL, hit Start                | Dashboard activates, scan begins                   |
| 0:20 | Attack surface map starts populating           | Nodes animating in, graph growing                  |
| 0:45 | Browser feed shows agent navigating Juice Shop | AI literally using a browser in real time          |
| 1:15 | First exploit attempt visible in terminal      | Raw HTTP attack happening live                     |
| 1:30 | CRITICAL ALERT fires                           | Red screen, alarm sound -- room goes quiet         |
| 1:45 | Pull out phone -- AgentMail notification       | "I just got notified on my phone"                  |
| 2:00 | Show Laminar trace                             | "Every agent decision, traced and reproducible"    |
| 2:10 | Show Supermemory -- second scan context        | "Continuous security -- it remembers what it found"|
| 2:20 | Final report preview                           | Professional pentest report, copy-paste PoCs       |
| 2:30 | Done                                           |                                                    |

---

## Backup Demo Strategy

If the live scan fails or hangs during demo:

1. Pre-run a complete scan against Juice Shop before the hackathon ends
2. Store the full event log in Convex (all `scanEvents` preserved)
3. Build a "replay mode" that re-emits the stored events at 2x speed
4. Switch to replay mode seamlessly

The dashboard should accept a `?replay=true&scanId=<id>` param that triggers replay.

---

## Tech Stack

```
Frontend:    Vite + React + Tailwind + D3.js (force graph)
Backend:     FastAPI (Python)
Realtime:    Convex
Database:    MongoDB (structured vulns) + Convex (event stream)
Memory:      Supermemory
Sandbox:     Daytona
Tracing:     Laminar
Email:       AgentMail
Deploy:      Vercel (frontend) + Railway or Fly.io (backend)
Browser:     Browser Use Cloud API (stealth, anti-bot)
AI:          Anthropic Claude
```

---

## Full File Structure

```
phantom/
+-- CLAUDE.md                          <- this file
+-- README.md
+-- docker-compose.yml                 <- juice-shop + phantom full stack
+-- .env.example
|
+-- backend/
|   +-- main.py                        <- FastAPI app, scan lifecycle
|   +-- scan_engine.py                 <- scan orchestration
|   +-- recon.py                       <- black-box recon agent
|   +-- sandbox.py                     <- Daytona sandbox manager
|   +-- memory.py                      <- Supermemory context load/save
|   +-- alerts.py                      <- AgentMail send functions
|   +-- convex_client.py               <- Convex event emitter
|   +-- demo_seed.py                   <- Demo data seeder
|   +-- routes/
|       +-- scans.py                   <- POST /scans, GET /scans/{id}
|       +-- reports.py                 <- GET /reports/{id}
|
+-- frontend/
|   +-- index.html
|   +-- src/
|   |   +-- App.tsx
|   |   +-- components/
|   |   |   +-- MissionControl.tsx     <- main dashboard layout
|   |   |   +-- BrowserFeed.tsx        <- live screenshot stream
|   |   |   +-- AttackSurfaceMap.tsx   <- D3 force graph (KEY VISUAL)
|   |   |   +-- AttackTimeline.tsx     <- real-time event log
|   |   |   +-- ExploitTerminal.tsx    <- live terminal output
|   |   |   +-- RiskScore.tsx          <- animated score ticker
|   |   |   +-- CriticalAlert.tsx      <- full-screen red overlay + sound
|   |   +-- lib/
|   |       +-- convex.ts             <- Convex client + hooks
|   +-- convex/
|       +-- schema.ts                 <- scanEvents table definition
|       +-- queries.ts                <- real-time subscriptions
|
+-- benchmark/
    +-- run.py                         <- HUD.ai benchmark against Juice Shop etc.
```

---

## Environment Variables

```bash
# Core AI
ANTHROPIC_API_KEY=
CLAUDE_CODE_MAX_OUTPUT_TOKENS=64000

# Browser Use (cloud API for stealth crawling)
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

# MongoDB (structured vuln storage)
MONGODB_URI=

# Laminar (agent tracing)
LAMINAR_API_KEY=

# HUD.ai (benchmarking)
HUD_API_KEY=
```

---

## MongoDB Schema

```javascript
// vulns collection
{
  scanId: String,
  targetUrl: String,
  hostname: String,
  vulnType: "injection" | "xss" | "ssrf" | "auth_bypass" | "idor",
  severity: "critical" | "high" | "medium" | "low",
  endpoint: String,
  method: String,
  payload: String,
  proof: String,
  cwe: String,
  cvss: Number,
  confirmedAt: Date,
  scanDurationMs: Number,
}

// scans collection
{
  scanId: String,
  targetUrl: String,
  status: "running" | "complete" | "failed",
  startedAt: Date,
  completedAt: Date,
  vulnCount: Number,
  riskScore: Number,
  endpointsDiscovered: Number,
  reportUrl: String,
}
```

---

## Notes for Claude Code

- **Orchestration:** Phantom uses parallel vuln analysis. Do not break the parallel exploitation pipeline.
- **AttackSurface schema:** Before modifying recon, read `recon.py` to get the exact dataclass types expected downstream. The schema must match exactly or the entire pipeline breaks.
- **Browser Use agent:** Use the Browser Use Cloud API, not local browser. The cloud version handles anti-bot detection.
- **Convex real-time:** Use `useQuery` on `scanEvents` filtered by `scanId` in all dashboard panes. Do not poll the backend.
- **D3 attack surface map:** Force-directed graph. Nodes = endpoints. Edges = navigational links. Colors: `#6b7280` gray (undiscovered), `#eab308` yellow (currently testing), `#ef4444` red (vulnerable confirmed), `#22c55e` green (tested clean).
- **AgentMail trigger:** Hook into the exploitation phase. Call `send_critical_alert` when a vuln is confirmed, before the exploitation phase returns.
- **Daytona:** Each scan = one sandbox. Create at scan start, destroy on scan completion or after 45-minute timeout.
- **Supermemory key:** Use normalized hostname as the primary tag. `urlparse(url).hostname`.
- **MongoDB:** One document per confirmed vuln. Do not store unconfirmed hypotheses.
- **Risk score formula:** `riskScore = min(100, sum of (severity_weight * vuln_count))` where critical=20, high=10, medium=5, low=2.
- **Replay mode:** Store all `scanEvents` in MongoDB as well as Convex. The replay endpoint re-emits events to Convex with artificial delays matching original timing (or at 2x speed).
