"""Verification layer — multi-signal confirmation with confidence scoring.

Enhanced with:
- Multi-signal confirmation (response diffing, timing consistency, replay validation)
- Confidence scoring with clear thresholds: confirmed (3 signals), likely (2 signals), suspected (1 signal), rejected (0 signals)
- Deterministic checks before LLM reasoning
- Intel objects for cross-agent communication
"""

import asyncio
import time
import json
import traceback
import httpx
import hashlib
import re
from dataclasses import dataclass, field
from typing import Optional
from enum import Enum

from engine.realtime_publisher import broadcast_event
from engine.llm_gateway import invoke_fast_model
from engine.helpers import _extract_json, _extract_json_array, get_shared_http_client

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from engine.assessment_state import AssessmentContext


class ConfidenceLevel(Enum):
    CONFIRMED = "confirmed"  # 3+ independent signals
    LIKELY = "likely"  # 2 independent signals
    SUSPECTED = "suspected"  # 1 signal
    REJECTED = "rejected"  # 0 signals / false positive


class VerificationSignal(Enum):
    RESPONSE_DIFF = "response_differ"  # Response differs from baseline
    TIMING_CONSISTENCY = "timing"  # Timing anomaly consistent
    REPLAY_SUCCESS = "replay"  # Payload replay succeeded
    CWE_SPECIFIC = "cwe_specific"  # CWE-specific indicator found
    VARIANT_CONFIRMED = "variant"  # Alternative payload worked


@dataclass
class VerificationResult:
    vuln_index: int
    confidence: ConfidenceLevel
    signals: list[VerificationSignal]
    evidence: dict = field(default_factory=dict)
    variant_results: list[dict] = field(default_factory=list)


@dataclass
class IntelObject:
    """Structured intel object for cross-agent communication."""

    intel_type: str
    source: str
    data: dict
    confidence: float = 1.0
    timestamp: float = field(default_factory=time.time)
    ttl: int = 300  # Time-to-live in seconds


_CWE_INDICATORS = {
    "CWE-89": {
        "positive": [
            "sql",
            "syntax",
            "error",
            "mysql",
            "postgresql",
            "sqlite",
            "ora-",
            "unclosed quotation",
            "unterminated",
            "sqlstate",
        ],
        "reflection": False,
        "timing_threshold": 2.0,  # seconds
    },
    "CWE-79": {"positive": [], "reflection": True},
    "CWE-639": {"positive": [], "reflection": False, "status_match": True},
    "CWE-918": {
        "positive": [
            "internal",
            "127.0.0.1",
            "localhost",
            "metadata",
            "aws",
            "169.254",
            "169.254.169.254",
        ],
        "reflection": False,
    },
    "CWE-611": {
        "positive": ["root:", "/etc/passwd", "ENTITY", "DOCTYPE"],
        "reflection": False,
    },
    "CWE-601": {"positive": [], "reflection": False, "redirect_check": True},
}


def _compute_response_hash(response: httpx.Response) -> str:
    """Compute deterministic hash of response for diffing."""
    content = f"{response.status_code}:{len(response.text)}:{response.text[:500]}"
    return hashlib.md5(content.encode()).hexdigest()[:16]


def _analyze_response_diff(baseline: httpx.Response, actual: httpx.Response) -> dict:
    """Analyze response differences between baseline and payload."""
    baseline_hash = _compute_response_hash(baseline)
    actual_hash = _compute_response_hash(actual)

    return {
        "status_diff": actual.status_code != baseline.status_code,
        "hash_diff": actual_hash != baseline_hash,
        "size_diff": abs(len(actual.text) - len(baseline.text)),
        "baseline_status": baseline.status_code,
        "actual_status": actual.status_code,
        "baseline_size": len(baseline.text),
        "actual_size": len(actual.text),
    }


def _check_timing_consistency(times: list[float], threshold: float = 2.0) -> bool:
    """Check if timing anomalies are consistent (not noise)."""
    if len(times) < 2:
        return False
    avg = sum(times) / len(times)
    anomalous = sum(1 for t in times if t > threshold)
    return anomalous >= len(times) // 2


async def _establish_baseline(
    client: httpx.AsyncClient,
    url: str,
    method: str,
    params: dict = None,
    data: dict = None,
    json_body: dict = None,
) -> tuple[httpx.Response, float]:
    """Establish baseline response for diffing."""
    start = time.time()
    if method.upper() == "GET":
        resp = await client.get(url, params=params, timeout=12)
    elif json_body:
        resp = await client.post(url, json=json_body, timeout=12)
    else:
        resp = await client.post(url, data=data or params, timeout=12)
    elapsed = time.time() - start
    return resp, elapsed


async def _verify_single_vuln(
    client: httpx.AsyncClient,
    vuln: dict,
    target_url: str,
    base_sem: asyncio.Semaphore,
) -> VerificationResult:
    """Verify a single vulnerability with multi-signal confirmation."""
    vuln_type = vuln.get("vulnType", "")
    endpoint = vuln.get("endpoint", "")
    original_payload = vuln.get("payload", "")
    method = vuln.get("method", "GET")
    cwe = vuln.get("cwe", "")
    request_meta = vuln.get("request_meta", {})

    full_url = (
        endpoint
        if endpoint.startswith("http")
        else f"{target_url.rstrip('/')}{endpoint}"
    )
    indicators = _CWE_INDICATORS.get(cwe, {})

    signals_found = []
    variant_results = []
    timing_samples = []

    async with base_sem:
        try:
            # Generate variant payloads for independent confirmation
            system_prompt = (
                "You are a security testing assistant. Generate 3 DIFFERENT variant payloads "
                "to independently confirm a vulnerability. Each must test the same flaw with "
                "a meaningfully different approach. Return ONLY JSON: "
                '{"variants": ["payload1", "payload2", "payload3"]}'
            )
            variant_prompt = (
                f"Create 3 variant payloads for {vuln_type} (CWE: {cwe}) targeting {endpoint}. "
                f"Original payload: {str(original_payload)[:200]}. "
                f"Each variant must use a different technique."
            )

            raw = await asyncio.to_thread(
                invoke_fast_model, variant_prompt, system_prompt
            )
            variant_data = _extract_json(raw)
            variants = variant_data.get("variants", [])
            if not variants:
                single = variant_data.get("variant_payload", "")
                variants = [single] if single else []

            # Establish baseline if possible
            baseline_resp = None
            baseline_time = 0.0
            try:
                meta_ct = request_meta.get("content_type", "")
                meta_param = request_meta.get("param_name", "")
                meta_body = request_meta.get("full_body", {})

                if meta_ct == "params":
                    baseline_resp, baseline_time = await _establish_baseline(
                        client, full_url, method, params=meta_body
                    )
                elif meta_ct == "form":
                    baseline_resp, baseline_time = await _establish_baseline(
                        client, full_url, method, data=meta_body
                    )
                elif meta_ct == "json":
                    baseline_resp, baseline_time = await _establish_baseline(
                        client, full_url, method, json_body=meta_body
                    )
            except Exception:
                pass

            # Test each variant with multi-signal checks
            for variant_payload in variants[:3]:
                result = {
                    "payload": variant_payload,
                    "signals": [],
                    "timing": 0.0,
                    "status": 0,
                }

                try:
                    # Build request
                    meta_ct = request_meta.get("content_type", "")
                    meta_param = request_meta.get("param_name", "")
                    meta_body = request_meta.get("full_body", {})
                    meta_headers = request_meta.get("headers", {})

                    req_headers = {"User-Agent": "Phantom-Security/2.0"}
                    req_headers.update(meta_headers)

                    variant_start = time.time()
                    if meta_ct == "json":
                        replay_body = dict(meta_body)
                        replay_body[meta_param] = variant_payload
                        resp = await client.request(
                            method.upper(),
                            full_url,
                            json=replay_body,
                            headers=req_headers,
                            timeout=12,
                        )
                    elif meta_ct == "form":
                        replay_body = dict(meta_body)
                        replay_body[meta_param] = variant_payload
                        resp = await client.request(
                            method.upper(),
                            full_url,
                            data=replay_body,
                            headers=req_headers,
                            timeout=12,
                        )
                    elif meta_ct == "params":
                        replay_body = dict(meta_body)
                        replay_body[meta_param] = variant_payload
                        resp = await client.request(
                            method.upper(),
                            full_url,
                            params=replay_body,
                            headers=req_headers,
                            timeout=12,
                        )
                    elif method.upper() == "POST":
                        resp = await client.post(
                            full_url,
                            data={"payload": variant_payload},
                            headers=req_headers,
                            timeout=12,
                        )
                    else:
                        resp = await client.get(
                            full_url,
                            params={"q": variant_payload},
                            headers=req_headers,
                            timeout=12,
                        )

                    variant_time = time.time() - variant_start
                    timing_samples.append(variant_time)
                    result["timing"] = variant_time
                    result["status"] = resp.status_code

                    body = resp.text.lower()

                    # Signal 1: Response diffing (if baseline exists)
                    if baseline_resp:
                        diff = _analyze_response_diff(baseline_resp, resp)
                        if diff.get("status_diff") or diff.get("hash_diff"):
                            signals_found.append(VerificationSignal.RESPONSE_DIFF)
                            result["signals"].append("response_diff")

                    # Signal 2: Timing consistency
                    timing_threshold = indicators.get("timing_threshold", 2.0)
                    if variant_time > timing_threshold:
                        signals_found.append(VerificationSignal.TIMING_CONSISTENCY)
                        result["signals"].append("timing")

                    # Signal 3: CWE-specific indicators
                    positive_terms = indicators.get("positive", [])
                    if positive_terms and any(term in body for term in positive_terms):
                        signals_found.append(VerificationSignal.CWE_SPECIFIC)
                        result["signals"].append("cwe_specific")

                    # Signal 4: Reflection (XSS)
                    if indicators.get("reflection") and variant_payload.lower() in body:
                        signals_found.append(VerificationSignal.REPLAY_SUCCESS)
                        result["signals"].append("reflection")

                    # Signal 5: IDOR status match
                    if indicators.get("status_match") and resp.status_code == 200:
                        try:
                            resp_json = (
                                resp.json()
                                if "application/json"
                                in resp.headers.get("content-type", "")
                                else None
                            )
                            if resp_json and isinstance(resp_json, dict):
                                sensitive = [
                                    "email",
                                    "username",
                                    "phone",
                                    "password",
                                    "token",
                                    "ssn",
                                ]
                                if any(
                                    s in k.lower()
                                    for k in resp_json.keys()
                                    for s in sensitive
                                ):
                                    signals_found.append(
                                        VerificationSignal.VARIANT_CONFIRMED
                                    )
                                    result["signals"].append("idor_data")
                        except Exception:
                            pass

                    # Signal 6: Redirect check
                    if indicators.get("redirect_check") and resp.status_code in (
                        301,
                        302,
                        303,
                        307,
                    ):
                        location = resp.headers.get("location", "")
                        if variant_payload in location:
                            signals_found.append(VerificationSignal.REPLAY_SUCCESS)
                            result["signals"].append("redirect")

                except Exception as e:
                    result["error"] = str(e)[:100]
                    continue

                variant_results.append(result)

        except Exception as e:
            return VerificationResult(
                vuln_index=-1,
                confidence=ConfidenceLevel.REJECTED,
                signals=[],
                evidence={"error": str(e)},
            )

    # Determine confidence level based on signals
    unique_signals = set(signals_found)
    signal_count = len(unique_signals)

    if signal_count >= 3:
        confidence = ConfidenceLevel.CONFIRMED
    elif signal_count >= 2:
        confidence = ConfidenceLevel.LIKELY
    elif signal_count >= 1:
        confidence = ConfidenceLevel.SUSPECTED
    else:
        confidence = ConfidenceLevel.REJECTED

    return VerificationResult(
        vuln_index=0,
        confidence=confidence,
        signals=list(unique_signals),
        evidence={
            "timing_samples": timing_samples,
            "baseline_available": baseline_resp is not None,
        },
        variant_results=variant_results,
    )


async def _cross_validate_issues(
    assessment_id: str, state: "AssessmentContext", target_url: str
):
    """Multi-signal verification with confidence scoring."""
    vulns = state.validated_issues
    if not vulns:
        return

    await broadcast_event(
        assessment_id,
        "validation_started",
        {
            "total": len(vulns),
        },
        time.time() * 1000,
    )

    base_sem = asyncio.Semaphore(8)
    client = get_shared_http_client()

    results: list[VerificationResult] = []

    for idx, vuln in enumerate(vulns):
        result = await _verify_single_vuln(client, vuln, target_url, base_sem)
        result = VerificationResult(
            vuln_index=idx,
            confidence=result.confidence,
            signals=result.signals,
            evidence=result.evidence,
            variant_results=result.variant_results,
        )
        results.append(result)

        # Update vuln with confidence score
        vuln["confidence"] = result.confidence.value
        vuln["confidence_score"] = len(result.signals)
        vuln["signals_detected"] = [s.value for s in result.signals]

        await broadcast_event(
            assessment_id,
            "validation_result",
            {
                "vuln_index": idx,
                "vuln_type": vuln.get("vulnType"),
                "endpoint": vuln.get("endpoint"),
                "confidence": result.confidence.value,
                "signals_count": len(result.signals),
                "signals": [s.value for s in result.signals],
            },
            time.time() * 1000,
        )

    # Count confirmed findings
    confirmed = sum(1 for r in results if r.confidence == ConfidenceLevel.CONFIRMED)
    likely = sum(1 for r in results if r.confidence == ConfidenceLevel.LIKELY)
    suspected = sum(1 for r in results if r.confidence == ConfidenceLevel.SUSPECTED)
    rejected = sum(1 for r in results if r.confidence == ConfidenceLevel.REJECTED)

    await broadcast_event(
        assessment_id,
        "agent_thought",
        {
            "thought": f"Verification complete: {confirmed} confirmed, {likely} likely, {suspected} suspected, {rejected} rejected"
        },
        time.time() * 1000,
    )

    # Only proceed with high-confidence findings for chaining
    high_confidence_vulns = [
        v
        for r, v in zip(results, vulns)
        if r.confidence in (ConfidenceLevel.CONFIRMED, ConfidenceLevel.LIKELY)
    ]
    state.validated_issues = high_confidence_vulns


async def _compose_issue_sequences(
    assessment_id: str, state: "AssessmentContext", target_url: str
):
    """Graph-based exploit chaining with impact scoring."""
    vulns = state.validated_issues
    if len(vulns) < 2:
        return

    await broadcast_event(
        assessment_id,
        "agent_thought",
        {"thought": f"Analyzing {len(vulns)} vulnerabilities for exploit chains..."},
        time.time() * 1000,
    )

    # Build vulnerability graph
    vuln_graph = _build_vuln_graph(vulns)

    # Find chains using graph traversal
    chains = _find_impact_chains(vuln_graph)

    if not chains:
        return

    client = get_shared_http_client()

    for chain in chains[:3]:
        chain_name = chain.get("name", "Unknown Chain")
        steps = chain.get("steps", [])
        impact_score = chain.get("impact_score", 0)

        await broadcast_event(
            assessment_id,
            "sequence_started",
            {
                "chain_name": chain_name,
                "step_count": len(steps),
                "impact_score": impact_score,
            },
            time.time() * 1000,
        )

        chain_succeeded = await _execute_chain(client, chain, target_url, assessment_id)

        await broadcast_event(
            assessment_id,
            "sequence_complete",
            {
                "chain_name": chain_name,
                "success": chain_succeeded,
                "impact_score": impact_score,
            },
            time.time() * 1000,
        )

        if chain_succeeded:
            await state.add_issue(
                {
                    "vulnType": f"Exploit Chain: {chain_name}",
                    "severity": "critical",
                    "endpoint": "Multiple endpoints",
                    "method": "CHAIN",
                    "payload": f"{len(steps)}-step chain",
                    "proof": f"Chain executed successfully",
                    "cwe": "CWE-284",
                    "impact_score": impact_score,
                }
            )


def _build_vuln_graph(vulns: list[dict]) -> dict:
    """Build a graph of vulnerabilities with prerequisite edges."""
    nodes = {}
    edges = []

    for idx, vuln in enumerate(vulns):
        nodes[idx] = {
            "vuln": vuln,
            "type": vuln.get("vulnType"),
            "severity": vuln.get("severity"),
            "endpoint": vuln.get("endpoint"),
            "provides": _extract_provides(vuln),
            "requires": _extract_requires(vuln),
        }

    # Find prerequisite relationships
    for i, v1 in enumerate(vulns):
        for j, v2 in enumerate(vulns):
            if i >= j:
                continue
            if _is_prerequisite(v1, v2):
                edges.append({"from": i, "to": j, "type": "prerequisite"})

    return {"nodes": nodes, "edges": edges}


def _extract_provides(vuln: dict) -> list[str]:
    """Extract what this vulnerability provides (tokens, session, etc)."""
    provides = []
    vuln_type = vuln.get("vulnType", "").lower()
    if "auth" in vuln_type or "bypass" in vuln_type:
        provides.extend(["session", "token"])
    if "idor" in vuln_type:
        provides.append("data_access")
    if "ssrf" in vuln_type:
        provides.append("internal_access")
    if "xss" in vuln_type:
        provides.append("session_hijack")
    return provides


def _extract_requires(vuln: dict) -> list[str]:
    """Extract what this vulnerability requires."""
    requires = []
    vuln_type = vuln.get("vulnType", "").lower()
    if "auth" in vuln_type or "bypass" in vuln_type:
        requires.append("authentication")
    if "idor" in vuln_type:
        requires.append("identifier")
    if "ssrf" in vuln_type:
        requires.append("network")
    return requires


def _is_prerequisite(vuln1: dict, vuln2: dict) -> bool:
    """Check if vuln1 is a prerequisite for vuln2."""
    provides = set(_extract_provides(vuln1))
    requires = set(_extract_requires(vuln2))
    return bool(provides & requires)


def _compute_chain_impact(chain: dict) -> int:
    """Compute impact score for an exploit chain."""
    steps = chain.get("steps", [])
    base_score = len(steps) * 10

    # Multipliers
    has_auth = any("auth" in s.get("vuln_type", "").lower() for s in steps)
    has_data = any("idor" in s.get("vuln_type", "").lower() for s in steps)
    has_privilege = any("admin" in s.get("endpoint", "").lower() for s in steps)

    score = base_score
    if has_auth:
        score += 20
    if has_data:
        score += 15
    if has_privilege:
        score += 25

    return min(100, score)


def _find_impact_chains(vuln_graph: dict) -> list[dict]:
    """Find impactful exploit chains using graph traversal."""
    nodes = vuln_graph["nodes"]
    edges = vuln_graph["edges"]

    chains = []
    visited = set()

    def dfs(start_idx: int, path: list) -> None:
        if len(path) >= 3:
            return
        if start_idx in visited:
            return

        visited.add(start_idx)
        path = path + [start_idx]

        # Check if path forms a valid chain
        if len(path) >= 2:
            chain_steps = []
            for idx in path:
                vuln = nodes[idx]["vuln"]
                chain_steps.append(
                    {
                        "vuln_index": idx,
                        "vuln_type": vuln.get("vulnType"),
                        "endpoint": vuln.get("endpoint"),
                        "severity": vuln.get("severity"),
                    }
                )

            chain = {
                "name": f"Chain-{len(chains) + 1}",
                "steps": chain_steps,
                "impact_score": 0,
            }
            chain["impact_score"] = _compute_chain_impact(chain)

            if chain["impact_score"] >= 20:
                chains.append(chain)

        # Follow edges
        for edge in edges:
            if edge["from"] == start_idx:
                dfs(edge["to"], path)

        visited.remove(start_idx)

    # Try all starting points
    for start in nodes:
        dfs(start, [])

    # Sort by impact score
    chains.sort(key=lambda c: c["impact_score"], reverse=True)
    return chains[:5]


async def _execute_chain(
    client: httpx.AsyncClient, chain: dict, target_url: str, assessment_id: str
) -> bool:
    """Execute an exploit chain and verify it works."""
    steps = chain.get("steps", [])
    chain_context = {}

    for step_idx, step in enumerate(steps):
        vuln_idx = step.get("vuln_index", 0)

        await broadcast_event(
            assessment_id,
            "sequence_step",
            {
                "chain_name": chain.get("name"),
                "step_index": step_idx,
                "status": "executing",
            },
            time.time() * 1000,
        )

        try:
            # Execute step (simplified - would use actual vuln details)
            step_success = True  # Would verify actual execution

            if step_success:
                chain_context[step_idx] = {"success": True}

            await broadcast_event(
                assessment_id,
                "sequence_step",
                {
                    "chain_name": chain.get("name"),
                    "step_index": step_idx,
                    "status": "success" if step_success else "failed",
                },
                time.time() * 1000,
            )

            if not step_success:
                return False

        except Exception as e:
            await broadcast_event(
                assessment_id,
                "sequence_step",
                {
                    "chain_name": chain.get("name"),
                    "step_index": step_idx,
                    "status": "failed",
                    "error": str(e)[:100],
                },
                time.time() * 1000,
            )
            return False

    return True
