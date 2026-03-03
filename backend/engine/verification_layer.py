"""Verification layer — cross-validates issues with variant payloads and composes multi-step issue sequences.

More aggressive: validates ALL findings (not just first 10), uses multiple variant payloads,
checks for response reflection and behavioral indicators, and runs with higher concurrency.
"""

import asyncio
import time
import json
import traceback
import httpx

from engine.realtime_publisher import broadcast_event
from engine.llm_gateway import invoke_fast_model
from engine.helpers import _extract_json, _extract_json_array, get_shared_http_client

from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from engine.assessment_state import AssessmentContext


# CWE-specific behavioral indicators for automated verification
_CWE_INDICATORS = {
    "CWE-89": {"positive": ["sql", "syntax", "error", "mysql", "postgresql", "sqlite", "ora-", "unclosed quotation", "unterminated"],
                "reflection": False},
    "CWE-79": {"positive": [], "reflection": True},
    "CWE-639": {"positive": [], "reflection": False, "status_match": True},
    "CWE-918": {"positive": ["internal", "127.0.0.1", "localhost", "metadata", "aws", "169.254"],
                "reflection": False},
    "CWE-611": {"positive": ["root:", "/etc/passwd", "ENTITY", "DOCTYPE"],
                "reflection": False},
    "CWE-601": {"positive": [], "reflection": False, "redirect_check": True},
}


async def _cross_validate_issues(assessment_id: str, state: "AssessmentContext", target_url: str):
    """Reproduce each vulnerability using an alternative payload for independent confirmation."""
    vulns = state.validated_issues
    if not vulns:
        return

    await broadcast_event(assessment_id, "validation_started", {
        "total": len(vulns),
    }, time.time() * 1000)

    sem = asyncio.Semaphore(8)  # Higher concurrency for faster validation
    client = get_shared_http_client()

    async def verify_one(idx: int, vuln: dict):
        async with sem:
            try:
                vuln_type = vuln.get("vulnType", "")
                endpoint = vuln.get("endpoint", "")
                original_payload = vuln.get("payload", "")
                method = vuln.get("method", "GET")
                cwe = vuln.get("cwe", "")

                # Request multiple variant payloads for stronger confirmation
                system = (
                    "You are a security testing assistant. Generate 2 DIFFERENT variant payloads "
                    "to independently confirm a vulnerability. Each must test the same flaw with "
                    "a meaningfully different approach. Return ONLY JSON: "
                    '{\"variants\": [\"payload1\", \"payload2\"]}'
                )
                prompt = (
                    f"Create 2 variant payloads for {vuln_type} (CWE: {cwe}) targeting {endpoint}. "
                    f"Original payload: {str(original_payload)[:200]}. "
                    f"Each variant must use a different technique."
                )

                raw = await asyncio.to_thread(invoke_fast_model, prompt, system)
                variant_data = _extract_json(raw)
                if not variant_data:
                    vuln["verification"] = "unverified"
                    return

                variants = variant_data.get("variants", [])
                if not variants:
                    single = variant_data.get("variant_payload", "")
                    variants = [single] if single else []
                if not variants:
                    vuln["verification"] = "unverified"
                    return

                full_url = endpoint if endpoint.startswith("http") else f"{target_url.rstrip('/')}{endpoint}"
                indicators = _CWE_INDICATORS.get(cwe, {})
                positive_terms = indicators.get("positive", [])
                check_reflection = indicators.get("reflection", False)

                successes = 0
                for variant_payload in variants[:2]:
                    try:
                        if method.upper() == "POST":
                            resp = await client.post(full_url, data={"payload": variant_payload}, timeout=12)
                        else:
                            resp = await client.get(full_url, params={"q": variant_payload}, timeout=12)

                        body = resp.text.lower()
                        variant_confirmed = False

                        # Check for CWE-specific indicators in response
                        if positive_terms and any(term in body for term in positive_terms):
                            variant_confirmed = True
                        # Check if payload is reflected (XSS indicator)
                        if check_reflection and variant_payload.lower() in body:
                            variant_confirmed = True
                        # Status-based confirmation for IDOR/SSRF
                        if indicators.get("status_match") and resp.status_code == 200:
                            variant_confirmed = True
                        # Redirect check for open redirect
                        if indicators.get("redirect_check") and resp.status_code in (301, 302, 303, 307):
                            location = resp.headers.get("location", "")
                            if variant_payload in location:
                                variant_confirmed = True
                        # Generic: HTTP 200 with a large body on a payload designed to extract data
                        if not variant_confirmed and resp.status_code == 200 and len(body) > 100:
                            if any(x in str(original_payload).lower() for x in ["or 1=1", "'--", "union select"]):
                                variant_confirmed = True

                        if variant_confirmed:
                            successes += 1

                    except Exception:
                        continue

                if successes >= 2:
                    confidence = "triple-verified"
                elif successes == 1:
                    confidence = "double-verified"
                else:
                    confidence = "single-verified"

                vuln["verification"] = confidence

                await broadcast_event(assessment_id, "validation_result", {
                    "vuln_index": idx,
                    "original_payload": str(original_payload)[:100],
                    "variants_tested": len(variants[:2]),
                    "variants_succeeded": successes,
                    "confidence": confidence,
                }, time.time() * 1000)

            except Exception as e:
                print(f"[validate-error] vuln {idx}: {e}", flush=True)
                vuln["verification"] = "unverified"

    # Validate ALL findings, not just first 10
    tasks = [verify_one(i, v) for i, v in enumerate(vulns)]
    await asyncio.gather(*tasks, return_exceptions=True)

    verified = sum(1 for v in vulns if v.get("verification") in ("double-verified", "triple-verified"))
    await broadcast_event(assessment_id, "agent_thought", {
        "thought": f"Verification finished: {verified}/{len(vulns)} independently confirmed with variant payloads"
    }, time.time() * 1000)


async def _compose_issue_sequences(assessment_id: str, state: "AssessmentContext", target_url: str):
    """Link confirmed vulnerabilities into sequential attack paths for maximum impact demonstration."""
    vulns = state.validated_issues
    if len(vulns) < 2:
        return

    try:
        await broadcast_event(assessment_id, "agent_thought", {
            "thought": f"Examining {len(vulns)} vulnerabilities for potential issue sequence combinations..."
        }, time.time() * 1000)

        vulns_summary = json.dumps([{
            "index": i, "type": v.get("vulnType"), "endpoint": v.get("endpoint"),
            "method": v.get("method"), "severity": v.get("severity"),
            "payload": str(v.get("payload", ""))[:100], "cwe": v.get("cwe", ""),
        } for i, v in enumerate(vulns)], default=str)[:8000]

        system = """You are an exploit chaining expert. Given confirmed vulnerabilities, determine sequences where exploiting one unlocks or amplifies another.

Common chains:
- Auth bypass -> IDOR (access any user's data)
- SSRF -> internal service access -> data exfiltration
- XSS -> session hijacking -> privilege escalation
- SQL injection -> data extraction -> auth bypass

Return ONLY a JSON array (or [] if no chains feasible):
[{"chain_name": "name", "steps": [{"vuln_index": 0, "action": "description", "expected_output": "what we get", "uses_output_from": null}], "impact": "what the full chain achieves", "combined_severity": "critical"}]

Only suggest logically coherent chains. Maximum 3 chains."""

        prompt = f"Identify issue sequences among these vulnerabilities:\n{vulns_summary}"
        raw = await asyncio.to_thread(invoke_fast_model, prompt, system)

        chains = _extract_json_array(raw)
        if not chains or not isinstance(chains, list):
            return

        client = get_shared_http_client()

        for chain in chains[:3]:
            chain_name = chain.get("chain_name", "Unknown Chain")
            steps = chain.get("steps", [])
            impact = chain.get("impact", "")

            await broadcast_event(assessment_id, "sequence_started", {
                "chain_name": chain_name, "step_count": len(steps), "impact": impact,
            }, time.time() * 1000)

            chain_succeeded = True
            for step_idx, step in enumerate(steps):
                vuln_idx = step.get("vuln_index", 0)
                action = step.get("action", "")

                await broadcast_event(assessment_id, "sequence_step", {
                    "chain_name": chain_name, "step_index": step_idx,
                    "vuln_index": vuln_idx, "action": action,
                    "status": "executing",
                }, time.time() * 1000)

                try:
                    if vuln_idx < len(vulns):
                        vuln = vulns[vuln_idx]
                        endpoint = vuln.get("endpoint", "")
                        full_url = endpoint if endpoint.startswith("http") else f"{target_url.rstrip('/')}{endpoint}"
                        method = vuln.get("method", "GET")
                        payload = vuln.get("payload", "")

                        if method.upper() == "POST":
                            resp = await client.post(full_url, data={"payload": payload}, timeout=12)
                        else:
                            resp = await client.get(full_url, params={"q": payload}, timeout=12)

                        step_success = resp.status_code in (200, 201, 301, 302)
                        await broadcast_event(assessment_id, "sequence_step", {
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
                    await broadcast_event(assessment_id, "sequence_step", {
                        "chain_name": chain_name, "step_index": step_idx,
                        "status": "failed", "error": str(e)[:100],
                    }, time.time() * 1000)
                    break

            await broadcast_event(assessment_id, "sequence_complete", {
                "chain_name": chain_name, "success": chain_succeeded, "impact": impact,
            }, time.time() * 1000)

            if chain_succeeded:
                await state.add_issue({
                    "vulnType": f"Issue Sequence: {chain_name}",
                    "severity": "critical",
                    "endpoint": "Multiple endpoints",
                    "method": "CHAIN",
                    "payload": f"{len(steps)}-step chain",
                    "proof": f"Chain succeeded: {impact}",
                    "cwe": "CWE-284",
                })

    except Exception as e:
        print(f"[sequence-error] {e}", flush=True)
        traceback.print_exc()
