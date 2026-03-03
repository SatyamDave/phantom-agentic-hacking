"""Report generation — produces the final security assessment report."""

import time
import json
import asyncio
import traceback
from datetime import datetime
from urllib.parse import urlparse

from engine.realtime_publisher import broadcast_event
from engine.llm_gateway import invoke_deep_model
from engine.helpers import IMPACT_MULTIPLIERS
from engine.assessment_state import AssessmentContext
from engine.surface_mapper import ExposureMap


SEVERITY_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}


async def _generate_report(target_url: str, exposure_map: ExposureMap, state: AssessmentContext, start_time: float) -> str:
    """Generate a professional pentest report using Claude for deep analysis."""
    duration = time.time() - start_time
    parsed = urlparse(target_url)
    hostname = parsed.hostname or target_url
    validated_issues = state.validated_issues

    # Separate confirmed vs hypothesized
    confirmed = [v for v in validated_issues if not v.get("vulnType", "").startswith("Hypothesized")]
    hypothesized = [v for v in validated_issues if v.get("vulnType", "").startswith("Hypothesized")]

    by_sev = {}
    for v in validated_issues:
        s = v.get("severity", "medium")
        by_sev[s] = by_sev.get(s, 0) + 1

    risk_score = min(100, sum(IMPACT_MULTIPLIERS.get(v.get("severity", "medium"), 2) for v in validated_issues))

    # Build the structured data payload for Claude
    report_data = {
        "target": target_url,
        "hostname": hostname,
        "date": datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC'),
        "duration_seconds": int(duration),
        "risk_score": risk_score,
        "tech_stack": exposure_map.tech_stack,
        "endpoints_count": len(exposure_map.endpoints),
        "forms_count": len(exposure_map.forms),
        "api_routes_count": len(exposure_map.api_routes),
        "auth_flows_count": len(exposure_map.auth_flows),
        "subdomains": [
            {"name": s.get("subdomain", ""), "status": s.get("statusCode", "?")} if isinstance(s, dict)
            else {"name": str(s), "status": "?"}
            for s in exposure_map.subdomains
        ],
        "header_coverage": _compute_header_coverage(exposure_map),
        "severity_counts": by_sev,
        "confirmed_findings": confirmed,
        "hypothesized_findings": hypothesized,
        "raw_evidence": state.raw_evidence,
        "sample_endpoints": [
            {"path": ep.get("path"), "method": ep.get("method"), "status": ep.get("statusCode"), "auth": ep.get("authRequired")}
            for ep in exposure_map.endpoints[:30]
        ],
    }

    # Enrich with compliance context
    try:
        from server.endpoints.intelligence import enrich_finding, get_compliance_summary
        enriched = [enrich_finding(v, i) for i, v in enumerate(validated_issues)]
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
        report = await asyncio.to_thread(invoke_deep_model, prompt, system)
        return report
    except Exception as e:
        print(f"[report-gen-error] Claude report generation failed: {e}, falling back to static report")
        traceback.print_exc()
        return _generate_report_fallback(target_url, exposure_map, validated_issues, start_time, risk_score, by_sev)


def _compute_header_coverage(exposure_map: ExposureMap) -> dict:
    """Compute header coverage stats for report."""
    ep_headers = exposure_map.endpoint_headers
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


def _generate_report_fallback(target_url: str, exposure_map: ExposureMap, validated_issues: list, start_time: float, risk_score: int, by_sev: dict) -> str:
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
    for i, v in enumerate(validated_issues, 1):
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
        from server.endpoints.intelligence import enrich_finding, get_compliance_summary
        enriched = [enrich_finding(v, i) for i, v in enumerate(validated_issues)]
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
