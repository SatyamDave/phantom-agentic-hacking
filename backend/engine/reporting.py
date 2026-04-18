"""Enhanced Reporting with Confidence Scores & Evidence Strength.

Provides:
- Confidence scoring per vulnerability
- Evidence strength sections
- Reproduction steps with exact curl commands
- Technical vs executive summary separation
- Reproducibility verification
"""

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

# Confidence score thresholds
CONFIDENCE_THRESHOLDS = {
    "confirmed": 3,  # 3+ signals
    "likely": 2,  # 2 signals
    "suspected": 1,  # 1 signal
    "rejected": 0,  # 0 signals
}


EVIDENCE_STRENGTH = {
    "strong": {
        "description": "Clear, reproducible evidence with multiple independent confirmations",
        "indicators": [
            "error messages",
            "timing differences",
            "direct response changes",
        ],
    },
    "moderate": {
        "description": "Consistent indicators with some supporting evidence",
        "indicators": ["response anomalies", "single signal confirmation"],
    },
    "weak": {
        "description": "Limited or indirect evidence requiring manual verification",
        "indicators": ["single indicator", " circumstantial"],
    },
}


@dataclass
class ConfidenceScore:
    """Confidence scoring for findings."""

    level: str  # confirmed, likely, suspected, rejected
    score: int  # 0-3
    signals_detected: list[str]
    evidence_quality: str  # strong, moderate, weak


def _compute_evidence_strength(vuln: dict) -> str:
    """Compute evidence strength for a vulnerability."""
    signals = vuln.get("signals_detected", [])
    confidence = vuln.get("confidence", "")
    proof = vuln.get("proof", "")

    # Strong: multiple signals + confirmed
    if len(signals) >= 3 and confidence == "confirmed":
        return "strong"
    # Moderate: 2+ signals
    if len(signals) >= 2:
        return "moderate"
    # Weak: single signal or no signals
    return "weak"


def _format_curl_command(vuln: dict, target_url: str) -> str:
    """Generate exact curl command for reproduction."""
    method = vuln.get("method", "GET").upper()
    endpoint = vuln.get("endpoint", "")
    payload = vuln.get("payload", "")
    request_meta = vuln.get("request_meta", {})

    # Build full URL
    full_url = (
        endpoint
        if endpoint.startswith("http")
        else f"{target_url.rstrip('/')}{endpoint}"
    )

    cmd = ["curl"]

    # Method
    if method != "GET":
        cmd.extend(["-X", method])

    # Headers
    cmd.extend(["-H", "User-Agent: Phantom-Security/2.0"])
    if request_meta.get("headers"):
        for k, v in request_meta["headers"].items():
            cmd.extend(["-H", f"{k}: {v}"])

    # Body/Payload
    if method == "POST":
        content_type = request_meta.get("content_type", "")
        if content_type == "json":
            body = json.dumps(request_meta.get("full_body", {"q": payload}))
            cmd.extend(["-H", "Content-Type: application/json"])
            cmd.extend(["-d", body])
        elif payload:
            cmd.extend(["-d", f"q={payload}"])
    elif payload:
        cmd.extend(["--data-urlencode", f"q={payload}"])

    # Add URL
    cmd.append(f"'{full_url}'")

    return " \\\n  ".join(cmd)


def _format_reproduction_steps(vuln: dict, target_url: str) -> list[str]:
    """Generate step-by-step reproduction instructions."""
    method = vuln.get("method", "GET").upper()
    endpoint = vuln.get("endpoint", "")
    payload = vuln.get("payload", "")
    request_meta = vuln.get("request_meta", {})

    full_url = (
        endpoint
        if endpoint.startswith("http")
        else f"{target_url.rstrip('/')}{endpoint}"
    )

    steps = [
        f"1. Target: {full_url}",
        f"2. Method: {method}",
    ]

    # Headers
    headers = request_meta.get("headers", {})
    if headers:
        steps.append("3. Headers:")
        for k, v in headers.items():
            steps.append(f"   - {k}: {v}")

    # Body
    body = request_meta.get("full_body", {})
    if body:
        steps.append(f"4. Body: {json.dumps(body)}")
    elif payload:
        steps.append(f"4. Payload: {payload}")

    # Expected response
    proof = vuln.get("proof", "")
    if proof:
        steps.append(f"5. Expected: {proof}")

    return steps


def _determine_confidence_level(vuln: dict) -> dict:
    """Determine confidence level for a finding."""
    signal_count = vuln.get("confidence_score", 0)
    signals = vuln.get("signals_detected", [])

    if signal_count >= CONFIDENCE_THRESHOLDS["confirmed"]:
        level = "confirmed"
    elif signal_count >= CONFIDENCE_THRESHOLDS["likely"]:
        level = "likely"
    elif signal_count >= CONFIDENCE_THRESHOLDS["suspected"]:
        level = "suspected"
    else:
        level = "rejected"

    evidence_quality = _compute_evidence_strength(vuln)

    return {
        "level": level,
        "score": signal_count,
        "max_score": 3,
        "signals": signals,
        "evidence_quality": evidence_quality,
    }


async def _generate_confidence_report(vuln: dict) -> str:
    """Generate confidence report section."""
    conf = _determine_confidence_level(vuln)

    lines = [
        f"### Confidence Assessment",
        "",
        f"| Metric | Value |",
        f"|--------|-------|",
        f"| Confidence Level | **{conf['level'].upper()}** |",
        f"| Signal Score | {conf['score']}/{conf['max_score']} |",
        f"| Evidence Quality | {conf['evidence_quality'].upper()} |",
        "",
        "**Signals Detected:**",
    ]

    for signal in conf.get("signals", []):
        lines.append(f"- {signal}")

    lines.append("")
    lines.append(f"_{EVIDENCE_STRENGTH[conf['evidence_quality']]['description']}_")

    return "\n".join(lines)


async def _generate_executive_summary(
    target_url: str,
    validated_issues: list,
    risk_score: int,
    duration: float,
    exposure_map: ExposureMap,
) -> str:
    """Generate executive summary section."""
    hostname = urlparse(target_url).hostname or target_url

    # Count by severity
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in validated_issues:
        s = v.get("severity", "medium")
        by_sev[s] = by_sev.get(s, 0) + 1

    # Risk rating
    if risk_score >= 70:
        rating = "CRITICAL"
    elif risk_score >= 50:
        rating = "HIGH"
    elif risk_score >= 30:
        rating = "MEDIUM"
    else:
        rating = "LOW"

    lines = [
        "## Executive Summary",
        "",
        f"**Target:** `{target_url}`",
        f"**Assessment Date:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
        f"**Duration:** {duration:.0f} seconds",
        f"**Method:** Autonomous Black-Box with Browser Agent Crawling",
        "",
        f"### Risk Overview",
        "",
        f"| Risk Score | {risk_score}/100 |",
        f"| Risk Rating | {rating} |",
        f"| Endpoints Discovered | {len(exposure_map.endpoints)} |",
        f"| Forms Analyzed | {len(exposure_map.forms)} |",
        f"| API Routes | {len(exposure_map.api_routes)} |",
        "",
        f"### Vulnerabilities Found",
        "",
        f"| Severity | Count |",
        f"|---------|------|",
        f"| 🔴 Critical | {by_sev['critical']} |",
        f"| 🟠 High | {by_sev['high']} |",
        f"| 🟡 Medium | {by_sev['medium']} |",
        f"| 🔵 Low | {by_sev['low']} |",
    ]

    # Key findings summary
    critical_findings = [v for v in validated_issues if v.get("severity") == "critical"]
    if critical_findings:
        lines.append("")
        lines.append("### Critical Findings Summary")
        for i, f in enumerate(critical_findings[:3], 1):
            lines.append(
                f"{i}. **{f.get('vulnType')}** at {f.get('endpoint')} — {f.get('proof', '')[:100]}"
            )

    return "\n".join(lines)


async def _generate_technical_findings(
    target_url: str,
    validated_issues: list,
) -> str:
    """Generate detailed technical findings section."""
    lines = ["## Technical Findings", ""]

    # Group by type
    by_type = {}
    for v in validated_issues:
        t = v.get("vulnType", "Unknown")
        if t not in by_type:
            by_type[t] = []
        by_type[t].append(v)

    for vuln_type, vulns in by_type.items():
        lines.append(f"### {vuln_type}")
        lines.append("")

        for i, v in enumerate(vulns, 1):
            endpoint = v.get("endpoint", "?")
            method = v.get("method", "GET")
            severity = v.get("severity", "medium")
            proof = v.get("proof", "")
            cwe = v.get("cwe", "N/A")
            payload = v.get("payload", "")

            lines.append(f"#### F-{i}: {vuln_type} [{severity.upper()}]")
            lines.append("")
            lines.append(f"**Endpoint:** `{method} {endpoint}`")
            lines.append(f"**CWE:** {cwe}")
            lines.append(
                f"**Payload:** `{payload[:150]}`" if payload else "**Payload:** N/A"
            )
            lines.append(f"**Proof:** {proof}")
            lines.append("")

            # Confidence section
            conf = _determine_confidence_level(v)
            lines.append(
                f"**Confidence:** {conf['level'].upper()} ({conf['score']}/{conf['max_score']} signals)"
            )
            lines.append(f"**Evidence Strength:** {conf['evidence_quality'].upper()}")
            lines.append("")

            # Reproduction steps
            lines.append("**Reproduction Steps:**")
            for step in _format_reproduction_steps(v, target_url):
                lines.append(step)
            lines.append("")

            # Curl command
            lines.append("**curl Command:**")
            lines.append("```bash")
            lines.append(_format_curl_command(v, target_url))
            lines.append("```")
            lines.append("")

            # Root cause
            root_cause = v.get(
                "root_cause", "To be determined during remediation review"
            )
            lines.append(f"**Root Cause:** {root_cause}")
            lines.append("")

            # Impact
            impact = v.get("impact", "Potential security compromise")
            lines.append(f"**Impact:** {impact}")
            lines.append("")

            # Remediation
            remediation = v.get(
                "remediation", "Implement proper input validation and security controls"
            )
            lines.append(f"**Remediation:** {remediation}")
            lines.append("")
            lines.append("---")
            lines.append("")

    return "\n".join(lines)


async def _generate_hypothesized_findings(validated_issues: list) -> str:
    """Generate hypothesized findings section."""
    hypothesized = [
        v for v in validated_issues if v.get("vulnType", "").startswith("Hypothesized")
    ]

    if not hypothesized:
        return "## Hypothesized Vulnerabilities\n\n_No hypothesized vulnerabilities._"

    lines = ["## Hypothesized Vulnerabilities", ""]

    for i, v in enumerate(hypothesized, 1):
        confidence = v.get("confidence", "suspected")
        proof = v.get("proof", "Pattern detected but requires manual verification")

        lines.append(f"### H-{i}: {v.get('vulnType')} [{confidence.upper()}]")
        lines.append("")
        lines.append(
            f"**Endpoint:** `{v.get('method', 'GET')} {v.get('endpoint', '?')}`"
        )
        lines.append(f"**Confidence:** {confidence}")
        lines.append(f"**Evidence:** {proof}")
        lines.append("")
        lines.append("**Recommended Verification:**")
        lines.append(
            f"- Manual testing required for {v.get('vulnType', 'this finding')}"
        )
        lines.append("")

    return "\n".join(lines)


async def _generate_report(
    target_url: str,
    exposure_map: ExposureMap,
    state: AssessmentContext,
    start_time: float,
) -> str:
    """Generate the complete security assessment report."""
    duration = time.time() - start_time
    hostname = urlparse(target_url).hostname or target_url
    validated_issues = state.validated_issues

    # Separate confirmed vs hypothesized
    confirmed = [
        v
        for v in validated_issues
        if not v.get("vulnType", "").startswith("Hypothesized")
    ]
    hypothesized = [
        v for v in validated_issues if v.get("vulnType", "").startswith("Hypothesized")
    ]

    by_sev = {}
    for v in validated_issues:
        s = v.get("severity", "medium")
        by_sev[s] = by_sev.get(s, 0) + 1

    risk_score = min(
        100,
        sum(
            IMPACT_MULTIPLIERS.get(v.get("severity", "medium"), 2)
            for v in validated_issues
        ),
    )

    # Build sections
    sections = []

    # Title
    sections.append(f"# Pentest Report — {hostname}")
    sections.append("")
    sections.append(f"_Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}_")
    sections.append(f"_Method: Autonomous Black-Box Penetration Testing_")
    sections.append("")

    # Executive Summary
    sections.append(
        await _generate_executive_summary(
            target_url, confirmed, risk_score, duration, exposure_map
        )
    )
    sections.append("")

    # Technical Findings
    if confirmed:
        sections.append(await _generate_technical_findings(target_url, confirmed))
        sections.append("")

    # Hypothesized Findings
    if hypothesized:
        sections.append(await _generate_hypothesized_findings(hypothesized))
        sections.append("")

    # Recommendations
    sections.append("## Recommendations")
    sections.append("")
    sections.append("### Immediate Actions")
    critical_findings = [v for v in confirmed if v.get("severity") == "critical"]
    for i, f in enumerate(critical_findings, 1):
        remediation = f.get("remediation", "Implement proper security controls")
        sections.append(f"{i}. **{f.get('vulnType')}** — {remediation}")
    sections.append("")

    # Appendices
    sections.append("## Methodology")
    sections.append("")
    sections.append("This assessment was conducted using:")
    sections.append("1. Automated reconnaissance with browser agent crawling")
    sections.append("2. Parallel vulnerability analysis across multiple categories")
    sections.append("3. Multi-signal verification for confidence scoring")
    sections.append("4. Exploit chain analysis for attack progression")
    sections.append("5. Confidence-based triage to reduce false positives")
    sections.append("")
    sections.append(
        f"_Total findings: {len(confirmed)} confirmed, {len(hypothesized)} hypothesized_"
    )
    sections.append(f"_Assessment duration: {duration:.0f} seconds_")

    return "\n\n".join(sections)


def _compute_header_coverage(exposure_map: ExposureMap) -> dict:
    """Compute header coverage stats for report."""
    ep_headers = exposure_map.endpoint_headers
    if not ep_headers:
        return {"endpoints_checked": 0, "coverage_pct": 0}
    required = [
        "strict-transport-security",
        "x-content-type-options",
        "x-frame-options",
        "content-security-policy",
    ]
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
