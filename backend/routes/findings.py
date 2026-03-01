"""Findings API routes — enriched vuln data with compliance mappings."""

from fastapi import APIRouter, HTTPException
from routes.scans import scan_store

router = APIRouter()

# CWE → Compliance framework mappings
# Each entry maps a CWE to the specific controls it violates
COMPLIANCE_MAP: dict[str, dict] = {
    "CWE-89": {
        "name": "SQL Injection",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Input validation and parameterized queries not enforced"},
            {"control": "A.14.2.1", "title": "Secure development policy", "detail": "Secure coding standards not followed for database interactions"},
        ],
        "hipaa": [
            {"section": "§164.312(a)(1)", "title": "Access Control", "detail": "SQL injection enables unauthorized access to ePHI"},
            {"section": "§164.312(e)(1)", "title": "Transmission Security", "detail": "Unsanitized queries may expose data in transit"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Injection bypasses application-level access controls"},
            {"criteria": "CC7.2", "title": "System Operations Monitoring", "detail": "Injection attacks should be detected and blocked"},
        ],
    },
    "CWE-79": {
        "name": "Cross-Site Scripting (XSS)",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Output encoding and CSP not implemented"},
            {"control": "A.14.1.2", "title": "Securing application services", "detail": "Application fails to sanitize user-controlled output"},
        ],
        "hipaa": [
            {"section": "§164.312(a)(1)", "title": "Access Control", "detail": "XSS can hijack authenticated sessions accessing ePHI"},
            {"section": "§164.312(c)(1)", "title": "Integrity", "detail": "XSS can modify displayed data, compromising integrity"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Session hijacking via XSS bypasses access controls"},
            {"criteria": "CC6.6", "title": "Restricting Access", "detail": "Reflected/stored XSS enables unauthorized actions"},
        ],
    },
    "CWE-918": {
        "name": "Server-Side Request Forgery (SSRF)",
        "iso27001": [
            {"control": "A.13.1.1", "title": "Network controls", "detail": "Server can be used to access internal network resources"},
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "URL validation and allowlisting not implemented"},
        ],
        "hipaa": [
            {"section": "§164.312(a)(1)", "title": "Access Control", "detail": "SSRF can reach internal services hosting ePHI"},
            {"section": "§164.308(a)(4)", "title": "Information Access Management", "detail": "Internal resources accessible without authorization"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "SSRF bypasses network segmentation controls"},
            {"criteria": "CC6.6", "title": "Restricting Access", "detail": "Server-side requests not restricted to authorized destinations"},
        ],
    },
    "CWE-287": {
        "name": "Improper Authentication",
        "iso27001": [
            {"control": "A.9.2.1", "title": "User registration and de-registration", "detail": "Authentication mechanism can be bypassed"},
            {"control": "A.9.4.2", "title": "Secure log-on procedures", "detail": "Login procedures do not adequately verify identity"},
        ],
        "hipaa": [
            {"section": "§164.312(d)", "title": "Person or Entity Authentication", "detail": "Authentication bypass allows unauthorized access to ePHI"},
            {"section": "§164.312(a)(1)", "title": "Access Control", "detail": "Unique user identification compromised"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Authentication controls can be circumvented"},
            {"criteria": "CC6.2", "title": "User Authentication", "detail": "Identity verification mechanisms are inadequate"},
        ],
    },
    "CWE-639": {
        "name": "Insecure Direct Object Reference (IDOR)",
        "iso27001": [
            {"control": "A.9.4.1", "title": "Information access restriction", "detail": "Authorization not enforced on object-level access"},
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Object references not validated against user permissions"},
        ],
        "hipaa": [
            {"section": "§164.312(a)(1)", "title": "Access Control", "detail": "IDOR enables access to other users' ePHI records"},
            {"section": "§164.308(a)(4)", "title": "Information Access Management", "detail": "Access not limited to authorized scope"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Object-level authorization not enforced"},
            {"criteria": "CC6.3", "title": "Role-Based Access", "detail": "Users can access objects outside their authorized scope"},
        ],
    },
    "CWE-614": {
        "name": "Sensitive Cookie Without Secure Flag",
        "iso27001": [
            {"control": "A.14.1.2", "title": "Securing application services", "detail": "Session cookies not secured with Secure flag"},
        ],
        "hipaa": [
            {"section": "§164.312(e)(1)", "title": "Transmission Security", "detail": "Cookies may be transmitted over unencrypted connections"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Session tokens exposed to interception"},
        ],
    },
    "CWE-693": {
        "name": "Protection Mechanism Failure",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Security headers (CSP, HSTS, X-Frame-Options) missing"},
        ],
        "hipaa": [
            {"section": "§164.312(e)(1)", "title": "Transmission Security", "detail": "Missing HSTS allows downgrade attacks"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Browser-level protections not configured"},
        ],
    },
    "CWE-16": {
        "name": "Configuration",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Security misconfiguration detected"},
            {"control": "A.12.6.1", "title": "Management of technical vulnerabilities", "detail": "System not hardened against known config issues"},
        ],
        "hipaa": [
            {"section": "§164.312(a)(1)", "title": "Access Control", "detail": "Misconfiguration may expose protected data"},
        ],
        "soc2": [
            {"criteria": "CC7.1", "title": "Configuration Management", "detail": "System configuration does not meet security baseline"},
        ],
    },
    "CWE-200": {
        "name": "Information Exposure",
        "iso27001": [
            {"control": "A.18.1.4", "title": "Privacy and protection of PII", "detail": "Sensitive information exposed in responses"},
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Error messages leak internal details"},
        ],
        "hipaa": [
            {"section": "§164.312(a)(1)", "title": "Access Control", "detail": "Information disclosure may include ePHI"},
            {"section": "§164.312(c)(1)", "title": "Integrity", "detail": "Data exposure undermines confidentiality controls"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Sensitive data accessible without proper authorization"},
        ],
    },
    "CWE-1021": {
        "name": "Clickjacking",
        "iso27001": [
            {"control": "A.14.1.2", "title": "Securing application services", "detail": "X-Frame-Options or CSP frame-ancestors not set"},
        ],
        "hipaa": [
            {"section": "§164.312(a)(1)", "title": "Access Control", "detail": "Clickjacking can trick users into unauthorized actions"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "UI redress attacks not prevented"},
        ],
    },
    "CWE-311": {
        "name": "Missing Encryption of Sensitive Data",
        "iso27001": [
            {"control": "A.10.1.1", "title": "Policy on the use of cryptographic controls", "detail": "Data transmitted without encryption"},
            {"control": "A.14.1.2", "title": "Securing application services", "detail": "HSTS not enforced"},
        ],
        "hipaa": [
            {"section": "§164.312(e)(1)", "title": "Transmission Security", "detail": "ePHI may be transmitted without encryption"},
            {"section": "§164.312(a)(2)(iv)", "title": "Encryption and Decryption", "detail": "Encryption not implemented for data at rest/in transit"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Data not encrypted in transit"},
            {"criteria": "CC6.7", "title": "Encryption", "detail": "Cryptographic controls insufficient"},
        ],
    },
    "CWE-352": {
        "name": "Cross-Site Request Forgery (CSRF)",
        "iso27001": [
            {"control": "A.14.2.5", "title": "Secure system engineering principles", "detail": "Anti-CSRF tokens not implemented"},
        ],
        "hipaa": [
            {"section": "§164.312(a)(1)", "title": "Access Control", "detail": "CSRF enables unauthorized state-changing actions"},
        ],
        "soc2": [
            {"criteria": "CC6.1", "title": "Logical and Physical Access Controls", "detail": "Request origin not validated"},
        ],
    },
}

# Broader CWE prefix matching for partial CWE codes
CWE_PREFIX_MAP = {
    "CWE-89": "CWE-89",
    "CWE-79": "CWE-79",
    "CWE-918": "CWE-918",
    "CWE-287": "CWE-287",
    "CWE-639": "CWE-639",
    "CWE-614": "CWE-614",
    "CWE-693": "CWE-693",
    "CWE-16": "CWE-16",
    "CWE-200": "CWE-200",
    "CWE-1021": "CWE-1021",
    "CWE-311": "CWE-311",
    "CWE-352": "CWE-352",
}

# Vuln type fallback mapping when CWE is missing
VULNTYPE_TO_CWE = {
    "sql injection": "CWE-89",
    "injection": "CWE-89",
    "xss": "CWE-79",
    "cross-site scripting": "CWE-79",
    "reflected xss": "CWE-79",
    "stored xss": "CWE-79",
    "ssrf": "CWE-918",
    "server-side request forgery": "CWE-918",
    "auth bypass": "CWE-287",
    "authentication bypass": "CWE-287",
    "improper authentication": "CWE-287",
    "idor": "CWE-639",
    "insecure direct object reference": "CWE-639",
    "missing security header": "CWE-693",
    "clickjacking": "CWE-1021",
    "information disclosure": "CWE-200",
    "information exposure": "CWE-200",
    "sensitive cookie": "CWE-614",
    "missing encryption": "CWE-311",
    "csrf": "CWE-352",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _resolve_cwe(vuln: dict) -> str | None:
    """Resolve a CWE code from the vuln's cwe field or vulnType."""
    cwe = vuln.get("cwe", "")
    if cwe and cwe in COMPLIANCE_MAP:
        return cwe
    # Try vulnType fallback
    vuln_type = vuln.get("vulnType", "").lower()
    for keyword, mapped_cwe in VULNTYPE_TO_CWE.items():
        if keyword in vuln_type:
            return mapped_cwe
    return cwe if cwe else None


def enrich_finding(vuln: dict, index: int) -> dict:
    """Enrich a single vulnerability with compliance data."""
    cwe = _resolve_cwe(vuln)
    compliance = COMPLIANCE_MAP.get(cwe, {}) if cwe else {}

    return {
        "id": f"F-{index + 1}",
        "vulnType": vuln.get("vulnType", "Unknown"),
        "severity": vuln.get("severity", "medium"),
        "endpoint": vuln.get("endpoint", ""),
        "method": vuln.get("method", "GET"),
        "payload": vuln.get("payload", ""),
        "proof": vuln.get("proof", ""),
        "cwe": cwe or vuln.get("cwe", ""),
        "compliance": {
            "iso27001": compliance.get("iso27001", []),
            "hipaa": compliance.get("hipaa", []),
            "soc2": compliance.get("soc2", []),
        },
        "proof_data": {
            "has_video": vuln.get("proof_video") is not None,
            "has_screenshots": vuln.get("proof_before") is not None or vuln.get("proof_after") is not None,
        },
    }


def get_compliance_summary(enriched_findings: list[dict]) -> dict:
    """Generate a compliance summary across all findings."""
    iso_controls: set[str] = set()
    hipaa_sections: set[str] = set()
    soc2_criteria: set[str] = set()

    for f in enriched_findings:
        for item in f["compliance"]["iso27001"]:
            iso_controls.add(item["control"])
        for item in f["compliance"]["hipaa"]:
            hipaa_sections.add(item["section"])
        for item in f["compliance"]["soc2"]:
            soc2_criteria.add(item["criteria"])

    return {
        "iso27001": {
            "framework": "ISO/IEC 27001:2022",
            "controls_violated": len(iso_controls),
            "controls": sorted(iso_controls),
        },
        "hipaa": {
            "framework": "HIPAA Security Rule",
            "sections_violated": len(hipaa_sections),
            "sections": sorted(hipaa_sections),
        },
        "soc2": {
            "framework": "SOC 2 Type II",
            "criteria_violated": len(soc2_criteria),
            "criteria": sorted(soc2_criteria),
        },
    }


@router.get("/{scan_id}")
async def get_findings(scan_id: str):
    """Get enriched findings with compliance mappings for a completed scan."""
    if scan_id not in scan_store:
        raise HTTPException(status_code=404, detail="Scan not found")

    scan = scan_store[scan_id]
    findings_raw = scan.get("findings", [])

    # Sort by severity
    findings_raw.sort(key=lambda v: SEVERITY_ORDER.get(v.get("severity", "medium"), 3))

    enriched = [enrich_finding(v, i) for i, v in enumerate(findings_raw)]

    severity_counts = {}
    for f in enriched:
        s = f["severity"]
        severity_counts[s] = severity_counts.get(s, 0) + 1

    return {
        "scanId": scan_id,
        "targetUrl": scan.get("targetUrl", ""),
        "status": scan.get("status", "unknown"),
        "riskScore": scan.get("riskScore", 0),
        "findings": enriched,
        "totalFindings": len(enriched),
        "severityCounts": severity_counts,
        "compliance": get_compliance_summary(enriched),
        "completedAt": scan.get("completedAt"),
    }
