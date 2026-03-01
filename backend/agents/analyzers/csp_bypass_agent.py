"""CSP Bypass Analyzer — analyzes Content Security Policy for weaknesses."""

import re
from agents.analyzers.base_analyzer import BaseAnalyzer


class CSPBypassAnalyzer(BaseAnalyzer):
    name = "CSP Bypass"
    category = "CSP"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        try:
            await self.emit_attempt(scan_id, "/", "GET", "CSP", "Policy analysis")

            resp = await self.safe_get(client, target_url)
            if not resp:
                return

            csp = resp.headers.get("content-security-policy", "")
            csp_ro = resp.headers.get("content-security-policy-report-only", "")

            if not csp and not csp_ro:
                test_results.append({
                    "endpoint": "/", "method": "GET",
                    "payload": "CSP check",
                    "status": resp.status_code,
                    "csp": "MISSING",
                })
                # Already reported by security headers agent, skip duplicate
                return

            policy = csp or csp_ro
            is_report_only = bool(not csp and csp_ro)

            # Parse directives
            directives = {}
            for directive in policy.split(";"):
                directive = directive.strip()
                if not directive:
                    continue
                parts = directive.split()
                if parts:
                    directives[parts[0]] = parts[1:] if len(parts) > 1 else []

            test_results.append({
                "endpoint": "/", "method": "GET",
                "payload": "CSP analysis",
                "csp": policy,
                "report_only": is_report_only,
                "directives": directives,
            })

            weaknesses = []

            # Check for unsafe directives
            if "'unsafe-inline'" in policy:
                weaknesses.append("unsafe-inline allows inline scripts — XSS possible")
            if "'unsafe-eval'" in policy:
                weaknesses.append("unsafe-eval allows eval() — code injection possible")
            if "data:" in directives.get("script-src", []):
                weaknesses.append("data: in script-src allows script injection via data URIs")
            if "data:" in directives.get("default-src", []):
                weaknesses.append("data: in default-src — broad attack surface")

            # Wildcard sources
            for directive_name in ["script-src", "default-src", "object-src"]:
                values = directives.get(directive_name, [])
                if "*" in values:
                    weaknesses.append(f"Wildcard (*) in {directive_name} — any domain can serve scripts")
                # Check for broad wildcards like *.googleapis.com
                for val in values:
                    if val.startswith("*.") and any(cdn in val for cdn in
                        ["googleapis", "cloudflare", "jsdelivr", "unpkg", "cdnjs"]):
                        weaknesses.append(f"{val} in {directive_name} — CDN can serve attacker-controlled scripts")

            # Missing directives
            if "script-src" not in directives and "default-src" not in directives:
                weaknesses.append("No script-src or default-src — scripts unrestricted")
            if "object-src" not in directives:
                weaknesses.append("No object-src — Flash/Java plugin exploits possible")
            if "base-uri" not in directives:
                weaknesses.append("No base-uri — base tag injection can redirect scripts")
            if "form-action" not in directives:
                weaknesses.append("No form-action — forms can submit to any domain")

            # Report-only mode
            if is_report_only:
                weaknesses.append("CSP is in report-only mode — NOT enforced")

            if weaknesses:
                severity = "medium"
                if any("unsafe-inline" in w or "unsafe-eval" in w or "Wildcard" in w for w in weaknesses):
                    severity = "high" if not is_report_only else "medium"
                if is_report_only:
                    severity = "medium"

                await self.add_finding(state,
                    "Weak Content Security Policy", severity,
                    "/", "GET", f"CSP: {policy[:200]}",
                    f"CSP weaknesses found: {'; '.join(weaknesses[:5])}",
                    "CWE-16", email)

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
