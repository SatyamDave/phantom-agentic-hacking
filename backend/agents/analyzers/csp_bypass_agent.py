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

            # Only flag actively dangerous CSP directives, not missing optional ones.
            # Missing object-src, base-uri, form-action are defense-in-depth recommendations,
            # not exploitable vulnerabilities on their own.
            dangerous_weaknesses = []
            informational_weaknesses = []

            # Actually dangerous: allows execution of attacker-controlled scripts
            if "'unsafe-inline'" in policy:
                script_src = directives.get("script-src", directives.get("default-src", []))
                # unsafe-inline with nonce/hash is neutralized in CSP3
                if not any(v.startswith("'nonce-") or v.startswith("'sha") for v in script_src):
                    dangerous_weaknesses.append("unsafe-inline in script-src without nonce/hash — XSS possible")
            if "'unsafe-eval'" in policy:
                dangerous_weaknesses.append("unsafe-eval allows eval() — code injection possible")
            if "data:" in directives.get("script-src", []):
                dangerous_weaknesses.append("data: in script-src allows script injection via data URIs")

            # Wildcard in script-src is dangerous
            for directive_name in ["script-src", "default-src"]:
                values = directives.get(directive_name, [])
                if "*" in values:
                    dangerous_weaknesses.append(f"Wildcard (*) in {directive_name} — any domain can serve scripts")

            # Missing script-src AND default-src is actually dangerous
            if "script-src" not in directives and "default-src" not in directives:
                dangerous_weaknesses.append("No script-src or default-src — scripts unrestricted")

            # Informational only — defense-in-depth recommendations
            if "object-src" not in directives:
                informational_weaknesses.append("No object-src directive")
            if "base-uri" not in directives:
                informational_weaknesses.append("No base-uri directive")
            if "form-action" not in directives:
                informational_weaknesses.append("No form-action directive")
            for directive_name in ["script-src", "default-src"]:
                for val in directives.get(directive_name, []):
                    if val.startswith("*.") and any(cdn in val for cdn in
                        ["googleapis", "cloudflare", "jsdelivr", "unpkg", "cdnjs"]):
                        informational_weaknesses.append(f"CDN wildcard {val} in {directive_name}")
            if is_report_only:
                informational_weaknesses.append("CSP is in report-only mode — NOT enforced")

            # Only create direct findings for actually dangerous weaknesses
            if dangerous_weaknesses:
                severity = "high" if not is_report_only else "medium"

                all_notes = dangerous_weaknesses[:]
                if informational_weaknesses:
                    all_notes.append(f"Also: {'; '.join(informational_weaknesses[:3])}")

                await self.add_finding(state,
                    "Weak Content Security Policy", severity,
                    "/", "GET", f"CSP: {policy[:200]}",
                    f"CSP weaknesses: {'; '.join(all_notes[:5])}",
                    "CWE-16", email)

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
