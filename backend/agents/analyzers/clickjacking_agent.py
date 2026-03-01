"""Clickjacking Analyzer — tests if target can be framed."""

from agents.analyzers.base_analyzer import BaseAnalyzer


class ClickjackingAnalyzer(BaseAnalyzer):
    name = "Clickjacking"
    category = "Clickjacking"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        # Check sensitive pages for framing protections
        sensitive_paths = ["/", "/login", "/account", "/settings", "/profile",
                          "/admin", "/dashboard", "/checkout", "/payment"]

        # Also add discovered auth endpoints
        for flow in attack_surface.auth_flows:
            ep = flow.get("endpoint", "")
            if ep:
                sensitive_paths.append(ep)

        try:
            tested = set()
            for path in sensitive_paths:
                if path in tested:
                    continue
                tested.add(path)
                full_url = self.build_url(target_url, path)

                await self.emit_attempt(scan_id, path, "GET", "Clickjacking", "Frame protection check")

                resp = await self.safe_get(client, full_url)
                if not resp or resp.status_code not in (200, 301, 302):
                    continue

                xfo = resp.headers.get("x-frame-options", "").lower()
                csp = resp.headers.get("content-security-policy", "").lower()

                has_xfo = xfo in ("deny", "sameorigin")
                has_csp_frame = "frame-ancestors" in csp

                test_results.append({
                    "endpoint": path, "method": "GET",
                    "payload": "Frame protection check",
                    "status": resp.status_code,
                    "x_frame_options": xfo or "MISSING",
                    "csp_frame_ancestors": "present" if has_csp_frame else "MISSING",
                })

                if not has_xfo and not has_csp_frame:
                    # Only report for pages that have state-changing actions
                    # (forms, buttons) — missing frame protection on static pages is not exploitable
                    has_forms = any(
                        f.get("pageUrl", "").rstrip("/") == path.rstrip("/")
                        for f in attack_surface.forms
                    )
                    has_auth = any(
                        flow.get("endpoint", "").rstrip("/") == path.rstrip("/")
                        for flow in attack_surface.auth_flows
                    )

                    if has_forms or has_auth:
                        severity = "low"
                        if any(w in path.lower() for w in ["login", "auth", "payment", "checkout"]):
                            severity = "medium"
                        await self.add_finding(state,
                            "Clickjacking (Missing Frame Protection)", severity,
                            path, "GET", "No X-Frame-Options or CSP frame-ancestors",
                            f"Page at {path} has forms/auth and can be embedded in iframes — "
                            f"no X-Frame-Options (got: '{xfo or 'none'}') or CSP frame-ancestors",
                            "CWE-1021", email)

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
