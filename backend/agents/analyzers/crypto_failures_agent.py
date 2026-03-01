"""Cryptographic Failures Analyzer — tests for weak TLS, insecure cookies, and crypto issues."""

from urllib.parse import urlparse
from agents.analyzers.base_analyzer import BaseAnalyzer


class CryptoFailuresAnalyzer(BaseAnalyzer):
    name = "Crypto Failures"
    category = "Cryptographic Failures"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client(follow_redirects=False)
        test_results = []

        parsed = urlparse(target_url)
        hostname = parsed.hostname or ""

        try:
            # Test 1: HTTP to HTTPS redirect
            if parsed.scheme == "https":
                http_url = target_url.replace("https://", "http://")
                await self.emit_attempt(scan_id, "/", "GET", "Crypto", "HTTP redirect check")

                resp = await self.safe_get(client, http_url)
                if resp:
                    test_results.append({
                        "endpoint": "/", "method": "GET",
                        "payload": "HTTP (no TLS)",
                        "status": resp.status_code,
                        "location": resp.headers.get("location", ""),
                    })

                    if resp.status_code == 200:
                        await self.add_finding(state,
                            "Missing HTTPS Redirect", "medium",
                            "/", "GET", "HTTP request",
                            "Site serves content over HTTP without redirecting to HTTPS — data transmitted in cleartext",
                            "CWE-319", email)

            # Test 2: Cookie security attributes
            await self.emit_attempt(scan_id, "/", "GET", "Crypto", "Cookie security check")

            resp = await self.safe_get(client, target_url)
            if resp:
                raw_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, 'get_list') else []
                # Fallback for single header
                if not raw_cookies:
                    sc = resp.headers.get("set-cookie", "")
                    if sc:
                        raw_cookies = [sc]

                for cookie_str in raw_cookies:
                    cookie_lower = cookie_str.lower()
                    cookie_name = cookie_str.split("=")[0].strip()

                    issues = []
                    if "secure" not in cookie_lower:
                        issues.append("missing Secure flag")
                    if "httponly" not in cookie_lower:
                        issues.append("missing HttpOnly flag")
                    if "samesite" not in cookie_lower:
                        issues.append("missing SameSite attribute")
                    elif "samesite=none" in cookie_lower:
                        issues.append("SameSite=None (CSRF possible)")

                    if issues:
                        # Only report for session/auth cookies
                        is_session = any(kw in cookie_name.lower() for kw in
                            ["session", "token", "auth", "jwt", "sid", "csrf", "connect.sid"])

                        if is_session:
                            severity = "high" if "secure" in str(issues) else "medium"
                            await self.add_finding(state,
                                "Insecure Cookie Configuration", severity,
                                "/", "GET", f"Cookie: {cookie_name}",
                                f"Session cookie '{cookie_name}' has: {', '.join(issues)}",
                                "CWE-614", email)

                        test_results.append({
                            "endpoint": "/", "method": "GET",
                            "payload": f"Cookie analysis: {cookie_name}",
                            "cookie": cookie_str[:200],
                            "issues": issues,
                            "is_session": is_session,
                        })

            # Test 3: Check for sensitive data over HTTP
            if parsed.scheme == "http":
                for flow in attack_surface.auth_flows:
                    endpoint = flow.get("endpoint", "")
                    if endpoint:
                        await self.add_finding(state,
                            "Authentication over HTTP", "high",
                            endpoint, "POST", "Credentials sent over HTTP",
                            f"Login endpoint {endpoint} uses HTTP — credentials transmitted in cleartext",
                            "CWE-319", email)
                        break

            # Test 4: Mixed content
            if resp:
                body = resp.text
                import re
                http_resources = re.findall(r'(?:src|href|action)=["\']http://[^"\']+["\']', body)
                if http_resources and parsed.scheme == "https":
                    test_results.append({
                        "endpoint": "/", "method": "GET",
                        "payload": "Mixed content check",
                        "http_resources": http_resources[:5],
                    })
                    await self.add_finding(state,
                        "Mixed Content", "low",
                        "/", "GET", "HTTP resources on HTTPS page",
                        f"HTTPS page loads {len(http_resources)} HTTP resources — security downgrade",
                        "CWE-319", email)

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
