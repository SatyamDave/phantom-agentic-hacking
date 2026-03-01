"""OAuth Security Analyzer — tests for OAuth/SSO misconfigurations."""

from urllib.parse import urlparse, parse_qs
from agents.analyzers.base_analyzer import BaseAnalyzer


class OAuthAnalyzer(BaseAnalyzer):
    name = "OAuth"
    category = "OAuth"

    async def should_run(self, attack_surface) -> bool:
        all_paths = [ep.get("path", "") for ep in attack_surface.endpoints]
        all_paths += [r.get("path", "") for r in attack_surface.api_routes]
        all_paths += [f.get("endpoint", "") for f in attack_surface.auth_flows]
        return any(any(kw in p.lower() for kw in ["oauth", "auth/callback", "login/callback",
                  "sso", "authorize", "openid", ".well-known/openid"]) for p in all_paths)

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client(follow_redirects=False)
        test_results = []

        try:
            # Find OAuth-related endpoints
            oauth_endpoints = []
            all_endpoints = attack_surface.endpoints + [
                {"path": r.get("path", ""), "method": r.get("method")}
                for r in attack_surface.api_routes
            ]

            for ep in all_endpoints:
                path = ep.get("path", "")
                if any(kw in path.lower() for kw in
                       ["oauth", "callback", "authorize", "token", "sso", "openid", "login"]):
                    oauth_endpoints.append(path)

            oauth_endpoints = list(set(oauth_endpoints))

            # Test 1: Open redirect_uri
            for path in oauth_endpoints:
                if "callback" not in path.lower() and "redirect" not in path.lower():
                    continue

                full_url = self.build_url(target_url, path)

                redirect_payloads = [
                    "https://evil.com",
                    "https://evil.com/callback",
                    f"{target_url}@evil.com",
                    f"{target_url}/../evil.com",
                    f"{target_url}/.evil.com",
                ]

                for payload in redirect_payloads:
                    await self.emit_attempt(scan_id, path, "GET", "OAuth",
                        f"redirect_uri={payload}")

                    resp = await self.safe_get(client, full_url,
                        params={"redirect_uri": payload, "state": "phantom-test"})

                    if not resp:
                        continue

                    location = resp.headers.get("location", "")
                    test_results.append({
                        "endpoint": path, "method": "GET",
                        "payload": f"redirect_uri={payload}",
                        "status": resp.status_code,
                        "location": location,
                        "body_snippet": resp.text[:300],
                    })

                    if resp.status_code in (301, 302, 303, 307, 308):
                        parsed = urlparse(location)
                        if parsed.hostname and "evil.com" in parsed.hostname:
                            await self.add_finding(state,
                                "OAuth Open Redirect", "high",
                                path, "GET", f"redirect_uri={payload}",
                                f"OAuth callback redirects to attacker domain: {location} — token theft possible",
                                "CWE-601", email)
                            break

            # Test 2: Missing state parameter (CSRF)
            for path in oauth_endpoints:
                if "authorize" not in path.lower() and "login" not in path.lower():
                    continue

                full_url = self.build_url(target_url, path)
                await self.emit_attempt(scan_id, path, "GET", "OAuth", "Missing state parameter")

                resp = await self.safe_get(client, full_url)
                if not resp:
                    continue

                # Check if state is required
                location = resp.headers.get("location", "")
                body = resp.text.lower()

                test_results.append({
                    "endpoint": path, "method": "GET",
                    "payload": "No state parameter",
                    "status": resp.status_code,
                    "location": location,
                    "body_snippet": body[:300],
                })

                # If redirect happens without requiring state
                if resp.status_code in (301, 302, 303, 307, 308) and location:
                    parsed_loc = urlparse(location)
                    query_params = parse_qs(parsed_loc.query)
                    if "state" not in query_params:
                        test_results[-1]["note"] = "OAuth flow proceeds without state — CSRF possible"

            # Test 3: Token in URL fragment / query
            for path in oauth_endpoints:
                if "callback" not in path.lower():
                    continue

                full_url = self.build_url(target_url, path)
                await self.emit_attempt(scan_id, path, "GET", "OAuth", "Token in URL check")

                resp = await self.safe_get(client, full_url,
                    params={"code": "phantom-test-code", "state": "phantom-test"})

                if resp:
                    test_results.append({
                        "endpoint": path, "method": "GET",
                        "payload": "OAuth callback with test code",
                        "status": resp.status_code,
                        "body_snippet": resp.text[:500],
                    })

            # Test 4: OIDC discovery
            oidc_paths = ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"]
            for oidc_path in oidc_paths:
                full_url = self.build_url(target_url, oidc_path)
                resp = await self.safe_get(client, full_url)
                if resp and resp.status_code == 200:
                    try:
                        config = resp.json()
                        test_results.append({
                            "endpoint": oidc_path, "method": "GET",
                            "payload": "OIDC discovery",
                            "status": 200,
                            "body_snippet": resp.text[:500],
                        })
                        # Check for insecure config
                        if "http://" in config.get("issuer", ""):
                            await self.add_finding(state,
                                "OAuth Insecure Issuer", "medium",
                                oidc_path, "GET", "OIDC discovery",
                                f"OAuth issuer uses HTTP (not HTTPS): {config.get('issuer')}",
                                "CWE-319", email)
                    except Exception:
                        pass

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
