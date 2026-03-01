"""Host Header Injection Analyzer — tests for password reset poisoning and routing attacks."""

from agents.analyzers.base_analyzer import BaseAnalyzer


class HostHeaderAnalyzer(BaseAnalyzer):
    name = "Host Header"
    category = "Host Header"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client(follow_redirects=False)
        test_results = []

        evil_hosts = [
            "evil.com",
            "attacker.phantom-test.com",
            "127.0.0.1",
        ]

        try:
            # Test 1: Host header override on main page
            for evil_host in evil_hosts:
                await self.emit_attempt(scan_id, "/", "GET", "Host Header", f"Host: {evil_host}")

                resp = await self.safe_get(client, target_url, headers={
                    "Host": evil_host,
                    "User-Agent": "Mozilla/5.0 Phantom/1.0",
                })
                if not resp:
                    continue

                body = resp.text.lower()
                test_results.append({
                    "endpoint": "/", "method": "GET",
                    "payload": f"Host: {evil_host}",
                    "status": resp.status_code,
                    "body_snippet": body[:500],
                    "host_reflected": evil_host in body,
                })

                # Host reflected in page content
                if evil_host in body:
                    await self.add_finding(state,
                        "Host Header Injection", "medium",
                        "/", "GET", f"Host: {evil_host}",
                        f"Injected Host header '{evil_host}' reflected in response body",
                        "CWE-644", email)
                    break

                # Check for redirect to evil host
                location = resp.headers.get("location", "")
                if evil_host in location:
                    await self.add_finding(state,
                        "Host Header Redirect", "high",
                        "/", "GET", f"Host: {evil_host}",
                        f"Server redirects to injected host: {location}",
                        "CWE-644", email)
                    break

            # Test 2: X-Forwarded-Host on password reset
            reset_keywords = ["reset", "forgot", "password", "recover"]
            reset_endpoints = []
            for ep in attack_surface.endpoints:
                path = ep.get("path", "")
                if any(kw in path.lower() for kw in reset_keywords):
                    reset_endpoints.append(path)
            for flow in attack_surface.auth_flows:
                endpoint = flow.get("endpoint", "")
                if any(kw in endpoint.lower() for kw in reset_keywords):
                    reset_endpoints.append(endpoint)

            for reset_ep in reset_endpoints:
                full_url = self.build_url(target_url, reset_ep)

                for header_name in ["X-Forwarded-Host", "X-Host", "X-Forwarded-Server",
                                     "X-Original-URL", "X-Rewrite-URL"]:
                    await self.emit_attempt(scan_id, reset_ep, "POST", "Host Header",
                        f"{header_name}: evil.com")

                    resp = await self.safe_post(client, full_url,
                        json={"email": "test@test.com"},
                        headers={
                            header_name: "evil.com",
                            "User-Agent": "Mozilla/5.0 Phantom/1.0",
                        })
                    if not resp:
                        continue

                    body = resp.text.lower()
                    test_results.append({
                        "endpoint": reset_ep, "method": "POST",
                        "payload": f"{header_name}: evil.com",
                        "status": resp.status_code,
                        "body_snippet": body[:500],
                    })

                    if "evil.com" in body:
                        await self.add_finding(state,
                            "Password Reset Poisoning", "high",
                            reset_ep, "POST", f"{header_name}: evil.com",
                            f"Password reset endpoint reflects injected {header_name} — attacker can steal reset tokens",
                            "CWE-644", email)
                        break

            # Test 3: Cache poisoning via Host header
            import time as time_mod
            cache_buster = str(int(time_mod.time()))
            test_path = f"/?cb={cache_buster}"
            full_url = self.build_url(target_url, test_path)

            resp1 = await self.safe_get(client, full_url, headers={
                "Host": "evil.com",
                "User-Agent": "Mozilla/5.0 Phantom/1.0",
            })
            if resp1 and "evil.com" in resp1.text.lower():
                # Second request without Host manipulation — check if cached
                resp2 = await self.safe_get(client, full_url)
                if resp2 and "evil.com" in resp2.text.lower():
                    await self.add_finding(state,
                        "Web Cache Poisoning via Host Header", "high",
                        test_path, "GET", "Host: evil.com (cached)",
                        "Injected Host header persists in cached response — affects all users",
                        "CWE-444", email)

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
