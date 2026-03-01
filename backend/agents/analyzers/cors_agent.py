"""CORS Misconfiguration Analyzer — tests for overly permissive cross-origin policies."""

from agents.analyzers.base_analyzer import BaseAnalyzer


class CorsAnalyzer(BaseAnalyzer):
    name = "CORS"
    category = "CORS"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []
        tested = set()

        evil_origins = [
            "https://evil.com",
            "https://attacker.example.com",
            f"https://{target_url.split('//')[1].split('/')[0]}.evil.com" if '//' in target_url else "https://evil.com",
            "null",
        ]

        try:
            for ep in attack_surface.endpoints[:20]:
                path = ep.get("path", "/")
                if path in tested:
                    continue
                tested.add(path)
                full_url = self.build_url(target_url, path)

                for origin in evil_origins:
                    await self.emit_attempt(scan_id, path, "GET", "CORS", f"Origin: {origin}")

                    resp = await self.safe_get(client, full_url, headers={
                        "Origin": origin,
                        "User-Agent": "Mozilla/5.0 Phantom/1.0",
                    })
                    if not resp:
                        continue

                    acao = resp.headers.get("access-control-allow-origin", "")
                    acac = resp.headers.get("access-control-allow-credentials", "")

                    test_results.append({
                        "endpoint": path, "method": "GET",
                        "payload": f"Origin: {origin}",
                        "status": resp.status_code,
                        "acao": acao, "acac": acac,
                    })

                    # Wildcard with credentials = critical
                    if acao == "*" and acac.lower() == "true":
                        await self.add_finding(state,
                            "CORS Misconfiguration (Wildcard + Credentials)", "critical",
                            path, "GET", f"Origin: {origin}",
                            f"Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
                            "CWE-942", email)
                        break

                    # Origin reflection = high
                    if acao == origin and origin != "null":
                        severity = "high" if acac.lower() == "true" else "medium"
                        await self.add_finding(state,
                            "CORS Misconfiguration (Origin Reflection)", severity,
                            path, "GET", f"Origin: {origin}",
                            f"Server reflects arbitrary Origin '{origin}' in ACAO header (credentials: {acac})",
                            "CWE-942", email)
                        break

                    # Null origin accepted = medium
                    if origin == "null" and acao == "null":
                        await self.add_finding(state,
                            "CORS Misconfiguration (Null Origin)", "medium",
                            path, "GET", "Origin: null",
                            "Server accepts null origin — exploitable via sandboxed iframes",
                            "CWE-942", email)
                        break

            # Also test preflight
            for ep in attack_surface.api_routes[:10]:
                path = ep.get("path", "")
                if not path or path in tested:
                    continue
                full_url = self.build_url(target_url, path)

                resp = await self.safe_get(client, full_url, headers={
                    "Origin": "https://evil.com",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "Authorization",
                })
                if resp:
                    acam = resp.headers.get("access-control-allow-methods", "")
                    acah = resp.headers.get("access-control-allow-headers", "")
                    if acam and "authorization" in acah.lower():
                        test_results.append({
                            "endpoint": path, "method": "OPTIONS",
                            "payload": "Preflight with Authorization header",
                            "status": resp.status_code,
                            "allow_methods": acam, "allow_headers": acah,
                        })

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
