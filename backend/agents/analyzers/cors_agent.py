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

                    # Wildcard with credentials — browsers reject this per spec,
                    # so it's a misconfiguration but not directly exploitable
                    if acao == "*" and acac.lower() == "true":
                        await self.add_finding(state,
                            "CORS Misconfiguration (Wildcard + Credentials)", "medium",
                            path, "GET", f"Origin: {origin}",
                            f"Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true. "
                            f"Browsers reject this per CORS spec, but indicates misconfigured CORS that may "
                            f"fall back to origin reflection in some server frameworks.",
                            "CWE-942", email)
                        break

                    # Origin reflection with credentials = high (actually exploitable)
                    # Origin reflection without credentials = low (limited impact)
                    if acao == origin and origin != "null":
                        if acac.lower() == "true":
                            await self.add_finding(state,
                                "CORS Misconfiguration (Origin Reflection + Credentials)", "high",
                                path, "GET", f"Origin: {origin}",
                                f"Server reflects arbitrary Origin '{origin}' with credentials allowed — "
                                f"attacker site can read authenticated responses cross-origin",
                                "CWE-942", email)
                        # Without credentials, only flag for Claude to review
                        break

                    # Null origin accepted = low (requires sandboxed iframe, limited attack surface)
                    if origin == "null" and acao == "null":
                        if acac.lower() == "true":
                            await self.add_finding(state,
                                "CORS Misconfiguration (Null Origin + Credentials)", "medium",
                                path, "GET", "Origin: null",
                                "Server accepts null origin with credentials — exploitable via sandboxed iframes",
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
