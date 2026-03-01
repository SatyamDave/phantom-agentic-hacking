"""Web Cache Poisoning Analyzer — tests for unkeyed header/param reflection in cached responses."""

import time
from agents.analyzers.base_analyzer import BaseAnalyzer


class CachePoisoningAnalyzer(BaseAnalyzer):
    name = "Cache Poisoning"
    category = "Cache Poisoning"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client(follow_redirects=False)
        test_results = []

        # Headers that might be unkeyed but reflected
        poison_headers = [
            ("X-Forwarded-Host", "phantom-evil.com"),
            ("X-Forwarded-Scheme", "nothttps"),
            ("X-Original-URL", "/phantom-evil-path"),
            ("X-Rewrite-URL", "/phantom-evil-path"),
            ("X-Forwarded-Port", "1337"),
            ("X-Forwarded-Prefix", "/phantom-evil"),
        ]

        try:
            # Test main paths
            test_paths = ["/"]
            for ep in attack_surface.endpoints[:10]:
                path = ep.get("path", "")
                if path and path != "/":
                    test_paths.append(path)

            for path in test_paths[:5]:
                cache_buster = str(int(time.time() * 1000))
                full_url = self.build_url(target_url, f"{path}?cb={cache_buster}")

                for header_name, header_value in poison_headers:
                    await self.emit_attempt(scan_id, path, "GET", "Cache Poisoning",
                        f"{header_name}: {header_value}")

                    # Step 1: Send poisoned request
                    resp1 = await self.safe_get(client, full_url, headers={
                        header_name: header_value,
                        "User-Agent": "Mozilla/5.0 Phantom/1.0",
                    })

                    if not resp1:
                        continue

                    body1 = resp1.text.lower()
                    cache_headers = {
                        "cache-control": resp1.headers.get("cache-control", ""),
                        "age": resp1.headers.get("age", ""),
                        "x-cache": resp1.headers.get("x-cache", ""),
                        "cf-cache-status": resp1.headers.get("cf-cache-status", ""),
                        "x-varnish": resp1.headers.get("x-varnish", ""),
                    }

                    is_cached = any(v for v in cache_headers.values())

                    test_results.append({
                        "endpoint": path, "method": "GET",
                        "payload": f"{header_name}: {header_value}",
                        "status": resp1.status_code,
                        "body_snippet": body1[:500],
                        "cache_headers": cache_headers,
                        "value_reflected": header_value.lower() in body1,
                    })

                    if header_value.lower() not in body1:
                        continue

                    # Step 2: Check if the poisoned value persists in cache
                    if is_cached:
                        # Wait briefly then request without poison header
                        import asyncio
                        await asyncio.sleep(0.5)

                        resp2 = await self.safe_get(client, full_url)
                        if resp2 and header_value.lower() in resp2.text.lower():
                            await self.add_finding(state,
                                "Web Cache Poisoning", "high",
                                path, "GET", f"{header_name}: {header_value}",
                                f"Injected {header_name} value '{header_value}' persists in cached response — affects all users",
                                "CWE-444", email)
                            break
                    else:
                        # Value reflected but no caching detected — still an issue if CDN is in use
                        test_results[-1]["note"] = f"Unkeyed header {header_name} reflected in response"

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
