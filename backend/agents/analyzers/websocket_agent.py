"""WebSocket Security Analyzer — tests for WebSocket vulnerabilities."""

import json
from agents.analyzers.base_analyzer import BaseAnalyzer


class WebSocketAnalyzer(BaseAnalyzer):
    name = "WebSocket"
    category = "WebSocket"

    async def should_run(self, attack_surface) -> bool:
        all_paths = [ep.get("path", "") for ep in attack_surface.endpoints]
        all_paths += [r.get("path", "") for r in attack_surface.api_routes]
        return any(any(kw in p.lower() for kw in ["ws", "socket", "realtime", "live", "stream"])
                   for p in all_paths) or True  # Always try common paths

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        import httpx
        test_results = []

        # Common WebSocket paths
        ws_paths = ["/ws", "/websocket", "/socket.io/", "/sockjs/",
                    "/realtime", "/live", "/stream", "/cable",
                    "/hub", "/signalr/"]

        # Also check paths from attack surface
        for ep in attack_surface.endpoints:
            path = ep.get("path", "")
            if any(kw in path.lower() for kw in ["ws", "socket", "realtime"]):
                ws_paths.append(path)

        try:
            async with httpx.AsyncClient(timeout=10, headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"}) as client:
                for ws_path in list(set(ws_paths)):
                    full_url = self.build_url(target_url, ws_path)

                    await self.emit_attempt(scan_id, ws_path, "GET", "WebSocket",
                        "WebSocket upgrade check")

                    # Test WebSocket upgrade
                    resp = await self.safe_get(client, full_url, headers={
                        "Upgrade": "websocket",
                        "Connection": "Upgrade",
                        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                        "Sec-WebSocket-Version": "13",
                    })

                    if not resp:
                        continue

                    test_results.append({
                        "endpoint": ws_path, "method": "GET",
                        "payload": "WebSocket upgrade request",
                        "status": resp.status_code,
                        "body_snippet": resp.text[:300],
                        "upgrade_header": resp.headers.get("upgrade", ""),
                        "connection_header": resp.headers.get("connection", ""),
                    })

                    # 101 = WebSocket handshake succeeded
                    if resp.status_code == 101:
                        # Test CSWSH (Cross-Site WebSocket Hijacking)
                        resp_evil = await self.safe_get(client, full_url, headers={
                            "Upgrade": "websocket",
                            "Connection": "Upgrade",
                            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                            "Sec-WebSocket-Version": "13",
                            "Origin": "https://evil.com",
                        })

                        if resp_evil and resp_evil.status_code == 101:
                            await self.add_finding(state,
                                "Cross-Site WebSocket Hijacking (CSWSH)", "high",
                                ws_path, "GET", "Origin: https://evil.com",
                                "WebSocket accepts connections from arbitrary origins — no Origin validation",
                                "CWE-346", email)

                    # 400/426 might indicate WebSocket exists but needs proper upgrade
                    elif resp.status_code in (400, 426):
                        test_results[-1]["note"] = "WebSocket endpoint exists but upgrade failed"

                    # Socket.IO specific checks
                    if "socket.io" in ws_path:
                        polling_url = f"{full_url}?EIO=4&transport=polling"
                        resp_poll = await self.safe_get(client, polling_url)
                        if resp_poll and resp_poll.status_code == 200:
                            test_results.append({
                                "endpoint": ws_path, "method": "GET",
                                "payload": "Socket.IO polling fallback",
                                "status": resp_poll.status_code,
                                "body_snippet": resp_poll.text[:300],
                            })

            await self.claude_analyze(scan_id, test_results, state, email)
        except Exception:
            pass
