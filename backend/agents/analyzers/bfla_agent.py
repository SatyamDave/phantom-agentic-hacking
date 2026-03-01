"""BFLA (Broken Function Level Authorization) Analyzer — tests for missing function-level access control."""

from agents.analyzers.base_analyzer import BaseAnalyzer


class BFLAAnalyzer(BaseAnalyzer):
    name = "BFLA"
    category = "BFLA"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        # Admin/privileged function patterns
        admin_patterns = [
            "admin", "manage", "delete", "remove", "ban", "suspend",
            "approve", "reject", "grant", "revoke", "promote", "demote",
            "config", "setting", "system", "maintenance", "debug",
            "export", "import", "bulk", "batch", "migrate",
            "audit", "log", "monitor", "report",
        ]

        # HTTP method override headers
        method_overrides = [
            ("X-HTTP-Method-Override", "DELETE"),
            ("X-HTTP-Method", "PUT"),
            ("X-Method-Override", "PATCH"),
        ]

        try:
            # Test 1: Access admin endpoints without authentication
            for ep in attack_surface.endpoints:
                path = ep.get("path", "")
                status = ep.get("statusCode")
                if not any(pat in path.lower() for pat in admin_patterns):
                    continue

                full_url = self.build_url(target_url, path)
                await self.emit_attempt(scan_id, path, "GET", "BFLA", "Unauthenticated admin access")

                resp = await self.safe_get(client, full_url)
                if not resp:
                    continue

                test_results.append({
                    "endpoint": path, "method": "GET",
                    "payload": "Unauthenticated access to admin function",
                    "status": resp.status_code,
                    "body_snippet": resp.text[:500],
                })

                if resp.status_code == 200:
                    body_lower = resp.text.lower()
                    # Check for actual admin content (not just a login redirect page)
                    admin_content = any(w in body_lower for w in
                        ["users", "settings", "configuration", "dashboard",
                         "manage", "admin panel", "control panel"])
                    login_page = any(w in body_lower for w in
                        ["login", "sign in", "password", "username"])

                    if admin_content and not login_page:
                        await self.add_finding(state,
                            "Broken Function Level Authorization", "critical",
                            path, "GET", "Unauthenticated access",
                            f"Admin function at {path} accessible without authentication (HTTP 200 with admin content)",
                            "CWE-285", email)

            # Test 2: HTTP method override on protected endpoints
            for ep in attack_surface.endpoints[:20]:
                path = ep.get("path", "")
                full_url = self.build_url(target_url, path)

                for header, method in method_overrides:
                    await self.emit_attempt(scan_id, path, "POST", "BFLA",
                        f"{header}: {method}")

                    resp = await self.safe_post(client, full_url,
                        json={},
                        headers={header: method})

                    if not resp:
                        continue

                    test_results.append({
                        "endpoint": path, "method": f"POST ({header}: {method})",
                        "payload": f"{header}: {method}",
                        "status": resp.status_code,
                        "body_snippet": resp.text[:300],
                    })

                    # If method override returns different result than direct POST
                    direct_resp = await self.safe_post(client, full_url, json={})
                    if direct_resp and resp.status_code != direct_resp.status_code:
                        test_results[-1]["note"] = (
                            f"Method override changed response: "
                            f"POST={direct_resp.status_code}, {header}:{method}={resp.status_code}")

            # Test 3: Try changing GET to DELETE/PUT on resource endpoints
            import re
            for ep in attack_surface.api_routes[:15]:
                path = ep.get("path", "")
                if not re.search(r'/\d+|/[a-f0-9-]{36}', path):
                    continue

                full_url = self.build_url(target_url, path)

                for method_name in ["DELETE", "PUT", "PATCH"]:
                    await self.emit_attempt(scan_id, path, method_name, "BFLA",
                        f"Unauthorized {method_name}")

                    try:
                        resp = await client.request(method_name, full_url, timeout=10,
                            headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"})

                        test_results.append({
                            "endpoint": path, "method": method_name,
                            "payload": f"Unauthorized {method_name} on resource",
                            "status": resp.status_code,
                            "body_snippet": resp.text[:300],
                        })

                        if resp.status_code in (200, 204):
                            await self.add_finding(state,
                                "BFLA (Unauthorized Method)", "high",
                                path, method_name, f"Unauthorized {method_name}",
                                f"Resource at {path} accepts {method_name} without authorization (HTTP {resp.status_code})",
                                "CWE-285", email)
                    except Exception:
                        pass

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
