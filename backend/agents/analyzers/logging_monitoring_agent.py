"""Logging & Monitoring Analyzer — tests for insufficient logging and error handling."""

from agents.analyzers.base_analyzer import BaseAnalyzer


class LoggingMonitoringAnalyzer(BaseAnalyzer):
    name = "Logging & Monitoring"
    category = "Logging"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        try:
            # Test 1: Verbose error messages (info disclosure)
            error_triggers = [
                ("/'\"<>{}[]|\\", "Special characters"),
                ("/api/nonexistent-endpoint-phantom-test", "404 error"),
                ("/api/v1/../../../etc/passwd", "Path traversal error"),
            ]

            for path_suffix, desc in error_triggers:
                full_url = self.build_url(target_url, path_suffix)
                await self.emit_attempt(scan_id, path_suffix, "GET", "Error Handling", desc)

                resp = await self.safe_get(client, full_url)
                if not resp:
                    continue

                body = resp.text.lower()
                test_results.append({
                    "endpoint": path_suffix, "method": "GET",
                    "payload": desc,
                    "status": resp.status_code,
                    "body_snippet": resp.text[:500],
                })

                # Check for verbose error messages
                verbose_indicators = [
                    "stack trace", "traceback", "at line", "file \"",
                    "exception in", "error in", "syntax error",
                    "unhandled exception", "internal server error",
                    "debug mode", "development mode",
                    "/usr/", "/home/", "/var/", "c:\\",
                    "node_modules", "site-packages",
                    "connectionstring", "database",
                    "django.core", "express",
                ]

                found_indicators = [ind for ind in verbose_indicators if ind in body]
                if found_indicators and resp.status_code in (500, 400, 404):
                    await self.add_finding(state,
                        "Verbose Error Messages", "medium",
                        path_suffix, "GET", desc,
                        f"Error response contains debug info: {', '.join(found_indicators[:3])}. Stack traces/paths leak internal architecture.",
                        "CWE-209", email)

            # Test 2: Debug mode / stack trace endpoint
            debug_paths = [
                "/debug", "/_debug", "/trace", "/_trace",
                "/error", "/_error", "/500", "/test-error",
            ]

            for debug_path in debug_paths:
                full_url = self.build_url(target_url, debug_path)
                resp = await self.safe_get(client, full_url)
                if resp and resp.status_code == 200:
                    body_lower = resp.text.lower()
                    if any(w in body_lower for w in ["debug", "trace", "stack", "exception"]):
                        test_results.append({
                            "endpoint": debug_path, "method": "GET",
                            "payload": "Debug endpoint check",
                            "status": 200,
                            "body_snippet": resp.text[:500],
                        })

            # Test 3: Check if security-relevant events are logged
            # Try triggering security events and see if any rate limiting kicks in
            await self.emit_attempt(scan_id, "/", "GET", "Monitoring", "Anomaly detection check")

            # Rapid requests with suspicious patterns
            suspicious_headers = {
                "User-Agent": "sqlmap/1.0",
                "X-Forwarded-For": "127.0.0.1",
            }

            resp_normal = await self.safe_get(client, target_url)
            resp_suspicious = await self.safe_get(client, target_url, headers=suspicious_headers)

            if resp_normal and resp_suspicious:
                test_results.append({
                    "endpoint": "/", "method": "GET",
                    "payload": "Suspicious UA: sqlmap/1.0",
                    "normal_status": resp_normal.status_code,
                    "suspicious_status": resp_suspicious.status_code,
                    "note": "Same response = no WAF/IDS detection" if resp_normal.status_code == resp_suspicious.status_code else "Different response may indicate WAF",
                })

            # Test 4: Version disclosure in headers
            resp = await self.safe_get(client, target_url)
            if resp:
                version_headers = {}
                for header in ["server", "x-powered-by", "x-aspnet-version",
                               "x-aspnetmvc-version", "x-generator"]:
                    val = resp.headers.get(header, "")
                    if val:
                        version_headers[header] = val

                if version_headers:
                    test_results.append({
                        "endpoint": "/", "method": "GET",
                        "payload": "Version header disclosure",
                        "version_headers": version_headers,
                    })

                    for header, value in version_headers.items():
                        # Only flag if version number is disclosed
                        import re
                        if re.search(r'\d+\.\d+', value):
                            await self.add_finding(state,
                                "Server Version Disclosure", "low",
                                "/", "GET", f"{header}: {value}",
                                f"Server discloses version via {header}: {value} — aids targeted exploitation",
                                "CWE-200", email)

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
