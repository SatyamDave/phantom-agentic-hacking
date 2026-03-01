"""CSRF Analyzer — tests for missing anti-CSRF protections on state-changing endpoints."""

from agents.analyzers.base_analyzer import BaseAnalyzer


class CsrfAnalyzer(BaseAnalyzer):
    name = "CSRF"
    category = "CSRF"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        try:
            # Check forms for CSRF tokens
            for form in attack_surface.forms:
                action = form.get("action", "")
                method = form.get("method", "POST").upper()
                fields = form.get("fields", [])

                if method != "POST":
                    continue

                field_names = []
                for f in fields:
                    if isinstance(f, dict):
                        field_names.append(f.get("name", "").lower())
                    else:
                        field_names.append(str(f).lower())

                csrf_token_names = ["csrf", "csrftoken", "csrf_token", "_csrf",
                                    "xsrf", "xsrf_token", "_token", "authenticity_token",
                                    "__requestverificationtoken", "antiforgery"]

                has_csrf_token = any(
                    any(csrf in fn for csrf in csrf_token_names)
                    for fn in field_names
                )

                test_results.append({
                    "endpoint": action, "method": method,
                    "payload": "CSRF token check",
                    "fields": field_names,
                    "has_csrf_token": has_csrf_token,
                })

                if not has_csrf_token and action:
                    # Verify by submitting without token
                    full_url = self.build_url(target_url, action)
                    form_data = {}
                    for f in fields:
                        fname = f.get("name", "") if isinstance(f, dict) else str(f)
                        ftype = f.get("type", "text") if isinstance(f, dict) else "text"
                        if "email" in fname.lower():
                            form_data[fname] = "test@test.com"
                        elif "pass" in fname.lower():
                            form_data[fname] = "TestPass123"
                        else:
                            form_data[fname] = "testvalue"

                    await self.emit_attempt(scan_id, action, "POST", "CSRF", "No CSRF token")

                    resp = await self.safe_post(client, full_url, data=form_data)
                    if resp and resp.status_code not in (403, 401, 419):
                        await self.add_finding(state,
                            "Missing CSRF Protection", "medium",
                            action, "POST", "Form submission without CSRF token",
                            f"POST form at {action} accepts requests without CSRF token (HTTP {resp.status_code}). Fields: {', '.join(field_names[:5])}",
                            "CWE-352", email)

            # Check API endpoints for CSRF
            for route in attack_surface.api_routes[:15]:
                path = route.get("path", "")
                method = route.get("method", "GET").upper()
                if method not in ("POST", "PUT", "DELETE", "PATCH"):
                    continue

                full_url = self.build_url(target_url, path)
                await self.emit_attempt(scan_id, path, method, "CSRF", "Cross-origin request")

                # Send request with different Origin
                resp = await self.safe_post(client, full_url,
                    json={"test": "csrf_check"},
                    headers={
                        "Origin": "https://evil.com",
                        "User-Agent": "Mozilla/5.0 Phantom/1.0",
                    })

                if resp:
                    test_results.append({
                        "endpoint": path, "method": method,
                        "payload": "Cross-origin POST with evil Origin",
                        "status": resp.status_code,
                        "body_snippet": resp.text[:300],
                    })

                    # If the request isn't rejected, CSRF may be possible
                    if resp.status_code not in (403, 401, 419, 405):
                        # Check if SameSite cookies are set
                        set_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, 'get_list') else []
                        has_samesite = any("samesite" in c.lower() for c in set_cookies)

                        if not has_samesite:
                            test_results.append({
                                "endpoint": path, "method": method,
                                "payload": "No SameSite cookie attribute",
                                "status": resp.status_code,
                                "note": "State-changing endpoint accepts cross-origin requests",
                            })

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
