"""SSTI (Server-Side Template Injection) Analyzer — tests for template engine injection.

Uses baseline comparison: fetches each endpoint with a benign param first,
then with SSTI payloads. Only flags when the expected output appears in the
payload response but NOT in the baseline, proving the template was evaluated.
"""

from agents.analyzers.base_analyzer import BaseAnalyzer


class SSTIAnalyzer(BaseAnalyzer):
    name = "SSTI"
    category = "SSTI"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        # Use unique canary values to avoid false positives from common strings like "49"
        ssti_payloads = [
            # Canary-based: result is unique enough to not appear naturally
            ("{{71*73}}", "5183", "Jinja2/Twig/Django"),
            ("${71*73}", "5183", "Freemarker/Velocity/Thymeleaf"),
            ("#{71*73}", "5183", "Ruby ERB/Spring EL"),
            ("<%= 71*73 %>", "5183", "ERB/EJS/JSP"),
            ("{{7*'7777'}}", "7777777777777777777777777777", "Jinja2 string multiplication"),
            # Framework-specific with unique expected output
            ("{{config}}", "SECRET_KEY", "Flask config leak"),
            ("${T(java.lang.Runtime)}", "java.lang.Runtime", "Spring SpEL"),
            ("{php}echo 71*73;{/php}", "5183", "Smarty PHP"),
        ]

        try:
            tested = set()

            for ep in attack_surface.endpoints[:20]:
                path = ep.get("path", "/")
                if path in tested:
                    continue
                tested.add(path)
                full_url = self.build_url(target_url, path)

                # Baseline request with benign value
                baseline_resp = await self.safe_get(client, full_url,
                    params={"q": "phantomtest", "search": "phantomtest", "name": "phantomtest",
                            "template": "phantomtest", "page": "phantomtest"})
                baseline_body = baseline_resp.text if baseline_resp else ""

                for payload, expected, engine in ssti_payloads:
                    if not expected:
                        continue

                    await self.emit_attempt(scan_id, path, "GET", "SSTI", payload)

                    resp = await self.safe_get(client, full_url,
                        params={"q": payload, "search": payload, "name": payload,
                                "template": payload, "page": payload})
                    if not resp:
                        continue

                    body = resp.text
                    found_in_payload_resp = expected in body
                    found_in_baseline = expected in baseline_body

                    test_results.append({
                        "endpoint": path, "method": "GET",
                        "payload": payload, "expected": expected,
                        "status": resp.status_code,
                        "body_snippet": body[:500],
                        "engine": engine,
                        "expected_found": found_in_payload_resp,
                        "also_in_baseline": found_in_baseline,
                    })

                    # Only flag if expected appears in payload response but NOT in baseline
                    if found_in_payload_resp and not found_in_baseline:
                        # Also verify the raw payload template syntax isn't just reflected
                        if payload not in body:
                            await self.add_finding(state,
                                f"Server-Side Template Injection ({engine})", "critical",
                                path, "GET", payload,
                                f"Template expression evaluated: '{payload}' → '{expected}' found in response (absent from baseline)",
                                "CWE-1336", email)
                            break

            # Test POST forms
            for form in attack_surface.forms:
                action = form.get("action", "")
                fields = form.get("fields", [])
                if not action or not fields:
                    continue

                full_url = self.build_url(target_url, action)

                for payload, expected, engine in ssti_payloads[:4]:
                    if not expected:
                        continue

                    form_data = {}
                    for f in fields:
                        fname = f.get("name", "") if isinstance(f, dict) else str(f)
                        form_data[fname] = payload

                    await self.emit_attempt(scan_id, action, "POST", "SSTI", payload)

                    resp = await self.safe_post(client, full_url, data=form_data)
                    if not resp:
                        continue

                    body = resp.text
                    test_results.append({
                        "endpoint": action, "method": "POST",
                        "payload": payload, "expected": expected,
                        "status": resp.status_code,
                        "body_snippet": body[:500],
                        "engine": engine,
                    })

                    if expected and expected in body and payload not in body:
                        await self.add_finding(state,
                            f"Server-Side Template Injection ({engine})", "critical",
                            action, "POST", payload,
                            f"Template expression evaluated in form: '{payload}' → '{expected}'",
                            "CWE-1336", email)
                        break

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
