"""Business Logic Analyzer — uses Claude to reason about exploitable logic flaws."""

import json
from agents.analyzers.base_analyzer import BaseAnalyzer


class BusinessLogicAnalyzer(BaseAnalyzer):
    name = "Business Logic"
    category = "Business Logic"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        try:
            # Test 1: Negative quantity / price manipulation
            ecommerce_keywords = ["cart", "checkout", "order", "purchase", "buy",
                                  "payment", "price", "quantity", "amount", "discount",
                                  "coupon", "promo", "add-to-cart"]

            for route in attack_surface.api_routes:
                path = route.get("path", "")
                method = route.get("method", "GET").upper()
                if not any(kw in path.lower() for kw in ecommerce_keywords):
                    continue

                full_url = self.build_url(target_url, path)

                # Negative quantity
                neg_payloads = [
                    {"quantity": -1, "productId": "1"},
                    {"amount": -100, "item": "1"},
                    {"price": 0, "quantity": 1},
                    {"price": 0.01, "quantity": 1},
                    {"discount": 100, "code": "TEST"},
                    {"discount": 999, "code": "TEST"},
                ]

                for payload in neg_payloads:
                    await self.emit_attempt(scan_id, path, "POST", "Business Logic",
                        json.dumps(payload))

                    resp = await self.safe_post(client, full_url, json=payload)
                    if not resp:
                        continue

                    test_results.append({
                        "endpoint": path, "method": "POST",
                        "payload": json.dumps(payload),
                        "status": resp.status_code,
                        "body_snippet": resp.text[:500],
                    })

                    if resp.status_code in (200, 201):
                        body_lower = resp.text.lower()
                        if any(w in body_lower for w in ["success", "created", "added", "confirmed"]):
                            test_results[-1]["note"] = "Server accepted potentially malicious value"

            # Test 2: Workflow skip — try accessing later steps without completing earlier ones
            workflow_patterns = [
                (["/checkout", "/payment", "/confirm"], "E-commerce checkout"),
                (["/verify", "/confirm", "/complete"], "Verification flow"),
                (["/step1", "/step2", "/step3"], "Multi-step form"),
                (["/register", "/verify-email", "/setup-profile"], "Registration"),
                (["/apply", "/review", "/approve"], "Application flow"),
            ]

            all_paths = [ep.get("path", "") for ep in attack_surface.endpoints]
            all_paths += [r.get("path", "") for r in attack_surface.api_routes]

            for steps, flow_name in workflow_patterns:
                matched_steps = []
                for step in steps:
                    for p in all_paths:
                        if step in p.lower():
                            matched_steps.append(p)
                            break

                if len(matched_steps) >= 2:
                    # Try accessing later steps directly
                    for later_step in matched_steps[1:]:
                        full_url = self.build_url(target_url, later_step)
                        await self.emit_attempt(scan_id, later_step, "GET", "Business Logic",
                            f"Skip to {later_step} without prior steps")

                        resp = await self.safe_get(client, full_url)
                        if resp and resp.status_code == 200:
                            test_results.append({
                                "endpoint": later_step, "method": "GET",
                                "payload": f"Direct access to step (skipping earlier steps in {flow_name})",
                                "status": resp.status_code,
                                "body_snippet": resp.text[:300],
                                "flow": flow_name,
                            })

                        # Also try POST
                        resp = await self.safe_post(client, full_url, json={})
                        if resp and resp.status_code in (200, 201):
                            test_results.append({
                                "endpoint": later_step, "method": "POST",
                                "payload": f"POST to later step without completing {flow_name}",
                                "status": resp.status_code,
                                "body_snippet": resp.text[:300],
                            })

            # Test 3: Duplicate action (double spending)
            for route in attack_surface.api_routes:
                path = route.get("path", "")
                method = route.get("method", "").upper()
                if method != "POST":
                    continue
                if not any(kw in path.lower() for kw in
                           ["redeem", "claim", "apply", "activate", "transfer", "submit"]):
                    continue

                full_url = self.build_url(target_url, path)
                payload = {"code": "TEST", "amount": 1}

                await self.emit_attempt(scan_id, path, "POST", "Business Logic", "Duplicate submission")

                resp1 = await self.safe_post(client, full_url, json=payload)
                resp2 = await self.safe_post(client, full_url, json=payload)

                if resp1 and resp2:
                    test_results.append({
                        "endpoint": path, "method": "POST",
                        "payload": "Same request sent twice",
                        "first_status": resp1.status_code,
                        "second_status": resp2.status_code,
                        "first_body": resp1.text[:300],
                        "second_body": resp2.text[:300],
                    })

                    if resp1.status_code == 200 and resp2.status_code == 200:
                        test_results[-1]["note"] = "Both requests succeeded — possible double-spend"

            # Use Claude for deeper business logic analysis
            from bedrock_client import call_sonnet
            import asyncio

            surface_summary = {
                "endpoints": [{"path": ep.get("path"), "method": ep.get("method"),
                              "statusCode": ep.get("statusCode")}
                             for ep in attack_surface.endpoints[:30]],
                "forms": attack_surface.forms[:10],
                "api_routes": [{"path": r.get("path"), "method": r.get("method")}
                              for r in attack_surface.api_routes[:20]],
                "test_results": test_results[:15],
            }

            system = """You are a business logic vulnerability analyst. Analyze the attack surface and test results for logic flaws:
1. Price/quantity manipulation (negative values, zero prices, overflow)
2. Workflow bypass (skipping steps in multi-step flows)
3. Duplicate operations (double-spend, replay attacks)
4. Access control through indirect references
5. Time-of-check-time-of-use gaps
6. Feature abuse (using features in unintended combinations)

IMPORTANT: Only report findings where test results show concrete evidence of acceptance.
A 200 response to a negative quantity is evidence. A 400/403 response is correct behavior.

Return a JSON array of findings. Each: vulnType, severity, endpoint, method, payload, proof, cwe.
If none found, return []."""

            prompt = f"Analyze business logic:\n{json.dumps(surface_summary, indent=2, default=str)[:8000]}"
            try:
                raw = await asyncio.to_thread(call_sonnet, prompt, system)
                import re
                match = re.search(r'\[.*\]', raw, re.DOTALL)
                if match:
                    vulns = json.loads(match.group())
                    for v in vulns[:3]:
                        if isinstance(v, dict) and v.get("vulnType"):
                            await self.add_finding(state,
                                v.get("vulnType", "Business Logic Flaw"),
                                v.get("severity", "medium"),
                                v.get("endpoint", ""), v.get("method", "POST"),
                                v.get("payload", ""), v.get("proof", ""),
                                v.get("cwe", "CWE-840"), email)
            except Exception:
                pass

        finally:
            await self.close_client()
