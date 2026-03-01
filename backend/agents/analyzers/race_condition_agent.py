"""Race Condition Analyzer — tests for TOCTOU and concurrent request exploits."""

import asyncio
import json
from agents.analyzers.base_analyzer import BaseAnalyzer


class RaceConditionAnalyzer(BaseAnalyzer):
    name = "Race Condition"
    category = "Race Condition"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        race_keywords = ["transfer", "withdraw", "redeem", "coupon", "promo",
                         "vote", "like", "follow", "claim", "purchase",
                         "checkout", "apply", "activate", "submit", "create"]

        try:
            for route in attack_surface.api_routes:
                path = route.get("path", "")
                method = route.get("method", "GET").upper()
                if method not in ("POST", "PUT", "PATCH"):
                    continue
                if not any(kw in path.lower() for kw in race_keywords):
                    continue

                full_url = self.build_url(target_url, path)
                payload = {"amount": 1, "quantity": 1, "code": "TEST", "id": "1"}

                await self.emit_attempt(scan_id, path, "POST", "Race Condition",
                    f"10 concurrent requests to {path}")

                # Send 10 identical requests concurrently
                async def send_one():
                    try:
                        return await client.post(full_url, json=payload, timeout=10,
                            headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"})
                    except Exception:
                        return None

                responses = await asyncio.gather(*[send_one() for _ in range(10)])
                valid_responses = [r for r in responses if r is not None]

                if not valid_responses:
                    continue

                status_codes = [r.status_code for r in valid_responses]
                success_count = sum(1 for s in status_codes if s in (200, 201))

                test_results.append({
                    "endpoint": path, "method": "POST",
                    "payload": f"10 concurrent identical requests",
                    "status_codes": status_codes,
                    "success_count": success_count,
                    "total_responses": len(valid_responses),
                    "first_body": valid_responses[0].text[:300] if valid_responses else "",
                })

                # If most requests succeed, potential race condition
                if success_count > 5:
                    test_results[-1]["note"] = f"{success_count}/10 succeeded — possible race condition"

            # Test form submissions (coupon/promo codes)
            for form in attack_surface.forms:
                action = form.get("action", "")
                fields = form.get("fields", [])
                if not action or not fields:
                    continue
                if not any(kw in action.lower() for kw in race_keywords):
                    continue

                full_url = self.build_url(target_url, action)
                form_data = {}
                for f in fields:
                    fname = f.get("name", "") if isinstance(f, dict) else str(f)
                    form_data[fname] = "TEST"

                await self.emit_attempt(scan_id, action, "POST", "Race Condition",
                    "Concurrent form submissions")

                async def send_form():
                    try:
                        return await client.post(full_url, data=form_data, timeout=10)
                    except Exception:
                        return None

                responses = await asyncio.gather(*[send_form() for _ in range(10)])
                valid = [r for r in responses if r]
                if valid:
                    success = sum(1 for r in valid if r.status_code in (200, 201))
                    test_results.append({
                        "endpoint": action, "method": "POST",
                        "payload": "10 concurrent form submissions",
                        "success_count": success,
                        "total": len(valid),
                    })

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
