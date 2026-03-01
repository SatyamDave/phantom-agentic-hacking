"""Session Security Analyzer — tests for session fixation, prediction, and management issues."""

import hashlib
from agents.analyzers.base_analyzer import BaseAnalyzer


class SessionSecurityAnalyzer(BaseAnalyzer):
    name = "Session Security"
    category = "Session Security"

    async def should_run(self, attack_surface) -> bool:
        return bool(attack_surface.auth_flows)

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        try:
            # Test 1: Session fixation — set session before auth
            await self.emit_attempt(scan_id, "/", "GET", "Session", "Session fixation check")

            # Get initial session
            resp1 = await self.safe_get(client, target_url)
            if not resp1:
                return

            initial_cookies = dict(resp1.cookies)

            if initial_cookies:
                # Try to authenticate with pre-set session
                for flow in attack_surface.auth_flows:
                    endpoint = flow.get("endpoint", "")
                    if not endpoint:
                        continue

                    full_url = self.build_url(target_url, endpoint)
                    creds = {"email": "test@test.com", "password": "test"}

                    resp2 = await self.safe_post(client, full_url, json=creds)
                    if not resp2:
                        continue

                    post_auth_cookies = dict(resp2.cookies)

                    # Check if session ID changed after auth
                    for cookie_name in initial_cookies:
                        if cookie_name in post_auth_cookies:
                            if initial_cookies[cookie_name] == post_auth_cookies[cookie_name]:
                                test_results.append({
                                    "endpoint": endpoint, "method": "POST",
                                    "payload": "Session fixation check",
                                    "status": resp2.status_code,
                                    "session_changed": False,
                                    "cookie": cookie_name,
                                })
                                # Only flag if auth actually succeeded
                                if resp2.status_code == 200:
                                    try:
                                        data = resp2.json()
                                        if any(data.get(k) for k in ["token", "user", "session"]):
                                            await self.add_finding(state,
                                                "Session Fixation", "high",
                                                endpoint, "POST", "Pre-auth session preserved",
                                                f"Session cookie '{cookie_name}' not rotated after authentication — session fixation possible",
                                                "CWE-384", email)
                                    except Exception:
                                        pass

            # Test 2: Session ID entropy
            session_ids = set()
            for _ in range(5):
                resp = await self.safe_get(client, target_url)
                if resp:
                    for name, value in resp.cookies.items():
                        if any(kw in name.lower() for kw in ["session", "sid", "token", "id"]):
                            session_ids.add(value)

            if len(session_ids) >= 3:
                # Check entropy — short or sequential IDs are weak
                min_len = min(len(sid) for sid in session_ids)
                test_results.append({
                    "endpoint": "/", "method": "GET",
                    "payload": "Session ID entropy check",
                    "session_count": len(session_ids),
                    "min_length": min_len,
                    "samples": list(session_ids)[:3],
                })

                # Only flag truly short session IDs (< 8 chars is genuinely weak)
                if min_len < 8:
                    await self.add_finding(state,
                        "Weak Session ID", "medium",
                        "/", "GET", "Short session identifiers",
                        f"Session IDs are very short (min length: {min_len} chars) — may be predictable",
                        "CWE-330", email)

                # Check for sequential/predictable patterns — require at least 4 samples
                # and all must be purely numeric (UUIDs with hex chars won't match)
                sorted_ids = sorted(session_ids)
                if len(sorted_ids) >= 4:
                    try:
                        nums = [int(sid) for sid in sorted_ids]
                        diffs = [nums[i+1] - nums[i] for i in range(len(nums)-1)]
                        if all(d == diffs[0] for d in diffs) and 0 < diffs[0] <= 10:
                            await self.add_finding(state,
                                "Sequential Session IDs", "high",
                                "/", "GET", "Sequential session identifiers",
                                f"Session IDs are sequential integers (diff: {diffs[0]}, "
                                f"samples: {len(sorted_ids)}) — trivially predictable",
                                "CWE-330", email)
                    except (ValueError, TypeError):
                        pass

            # Test 3: Session timeout
            test_results.append({
                "endpoint": "/", "method": "GET",
                "payload": "Session configuration analysis",
                "cookies_found": len(initial_cookies),
                "cookie_names": list(initial_cookies.keys()),
            })

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
