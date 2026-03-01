"""Credential Stuffing / Brute Force Analyzer — tests for resistance to automated login attacks."""

import json
from agents.analyzers.base_analyzer import BaseAnalyzer


class CredentialStuffingAnalyzer(BaseAnalyzer):
    name = "Credential Stuffing"
    category = "Credential Stuffing"

    async def should_run(self, attack_surface) -> bool:
        return bool(attack_surface.auth_flows)

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        # Extended credential list (common defaults + breached)
        credentials = [
            {"email": "admin@admin.com", "password": "admin"},
            {"email": "root@root.com", "password": "root"},
            {"email": "admin@example.com", "password": "password123"},
            {"email": "admin@example.com", "password": "admin123"},
            {"email": "test@test.com", "password": "test123"},
            {"email": "user@user.com", "password": "user123"},
            {"email": "demo@demo.com", "password": "demo"},
            {"email": "admin@admin.com", "password": "Password1!"},
            {"email": "admin@admin.com", "password": "changeme"},
            {"email": "admin@admin.com", "password": "letmein"},
            {"email": "admin@admin.com", "password": "welcome"},
            {"email": "admin@admin.com", "password": "qwerty123"},
            {"email": "admin@admin.com", "password": "abc123"},
            {"email": "administrator@localhost", "password": "admin"},
            {"email": "sa@localhost", "password": "sa"},
        ]

        try:
            for flow in attack_surface.auth_flows:
                endpoint = flow.get("endpoint", "")
                if not endpoint:
                    continue
                full_url = self.build_url(target_url, endpoint)

                # Track responses for analysis
                responses = []
                success_found = False

                for creds in credentials:
                    await self.emit_attempt(scan_id, endpoint, "POST", "Credential Stuffing",
                        f"{creds['email']}:{creds['password']}")

                    # Try JSON
                    resp = await self.safe_post(client, full_url, json=creds)
                    if not resp:
                        continue

                    responses.append({
                        "creds": f"{creds['email']}:{creds['password']}",
                        "status": resp.status_code,
                        "body_length": len(resp.text),
                    })

                    test_results.append({
                        "endpoint": endpoint, "method": "POST",
                        "payload": f"{creds['email']}:{creds['password']}",
                        "status": resp.status_code,
                        "body_snippet": resp.text[:300],
                    })

                    # Check for success
                    if resp.status_code == 200:
                        try:
                            data = resp.json()
                            if any(data.get(k) for k in ["token", "access_token", "jwt", "session", "user"]):
                                success_found = True
                                await self.add_finding(state,
                                    "Default Credentials", "critical",
                                    endpoint, "POST",
                                    f"{creds['email']}:{creds['password']}",
                                    f"Login succeeded with default credentials (HTTP 200, auth token received)",
                                    "CWE-798", email)
                                break
                        except Exception:
                            pass

                    if resp.status_code in (301, 302, 303):
                        loc = resp.headers.get("location", "").lower()
                        if any(w in loc for w in ["dashboard", "home", "profile", "admin", "welcome"]):
                            success_found = True
                            await self.add_finding(state,
                                "Default Credentials", "critical",
                                endpoint, "POST",
                                f"{creds['email']}:{creds['password']}",
                                f"Login succeeded — redirect to {loc}",
                                "CWE-798", email)
                            break

                # Analyze response patterns for username enumeration
                if len(responses) >= 5 and not success_found:
                    status_counts = {}
                    size_counts = {}
                    for r in responses:
                        status_counts[r["status"]] = status_counts.get(r["status"], 0) + 1
                        size_counts[r["body_length"]] = size_counts.get(r["body_length"], 0) + 1

                    # If different status codes for different creds = username enumeration
                    if len(status_counts) > 1:
                        test_results.append({
                            "endpoint": endpoint,
                            "payload": "Response analysis",
                            "status_distribution": status_counts,
                            "note": "Different status codes for different credentials — possible username enumeration",
                        })

                # Check account lockout
                if not success_found:
                    lockout_creds = {"email": "lockout-test@phantom.test", "password": "wrong"}
                    lockout_detected = False

                    for i in range(15):
                        resp = await self.safe_post(client, full_url, json=lockout_creds)
                        if resp and resp.status_code in (429, 403, 423):
                            lockout_detected = True
                            test_results.append({
                                "endpoint": endpoint,
                                "payload": f"Lockout after {i+1} attempts",
                                "status": resp.status_code,
                                "note": "Account lockout or rate limiting detected",
                            })
                            break

                    if not lockout_detected:
                        await self.add_finding(state,
                            "No Account Lockout", "medium",
                            endpoint, "POST", "15 failed login attempts",
                            "No account lockout or rate limiting after 15 failed attempts — brute force possible",
                            "CWE-307", email)

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
