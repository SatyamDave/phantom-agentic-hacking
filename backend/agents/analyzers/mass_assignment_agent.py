"""Mass Assignment Analyzer — tests for unprotected object property binding."""

import json
from agents.analyzers.base_analyzer import BaseAnalyzer


class MassAssignmentAnalyzer(BaseAnalyzer):
    name = "Mass Assignment"
    category = "Mass Assignment"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        # Extra fields that shouldn't be user-controllable
        privilege_fields = {
            "role": ["admin", "superadmin", "root"],
            "isAdmin": [True],
            "is_admin": [True],
            "admin": [True],
            "is_superuser": [True],
            "is_staff": [True],
            "permissions": [["admin", "write", "delete"]],
            "access_level": ["admin"],
            "privilege": ["admin"],
            "group": ["admin"],
            "userType": ["admin"],
            "user_type": ["admin"],
            "accountType": ["premium"],
            "plan": ["enterprise"],
            "verified": [True],
            "email_verified": [True],
            "active": [True],
            "approved": [True],
            "balance": [999999],
            "credits": [999999],
        }

        try:
            # Test registration/signup forms
            for flow in attack_surface.auth_flows:
                endpoint = flow.get("endpoint", "")
                if not endpoint:
                    continue
                if not any(w in endpoint.lower() for w in ["register", "signup", "sign-up", "create", "join"]):
                    continue

                full_url = self.build_url(target_url, endpoint)

                # Base registration data
                base_data = {
                    "email": "massassign@phantom-test.com",
                    "password": "PhantomTest123!",
                    "name": "Phantom Test",
                    "username": "phantom_mass_test",
                }

                # First do baseline
                await self.emit_attempt(scan_id, endpoint, "POST", "Mass Assignment", "Baseline registration")
                baseline_resp = await self.safe_post(client, full_url, json=base_data)

                # Now try with privilege escalation fields
                for field, values in privilege_fields.items():
                    for value in values:
                        inject_data = {**base_data, field: value}
                        inject_data["email"] = f"massassign+{field}@phantom-test.com"

                        await self.emit_attempt(scan_id, endpoint, "POST", "Mass Assignment",
                            f"{field}={value}")

                        resp = await self.safe_post(client, full_url, json=inject_data)
                        if not resp:
                            continue

                        test_results.append({
                            "endpoint": endpoint, "method": "POST",
                            "payload": f"{field}={value}",
                            "status": resp.status_code,
                            "body_snippet": resp.text[:500],
                            "baseline_status": baseline_resp.status_code if baseline_resp else 0,
                        })

                        # Check if the extra field was accepted
                        if resp.status_code in (200, 201):
                            try:
                                resp_data = resp.json()
                                resp_str = json.dumps(resp_data, default=str).lower()

                                # Check if privilege field is reflected back
                                if (str(value).lower() in resp_str and
                                    field.lower() in resp_str):
                                    await self.add_finding(state,
                                        "Mass Assignment (Privilege Escalation)", "critical",
                                        endpoint, "POST", f"{field}={value}",
                                        f"Server accepted and reflected privilege field '{field}={value}' in registration response",
                                        "CWE-915", email)
                            except Exception:
                                pass

            # Test profile update / user edit endpoints
            update_keywords = ["profile", "user", "account", "settings", "update", "edit", "me"]
            for route in attack_surface.api_routes:
                path = route.get("path", "")
                method = route.get("method", "GET").upper()
                if method not in ("POST", "PUT", "PATCH"):
                    continue
                if not any(w in path.lower() for w in update_keywords):
                    continue

                full_url = self.build_url(target_url, path)

                for field, values in list(privilege_fields.items())[:5]:
                    inject_data = {"name": "Phantom Test", field: values[0]}
                    await self.emit_attempt(scan_id, path, method, "Mass Assignment", f"{field}={values[0]}")

                    resp = await self.safe_post(client, full_url, json=inject_data)
                    if not resp:
                        continue

                    test_results.append({
                        "endpoint": path, "method": method,
                        "payload": json.dumps(inject_data, default=str),
                        "status": resp.status_code,
                        "body_snippet": resp.text[:500],
                    })

                    if resp.status_code in (200, 201):
                        try:
                            resp_data = resp.json()
                            resp_str = json.dumps(resp_data, default=str).lower()
                            if field.lower() in resp_str and str(values[0]).lower() in resp_str:
                                await self.add_finding(state,
                                    "Mass Assignment", "high",
                                    path, method, f"{field}={values[0]}",
                                    f"Profile update accepted privilege field '{field}' (HTTP {resp.status_code})",
                                    "CWE-915", email)
                        except Exception:
                            pass

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
