"""HTTP Parameter Pollution Analyzer — tests for duplicate parameter handling issues."""

from agents.analyzers.base_analyzer import BaseAnalyzer


class ParameterPollutionAnalyzer(BaseAnalyzer):
    name = "Parameter Pollution"
    category = "Parameter Pollution"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client()
        test_results = []

        try:
            # Test endpoints with known params
            for ep in attack_surface.endpoints[:15]:
                path = ep.get("path", "/")
                params = ep.get("params", [])
                if not params:
                    continue

                full_url = self.build_url(target_url, path)

                for param in params[:3]:
                    # Test 1: Duplicate params with different values
                    # HPP: ?param=legit&param=evil
                    hpp_url = f"{full_url}?{param}=legit&{param}=evil"
                    await self.emit_attempt(scan_id, path, "GET", "HPP", f"{param}=legit&{param}=evil")

                    resp = await self.safe_get(client, hpp_url)
                    if not resp:
                        continue

                    body = resp.text
                    test_results.append({
                        "endpoint": path, "method": "GET",
                        "payload": f"{param}=legit&{param}=evil",
                        "status": resp.status_code,
                        "body_snippet": body[:500],
                        "evil_in_body": "evil" in body.lower(),
                        "legit_in_body": "legit" in body.lower(),
                    })

                    # If "evil" appears in body but not "legit", server takes last param
                    if "evil" in body.lower() and "legit" not in body.lower():
                        test_results[-1]["note"] = "Server uses last parameter value (potential HPP)"

            # Test auth bypass via HPP
            for flow in attack_surface.auth_flows:
                endpoint = flow.get("endpoint", "")
                if not endpoint:
                    continue
                full_url = self.build_url(target_url, endpoint)

                # Try sending role/admin as duplicate param
                hpp_payloads = [
                    {"email": "test@test.com", "password": "test", "role": "user"},
                ]
                # Send both JSON and form-encoded with extra role param
                for payload in hpp_payloads:
                    await self.emit_attempt(scan_id, endpoint, "POST", "HPP", "Duplicate role parameter")

                    # Form-encoded with duplicate params (manual construction)
                    form_body = "email=test%40test.com&password=test&role=user&role=admin"
                    resp = await self.safe_post(client, full_url,
                        content=form_body,
                        headers={"Content-Type": "application/x-www-form-urlencoded"})

                    if resp:
                        test_results.append({
                            "endpoint": endpoint, "method": "POST",
                            "payload": form_body,
                            "status": resp.status_code,
                            "body_snippet": resp.text[:500],
                        })

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
