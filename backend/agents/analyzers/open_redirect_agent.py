"""Open Redirect Analyzer — tests for unvalidated redirects."""

from urllib.parse import urlparse
from agents.analyzers.base_analyzer import BaseAnalyzer


class OpenRedirectAnalyzer(BaseAnalyzer):
    name = "Open Redirect"
    category = "Open Redirect"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client(follow_redirects=False)
        test_results = []

        redirect_params = ["redirect", "url", "next", "return", "returnTo", "return_to",
                           "goto", "dest", "destination", "redir", "redirect_uri",
                           "redirect_url", "continue", "target", "link", "callback", "forward"]

        redirect_payloads = [
            "https://evil.com",
            "//evil.com",
            "/\\evil.com",
            "https://evil.com/%2f..",
            "////evil.com",
            "https:evil.com",
            "\\.evil.com",
            "https://evil.com@legitimate.com",
            "https://evil.com#@legitimate.com",
        ]

        try:
            for ep in attack_surface.endpoints:
                path = ep.get("path", "/")
                params = ep.get("params", [])
                full_url = self.build_url(target_url, path)

                # Check if endpoint has redirect-like params
                has_redirect_param = any(p.lower() in redirect_params for p in params) if params else False
                path_suggests_redirect = any(w in path.lower() for w in
                    ["redirect", "login", "logout", "callback", "return", "oauth", "auth", "sso"])

                if not has_redirect_param and not path_suggests_redirect:
                    continue

                for payload in redirect_payloads:
                    # Try each redirect param
                    test_params = {}
                    if has_redirect_param:
                        for p in params:
                            if p.lower() in redirect_params:
                                test_params[p] = payload
                    else:
                        for rp in ["redirect", "url", "next", "return", "returnTo"]:
                            test_params[rp] = payload

                    await self.emit_attempt(scan_id, path, "GET", "Open Redirect", payload)

                    resp = await self.safe_get(client, full_url, params=test_params)
                    if not resp:
                        continue

                    location = resp.headers.get("location", "")

                    test_results.append({
                        "endpoint": path, "method": "GET",
                        "payload": payload,
                        "status": resp.status_code,
                        "location": location,
                        "body_snippet": resp.text[:300],
                    })

                    # Check if redirect goes to evil domain
                    if resp.status_code in (301, 302, 303, 307, 308) and location:
                        parsed_loc = urlparse(location)
                        if parsed_loc.hostname and "evil.com" in parsed_loc.hostname:
                            await self.add_finding(state,
                                "Open Redirect", "medium",
                                path, "GET", payload,
                                f"Server redirects to attacker-controlled domain: {location} (HTTP {resp.status_code})",
                                "CWE-601", email)
                            break

                    # Check for meta refresh or JS redirect in body
                    body_lower = resp.text.lower()
                    if "evil.com" in body_lower:
                        if "meta http-equiv" in body_lower or "window.location" in body_lower:
                            await self.add_finding(state,
                                "Open Redirect (Client-side)", "medium",
                                path, "GET", payload,
                                f"Client-side redirect to evil.com via meta refresh or JavaScript",
                                "CWE-601", email)
                            break

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
