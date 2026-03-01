"""CRLF Injection Analyzer — tests for HTTP response splitting via header injection."""

from urllib.parse import quote
from agents.analyzers.base_analyzer import BaseAnalyzer


class CRLFInjectionAnalyzer(BaseAnalyzer):
    name = "CRLF Injection"
    category = "CRLF Injection"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client(follow_redirects=False)
        test_results = []

        crlf_payloads = [
            ("%0d%0aInjected-Header:phantom-test", "injected-header"),
            ("%0d%0aSet-Cookie:phantom=injected", "set-cookie"),
            ("%0d%0a%0d%0a<script>alert(1)</script>", "<script>"),
            ("\r\nInjected-Header:phantom-test", "injected-header"),
            ("%E5%98%8A%E5%98%8DInjected:phantom-test", "injected"),  # Unicode CRLF
            ("%0d%0aX-Injected:true", "x-injected"),
        ]

        try:
            tested = set()
            for ep in attack_surface.endpoints[:25]:
                path = ep.get("path", "/")
                if path in tested:
                    continue
                tested.add(path)
                full_url = self.build_url(target_url, path)

                for payload, indicator in crlf_payloads:
                    await self.emit_attempt(scan_id, path, "GET", "CRLF Injection", payload)

                    # Inject in URL path
                    test_url = f"{full_url}{payload}"
                    resp = await self.safe_get(client, test_url)
                    if not resp:
                        continue

                    # Check response headers for injection
                    all_headers = {k.lower(): v for k, v in resp.headers.items()}
                    body = resp.text.lower()

                    test_results.append({
                        "endpoint": path, "method": "GET",
                        "payload": payload,
                        "status": resp.status_code,
                        "headers": dict(all_headers),
                        "body_snippet": body[:300],
                    })

                    # Header injection check
                    if indicator in all_headers:
                        await self.add_finding(state,
                            "CRLF Injection (Header Injection)", "high",
                            path, "GET", payload,
                            f"Injected header '{indicator}' appears in response headers",
                            "CWE-113", email)
                        break

                    if "phantom-test" in str(all_headers) or "phantom=injected" in str(all_headers):
                        await self.add_finding(state,
                            "CRLF Injection (Header Injection)", "high",
                            path, "GET", payload,
                            f"CRLF payload reflected in response headers",
                            "CWE-113", email)
                        break

                    # Body injection check (response splitting)
                    if "<script>" in body and "%0d%0a%0d%0a" in payload:
                        await self.add_finding(state,
                            "HTTP Response Splitting", "critical",
                            path, "GET", payload,
                            "CRLF injection splits response — arbitrary HTML injected into body",
                            "CWE-113", email)
                        break

                # Also test in query params
                for payload, indicator in crlf_payloads[:3]:
                    resp = await self.safe_get(client, full_url,
                        params={"redirect": payload, "url": payload, "next": payload})
                    if not resp:
                        continue

                    all_headers = {k.lower(): v for k, v in resp.headers.items()}
                    if indicator in all_headers or "phantom" in str(all_headers):
                        test_results.append({
                            "endpoint": path, "method": "GET",
                            "payload": f"param={payload}",
                            "status": resp.status_code,
                            "injection_in": "query params",
                        })
                        await self.add_finding(state,
                            "CRLF Injection via Parameter", "high",
                            path, "GET", f"?redirect={payload}",
                            f"Header injection via query parameter",
                            "CWE-113", email)
                        break

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
