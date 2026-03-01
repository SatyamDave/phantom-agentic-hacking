"""Subdomain Takeover Analyzer — checks for dangling DNS records pointing to unclaimed services."""

from agents.analyzers.base_analyzer import BaseAnalyzer


class SubdomainTakeoverAnalyzer(BaseAnalyzer):
    name = "Subdomain Takeover"
    category = "Subdomain Takeover"

    # Fingerprints for unclaimed services
    TAKEOVER_FINGERPRINTS = [
        ("There isn't a GitHub Pages site here", "GitHub Pages"),
        ("NoSuchBucket", "AWS S3"),
        ("The specified bucket does not exist", "AWS S3"),
        ("Heroku | No such app", "Heroku"),
        ("No settings were found for this company", "Help Scout"),
        ("No such app", "Heroku"),
        ("is not a registered InCloud domain", "InCloud"),
        ("Project doesnt exist", "Readme.io"),
        ("Sorry, this shop is currently unavailable", "Shopify"),
        ("There is no app configured at that hostname", "Heroku"),
        ("Unrecognized domain", "Fastly"),
        ("The request could not be satisfied", "AWS CloudFront"),
        ("NXDOMAIN", "Unclaimed DNS"),
        ("Domain not found", "Pantheon"),
        ("404 Blog is not found", "Tumblr"),
        ("Whatever you were looking for doesn't currently exist at this address", "Tumblr"),
        ("Do you want to register", "WordPress.com"),
        ("The feed has not been found", "Feedpress"),
        ("This UserVoice subdomain is currently available", "UserVoice"),
        ("Bummer. It looks like the help center that you are trying to reach no longer exists", "Zendesk"),
        ("is not a custom namespace", "Fly.io"),
        ("Repository not found", "Bitbucket"),
    ]

    async def should_run(self, attack_surface) -> bool:
        return bool(attack_surface.subdomains)

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client(follow_redirects=True)
        test_results = []

        try:
            for sub in attack_surface.subdomains:
                if isinstance(sub, dict):
                    subdomain = sub.get("subdomain", "")
                    status = sub.get("statusCode")
                else:
                    subdomain = str(sub)
                    status = None

                if not subdomain:
                    continue

                # Check for NXDOMAIN / connection errors that might indicate dangling CNAME
                full_url = f"https://{subdomain}" if not subdomain.startswith("http") else subdomain

                await self.emit_attempt(scan_id, subdomain, "GET", "Subdomain Takeover",
                    "Checking for unclaimed service")

                resp = await self.safe_get(client, full_url)

                if not resp:
                    # Try HTTP
                    full_url_http = f"http://{subdomain}" if not subdomain.startswith("http") else subdomain.replace("https://", "http://")
                    resp = await self.safe_get(client, full_url_http)

                if not resp:
                    test_results.append({
                        "endpoint": subdomain, "method": "GET",
                        "payload": "Connection check",
                        "status": "UNREACHABLE",
                        "note": "Subdomain unreachable — may indicate dangling DNS",
                    })
                    continue

                body = resp.text
                test_results.append({
                    "endpoint": subdomain, "method": "GET",
                    "payload": "Takeover fingerprint check",
                    "status": resp.status_code,
                    "body_snippet": body[:500],
                })

                # Check against takeover fingerprints
                for fingerprint, service in self.TAKEOVER_FINGERPRINTS:
                    if fingerprint.lower() in body.lower():
                        await self.add_finding(state,
                            f"Subdomain Takeover ({service})", "high",
                            subdomain, "GET", f"Dangling {service} record",
                            f"Subdomain {subdomain} shows '{fingerprint}' — {service} resource unclaimed, takeover possible",
                            "CWE-284", email)
                        break

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
