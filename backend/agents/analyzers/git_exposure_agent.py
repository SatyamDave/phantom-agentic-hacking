"""Git Exposure Analyzer — deep .git directory exploitation for source code recovery."""

import re
from agents.analyzers.base_analyzer import BaseAnalyzer


class GitExposureAnalyzer(BaseAnalyzer):
    name = "Git Exposure"
    category = "Git Exposure"

    async def analyze(self, attack_surface, state, scan_id, target_url, email):
        client = await self.get_client(follow_redirects=False)
        test_results = []

        git_paths = [
            ("/.git/config", ["[core]", "[remote", "url ="]),
            ("/.git/HEAD", ["ref: refs/"]),
            ("/.git/info/refs", ["refs/"]),
            ("/.git/logs/HEAD", ["commit"]),
            ("/.git/refs/heads/main", []),
            ("/.git/refs/heads/master", []),
            ("/.git/COMMIT_EDITMSG", []),
            ("/.git/description", []),
            ("/.git/packed-refs", ["refs/"]),
            ("/.git/objects/info/packs", [".pack"]),
            ("/.git/info/exclude", []),
        ]

        try:
            git_exposed = False

            for probe_path, indicators in git_paths:
                full_url = self.build_url(target_url, probe_path)
                await self.emit_attempt(scan_id, probe_path, "GET", "Git Exposure", probe_path)

                resp = await self.safe_get(client, full_url)
                if not resp or resp.status_code != 200:
                    continue

                body = resp.text
                test_results.append({
                    "endpoint": probe_path, "method": "GET",
                    "payload": probe_path,
                    "status": resp.status_code,
                    "body_snippet": body[:500],
                    "content_length": len(body),
                })

                if indicators:
                    if any(ind.lower() in body.lower() for ind in indicators):
                        git_exposed = True
                elif len(body) > 5:
                    git_exposed = True

            if git_exposed:
                # Check for sensitive info in git config
                config_url = self.build_url(target_url, "/.git/config")
                resp = await self.safe_get(client, config_url)
                if resp and resp.status_code == 200:
                    body = resp.text
                    # Look for credentials in remote URLs
                    cred_patterns = re.findall(r'url\s*=\s*(.*)', body)
                    has_creds = any("@" in url or "token" in url.lower() for url in cred_patterns)

                    severity = "critical" if has_creds else "high"
                    proof = f".git directory exposed with {len(test_results)} accessible objects"
                    if has_creds:
                        proof += " — credentials found in git config remote URLs"

                    await self.add_finding(state,
                        "Git Repository Exposure", severity,
                        "/.git/", "GET", "Directory listing / object access",
                        proof, "CWE-538", email)

                # Try to get commit log for more detail
                log_url = self.build_url(target_url, "/.git/logs/HEAD")
                resp = await self.safe_get(client, log_url)
                if resp and resp.status_code == 200:
                    # Extract author emails
                    emails_found = re.findall(r'<([^>]+@[^>]+)>', resp.text)
                    if emails_found:
                        unique_emails = list(set(emails_found))[:5]
                        test_results.append({
                            "endpoint": "/.git/logs/HEAD",
                            "payload": "Developer emails from git log",
                            "emails": unique_emails,
                        })

            await self.claude_analyze(scan_id, test_results, state, email)
        finally:
            await self.close_client()
