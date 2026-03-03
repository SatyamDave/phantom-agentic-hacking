"""Persistent knowledge store — maintains cross-session intelligence for each target via Supermemory."""

import os
import json
import httpx
from urllib.parse import urlparse
from dataclasses import dataclass, field
from typing import Optional


SUPERMEMORY_API_KEY = os.getenv("SUPERMEMORY_API_KEY", "")
SUPERMEMORY_API_URL = "https://api.supermemory.ai"


@dataclass
class HistoricalProfile:
    hostname: str
    validated_issues: list = field(default_factory=list)
    clean_endpoints: list = field(default_factory=list)
    new_endpoints: list = field(default_factory=list)
    last_assessment_date: Optional[str] = None

    def to_prompt_context(self) -> str:
        """Render as text suitable for embedding in the surface mapping agent's system context."""
        if not self.validated_issues and not self.clean_endpoints:
            return f"No previous assessment data for {self.hostname}. This is a fresh target."

        lines = [f"Previous assessment context for {self.hostname}:"]

        if self.last_assessment_date:
            lines.append(f"  Last assessed: {self.last_assessment_date}")

        for v in self.validated_issues:
            lines.append(
                f"  - Validated: {v.get('vulnType', 'unknown')} at "
                f"{v.get('method', 'POST')} {v.get('endpoint', '?')} "
                f"({v.get('severity', 'unknown')})"
            )

        for ep in self.clean_endpoints:
            lines.append(f"  - Clean: {ep} (tested, no issues found)")

        if self.new_endpoints:
            lines.append("  NEW since last assessment (PRIORITIZE):")
            for ep in self.new_endpoints:
                lines.append(f"    - {ep}")

        lines.append("")
        lines.append("Do not re-test validated issues. Focus on new exposure surface.")
        return "\n".join(lines)


class PersistentKnowledge:
    """Handles loading and saving assessment context through the Supermemory API."""

    def __init__(self):
        self.api_key = SUPERMEMORY_API_KEY

    async def load_target_profile(self, url: str) -> HistoricalProfile:
        """Retrieve prior assessment results for the given target from Supermemory."""
        hostname = urlparse(url).hostname or url
        profile = HistoricalProfile(hostname=hostname)

        if not self.api_key:
            print(f"[knowledge-skip] No Supermemory API key. Fresh context for {hostname}")
            return profile

        async with httpx.AsyncClient() as client:
            try:
                resp = await client.post(
                    f"{SUPERMEMORY_API_URL}/v3/search",
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json",
                    },
                    json={"query": hostname, "limit": 50},
                    timeout=15,
                )
                resp.raise_for_status()
                data = resp.json()

                for result in data.get("results", []):
                    content = result.get("content", "")
                    try:
                        parsed = json.loads(content)
                        if parsed.get("type") == "scan_findings":
                            profile.validated_issues = parsed.get("vulns", [])
                            profile.clean_endpoints = parsed.get("clean", [])
                            profile.last_assessment_date = parsed.get("date")
                    except (json.JSONDecodeError, KeyError):
                        pass

            except Exception as e:
                print(f"[knowledge-error] Failed to load context: {e}")

        return profile

    async def save_assessment_findings(self, url: str, findings: dict):
        """Store assessment results in Supermemory for use in subsequent assessments."""
        hostname = urlparse(url).hostname or url

        if not self.api_key:
            print(f"[knowledge-skip] No Supermemory API key. Skipping save for {hostname}")
            return

        content = json.dumps({
            "type": "scan_findings",
            "hostname": hostname,
            "date": findings.get("date"),
            "vulns": findings.get("vulns", []),
            "clean": findings.get("clean", []),
            "endpoints": findings.get("endpoints", []),
        })

        async with httpx.AsyncClient() as client:
            try:
                resp = await client.post(
                    f"{SUPERMEMORY_API_URL}/v3/memories",
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "content": content,
                        "tags": [hostname, "security-assessment", findings.get("scan_id", "")],
                    },
                    timeout=15,
                )
                resp.raise_for_status()
                print(f"[knowledge] Saved findings for {hostname}")
            except Exception as e:
                print(f"[knowledge-error] Failed to save findings: {e}")


# Singleton
knowledge_store = PersistentKnowledge()
