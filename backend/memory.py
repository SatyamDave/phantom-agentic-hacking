"""Persistent scan context store — maintains cross-session knowledge for each target via Supermemory."""

import os
import json
import httpx
from urllib.parse import urlparse
from dataclasses import dataclass, field
from typing import Optional


SUPERMEMORY_API_KEY = os.getenv("SUPERMEMORY_API_KEY", "")
SUPERMEMORY_API_URL = "https://api.supermemory.ai"


@dataclass
class TargetContext:
    hostname: str
    confirmed_vulns: list = field(default_factory=list)
    clean_endpoints: list = field(default_factory=list)
    new_endpoints: list = field(default_factory=list)
    last_scan_date: Optional[str] = None

    def to_prompt_context(self) -> str:
        """Render as text suitable for embedding in the recon agent's system context."""
        if not self.confirmed_vulns and not self.clean_endpoints:
            return f"No previous scan data for {self.hostname}. This is a fresh target."

        lines = [f"Previous scan context for {self.hostname}:"]

        if self.last_scan_date:
            lines.append(f"  Last scanned: {self.last_scan_date}")

        for v in self.confirmed_vulns:
            lines.append(
                f"  - Confirmed: {v.get('vulnType', 'unknown')} at "
                f"{v.get('method', 'POST')} {v.get('endpoint', '?')} "
                f"({v.get('severity', 'unknown')})"
            )

        for ep in self.clean_endpoints:
            lines.append(f"  - Clean: {ep} (tested, no vulns found)")

        if self.new_endpoints:
            lines.append("  NEW since last scan (PRIORITIZE):")
            for ep in self.new_endpoints:
                lines.append(f"    - {ep}")

        lines.append("")
        lines.append("Do not re-test confirmed vulnerabilities. Focus on new attack surface.")
        return "\n".join(lines)


class ScanMemory:
    """Handles loading and saving scan context through the Supermemory API."""

    def __init__(self):
        self.api_key = SUPERMEMORY_API_KEY

    async def load_target_context(self, url: str) -> TargetContext:
        """Retrieve prior scan results for the given target from Supermemory."""
        hostname = urlparse(url).hostname or url
        ctx = TargetContext(hostname=hostname)

        if not self.api_key:
            print(f"[memory-skip] No Supermemory API key. Fresh context for {hostname}")
            return ctx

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
                            ctx.confirmed_vulns = parsed.get("vulns", [])
                            ctx.clean_endpoints = parsed.get("clean", [])
                            ctx.last_scan_date = parsed.get("date")
                    except (json.JSONDecodeError, KeyError):
                        pass

            except Exception as e:
                print(f"[memory-error] Failed to load context: {e}")

        return ctx

    async def save_scan_findings(self, url: str, findings: dict):
        """Store scan results in Supermemory for use in subsequent scans."""
        hostname = urlparse(url).hostname or url

        if not self.api_key:
            print(f"[memory-skip] No Supermemory API key. Skipping save for {hostname}")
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
                        "tags": [hostname, "pentest", findings.get("scan_id", "")],
                    },
                    timeout=15,
                )
                resp.raise_for_status()
                print(f"[memory] Saved findings for {hostname}")
            except Exception as e:
                print(f"[memory-error] Failed to save findings: {e}")


# Singleton
scan_memory = ScanMemory()
