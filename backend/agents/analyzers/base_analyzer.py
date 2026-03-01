"""Base class for all Phantom vulnerability analyzer agents."""

import asyncio
import json
import re
import time
import traceback
import httpx
from typing import Optional

# Registry of all analyzer classes
analyzer_registry: list[type] = []


def get_all_analyzers():
    """Return instances of all registered analyzers."""
    return [cls() for cls in analyzer_registry]


class AnalyzerMeta(type):
    """Metaclass that auto-registers analyzer subclasses."""
    def __init__(cls, name, bases, namespace):
        super().__init__(name, bases, namespace)
        if bases and name != "BaseAnalyzer":
            analyzer_registry.append(cls)


class BaseAnalyzer(metaclass=AnalyzerMeta):
    """Base class for all vulnerability analyzer agents.

    Subclasses must implement:
    - name: str — display name for events
    - category: str — vuln category for grouping
    - analyze() — the main analysis logic

    Optionally override:
    - should_run() — conditional execution based on attack surface
    """

    name: str = "Base"
    category: str = "General"
    severity_default: str = "medium"

    def __init__(self):
        self._client: Optional[httpx.AsyncClient] = None

    async def should_run(self, attack_surface) -> bool:
        """Override to conditionally skip this analyzer."""
        return True

    async def analyze(self, attack_surface, state, scan_id: str, target_url: str, email: str):
        """Main analysis method. Must be implemented by subclasses."""
        raise NotImplementedError

    # ── Helpers available to all analyzers ──

    async def get_client(self, follow_redirects: bool = True, timeout: int = 12) -> httpx.AsyncClient:
        """Get or create an HTTP client."""
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                follow_redirects=follow_redirects,
                timeout=timeout,
                headers={"User-Agent": "Mozilla/5.0 Phantom/1.0"},
            )
        return self._client

    async def close_client(self):
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    async def emit_attempt(self, scan_id: str, endpoint: str, method: str, vuln_type: str, payload: str):
        """Emit an exploit attempt event."""
        from convex_client import emit_scan_event
        await emit_scan_event(scan_id, "exploit_attempt", {
            "endpoint": endpoint,
            "method": method,
            "vulnType": vuln_type,
            "payload": str(payload)[:200],
        }, time.time() * 1000)

    async def emit_message(self, scan_id: str, to_agent: str, message: str, message_type: str = "finding"):
        """Emit an inter-agent message."""
        from convex_client import emit_scan_event
        await emit_scan_event(scan_id, "agent_message", {
            "from": f"{self.name} Analyzer",
            "to": to_agent,
            "message": message,
            "messageType": message_type,
        }, time.time() * 1000)

    async def add_finding(self, state, vuln_type: str, severity: str, endpoint: str,
                          method: str, payload: str, proof: str, cwe: str, email: str = None):
        """Add a confirmed vulnerability finding."""
        await state.add_vuln({
            "vulnType": vuln_type,
            "severity": severity,
            "endpoint": endpoint,
            "method": method,
            "payload": payload,
            "proof": proof,
            "cwe": cwe,
        }, email)

    async def claude_analyze(self, scan_id: str, test_results: list, state, email: str):
        """Pass test results through Claude for AI analysis (delegates to scan_engine)."""
        from scan_engine import _claude_analyze
        await _claude_analyze(scan_id, self.category, test_results, state, email)

    async def safe_get(self, client: httpx.AsyncClient, url: str, **kwargs) -> Optional[httpx.Response]:
        """GET request with exception handling."""
        try:
            return await client.get(url, timeout=10, **kwargs)
        except Exception:
            return None

    async def safe_post(self, client: httpx.AsyncClient, url: str, **kwargs) -> Optional[httpx.Response]:
        """POST request with exception handling."""
        try:
            return await client.post(url, timeout=10, **kwargs)
        except Exception:
            return None

    def build_url(self, target_url: str, path: str) -> str:
        """Build full URL from target and path."""
        if path.startswith("http"):
            return path
        return f"{target_url.rstrip('/')}{path}"
