"""Assessment context — shared mutable state accessible by all concurrent analyzers for live status tracking.

Thread-safe through asyncio locks. Includes duplicate detection to prevent
the same vulnerability from being registered multiple times by parallel analyzers.
"""

import asyncio
import time

from engine.realtime_publisher import broadcast_event
from engine.notification_service import dispatch_urgent_notification
from engine.demonstration_runner import run_sandbox_demonstration
from engine.helpers import IMPACT_MULTIPLIERS


class AssessmentContext:
    """Shared mutable state accessible by all concurrent analyzers for live status tracking."""
    def __init__(self, scan_id: str, target_url: str):
        self.scan_id = scan_id
        self.target_url = target_url
        self.validated_issues: list = []
        self.risk_score: int = 0
        self.raw_evidence: list = []
        self._lock = asyncio.Lock()
        self._seen_issues: set[str] = set()  # Deduplication keys
        # Inter-agent communication
        self.shared_findings: list[dict] = []
        self._intel_lock = asyncio.Lock()
        # Inter-agent task assignment
        self.work_queue: list[dict] = []
        self._task_lock = asyncio.Lock()
        # Scope broadening targets
        self.expanded_targets: list[str] = []
        # Technique outcome tracking
        self.method_outcomes: list[dict] = []

    def _issue_key(self, vuln: dict) -> str:
        """Generate a deduplication key from the vulnerability's signature."""
        return f"{vuln.get('vulnType', '')}:{vuln.get('method', '')}:{vuln.get('endpoint', '')}:{str(vuln.get('payload', ''))[:80]}"

    async def post_finding(self, from_agent: str, intel_type: str, data: dict, scan_id: str):
        """Publish intelligence to the shared board."""
        async with self._intel_lock:
            entry = {"from": from_agent, "type": intel_type, "data": data, "timestamp": time.time()}
            self.shared_findings.append(entry)
            await broadcast_event(scan_id, "intel_shared", entry, time.time() * 1000)

    def get_intel(self, intel_type: str | None = None) -> list[dict]:
        """Retrieve intelligence entries from the board, with optional type filtering."""
        if intel_type:
            return [i for i in self.shared_findings if i["type"] == intel_type]
        return list(self.shared_findings)

    async def assign_work(self, from_agent: str, to_agent: str, task: str, context: dict, scan_id: str):
        """Assign a task from one agent to another through the shared task queue."""
        async with self._task_lock:
            entry = {
                "from": from_agent, "to": to_agent, "task": task,
                "context": context, "status": "pending", "timestamp": time.time()
            }
            self.work_queue.append(entry)
            await broadcast_event(scan_id, "task_delegated", entry, time.time() * 1000)

    def get_pending_work(self, agent_name: str) -> list[dict]:
        """Retrieve all unfinished tasks assigned to a particular agent."""
        return [t for t in self.work_queue if t["to"] == agent_name and t["status"] == "pending"]

    def finish_work(self, task: dict):
        """Flag a delegated task as finished."""
        task["status"] = "completed"

    def record_method(self, technique: str, target_type: str, success: bool, details: str):
        """Log the outcome of an attack technique for future reference."""
        self.method_outcomes.append({
            "technique": technique, "target_type": target_type,
            "success": success, "details": details, "timestamp": time.time()
        })

    async def add_issue(self, vuln: dict, email: str | None = None):
        """Register a verified vulnerability. Deduplicates and broadcasts events."""
        key = self._issue_key(vuln)

        async with self._lock:
            if key in self._seen_issues:
                return  # Already registered — skip duplicate

            self._seen_issues.add(key)
            self.validated_issues.append(vuln)
            severity = vuln.get("severity", "medium")
            self.risk_score = min(100, self.risk_score + IMPACT_MULTIPLIERS.get(severity, 2))

        await broadcast_event(self.scan_id, "vuln_confirmed", vuln, time.time() * 1000)
        await broadcast_event(self.scan_id, "risk_score_update", {
            "score": self.risk_score
        }, time.time() * 1000)

        # Fire sandbox demonstration asynchronously — derive category from vulnType
        vuln_type_lower = (vuln.get("vulnType") or "").lower()
        category = None
        if "injection" in vuln_type_lower or "sqli" in vuln_type_lower or "sql" in vuln_type_lower:
            category = "Injection"
        elif "xss" in vuln_type_lower or "script" in vuln_type_lower or "cross-site" in vuln_type_lower:
            category = "XSS"
        elif "auth" in vuln_type_lower or "jwt" in vuln_type_lower or "session" in vuln_type_lower:
            category = "Auth"
        elif "ssrf" in vuln_type_lower or "request forgery" in vuln_type_lower:
            category = "SSRF"
        elif "idor" in vuln_type_lower or "insecure direct" in vuln_type_lower or "object reference" in vuln_type_lower:
            category = "IDOR"
        if category in ("Injection", "XSS", "Auth", "SSRF", "IDOR"):
            asyncio.create_task(_safe_task(
                run_sandbox_demonstration(self.scan_id, vuln, self.target_url),
                "sandbox-demo"
            ))

        # Dispatch urgent notification for critical/high severity
        if severity in ("critical", "high") and email:
            asyncio.create_task(_safe_task(
                dispatch_urgent_notification(vuln, email),
                "alert"
            ))


async def _emit_worker_message(scan_id: str, from_agent: str, to_agent: str, message: str, message_type: str):
    """Broadcast an inter-agent message event for display in the frontend arena."""
    await broadcast_event(scan_id, "agent_message", {
        "from": from_agent,
        "to": to_agent,
        "message": message,
        "messageType": message_type,
    }, time.time() * 1000)


async def _safe_task(coro, label: str):
    """Wrapper for fire-and-forget tasks — logs exceptions without crashing."""
    try:
        await coro
    except Exception as e:
        print(f"[{label}-error] {e}", flush=True)
