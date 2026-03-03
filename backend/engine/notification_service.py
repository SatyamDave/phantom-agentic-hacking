"""Notification service — dispatches vulnerability alerts and final reports via AgentMail."""

import os
import httpx


AGENTMAIL_API_KEY = os.getenv("AGENTMAIL_API_KEY", "")
AGENTMAIL_FROM = os.getenv("AGENTMAIL_FROM", "phantom@agentmail.to")
AGENTMAIL_REPORT_TO = os.getenv("AGENTMAIL_REPORT_TO", "")


async def dispatch_urgent_notification(issue: dict, recipient: str | None = None):
    """Send an urgent notification when a critical or high-severity issue is validated during assessment."""
    to = recipient or AGENTMAIL_REPORT_TO
    if not to or not AGENTMAIL_API_KEY:
        print(f"[notification-skip] No API key or recipient. Issue: {issue.get('vulnType')}")
        return

    subject = f"CRITICAL: {issue.get('vulnType', 'Unknown')} Validated — {issue.get('hostname', 'target')}"
    body = f"""A critical issue was just validated on your target.

Issue Type: {issue.get('vulnType', 'Unknown')}
Severity: {issue.get('severity', 'high')}
Endpoint: {issue.get('method', 'POST')} {issue.get('endpoint', '?')}
Payload: {issue.get('payload', 'N/A')}
Impact: {issue.get('impact', 'Unauthorized access')}

Evidence: {issue.get('proof', 'See dashboard for details')}

Assessment is continuing. Full report will follow on completion.

— Phantom Autonomous Security Assessor
"""

    await _transmit_email(to, subject, body)


async def send_report(report_markdown: str, target_url: str, recipient: str | None = None):
    """Deliver the completed security assessment report by email."""
    to = recipient or AGENTMAIL_REPORT_TO
    if not to or not AGENTMAIL_API_KEY:
        print(f"[notification-skip] No API key or recipient. Report not sent.")
        return

    subject = f"Phantom Security Assessment Report — {target_url}"
    await _transmit_email(to, subject, report_markdown)


async def _transmit_email(to: str, subject: str, body: str):
    """Transmit an email through the AgentMail API."""
    async with httpx.AsyncClient() as client:
        try:
            resp = await client.post(
                "https://api.agentmail.to/v1/emails/send",
                headers={
                    "Authorization": f"Bearer {AGENTMAIL_API_KEY}",
                    "Content-Type": "application/json",
                },
                json={
                    "from": AGENTMAIL_FROM,
                    "to": to,
                    "subject": subject,
                    "text": body,
                },
                timeout=15,
            )
            resp.raise_for_status()
            print(f"[notification] Sent to {to}: {subject}")
        except Exception as e:
            print(f"[notification-error] Failed to send: {e}")
