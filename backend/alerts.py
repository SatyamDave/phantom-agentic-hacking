"""AgentMail integration — critical alerts and report delivery."""

import os
import httpx


AGENTMAIL_API_KEY = os.getenv("AGENTMAIL_API_KEY", "")
AGENTMAIL_FROM = os.getenv("AGENTMAIL_FROM", "phantom@agentmail.to")
AGENTMAIL_REPORT_TO = os.getenv("AGENTMAIL_REPORT_TO", "")


async def send_critical_alert(vuln: dict, recipient: str | None = None):
    """Send immediate alert when a critical/high vuln is confirmed mid-scan."""
    to = recipient or AGENTMAIL_REPORT_TO
    if not to or not AGENTMAIL_API_KEY:
        print(f"[agentmail-skip] No API key or recipient. Vuln: {vuln.get('vulnType')}")
        return

    subject = f"CRITICAL: {vuln.get('vulnType', 'Unknown')} Confirmed — {vuln.get('hostname', 'target')}"
    body = f"""A critical vulnerability was just confirmed on your target.

Vulnerability: {vuln.get('vulnType', 'Unknown')}
Severity: {vuln.get('severity', 'high')}
Endpoint: {vuln.get('method', 'POST')} {vuln.get('endpoint', '?')}
Payload: {vuln.get('payload', 'N/A')}
Impact: {vuln.get('impact', 'Unauthorized access')}

Proof: {vuln.get('proof', 'See dashboard for details')}

Scan is continuing. Full report will follow on completion.

— Phantom Autonomous Pentester
"""

    await _send_email(to, subject, body)


async def send_report(report_markdown: str, target_url: str, recipient: str | None = None):
    """Send final pentest report via email."""
    to = recipient or AGENTMAIL_REPORT_TO
    if not to or not AGENTMAIL_API_KEY:
        print(f"[agentmail-skip] No API key or recipient. Report not sent.")
        return

    subject = f"Phantom Pentest Report — {target_url}"
    await _send_email(to, subject, report_markdown)


async def _send_email(to: str, subject: str, body: str):
    """Send email via AgentMail API."""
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
            print(f"[agentmail] Sent to {to}: {subject}")
        except Exception as e:
            print(f"[agentmail-error] Failed to send: {e}")
