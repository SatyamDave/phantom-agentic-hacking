/**
 * AgentMail integration — send critical vuln alerts mid-scan.
 */

interface ConfirmedVuln {
  vulnType: string;
  severity: string;
  endpoint: string;
  method: string;
  payload: string;
  proof: string;
  hostname?: string;
}

const AGENTMAIL_API_KEY = process.env.AGENTMAIL_API_KEY || "";
const AGENTMAIL_FROM = process.env.AGENTMAIL_FROM || "phantom@agentmail.to";

export async function sendCriticalAlert(
  vuln: ConfirmedVuln,
  recipient: string
): Promise<void> {
  if (!AGENTMAIL_API_KEY || !recipient) {
    console.log(`[agentmail-skip] ${vuln.vulnType} at ${vuln.endpoint}`);
    return;
  }

  const subject = `CRITICAL: ${vuln.vulnType} Confirmed — ${vuln.hostname || "target"}`;
  const body = `A critical vulnerability was just confirmed on your target.

Vulnerability: ${vuln.vulnType}
Severity: ${vuln.severity}
Endpoint: ${vuln.method} ${vuln.endpoint}
Payload: ${vuln.payload}
Impact: Unauthorized access possible

Proof: ${vuln.proof}

Scan is continuing. Full report will follow on completion.

— Phantom Autonomous Pentester`;

  try {
    const resp = await fetch("https://api.agentmail.to/v1/emails/send", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${AGENTMAIL_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        from: AGENTMAIL_FROM,
        to: recipient,
        subject,
        text: body,
      }),
    });

    if (!resp.ok) {
      console.error(`[agentmail-error] ${resp.status}`);
    } else {
      console.log(`[agentmail] Sent alert to ${recipient}`);
    }
  } catch (e) {
    console.error(`[agentmail-error]`, e);
  }
}
