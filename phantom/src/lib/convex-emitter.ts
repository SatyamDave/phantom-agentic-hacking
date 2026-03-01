/**
 * Convex event emitter — pushes scan events to Convex for real-time dashboard.
 * Used by Phantom agents to stream progress to the frontend.
 */

interface Endpoint {
  path: string;
  method: string;
  params?: string[];
  authRequired?: boolean;
  source?: string;
}

interface ExploitAttempt {
  endpoint: string;
  method: string;
  vulnType: string;
  payload: string;
  statusCode?: number;
  response?: string;
}

interface ConfirmedVuln {
  vulnType: string;
  severity: "critical" | "high" | "medium" | "low";
  endpoint: string;
  method: string;
  payload: string;
  proof: string;
  cwe?: string;
}

export class ConvexEmitter {
  private convexUrl: string;
  private deployKey: string;

  constructor() {
    this.convexUrl = process.env.CONVEX_URL || "";
    this.deployKey = process.env.CONVEX_DEPLOY_KEY || "";
  }

  private async emit(scanId: string, type: string, payload: Record<string, unknown>): Promise<void> {
    if (!this.convexUrl) {
      console.log(`[convex-skip] ${type}:`, JSON.stringify(payload).slice(0, 100));
      return;
    }

    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      if (this.deployKey) {
        headers["Authorization"] = `Convex ${this.deployKey}`;
      }

      const resp = await fetch(`${this.convexUrl}/api/mutation`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          path: "mutations:emitScanEvent",
          args: {
            scanId,
            type,
            payload,
            timestamp: Date.now(),
          },
        }),
      });

      if (!resp.ok) {
        console.error(`[convex-error] ${type}: ${resp.status}`);
      }
    } catch (e) {
      console.error(`[convex-error] ${type}:`, e);
    }
  }

  async emitEndpointDiscovered(scanId: string, endpoint: Endpoint): Promise<void> {
    await this.emit(scanId, "endpoint_discovered", endpoint as unknown as Record<string, unknown>);
  }

  async emitExploitAttempt(scanId: string, attempt: ExploitAttempt): Promise<void> {
    await this.emit(scanId, "exploit_attempt", attempt as unknown as Record<string, unknown>);
  }

  async emitVulnConfirmed(scanId: string, vuln: ConfirmedVuln): Promise<void> {
    await this.emit(scanId, "vuln_confirmed", vuln as unknown as Record<string, unknown>);
  }

  async emitScreenshot(scanId: string, screenshotBase64: string): Promise<void> {
    await this.emit(scanId, "screenshot", { base64: screenshotBase64 });
  }

  async emitAgentThought(scanId: string, thought: string): Promise<void> {
    await this.emit(scanId, "agent_thought", { thought });
  }

  async emitRiskScoreUpdate(scanId: string, score: number): Promise<void> {
    await this.emit(scanId, "risk_score_update", { score });
  }

  async emitScanComplete(scanId: string, summary: Record<string, unknown>): Promise<void> {
    await this.emit(scanId, "scan_complete", summary);
  }
}
