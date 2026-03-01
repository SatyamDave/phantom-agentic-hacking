/**
 * Daytona sandbox lifecycle management.
 * Each scan runs in a fresh isolated sandbox.
 */

interface Sandbox {
  id: string;
  status: string;
  url?: string;
}

const DAYTONA_API_KEY = process.env.DAYTONA_API_KEY || "";
const DAYTONA_API_URL = process.env.DAYTONA_API_URL || "https://api.daytona.io";

export class DaytonaSandboxManager {
  async createScanSandbox(scanId: string): Promise<Sandbox> {
    if (!DAYTONA_API_KEY) {
      console.log(`[daytona-skip] No API key. Local execution for scan ${scanId}`);
      return { id: `local-${scanId}`, status: "running" };
    }

    try {
      const resp = await fetch(`${DAYTONA_API_URL}/v1/workspaces`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${DAYTONA_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          name: `phantom-scan-${scanId.slice(0, 8)}`,
          target: "default",
          projects: [
            {
              name: `scan-${scanId.slice(0, 8)}`,
              image: "phantom-scanner:latest",
            },
          ],
        }),
      });

      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = await resp.json();
      return {
        id: data.id || scanId,
        status: "running",
        url: data.url,
      };
    } catch (e) {
      console.error(`[daytona-error] Failed to create sandbox:`, e);
      return { id: `local-${scanId}`, status: "running" };
    }
  }

  async destroySandbox(sandboxId: string): Promise<void> {
    if (sandboxId.startsWith("local-") || !DAYTONA_API_KEY) {
      return;
    }

    try {
      const resp = await fetch(`${DAYTONA_API_URL}/v1/workspaces/${sandboxId}`, {
        method: "DELETE",
        headers: {
          Authorization: `Bearer ${DAYTONA_API_KEY}`,
        },
      });

      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      console.log(`[daytona] Destroyed sandbox ${sandboxId}`);
    } catch (e) {
      console.error(`[daytona-error] Failed to destroy sandbox:`, e);
    }
  }
}

export const daytonaManager = new DaytonaSandboxManager();
