/**
 * Supermemory integration — persistent memory across scan runs per target.
 */

export interface TargetContext {
  hostname: string;
  confirmedVulns: Array<{
    vulnType: string;
    endpoint: string;
    severity: string;
    method: string;
  }>;
  cleanEndpoints: string[];
  newEndpoints: string[];
  lastScanDate?: string;
}

const SUPERMEMORY_API_KEY = process.env.SUPERMEMORY_API_KEY || "";
const SUPERMEMORY_API_URL = "https://api.supermemory.ai";

export async function loadTargetContext(url: string): Promise<TargetContext> {
  const hostname = new URL(url).hostname;
  const ctx: TargetContext = {
    hostname,
    confirmedVulns: [],
    cleanEndpoints: [],
    newEndpoints: [],
  };

  if (!SUPERMEMORY_API_KEY) {
    console.log(`[memory-skip] No API key. Fresh context for ${hostname}`);
    return ctx;
  }

  try {
    const resp = await fetch(`${SUPERMEMORY_API_URL}/v3/search`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${SUPERMEMORY_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ query: hostname, limit: 50 }),
    });

    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);

    const data = await resp.json();
    for (const result of data.results || []) {
      try {
        const parsed = JSON.parse(result.content);
        if (parsed.type === "scan_findings") {
          ctx.confirmedVulns = parsed.vulns || [];
          ctx.cleanEndpoints = parsed.clean || [];
          ctx.lastScanDate = parsed.date;
        }
      } catch {
        // Skip non-JSON results
      }
    }
  } catch (e) {
    console.error(`[memory-error] Failed to load context:`, e);
  }

  return ctx;
}

export async function saveScanFindings(
  url: string,
  findings: {
    scanId: string;
    date: string;
    vulns: any[];
    clean: string[];
    endpoints: string[];
  }
): Promise<void> {
  const hostname = new URL(url).hostname;

  if (!SUPERMEMORY_API_KEY) {
    console.log(`[memory-skip] No API key. Skipping save for ${hostname}`);
    return;
  }

  try {
    const resp = await fetch(`${SUPERMEMORY_API_URL}/v3/memories`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${SUPERMEMORY_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        content: JSON.stringify({ type: "scan_findings", hostname, ...findings }),
        tags: [hostname, "pentest", findings.scanId],
      }),
    });

    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    console.log(`[memory] Saved findings for ${hostname}`);
  } catch (e) {
    console.error(`[memory-error] Failed to save:`, e);
  }
}

export function formatContextForPrompt(ctx: TargetContext): string {
  if (!ctx.confirmedVulns.length && !ctx.cleanEndpoints.length) {
    return `No previous scan data for ${ctx.hostname}. This is a fresh target.`;
  }

  const lines = [`Previous scan context for ${ctx.hostname}:`];

  if (ctx.lastScanDate) {
    lines.push(`  Last scanned: ${ctx.lastScanDate}`);
  }

  for (const v of ctx.confirmedVulns) {
    lines.push(
      `  - Confirmed: ${v.vulnType} at ${v.method} ${v.endpoint} (${v.severity})`
    );
  }

  for (const ep of ctx.cleanEndpoints) {
    lines.push(`  - Clean: ${ep} (tested, no vulns found)`);
  }

  if (ctx.newEndpoints.length) {
    lines.push("  NEW since last scan (PRIORITIZE):");
    for (const ep of ctx.newEndpoints) {
      lines.push(`    - ${ep}`);
    }
  }

  lines.push("");
  lines.push("Do not re-test confirmed vulnerabilities. Focus on new attack surface.");
  return lines.join("\n");
}
