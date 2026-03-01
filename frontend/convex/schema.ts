import { defineSchema, defineTable } from "convex/server"
import { v } from "convex/values"

export default defineSchema({
  // === Pentesting tables (existing) ===
  scanEvents: defineTable({
    scanId: v.string(),
    type: v.union(
      v.literal("endpoint_discovered"),
      v.literal("exploit_attempt"),
      v.literal("vuln_confirmed"),
      v.literal("screenshot"),
      v.literal("agent_thought"),
      v.literal("risk_score_update"),
      v.literal("scan_complete"),
      v.literal("agent_message"),
      v.literal("analyzer_started"),
      v.literal("analyzer_progress"),
      v.literal("analyzer_complete"),
      v.literal("recon_summary"),
      v.literal("http_request"),
      v.literal("claude_reasoning"),
      v.literal("proof_started"),
      v.literal("proof_screenshot"),
      v.literal("proof_complete"),
      v.literal("proof_network")
    ),
    payload: v.any(),
    timestamp: v.number(),
  }).index("by_scan", ["scanId"]),

  scans: defineTable({
    scanId: v.string(),
    targetUrl: v.string(),
    status: v.string(),
    riskScore: v.number(),
    vulnCount: v.number(),
  }).index("by_scan_id", ["scanId"]),

  // === Research swarm tables (new) ===
  sessions: defineTable({
    sessionId: v.string(),
    question: v.string(),
    status: v.string(), // "running" | "complete" | "failed"
    createdAt: v.number(),
  }).index("by_session_id", ["sessionId"]),

  agentEvents: defineTable({
    sessionId: v.string(),
    agentId: v.string(),
    agentType: v.string(),
    eventType: v.string(),
    payload: v.any(),
    timestamp: v.number(),
  }).index("by_session", ["sessionId"]),
})
