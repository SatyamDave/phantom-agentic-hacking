import { mutation } from "./_generated/server"
import { v } from "convex/values"

// === Pentesting mutations (existing) ===

export const emitScanEvent = mutation({
  args: {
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
      v.literal("proof_network"),
      v.literal("strategy_planned"),
      v.literal("strategy_reasoning"),
      v.literal("chain_started"),
      v.literal("chain_step"),
      v.literal("chain_complete"),
      v.literal("waf_detected"),
      v.literal("waf_bypass_attempt"),
      v.literal("browser_action"),
      v.literal("verification_started"),
      v.literal("verification_result"),
      v.literal("intel_shared"),
      v.literal("intel_consumed"),
      v.literal("react_thought"),
      v.literal("react_action"),
      v.literal("react_observation"),
      v.literal("react_escalation"),
      v.literal("deepen_started"),
      v.literal("deepen_target"),
      v.literal("deepen_result"),
      v.literal("adversarial_challenge"),
      v.literal("adversarial_verdict"),
      v.literal("browser_attack"),
      v.literal("scope_expansion"),
      v.literal("task_delegated"),
      v.literal("technique_recalled"),
      v.literal("technique_learned")
    ),
    payload: v.any(),
    timestamp: v.number(),
  },
  handler: async (ctx, args) => {
    await ctx.db.insert("scanEvents", args)
  },
})

export const createScan = mutation({
  args: {
    scanId: v.string(),
    targetUrl: v.string(),
    status: v.string(),
    riskScore: v.number(),
    vulnCount: v.number(),
  },
  handler: async (ctx, args) => {
    await ctx.db.insert("scans", args)
  },
})

export const updateScan = mutation({
  args: {
    scanId: v.string(),
    status: v.optional(v.string()),
    riskScore: v.optional(v.number()),
    vulnCount: v.optional(v.number()),
  },
  handler: async (ctx, { scanId, ...updates }) => {
    const scan = await ctx.db
      .query("scans")
      .withIndex("by_scan_id", (q) => q.eq("scanId", scanId))
      .first()
    if (scan) {
      const patch: Record<string, unknown> = {}
      if (updates.status !== undefined) patch.status = updates.status
      if (updates.riskScore !== undefined) patch.riskScore = updates.riskScore
      if (updates.vulnCount !== undefined) patch.vulnCount = updates.vulnCount
      await ctx.db.patch(scan._id, patch)
    }
  },
})

// === Research swarm mutations (new) ===

export const createSession = mutation({
  args: {
    sessionId: v.string(),
    question: v.string(),
    status: v.string(),
    createdAt: v.number(),
  },
  handler: async (ctx, args) => {
    await ctx.db.insert("sessions", args)
  },
})

export const updateSession = mutation({
  args: {
    sessionId: v.string(),
    status: v.optional(v.string()),
  },
  handler: async (ctx, { sessionId, ...updates }) => {
    const session = await ctx.db
      .query("sessions")
      .withIndex("by_session_id", (q) => q.eq("sessionId", sessionId))
      .first()
    if (session) {
      const patch: Record<string, unknown> = {}
      if (updates.status !== undefined) patch.status = updates.status
      await ctx.db.patch(session._id, patch)
    }
  },
})

export const emitAgentEvent = mutation({
  args: {
    sessionId: v.string(),
    agentId: v.string(),
    agentType: v.string(),
    eventType: v.string(),
    payload: v.any(),
    timestamp: v.number(),
  },
  handler: async (ctx, args) => {
    await ctx.db.insert("agentEvents", args)
  },
})
