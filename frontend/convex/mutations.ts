import { mutation } from "./_generated/server"
import { v } from "convex/values"

// === Pentesting mutations (existing) ===

export const emitAssessmentSignal = mutation({
  args: {
    assessmentId: v.string(),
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
      v.literal("sequence_started"),
      v.literal("sequence_step"),
      v.literal("sequence_complete"),
      v.literal("waf_detected"),
      v.literal("waf_bypass_attempt"),
      v.literal("browser_action"),
      v.literal("validation_started"),
      v.literal("validation_result"),
      v.literal("intel_shared"),
      v.literal("intel_consumed"),
      v.literal("probe_thought"),
      v.literal("probe_action"),
      v.literal("probe_observation"),
      v.literal("probe_escalation"),
      v.literal("explore_started"),
      v.literal("explore_target"),
      v.literal("explore_result"),
      v.literal("skeptic_challenge"),
      v.literal("skeptic_verdict"),
      v.literal("surface_discovery"),
      v.literal("task_delegated"),
      v.literal("technique_recalled"),
      v.literal("technique_learned")
    ),
    payload: v.any(),
    timestamp: v.number(),
  },
  handler: async (ctx, args) => {
    await ctx.db.insert("assessmentSignals", args)
  },
})

export const createAssessment = mutation({
  args: {
    assessmentId: v.string(),
    targetUrl: v.string(),
    status: v.string(),
    riskScore: v.number(),
    issueCount: v.number(),
  },
  handler: async (ctx, args) => {
    await ctx.db.insert("assessments", args)
  },
})

export const updateAssessment = mutation({
  args: {
    assessmentId: v.string(),
    status: v.optional(v.string()),
    riskScore: v.optional(v.number()),
    issueCount: v.optional(v.number()),
  },
  handler: async (ctx, { assessmentId, ...updates }) => {
    const scan = await ctx.db
      .query("assessments")
      .withIndex("by_assessment_id", (q) => q.eq("assessmentId", assessmentId))
      .first()
    if (scan) {
      const patch: Record<string, unknown> = {}
      if (updates.status !== undefined) patch.status = updates.status
      if (updates.riskScore !== undefined) patch.riskScore = updates.riskScore
      if (updates.issueCount !== undefined) patch.issueCount = updates.issueCount
      await ctx.db.patch(scan._id, patch)
    }
  },
})

// === Research swarm mutations (new) ===

export const createInquiry = mutation({
  args: {
    inquiryId: v.string(),
    question: v.string(),
    status: v.string(),
    createdAt: v.number(),
  },
  handler: async (ctx, args) => {
    await ctx.db.insert("inquiries", args)
  },
})

export const updateInquiry = mutation({
  args: {
    inquiryId: v.string(),
    status: v.optional(v.string()),
  },
  handler: async (ctx, { inquiryId, ...updates }) => {
    const session = await ctx.db
      .query("inquiries")
      .withIndex("by_inquiry_id", (q) => q.eq("inquiryId", inquiryId))
      .first()
    if (session) {
      const patch: Record<string, unknown> = {}
      if (updates.status !== undefined) patch.status = updates.status
      await ctx.db.patch(session._id, patch)
    }
  },
})

export const emitWorkerSignal = mutation({
  args: {
    inquiryId: v.string(),
    workerId: v.string(),
    workerType: v.string(),
    eventType: v.string(),
    payload: v.any(),
    timestamp: v.number(),
  },
  handler: async (ctx, args) => {
    await ctx.db.insert("workerSignals", args)
  },
})
