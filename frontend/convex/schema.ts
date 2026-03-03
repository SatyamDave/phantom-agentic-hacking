import { defineSchema, defineTable } from "convex/server"
import { v } from "convex/values"

export default defineSchema({
  // === Pentesting tables (existing) ===
  assessmentSignals: defineTable({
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
  }).index("by_assessment", ["assessmentId"]),

  assessments: defineTable({
    assessmentId: v.string(),
    targetUrl: v.string(),
    status: v.string(),
    riskScore: v.number(),
    issueCount: v.number(),
  }).index("by_assessment_id", ["assessmentId"]),

  // === Research swarm tables (new) ===
  inquiries: defineTable({
    inquiryId: v.string(),
    question: v.string(),
    status: v.string(), // "running" | "complete" | "failed"
    createdAt: v.number(),
  }).index("by_inquiry_id", ["inquiryId"]),

  workerSignals: defineTable({
    inquiryId: v.string(),
    workerId: v.string(),
    workerType: v.string(),
    eventType: v.string(),
    payload: v.any(),
    timestamp: v.number(),
  }).index("by_inquiry", ["inquiryId"]),
})
