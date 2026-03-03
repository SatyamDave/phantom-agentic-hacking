import { query } from "./_generated/server"
import { v } from "convex/values"

// === Pentesting queries (existing) ===

export const getAssessmentSignals = query({
  args: { assessmentId: v.string() },
  handler: async (ctx, { assessmentId }) => {
    return ctx.db
      .query("assessmentSignals")
      .withIndex("by_assessment", (q) => q.eq("assessmentId", assessmentId))
      .order("asc")
      .collect()
  },
})

export const getAssessment = query({
  args: { assessmentId: v.string() },
  handler: async (ctx, { assessmentId }) => {
    return ctx.db
      .query("assessments")
      .withIndex("by_assessment_id", (q) => q.eq("assessmentId", assessmentId))
      .first()
  },
})

// === Research swarm queries (new) ===

export const getInquirySignals = query({
  args: { inquiryId: v.string() },
  handler: async (ctx, { inquiryId }) => {
    return ctx.db
      .query("workerSignals")
      .withIndex("by_inquiry", (q) => q.eq("inquiryId", inquiryId))
      .order("asc")
      .collect()
  },
})

export const getInquiry = query({
  args: { inquiryId: v.string() },
  handler: async (ctx, { inquiryId }) => {
    return ctx.db
      .query("inquiries")
      .withIndex("by_inquiry_id", (q) => q.eq("inquiryId", inquiryId))
      .first()
  },
})

export const listInquiries = query({
  args: {},
  handler: async (ctx) => {
    return ctx.db
      .query("inquiries")
      .order("desc")
      .take(50)
  },
})

export const listAssessments = query({
  args: {},
  handler: async (ctx) => {
    return ctx.db
      .query("assessments")
      .order("desc")
      .take(100)
  },
})
