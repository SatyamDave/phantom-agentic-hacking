import { query } from "./_generated/server"
import { v } from "convex/values"

// === Pentesting queries (existing) ===

export const getScanEvents = query({
  args: { scanId: v.string() },
  handler: async (ctx, { scanId }) => {
    return ctx.db
      .query("scanEvents")
      .withIndex("by_scan", (q) => q.eq("scanId", scanId))
      .order("asc")
      .collect()
  },
})

export const getScan = query({
  args: { scanId: v.string() },
  handler: async (ctx, { scanId }) => {
    return ctx.db
      .query("scans")
      .withIndex("by_scan_id", (q) => q.eq("scanId", scanId))
      .first()
  },
})

// === Research swarm queries (new) ===

export const getSessionEvents = query({
  args: { sessionId: v.string() },
  handler: async (ctx, { sessionId }) => {
    return ctx.db
      .query("agentEvents")
      .withIndex("by_session", (q) => q.eq("sessionId", sessionId))
      .order("asc")
      .collect()
  },
})

export const getSession = query({
  args: { sessionId: v.string() },
  handler: async (ctx, { sessionId }) => {
    return ctx.db
      .query("sessions")
      .withIndex("by_session_id", (q) => q.eq("sessionId", sessionId))
      .first()
  },
})

export const listSessions = query({
  args: {},
  handler: async (ctx) => {
    return ctx.db
      .query("sessions")
      .order("desc")
      .take(50)
  },
})

export const listScans = query({
  args: {},
  handler: async (ctx) => {
    return ctx.db
      .query("scans")
      .order("desc")
      .take(100)
  },
})
