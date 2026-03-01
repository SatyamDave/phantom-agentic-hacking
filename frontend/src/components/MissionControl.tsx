import { useQuery } from 'convex/react'
import { api } from '../../convex/_generated/api'
import { useState, useEffect, useMemo, useRef } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import ExploitTerminal from './ExploitTerminal'
import BrowserFeed from './BrowserFeed'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

interface ScanEvent {
  type: string
  payload: any
  timestamp: number
}

interface Props {
  scanId: string
  targetUrl: string
  isReplay?: boolean
  onBack: () => void
  onBreachDemo: () => void
  onPoCDemo: () => void
}

const AGENT_NAME_TO_ID: Record<string, string> = {
  'Recon': 'recon',
  'Injection Analyzer': 'injection',
  'XSS Analyzer': 'xss',
  'Auth Analyzer': 'auth',
  'SSRF Analyzer': 'ssrf',
  'IDOR Analyzer': 'idor',
  'Architecture Analyzer': 'architecture',
  'Header Analyzer': 'headers',
  'Report Agent': 'report',
}

function getAgentColor(name: string): string {
  const agentId = AGENT_NAME_TO_ID[name] || name.toLowerCase().replace(/\s+/g, '')
  const colors: Record<string, string> = {
    recon: '#60a5fa',
    injection: '#ef4444',
    xss: '#f97316',
    auth: '#f59e0b',
    ssrf: '#a78bfa',
    idor: '#a78bfa',
    architecture: '#6366f1',
    headers: '#10b981',
    report: '#22c55e',
  }
  return colors[agentId] || '#a1a1aa'
}

// Analyzer display config
const ANALYZER_CONFIG: Record<string, { color: string; icon: string }> = {
  'Injection': { color: '#ef4444', icon: '💉' },
  'XSS': { color: '#f97316', icon: '⚡' },
  'Auth': { color: '#f59e0b', icon: '🔐' },
  'SSRF': { color: '#a78bfa', icon: '🌐' },
  'IDOR': { color: '#a78bfa', icon: '🔍' },
  'Architecture': { color: '#6366f1', icon: '🏗' },
}

type CenterView = 'warroom' | 'arena' | 'feed' | 'network'

export default function MissionControl({ scanId, targetUrl, isReplay, onBack, onBreachDemo, onPoCDemo }: Props) {
  const rawEvents = useQuery(api.queries.getScanEvents, { scanId })
  const events: ScanEvent[] = (rawEvents ?? []) as ScanEvent[]
  const scan = useQuery(api.queries.getScan, { scanId }) as { riskScore?: number; status?: string } | null

  const feedRef = useRef<HTMLDivElement>(null)
  const networkRef = useRef<HTMLDivElement>(null)
  const [centerView, setCenterView] = useState<CenterView>('warroom')

  // === Derive data from events ===
  const agentMessages = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'agent_message')
      .map((e: ScanEvent) => ({
        from: e.payload?.from || '',
        to: e.payload?.to || '',
        message: e.payload?.message || '',
        messageType: e.payload?.messageType || 'request',
        timestamp: e.timestamp,
      }))
  }, [events])

  const vulns = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'vuln_confirmed')
      .map((e: ScanEvent) => e.payload)
  }, [events])

  const endpoints = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'endpoint_discovered')
      .map((e: ScanEvent) => e.payload)
  }, [events])

  const exploits = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'exploit_attempt')
      .map((e: ScanEvent) => e.payload)
  }, [events])

  const sandboxBreaches = useMemo(() =>
    vulns.filter(v => v.sandboxDemo === true), [vulns])

  const thoughts = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'agent_thought')
      .map((e: ScanEvent) => ({ thought: e.payload?.thought || '', timestamp: e.timestamp }))
  }, [events])

  const latestRisk = useMemo(() => {
    const riskEvents = events.filter((e: ScanEvent) => e.type === 'risk_score_update')
    if (riskEvents.length > 0) {
      return riskEvents[riskEvents.length - 1].payload?.score ?? 0
    }
    return scan?.riskScore ?? 0
  }, [events, scan])

  const isComplete = events.some((e: ScanEvent) => e.type === 'scan_complete')
  const isRunning = scan?.status === 'running'

  // === NEW: Analyzer lifecycle events ===
  const analyzerStates = useMemo(() => {
    const states: Record<string, {
      status: 'queued' | 'running' | 'complete' | 'error'
      testsRun: number
      estimatedTests: number
      vulnsFound: number
      duration: number
      error?: string
    }> = {}

    // Init all analyzers as queued
    Object.keys(ANALYZER_CONFIG).forEach(name => {
      states[name] = { status: 'queued', testsRun: 0, estimatedTests: 0, vulnsFound: 0, duration: 0 }
    })

    events.forEach((e: ScanEvent) => {
      const analyzer = e.payload?.analyzer
      if (!analyzer) return

      if (e.type === 'analyzer_started') {
        states[analyzer] = {
          status: 'running',
          testsRun: 0,
          estimatedTests: e.payload?.estimatedTests || 0,
          vulnsFound: 0,
          duration: 0,
        }
      } else if (e.type === 'analyzer_progress') {
        if (states[analyzer]) {
          states[analyzer].testsRun = e.payload?.testsRun || states[analyzer].testsRun
          states[analyzer].vulnsFound = e.payload?.vulnsFound || states[analyzer].vulnsFound
        }
      } else if (e.type === 'analyzer_complete') {
        if (states[analyzer]) {
          states[analyzer].status = e.payload?.error ? 'error' : 'complete'
          states[analyzer].vulnsFound = e.payload?.vulnsFound || 0
          states[analyzer].duration = e.payload?.duration || 0
          states[analyzer].error = e.payload?.error
          // Set tests to estimated when complete
          states[analyzer].testsRun = states[analyzer].estimatedTests || states[analyzer].testsRun
        }
      }
    })

    return states
  }, [events])

  // === NEW: Recon summary ===
  const reconSummary = useMemo(() => {
    const summaryEvents = events.filter((e: ScanEvent) => e.type === 'recon_summary')
    return summaryEvents.length > 0 ? summaryEvents[summaryEvents.length - 1].payload : null
  }, [events])

  // === NEW: HTTP requests for network waterfall ===
  const httpRequests = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'http_request')
      .map((e: ScanEvent) => ({
        method: e.payload?.method || 'GET',
        endpoint: e.payload?.endpoint || '/',
        status: e.payload?.status || 0,
        durationMs: e.payload?.durationMs || 0,
        analyzer: e.payload?.analyzer || '',
        anomaly: e.payload?.anomaly || '',
        timestamp: e.timestamp,
      }))
  }, [events])

  // === NEW: Claude reasoning events ===
  const claudeReasoning = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'claude_reasoning')
      .map((e: ScanEvent) => ({
        analyzer: e.payload?.analyzer || '',
        phase: e.payload?.phase || '',
        message: e.payload?.message || '',
        findingCount: e.payload?.findingCount,
        timestamp: e.timestamp,
      }))
  }, [events])

  // === NEW: Security posture from recon_summary ===
  const securityPosture = useMemo(() => {
    if (!reconSummary?.securityHeaders) return null
    return reconSummary.securityHeaders as Record<string, Record<string, boolean>>
  }, [reconSummary])

  // Agent activity tracking
  const lastActiveTime: Record<string, number> = useMemo(() => {
    const times: Record<string, number> = {}
    agentMessages.forEach(msg => {
      const from = msg.from
      if (!times[from] || msg.timestamp > times[from]) {
        times[from] = msg.timestamp
      }
    })
    return times
  }, [agentMessages])

  const isAgentActive = (name: string) => {
    const last = lastActiveTime[name]
    return last && (Date.now() - last < 10000)
  }

  // Auto-scroll
  useEffect(() => {
    if (feedRef.current) {
      feedRef.current.scrollTo({ top: feedRef.current.scrollHeight, behavior: 'smooth' })
    }
  }, [agentMessages.length])

  useEffect(() => {
    if (networkRef.current) {
      networkRef.current.scrollTo({ top: networkRef.current.scrollHeight, behavior: 'smooth' })
    }
  }, [httpRequests.length])

  const hasScreenshots = useMemo(() =>
    events.some(e => e.type === 'screenshot' && e.payload?.url), [events])

  // Auto-switch to browser feed when first screenshot arrives
  useEffect(() => {
    if (hasScreenshots && centerView === 'warroom') setCenterView('feed')
  }, [hasScreenshots])

  // Severity summary
  const severityCounts = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 }
    vulns.forEach(v => {
      const sev = v.severity?.toLowerCase()
      if (sev === 'critical') counts.critical++
      else if (sev === 'high') counts.high++
      else if (sev === 'medium') counts.medium++
      else if (sev === 'low') counts.low++
    })
    return counts
  }, [vulns])

  const riskColor = latestRisk === 0 ? '#52525b' : latestRisk <= 30 ? '#22c55e' : latestRisk <= 60 ? '#f59e0b' : '#ef4444'

  // Risk breakdown
  const riskBreakdown = useMemo(() => ({
    critical: { count: severityCounts.critical, pts: severityCounts.critical * 20 },
    high: { count: severityCounts.high, pts: severityCounts.high * 10 },
    medium: { count: severityCounts.medium, pts: severityCounts.medium * 5 },
    low: { count: severityCounts.low, pts: severityCounts.low * 2 },
  }), [severityCounts])

  // Total request counter
  const totalRequests = httpRequests.length + exploits.length

  // Active analyzers count
  const activeAnalyzers = Object.values(analyzerStates).filter(a => a.status === 'running').length
  const completeAnalyzers = Object.values(analyzerStates).filter(a => a.status === 'complete').length
  const totalAnalyzers = Object.keys(ANALYZER_CONFIG).length

  return (
    <div className="flex flex-col h-screen bg-[#080808]">
      {/* Top Bar */}
      <div className="h-12 shrink-0 border-b border-[#1a1a1a] flex items-center px-4 gap-4">
        {/* Left */}
        <div className="flex items-center gap-3">
          <button
            onClick={onBack}
            className="text-[#52525b] hover:text-white cursor-pointer font-terminal text-sm transition-colors"
          >
            ←
          </button>
          <div className="w-px h-4 bg-[#1a1a1a]" />
          <span className="font-terminal text-xs text-[#a1a1aa] truncate max-w-[200px]">{targetUrl}</span>
        </div>

        {/* Center Stats Row */}
        <div className="flex-1 flex justify-center items-center gap-6">
          {/* Risk Score with mini gauge */}
          <div className="flex items-center gap-2">
            <div className="relative w-8 h-8">
              <svg className="w-full h-full -rotate-90" viewBox="0 0 36 36">
                <circle cx="18" cy="18" r="14" fill="none" stroke="#1a1a1a" strokeWidth="3" />
                <circle
                  cx="18" cy="18" r="14" fill="none"
                  stroke={riskColor}
                  strokeWidth="3"
                  strokeLinecap="round"
                  strokeDasharray={`${(latestRisk / 100) * 88} 88`}
                  style={{ transition: 'all 0.5s ease-out' }}
                />
              </svg>
              <div className="absolute inset-0 flex items-center justify-center">
                <span className="font-terminal text-[9px] font-bold" style={{ color: riskColor }}>{latestRisk}</span>
              </div>
            </div>
            <div className="font-terminal text-[9px] text-[#52525b]">RISK</div>
          </div>

          <div className="w-px h-4 bg-[#1a1a1a]" />

          {/* Request counter */}
          <div className="flex items-center gap-1.5">
            <span className="font-terminal text-xs font-semibold text-[#60a5fa]">{totalRequests}</span>
            <span className="font-terminal text-[9px] text-[#52525b]">REQS</span>
          </div>

          <div className="w-px h-4 bg-[#1a1a1a]" />

          {/* Analyzer progress */}
          <div className="flex items-center gap-1.5">
            <span className="font-terminal text-xs font-semibold text-[#a78bfa]">
              {completeAnalyzers}/{totalAnalyzers}
            </span>
            <span className="font-terminal text-[9px] text-[#52525b]">AGENTS</span>
          </div>

          <div className="w-px h-4 bg-[#1a1a1a]" />

          {/* Findings counter */}
          <div className="flex items-center gap-1.5">
            {severityCounts.critical > 0 && <span className="font-terminal text-[10px] text-red-400">{severityCounts.critical}C</span>}
            {severityCounts.high > 0 && <span className="font-terminal text-[10px] text-orange-400">{severityCounts.high}H</span>}
            {severityCounts.medium > 0 && <span className="font-terminal text-[10px] text-amber-400">{severityCounts.medium}M</span>}
            {severityCounts.low > 0 && <span className="font-terminal text-[10px] text-blue-400">{severityCounts.low}L</span>}
            {vulns.length === 0 && <span className="font-terminal text-[10px] text-[#52525b]">0</span>}
            <span className="font-terminal text-[9px] text-[#52525b]">VULNS</span>
          </div>
        </div>

        {/* Right */}
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5 font-terminal text-xs">
            <div className={`w-2 h-2 rounded-full ${isRunning ? 'bg-red-500 pulse' : isComplete ? 'bg-green-500' : 'bg-[#27272a]'}`} />
            <span className={isRunning ? 'text-red-400' : isComplete ? 'text-green-400' : 'text-[#52525b]'}>
              {isRunning ? 'SCANNING' : isComplete ? 'COMPLETE' : 'IDLE'}
            </span>
          </div>

          {isComplete && (
            <div className="flex items-center gap-2">
              <button
                onClick={onPoCDemo}
                className="font-terminal text-[10px] px-2.5 py-1 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/10 rounded cursor-pointer transition-colors"
              >
                POC REPLAY →
              </button>
              <button
                onClick={() => window.open(`${API_BASE}/reports/${scanId}/download`)}
                className="font-terminal text-[10px] px-2.5 py-1 border border-[#1a1a1a] text-[#a1a1aa] hover:border-[#2a2a2a] hover:text-white rounded cursor-pointer transition-colors"
              >
                DOWNLOAD REPORT
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Main Content */}
      <div className="flex-1 flex overflow-hidden">
        {/* Left Sidebar — Attack Surface + Recon Summary */}
        <div className="w-56 shrink-0 border-r border-[#1a1a1a] flex flex-col overflow-hidden">
          {/* Recon Summary Stats */}
          {reconSummary && (
            <div className="px-3 pt-3 pb-2 border-b border-[#1a1a1a]">
              <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">RECON SUMMARY</div>
              <div className="grid grid-cols-3 gap-1">
                {[
                  { label: 'EP', value: reconSummary.endpoints, color: '#60a5fa' },
                  { label: 'FORMS', value: reconSummary.forms, color: '#22c55e' },
                  { label: 'API', value: reconSummary.apiRoutes, color: '#a78bfa' },
                  { label: 'AUTH', value: reconSummary.authFlows, color: '#f59e0b' },
                  { label: 'SUB', value: reconSummary.subdomains, color: '#f97316' },
                  { label: 'COOK', value: reconSummary.cookies, color: '#ef4444' },
                ].map(({ label, value, color }) => (
                  <div key={label} className="text-center py-1 rounded bg-[#0e0e0e] border border-[#1a1a1a]">
                    <div className="font-terminal text-sm font-bold" style={{ color }}>{value || 0}</div>
                    <div className="font-terminal text-[7px] text-[#52525b]">{label}</div>
                  </div>
                ))}
              </div>

              {/* Tech Stack */}
              {reconSummary.techStack && Object.keys(reconSummary.techStack).length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1">
                  {Object.entries(reconSummary.techStack).slice(0, 6).map(([tech, version]) => (
                    <span key={tech} className="font-terminal text-[8px] px-1.5 py-0.5 rounded bg-[#0e0e0e] border border-[#1a1a1a] text-[#71717a]">
                      {tech}{version && version !== 'true' ? ` ${String(version).slice(0, 6)}` : ''}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Attack Surface */}
          <div className="px-3 pt-3 flex-1 overflow-y-auto">
            <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">
              SURFACE <span className="text-[#71717a]">({endpoints.length})</span>
            </div>

            {endpoints.length === 0 ? (
              <div className="font-terminal text-[10px] text-[#71717a]">awaiting recon...</div>
            ) : (
              <>
                {endpoints.slice(-40).reverse().map((ep, i) => {
                  const method = ep.method || 'GET'
                  const path = ep.path || '/'
                  const methodColors: Record<string, string> = {
                    GET: 'text-blue-400 bg-blue-500/10',
                    POST: 'text-green-400 bg-green-500/10',
                    PUT: 'text-amber-400 bg-amber-500/10',
                    DELETE: 'text-red-400 bg-red-500/10',
                  }
                  const methodClass = methodColors[method] || 'text-[#71717a] bg-[#18181c]'
                  return (
                    <div key={i} className="flex items-center gap-1.5 mb-1 slide-up">
                      <span className={`font-terminal text-[9px] px-1 rounded ${methodClass}`}>
                        {method}
                      </span>
                      <span className="font-terminal text-[10px] text-[#71717a] truncate">{path}</span>
                    </div>
                  )
                })}
                {endpoints.length > 40 && (
                  <div className="font-terminal text-[10px] text-[#71717a]">+{endpoints.length - 40} more</div>
                )}
              </>
            )}
          </div>

          {/* Security Posture Heatmap */}
          {securityPosture && Object.keys(securityPosture).length > 0 && (
            <div className="border-t border-[#1a1a1a] px-3 py-2 shrink-0 max-h-40 overflow-y-auto">
              <div className="font-terminal text-[10px] text-[#a1a1aa] mb-1.5 tracking-widest">SECURITY HEADERS</div>
              <div className="space-y-1">
                {Object.entries(securityPosture).slice(0, 8).map(([path, headers]) => {
                  const headerChecks = ['hsts', 'csp', 'xfo', 'xcto']
                  const present = headerChecks.filter(h => headers[h]).length
                  const grade = present === 4 ? 'A' : present === 3 ? 'B' : present === 2 ? 'C' : present === 1 ? 'D' : 'F'
                  const gradeColor = present >= 3 ? '#22c55e' : present >= 2 ? '#f59e0b' : '#ef4444'
                  return (
                    <div key={path} className="flex items-center gap-1">
                      <span className="font-terminal text-[8px] font-bold w-3" style={{ color: gradeColor }}>{grade}</span>
                      <div className="flex gap-px">
                        {headerChecks.map(h => (
                          <div key={h} className={`w-2 h-2 rounded-sm ${headers[h] ? 'bg-green-500/60' : 'bg-red-500/40'}`}
                            title={`${h.toUpperCase()}: ${headers[h] ? 'Present' : 'Missing'}`} />
                        ))}
                      </div>
                      <span className="font-terminal text-[8px] text-[#52525b] truncate flex-1">{path}</span>
                    </div>
                  )
                })}
              </div>
              {(() => {
                const allEntries = Object.values(securityPosture)
                const missingHsts = allEntries.filter(h => !h.hsts).length
                const missingCsp = allEntries.filter(h => !h.csp).length
                const total = allEntries.length
                return (
                  <div className="mt-1 font-terminal text-[8px] text-[#52525b]">
                    {missingHsts > 0 && <span className="text-red-400/70">No HSTS: {missingHsts}/{total}</span>}
                    {missingHsts > 0 && missingCsp > 0 && <span> · </span>}
                    {missingCsp > 0 && <span className="text-red-400/70">No CSP: {missingCsp}/{total}</span>}
                  </div>
                )
              })()}
            </div>
          )}

          {/* Sandbox Breach Status */}
          <div className="border-t border-[#1a1a1a] px-3 py-2 shrink-0">
            <div className="font-terminal text-[10px] text-[#a1a1aa] mb-1.5 tracking-widest">SANDBOX</div>
            {sandboxBreaches.length === 0 ? (
              <div className="font-terminal text-[9px] text-[#52525b]">awaiting breach...</div>
            ) : (
              <div className={isComplete ? 'cursor-pointer' : ''} onClick={() => isComplete && onBreachDemo()}>
                {sandboxBreaches.map((b, i) => (
                  <div key={i} className="flex items-center gap-1.5 mb-1">
                    <div className="w-1 h-1 rounded-full bg-red-500 animate-pulse shrink-0" />
                    <span className="font-terminal text-[9px] text-red-400 truncate">
                      {(b.vulnType ?? 'BREACH').replace(' \u2014 Impact Demonstrated', '')}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Center Panel */}
        <div className="flex-1 flex flex-col border-r border-[#1a1a1a] bg-[#0a0a0a] overflow-hidden">
          {/* Center Panel Header — Tab Row */}
          <div className="h-8 shrink-0 bg-[#000000] border-b border-[#1a1a1a] flex items-center px-3 justify-between">
            <div className="flex items-center gap-1">
              {([
                { id: 'warroom' as CenterView, label: 'WAR ROOM', color: 'text-red-400 bg-red-500/10 border-red-500/20', dot: activeAnalyzers > 0 },
                { id: 'arena' as CenterView, label: 'AGENT ARENA', color: 'text-[#22c55e] bg-green-500/10 border-green-500/20' },
                { id: 'feed' as CenterView, label: 'BROWSER', color: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20', dot: hasScreenshots },
                { id: 'network' as CenterView, label: 'NETWORK', color: 'text-amber-400 bg-amber-500/10 border-amber-500/20', dot: httpRequests.length > 0 },
              ]).map(tab => (
                <button
                  key={tab.id}
                  onClick={() => setCenterView(tab.id)}
                  className={`font-terminal text-[9px] px-2 py-0.5 rounded transition-colors cursor-pointer flex items-center gap-1 ${
                    centerView === tab.id
                      ? `${tab.color} border`
                      : 'text-[#3f3f46] hover:text-[#71717a]'
                  }`}
                >
                  {tab.dot && <div className="w-1 h-1 rounded-full bg-current animate-pulse" />}
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2">
              {isRunning && (
                <div className="flex items-center gap-1">
                  <div className="w-1 h-1 bg-red-500 animate-pulse" />
                  <span className="font-terminal text-[8px] text-red-400">LIVE</span>
                </div>
              )}
              {isComplete && sandboxBreaches.length > 0 && (
                <button
                  onClick={onBreachDemo}
                  className="font-terminal text-[8px] px-2 py-0.5 rounded border transition-colors cursor-pointer border-red-500/30 text-red-400 hover:bg-red-500/10"
                >
                  BREACH DEMO ({sandboxBreaches.length}) →
                </button>
              )}
            </div>
          </div>

          <>

          {/* === WAR ROOM VIEW === */}
          {centerView === 'warroom' && (
            <div className="flex-1 overflow-y-auto p-3 space-y-3">
              {/* Agent War Room Grid */}
              <div>
                <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest flex items-center gap-2">
                  AGENT WAR ROOM
                  <span className="text-[#52525b]">{activeAnalyzers} active · {completeAnalyzers} done</span>
                </div>
                <div className="space-y-1">
                  {Object.entries(ANALYZER_CONFIG).map(([name, config]) => {
                    const state = analyzerStates[name]
                    if (!state) return null
                    const progress = state.estimatedTests > 0
                      ? Math.min(100, Math.round((state.testsRun / state.estimatedTests) * 100))
                      : state.status === 'complete' ? 100 : 0

                    return (
                      <div key={name} className="flex items-center gap-2 px-2 py-1.5 rounded bg-[#0e0e0e] border border-[#1a1a1a]">
                        {/* Status dot */}
                        <div className={`w-2 h-2 rounded-full shrink-0 ${
                          state.status === 'running' ? 'bg-green-500 pulse' :
                          state.status === 'complete' ? 'bg-[#52525b]' :
                          state.status === 'error' ? 'bg-red-500' :
                          'bg-[#27272a]'
                        }`} />

                        {/* Agent name */}
                        <span className="font-terminal text-[10px] w-24 truncate" style={{ color: config.color }}>
                          {name}
                        </span>

                        {/* Progress bar */}
                        <div className="flex-1 h-1.5 bg-[#1a1a1a] rounded-full overflow-hidden">
                          <motion.div
                            className="h-full rounded-full"
                            style={{ backgroundColor: config.color }}
                            initial={{ width: 0 }}
                            animate={{ width: `${progress}%` }}
                            transition={{ duration: 0.3 }}
                          />
                        </div>

                        {/* Tests count */}
                        <span className="font-terminal text-[9px] text-[#71717a] w-10 text-right">
                          {state.testsRun > 0 ? state.testsRun : '-'}
                        </span>

                        {/* Vulns found */}
                        <span className={`font-terminal text-[9px] w-6 text-right ${state.vulnsFound > 0 ? 'text-red-400 font-bold' : 'text-[#52525b]'}`}>
                          {state.vulnsFound > 0 ? state.vulnsFound : '-'}
                        </span>

                        {/* Duration / Status */}
                        <span className="font-terminal text-[8px] text-[#52525b] w-12 text-right">
                          {state.status === 'complete' ? `${state.duration}s` :
                           state.status === 'running' ? `${progress}%` :
                           state.status === 'error' ? 'ERR' :
                           'Queue'}
                        </span>
                      </div>
                    )
                  })}
                </div>

                {/* Column headers */}
                <div className="flex items-center gap-2 px-2 mt-1">
                  <div className="w-2" />
                  <span className="font-terminal text-[7px] text-[#3f3f46] w-24">AGENT</span>
                  <span className="font-terminal text-[7px] text-[#3f3f46] flex-1">PROGRESS</span>
                  <span className="font-terminal text-[7px] text-[#3f3f46] w-10 text-right">TESTS</span>
                  <span className="font-terminal text-[7px] text-[#3f3f46] w-6 text-right">VULNS</span>
                  <span className="font-terminal text-[7px] text-[#3f3f46] w-12 text-right">TIME</span>
                </div>
              </div>

              {/* Risk Score Breakdown */}
              <div className="p-3 rounded bg-[#0e0e0e] border border-[#1a1a1a]">
                <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">RISK BREAKDOWN</div>

                {/* Score bar */}
                <div className="flex items-center gap-3 mb-2">
                  <span className="font-terminal text-lg font-bold" style={{ color: riskColor }}>{latestRisk}</span>
                  <div className="flex-1">
                    <div className="h-2 bg-[#1a1a1a] rounded-full overflow-hidden flex">
                      {riskBreakdown.critical.pts > 0 && (
                        <div className="h-full bg-red-500" style={{ width: `${riskBreakdown.critical.pts}%` }} />
                      )}
                      {riskBreakdown.high.pts > 0 && (
                        <div className="h-full bg-orange-500" style={{ width: `${riskBreakdown.high.pts}%` }} />
                      )}
                      {riskBreakdown.medium.pts > 0 && (
                        <div className="h-full bg-amber-500" style={{ width: `${riskBreakdown.medium.pts}%` }} />
                      )}
                      {riskBreakdown.low.pts > 0 && (
                        <div className="h-full bg-blue-500" style={{ width: `${riskBreakdown.low.pts}%` }} />
                      )}
                    </div>
                  </div>
                  <span className="font-terminal text-[9px] text-[#52525b]">/100</span>
                </div>

                {/* Breakdown rows */}
                <div className="space-y-1">
                  {[
                    { label: 'Critical', count: riskBreakdown.critical.count, pts: riskBreakdown.critical.pts, color: '#ef4444', weight: 20 },
                    { label: 'High', count: riskBreakdown.high.count, pts: riskBreakdown.high.pts, color: '#f97316', weight: 10 },
                    { label: 'Medium', count: riskBreakdown.medium.count, pts: riskBreakdown.medium.pts, color: '#f59e0b', weight: 5 },
                    { label: 'Low', count: riskBreakdown.low.count, pts: riskBreakdown.low.pts, color: '#60a5fa', weight: 2 },
                  ].map(({ label, count, pts, color, weight }) => (
                    <div key={label} className="flex items-center gap-2">
                      <span className="font-terminal text-[9px] w-14" style={{ color }}>{label} ({count})</span>
                      <div className="flex-1 h-1 bg-[#1a1a1a] rounded-full overflow-hidden">
                        <div className="h-full rounded-full" style={{ backgroundColor: color, width: `${Math.min(100, pts)}%` }} />
                      </div>
                      <span className="font-terminal text-[8px] text-[#52525b] w-8 text-right">{pts}pt</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Claude Reasoning Feed */}
              {claudeReasoning.length > 0 && (
                <div>
                  <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">CLAUDE REASONING</div>
                  <div className="space-y-1 max-h-48 overflow-y-auto">
                    {claudeReasoning.slice(-10).map((r, i) => (
                      <div key={i} className="px-2 py-1.5 rounded bg-[#0e0e0e] border border-[#1a1a1a] slide-up">
                        <div className="flex items-center gap-1.5 mb-0.5">
                          <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                            r.phase === 'analyzing' ? 'bg-amber-500 animate-pulse' :
                            r.phase === 'reasoning' ? 'bg-blue-500 animate-pulse' :
                            'bg-green-500'
                          }`} />
                          <span className="font-terminal text-[9px]" style={{ color: ANALYZER_CONFIG[r.analyzer]?.color || '#a1a1aa' }}>
                            {r.analyzer}
                          </span>
                          <span className="font-terminal text-[8px] text-[#52525b]">
                            {r.phase === 'analyzing' ? 'analyzing...' : r.phase === 'reasoning' ? 'reasoning' : 'done'}
                          </span>
                        </div>
                        <div className="font-terminal text-[9px] text-[#71717a] leading-relaxed pl-3">
                          {r.message.length > 200 ? r.message.slice(0, 197) + '...' : r.message}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* === NETWORK WATERFALL VIEW === */}
          {centerView === 'network' && (
            <div className="flex-1 overflow-y-auto" ref={networkRef}>
              <div className="p-3">
                <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">
                  NETWORK ACTIVITY <span className="text-[#52525b]">{httpRequests.length} requests</span>
                </div>
                {httpRequests.length === 0 ? (
                  <div className="font-terminal text-[10px] text-[#71717a] animate-pulse">waiting for HTTP activity...</div>
                ) : (
                  <div className="space-y-px">
                    {httpRequests.slice(-100).map((req, i) => {
                      const maxDur = 5000
                      const barWidth = Math.min(100, (req.durationMs / maxDur) * 100)
                      const isAnomaly = !!req.anomaly
                      const statusColor = req.status < 300 ? '#22c55e' : req.status < 400 ? '#f59e0b' : req.status < 500 ? '#f97316' : '#ef4444'

                      return (
                        <div key={i} className={`flex items-center gap-1 px-2 py-0.5 rounded text-[9px] font-terminal ${isAnomaly ? 'bg-red-500/5 border border-red-500/20' : 'hover:bg-[#0e0e0e]'}`}>
                          <span className={`w-8 ${req.method === 'POST' ? 'text-green-400' : req.method === 'GET' ? 'text-blue-400' : 'text-amber-400'}`}>
                            {req.method}
                          </span>
                          <span className="text-[#71717a] truncate flex-1 max-w-[200px]">{req.endpoint}</span>
                          <span style={{ color: statusColor }} className="w-6 text-right">{req.status}</span>
                          <span className="text-[#52525b] w-10 text-right">{req.durationMs}ms</span>
                          <div className="w-24 h-1 bg-[#1a1a1a] rounded-full overflow-hidden">
                            <div
                              className={`h-full rounded-full ${isAnomaly ? 'bg-red-500' : req.durationMs > 2000 ? 'bg-amber-500' : 'bg-green-500/50'}`}
                              style={{ width: `${barWidth}%` }}
                            />
                          </div>
                          {isAnomaly && (
                            <span className="text-red-400 text-[8px] truncate max-w-[100px]">{req.anomaly}</span>
                          )}
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Browser Feed */}
          {centerView === 'feed' && (
            <BrowserFeed events={events} isRunning={isRunning} />
          )}

          {/* 8-bit Arena World */}
          {centerView === 'arena' &&
          <div className="flex-1 relative overflow-hidden" style={{ imageRendering: 'pixelated' }}>
            {/* Pixel grid background */}
            <div className="absolute inset-0" style={{
              backgroundImage: `
                repeating-linear-gradient(0deg, transparent, transparent 15px, #0f0f0f 15px, #0f0f0f 16px),
                repeating-linear-gradient(90deg, transparent, transparent 15px, #0f0f0f 15px, #0f0f0f 16px)
              `
            }} />

            {agentMessages.length === 0 ? (
              <div className="absolute inset-0 flex items-center justify-center">
                <div className="text-center">
                  <div className="font-terminal text-[10px] text-[#3f3f46] mb-2">
                    WAITING FOR AGENTS<span className="blink">...</span>
                  </div>
                  <div className="w-16 h-1 bg-[#1a1a1a] mx-auto" />
                </div>
              </div>
            ) : (
              <>
                {/* Central Target Site */}
                <div className="absolute left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2 z-0">
                  <motion.div
                    animate={{ scale: isRunning ? [1, 1.05, 1] : 1 }}
                    transition={{ repeat: Infinity, duration: 2 }}
                    className="relative w-20 h-20"
                  >
                    <div className="absolute inset-0 border-2 border-[#1a1a1a] bg-[#050505] rounded flex flex-col p-2 gap-1 overflow-hidden">
                      <div className="flex gap-1">
                        <div className={`w-1 h-1 bg-green-500 ${isRunning ? 'animate-pulse' : ''}`} />
                        <div className="w-full h-[1px] bg-[#1a1a1a] mt-[2px]" />
                      </div>
                      <div className="flex-1 border border-[#1a1a1a] flex flex-col p-1 gap-1">
                        <div className="w-full h-1 bg-[#101010]" />
                        <div className="w-[80%] h-1 bg-[#101010]" />
                        <div className="w-full h-1 bg-[#101010]" />
                      </div>
                      <div className="flex justify-between">
                        <div className="w-1 h-1 bg-blue-500/50" />
                        <div className="w-1 h-1 bg-blue-500/50" />
                        <div className="w-1 h-1 bg-blue-500/50" />
                      </div>
                    </div>
                    <div className="absolute -inset-4 border border-cyan-500/10 rounded-full animate-reverse-spin" />
                    <div className="absolute -inset-2 border-2 border-cyan-500/5 rounded-full animate-spin-slow" />
                  </motion.div>
                </div>

                {/* Packet Animations */}
                <AnimatePresence>
                  {(() => {
                    const latestMsg = agentMessages[agentMessages.length - 1]
                    if (!latestMsg || Date.now() - latestMsg.timestamp > 3000) return null

                    const agents = ['Recon', 'Injection', 'XSS', 'Auth', 'SSRF', 'Report']
                    const activeIdx = agents.findIndex(a => latestMsg.from.includes(a))
                    if (activeIdx === -1) return null

                    const angle = (activeIdx * 2 * Math.PI) / agents.length - Math.PI / 2
                    const startX = 50 + 35 * Math.cos(angle)
                    const startY = 50 + 35 * Math.sin(angle)

                    return [1, 2, 3].map(i => (
                      <motion.div
                        key={`${latestMsg.timestamp}-${i}`}
                        initial={{ left: `${startX}%`, top: `${startY}%`, opacity: 1, scale: 1 }}
                        animate={{ left: '50%', top: '50%', opacity: 0, scale: 0.2 }}
                        transition={{ duration: 1, delay: i * 0.2, ease: "linear" }}
                        className="absolute w-1.5 h-1.5 z-10"
                        style={{ backgroundColor: getAgentColor(latestMsg.from) }}
                      />
                    ))
                  })()}
                </AnimatePresence>

                {/* Fixed agent positions in a circle */}
                {(() => {
                  const agents = ['Recon', 'Injection', 'XSS', 'Auth', 'SSRF', 'Report']
                  const centerX = 50
                  const centerY = 50
                  const radius = 35

                  const agentStates = agents.reduce((acc, agentName) => {
                    const messages = agentMessages.filter(m => m.from.includes(agentName))
                    const lastMsg = messages[messages.length - 1]
                    acc[agentName] = lastMsg || null
                    return acc
                  }, {} as Record<string, typeof agentMessages[0] | null>)

                  return agents.map((agentName, idx) => {
                    const angle = (idx * 2 * Math.PI) / agents.length - Math.PI / 2
                    const x = centerX + radius * Math.cos(angle)
                    const y = centerY + radius * Math.sin(angle)

                    const agentColor = getAgentColor(agentName + ' Analyzer')
                    const msg = agentStates[agentName]
                    const isActive = msg && agentMessages[agentMessages.length - 1]?.from === msg.from
                    const isThinking = msg && /beginning|analyzing|received/i.test(msg.message)
                    const isVuln = msg && /critical|high|confirmed/i.test(msg.message.toLowerCase())
                    const agentIsComplete = msg && /complete/i.test(msg.message)

                    return (
                      <div
                        key={agentName}
                        className="absolute"
                        style={{ left: `${x}%`, top: `${y}%`, transform: 'translate(-50%, -50%)' }}
                      >
                        {/* Vulnerability explosion effect */}
                        {isVuln && isActive && (
                          <div className="absolute -top-12 left-1/2 -translate-x-1/2 z-20">
                            {Array.from({ length: 8 }).map((_, i) => (
                              <div
                                key={i}
                                className="absolute w-1.5 h-1.5 bg-red-500 animate-ping"
                                style={{
                                  left: `${Math.cos((i * Math.PI) / 4) * 16}px`,
                                  top: `${Math.sin((i * Math.PI) / 4) * 16}px`,
                                  animationDelay: `${i * 0.1}s`
                                }}
                              />
                            ))}
                            <div className="relative w-8 h-8 flex items-center justify-center">
                              <span className="text-red-500 text-2xl animate-bounce">⚠</span>
                            </div>
                          </div>
                        )}

                        {/* Speech/Thought bubble */}
                        <AnimatePresence>
                          {msg && isActive && (
                            <motion.div
                              initial={{ scale: 0, opacity: 0, y: 10 }}
                              animate={{ scale: 1, opacity: 1, y: 0 }}
                              exit={{ scale: 0, opacity: 0, y: 10 }}
                              className="absolute -top-24 left-1/2 -translate-x-1/2 w-40 z-10"
                            >
                              {isThinking ? (
                                <div className="relative">
                                  <div className="absolute bottom-0 left-8 w-1 h-1 bg-white/60 rounded-full" />
                                  <div className="absolute bottom-1 left-10 w-1.5 h-1.5 bg-white/60 rounded-full" />
                                  <div className="w-full bg-[#0a0a0a]/95 border-2 border-[#1a1a1a] rounded-2xl p-2 text-center backdrop-blur-sm shadow-xl">
                                    <div className="font-terminal text-[9px] text-[#a1a1aa]">
                                      <span className="animate-pulse">thinking...</span>
                                    </div>
                                  </div>
                                </div>
                              ) : (
                                <div className="relative">
                                  <div className="absolute bottom-0 left-1/2 -translate-x-1/2 w-0 h-0 border-l-[6px] border-r-[6px] border-t-[10px] border-transparent border-t-[#1a1a1a]" />
                                  <div className="bg-[#0a0a0a]/95 border-2 border-[#1a1a1a] rounded-lg p-2 backdrop-blur-sm shadow-xl">
                                    <div className="font-terminal text-[8px] text-[#e4e4e7] leading-tight max-h-16 overflow-hidden">
                                      {msg.message.length > 80 ? msg.message.slice(0, 77) + '...' : msg.message}
                                    </div>
                                  </div>
                                </div>
                              )}
                            </motion.div>
                          )}
                        </AnimatePresence>

                        {/* 8-bit Robot Character */}
                        <motion.div
                          animate={{ y: [0, -2, 0] }}
                          transition={{ repeat: Infinity, duration: 2, ease: "easeInOut", delay: idx * 0.3 }}
                          className="relative"
                        >
                          <div className="absolute -top-4 left-1/2 -translate-x-1/2 whitespace-nowrap">
                            <div className="font-terminal text-[8px] px-1.5 py-0.5 rounded" style={{
                              color: agentColor,
                              backgroundColor: `${agentColor}10`,
                              border: `1px solid ${agentColor}30`
                            }}>
                              {agentName}
                            </div>
                          </div>

                          <div className={`grid grid-cols-16 grid-rows-16 gap-[0.5px] w-16 h-16 transition-all ${isActive ? 'scale-110 brightness-125' : 'scale-100 opacity-60'}`}
                            style={{ imageRendering: 'pixelated' }}>
                            <div className="col-start-8 col-span-2 row-start-1 row-span-2" style={{ backgroundColor: agentColor, opacity: 0.6 }} />
                            <div className="col-start-8 col-span-2 row-start-1" style={{ backgroundColor: agentColor }} />
                            <div className="col-start-5 col-span-8 row-start-3 row-span-4" style={{ backgroundColor: agentColor, opacity: 0.9 }} />
                            <div className="col-start-6 col-span-2 row-start-4 row-span-2 bg-black" />
                            <div className="col-start-11 col-span-2 row-start-4 row-span-2 bg-black" />
                            {isActive ? (
                              <>
                                <div className="col-start-6 col-span-7 row-start-4 h-[1px] bg-cyan-400/50 animate-scan-y" />
                                <div className="col-start-7 row-start-5 bg-cyan-400 animate-pulse" />
                                <div className="col-start-11 row-start-5 bg-cyan-400 animate-pulse" />
                              </>
                            ) : (
                              <div className="col-start-6 col-span-7 row-start-4 h-[2px] bg-black animate-blink" style={{ animationDelay: `${idx * 1.5}s` }} />
                            )}
                            <div className="col-start-4 col-span-10 row-start-7 row-span-5" style={{ backgroundColor: agentColor, opacity: 0.8 }} />
                            <div className="col-start-7 col-span-4 row-start-8 row-span-3 bg-[#131313]" />
                            <div className="col-start-2 col-span-2 row-start-8 row-span-4" style={{ backgroundColor: agentColor, opacity: 0.7 }} />
                            <div className="col-start-13 col-span-2 row-start-8 row-span-4" style={{ backgroundColor: agentColor, opacity: 0.7 }} />
                            <div className="col-start-2 col-span-2 row-start-12 row-span-2" style={{ backgroundColor: agentColor }} />
                            <div className="col-start-13 col-span-2 row-start-12 row-span-2" style={{ backgroundColor: agentColor }} />
                            <div className="col-start-5 col-span-3 row-start-12 row-span-4" style={{ backgroundColor: agentColor, opacity: 0.7 }} />
                            <div className="col-start-10 col-span-3 row-start-12 row-span-4" style={{ backgroundColor: agentColor, opacity: 0.7 }} />
                            <div className="col-start-4 col-span-4 row-start-15 row-span-2" style={{ backgroundColor: agentColor }} />
                            <div className="col-start-9 col-span-4 row-start-15 row-span-2" style={{ backgroundColor: agentColor }} />
                          </div>

                          {isActive && (
                            <div className="absolute -bottom-2 left-1/2 -translate-x-1/2">
                              <div className="flex justify-center gap-1">
                                <div className="w-1 h-1 bg-white animate-bounce" />
                                <div className="w-1 h-1 bg-white animate-bounce" style={{ animationDelay: '0.1s' }} />
                                <div className="w-1 h-1 bg-white animate-bounce" style={{ animationDelay: '0.2s' }} />
                              </div>
                            </div>
                          )}
                        </motion.div>
                      </div>
                    )
                  })
                })()}
              </>
            )}
          </div>}

          {/* Exploit Log — always visible at bottom */}
          <div className="h-32 shrink-0 border-t border-[#1a1a1a] p-3 overflow-y-auto">
            <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">EXPLOIT LOG</div>
            {exploits.length === 0 ? (
              <span className="font-terminal text-[10px] text-[#71717a]">no exploits attempted</span>
            ) : (
              exploits.slice(-20).reverse().map((exploit, i) => {
                const success = exploit.success
                return (
                  <div key={i} className="font-terminal text-[10px] mb-0.5">
                    {success ? (
                      <span className="text-green-400">✓</span>
                    ) : (
                      <span className="text-[#52525b]">✗</span>
                    )}
                    <span className="text-[#71717a]"> {exploit.method || 'POST'} </span>
                    <span className={success ? 'text-[#e4e4e7]' : 'text-[#71717a]'}>{exploit.endpoint}</span>
                    <span className="text-[#52525b]"> — </span>
                    <span className={success ? 'text-amber-500' : 'text-[#52525b]'}>{exploit.payload ? String(exploit.payload).slice(0, 30) : ''}</span>
                  </div>
                )
              })
            )}
          </div>
          </>
        </div>

        {/* Right Panel - Findings */}
        <div className="w-72 shrink-0 flex flex-col overflow-hidden">
          <div className="px-3 pt-3 flex-1 overflow-y-auto">
            <div className="flex items-center justify-between mb-3">
              <span className="font-terminal text-[10px] text-[#a1a1aa] tracking-widest">
                FINDINGS <span className="text-[#71717a]">({vulns.length})</span>
              </span>
              {vulns.length > 0 && (
                <div className="font-terminal text-[9px]">
                  {severityCounts.critical > 0 && <span className="text-red-400">{severityCounts.critical} CRIT</span>}
                  {severityCounts.high > 0 && <span className="text-orange-400 ml-1">{severityCounts.high} HIGH</span>}
                </div>
              )}
            </div>

            {vulns.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-center">
                <div className="font-terminal text-[10px] text-[#71717a] mb-1">NO FINDINGS</div>
                <div className="font-terminal text-[9px] text-[#52525b]">
                  {isRunning ? 'scan in progress...' : 'initialize a scan to begin'}
                </div>
              </div>
            ) : (
              vulns.slice().reverse().map((vuln, i) => {
                const severity = vuln.severity?.toLowerCase() || 'low'
                const severityClass =
                  severity === 'critical' ? 'bg-red-500/10 text-red-400 border-red-500/20' :
                    severity === 'high' ? 'bg-orange-500/10 text-orange-400 border-orange-500/20' :
                      severity === 'medium' ? 'bg-amber-500/10 text-amber-400 border-amber-500/20' :
                        'bg-blue-500/10 text-blue-400 border-blue-500/20'

                return (
                  <div key={i} className="mb-2 p-3 rounded bg-[#0e0e0e] border border-[#1a1a1a] slide-up hover:border-[#242424] cursor-default transition-colors">
                    <div className="flex items-center gap-2 mb-1.5">
                      <span className={`font-terminal text-[9px] px-1.5 py-0.5 rounded border uppercase ${severityClass}`}>
                        {severity}
                      </span>
                      <span className="font-terminal text-xs text-[#e4e4e7] font-medium">{vuln.vulnType}</span>
                    </div>
                    <div className="font-terminal text-[10px] text-[#a1a1aa] mb-1">
                      {vuln.method} {vuln.endpoint}
                    </div>
                    <div className="font-terminal text-[10px] text-[#71717a] leading-relaxed">
                      {vuln.proof ? vuln.proof.slice(0, 90) + (vuln.proof.length > 90 ? '...' : '') : ''}
                    </div>
                    <div className="mt-1.5 flex items-center justify-between">
                      {vuln.cwe && (
                        <span className="font-terminal text-[9px] text-[#52525b] border border-[#1a1a1a] px-1 rounded">{vuln.cwe}</span>
                      )}
                      <span className="font-terminal text-[9px] text-[#52525b]">{vuln.payload ? String(vuln.payload).slice(0, 20) : ''}</span>
                    </div>
                  </div>
                )
              })
            )}
          </div>

          {/* Live Exploitation — Sandbox Terminal */}
          <div className="border-t border-[#1a1a1a] shrink-0 h-48 flex flex-col">
            <div className="px-3 py-2 flex items-center gap-2 shrink-0">
              <div className={`w-1.5 h-1.5 rounded-full ${exploits.length > 0 ? 'bg-red-500 animate-pulse' : 'bg-[#27272a]'}`} />
              <span className="font-terminal text-[10px] text-[#a1a1aa] tracking-widest">LIVE EXPLOITATION</span>
              {exploits.length > 0 && (
                <span className="ml-auto font-terminal text-[9px] text-red-400">{exploits.length} attempts</span>
              )}
            </div>
            <div className="flex-1 min-h-0 overflow-hidden">
              <ExploitTerminal attempts={exploits} vulns={vulns} />
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
