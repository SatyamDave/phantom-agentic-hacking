import { useQuery } from 'convex/react'
import { api } from '../../convex/_generated/api'
import { useState, useEffect, useMemo, useCallback } from 'react'
import Markdown from 'react-markdown'
import AgentArena, { getAgentId } from './AgentArena'
import AgentChat from './AgentChat'
import CriticalAlert from './CriticalAlert'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

interface ScanEvent {
  type: string
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  payload: any
  timestamp: number
}

interface Props {
  scanId: string
  targetUrl: string
  isReplay?: boolean
}

type Phase = 'recon' | 'analysis' | 'exploitation' | 'report' | 'complete'

const PHASES: { id: Phase; label: string }[] = [
  { id: 'recon', label: 'Recon' },
  { id: 'analysis', label: 'Analysis' },
  { id: 'exploitation', label: 'Exploitation' },
  { id: 'report', label: 'Report' },
]

export default function MissionControl({ scanId, targetUrl, isReplay }: Props) {
  const rawEvents = useQuery(api.queries.getScanEvents, { scanId })
  const events: ScanEvent[] = (rawEvents ?? []) as ScanEvent[]
  const scan = useQuery(api.queries.getScan, { scanId }) as { riskScore?: number } | null
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const [alertVuln, setAlertVuln] = useState<any>(null)
  const [showReport, setShowReport] = useState(false)
  const [report, setReport] = useState<string | null>(null)
  const [activeTab, setActiveTab] = useState<'vulns' | 'report'>('vulns')

  // Agent messages for arena + chat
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

  // Derive active/completed/vuln agents from events
  const { activeAgents, completedAgents, vulnAgents } = useMemo(() => {
    const active = new Set<string>()
    const completed = new Set<string>()
    const vuln = new Set<string>()

    for (const e of events) {
      if (e.type === 'agent_thought') {
        const thought = e.payload?.thought || ''
        const match = thought.match(/^\[(\w+)\]\s+(.+)/)
        if (match) {
          const agentName = match[1].toLowerCase()
          const action = match[2]
          if (action.includes('started') || action.includes('Analysis started')) {
            active.add(agentName)
          }
          if (action.includes('complete') || action.includes('Analysis complete')) {
            active.delete(agentName)
            completed.add(agentName)
          }
        }
        // Recon phases
        if (thought.includes('Initializing') || thought.includes('black-box recon')) {
          active.add('recon')
        }
        if (thought.includes('Launching') && thought.includes('parallel')) {
          active.delete('recon')
          completed.add('recon')
        }
        if (thought.includes('Generating report')) {
          active.add('report')
        }
      }
      if (e.type === 'agent_message') {
        const fromId = getAgentId(e.payload?.from || '')
        const toId = getAgentId(e.payload?.to || '')
        if (fromId) active.add(fromId)
        if (toId) active.add(toId)
      }
      if (e.type === 'vuln_confirmed') {
        const vulnType = (e.payload?.vulnType || '').toLowerCase()
        if (vulnType.includes('injection') || vulnType.includes('sql')) vuln.add('injection')
        if (vulnType.includes('xss')) vuln.add('xss')
        if (vulnType.includes('auth') || vulnType.includes('credential') || vulnType.includes('rate')) vuln.add('auth')
        if (vulnType.includes('ssrf')) vuln.add('ssrf')
        if (vulnType.includes('idor')) vuln.add('idor')
        if (vulnType.includes('hypothesized') || vulnType.includes('architecture') || vulnType.includes('tier') || vulnType.includes('boundary') || vulnType.includes('workflow')) vuln.add('architecture')
        if (vulnType.includes('inconsistent') || vulnType.includes('header')) vuln.add('headers')
      }
      if (e.type === 'scan_complete') {
        active.clear()
        completed.add('report')
      }
    }

    return { activeAgents: active, completedAgents: completed, vulnAgents: vuln }
  }, [events])

  // Derive current phase
  const currentPhase = useMemo((): Phase => {
    const isComplete = events.some(e => e.type === 'scan_complete')
    if (isComplete) return 'complete'

    const hasReport = events.some(e =>
      e.type === 'agent_thought' && (e.payload?.thought || '').includes('Generating report'))
    if (hasReport) return 'report'

    const hasAnalysis = events.some(e =>
      e.type === 'agent_thought' && (e.payload?.thought || '').includes('parallel'))
    if (hasAnalysis) return 'exploitation' // analysis and exploitation happen together

    const hasEndpoints = events.some(e => e.type === 'endpoint_discovered')
    if (hasEndpoints) return 'analysis'

    return 'recon'
  }, [events])

  const confirmedVulns = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'vuln_confirmed')
      .map((e: ScanEvent) => e.payload)
  }, [events])

  const endpoints = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'endpoint_discovered')
      .map((e: ScanEvent) => e.payload)
  }, [events])

  const riskScore = useMemo(() => {
    const scoreEvent = [...events]
      .filter((e: ScanEvent) => e.type === 'risk_score_update')
      .pop()
    return scoreEvent?.payload?.score ?? scan?.riskScore ?? 0
  }, [events, scan])

  const isComplete = events.some((e: ScanEvent) => e.type === 'scan_complete')

  // Fetch report when scan completes
  const fetchReport = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/scans/${scanId}`)
      const data = await res.json()
      if (data.report) setReport(data.report)
    } catch (e) {
      console.error('Failed to fetch report:', e)
    }
  }, [scanId])

  useEffect(() => {
    if (isComplete && !report) {
      fetchReport()
      setShowReport(true)
    }
  }, [isComplete, report, fetchReport])

  // Trigger critical alert on new high/critical vulns
  useEffect(() => {
    if (confirmedVulns.length === 0) return
    const latest = confirmedVulns[confirmedVulns.length - 1]
    if (latest.severity === 'critical' || latest.severity === 'high') {
      setAlertVuln(latest)
    }
  }, [confirmedVulns.length])

  return (
    <div className="min-h-screen bg-parallel-bg p-3 flex flex-col gap-3">
      {/* Sticky Header */}
      <header className="flex items-center justify-between px-4 py-2.5 bg-parallel-surface border border-parallel-border rounded-lg">
        <div className="flex items-center gap-4">
          <h1 className="text-xl font-bold text-parallel-red tracking-tight">PARALLEL</h1>
          <span className="text-parallel-border">|</span>
          <span className="text-parallel-text text-sm font-mono truncate max-w-[200px]">{targetUrl}</span>
        </div>

        {/* Phase Pipeline */}
        <div className="flex items-center gap-1">
          {PHASES.map((phase, i) => {
            const phaseIdx = PHASES.findIndex(p => p.id === currentPhase)
            const thisIdx = i
            const isDone = currentPhase === 'complete' || thisIdx < phaseIdx
            const isActive = thisIdx === phaseIdx && currentPhase !== 'complete'

            return (
              <div key={phase.id} className="flex items-center gap-1">
                {i > 0 && (
                  <span className={`text-xs ${isDone ? 'text-parallel-green' : 'text-parallel-border'}`}>→</span>
                )}
                <span className={`text-xs px-2 py-0.5 rounded font-medium transition-all ${
                  isDone
                    ? 'bg-parallel-green/20 text-parallel-green'
                    : isActive
                    ? 'bg-parallel-amber/20 text-parallel-amber animate-pulse'
                    : 'text-parallel-muted'
                }`}>
                  {isDone ? '✓ ' : ''}{phase.label}
                </span>
              </div>
            )
          })}
        </div>

        {/* Stats */}
        <div className="flex items-center gap-4">
          {isReplay && (
            <span className="text-xs bg-parallel-amber/20 text-parallel-amber px-2 py-1 rounded uppercase tracking-wider">
              Replay
            </span>
          )}
          <div className="flex items-center gap-2">
            <span className="text-parallel-muted text-xs">{endpoints.length} endpoints</span>
            <span className="text-parallel-border">|</span>
            <span className="text-parallel-muted text-xs">{confirmedVulns.length} vulns</span>
            <span className="text-parallel-border">|</span>
            <span className={`text-sm font-bold font-mono ${
              riskScore >= 60 ? 'text-parallel-red' :
              riskScore >= 30 ? 'text-parallel-amber' :
              riskScore > 0 ? 'text-parallel-green' :
              'text-parallel-muted'
            }`}>
              {riskScore}
            </span>
          </div>
          <span className={`text-xs px-2 py-1 rounded uppercase tracking-wider ${
            isComplete
              ? 'bg-parallel-green/20 text-parallel-green'
              : 'bg-parallel-amber/20 text-parallel-amber animate-pulse'
          }`}>
            {isComplete ? 'Complete' : 'Scanning'}
          </span>
        </div>
      </header>

      {/* Main 2-Panel Layout */}
      <div className="flex-1 flex gap-3 min-h-0">
        {/* Left: Agent Arena (60%) */}
        <div className="w-[60%] bg-parallel-surface border border-parallel-border rounded-lg overflow-hidden flex flex-col">
          <div className="px-3 py-2 border-b border-parallel-border flex items-center gap-2 shrink-0">
            <div className="w-2 h-2 rounded-full bg-parallel-blue"></div>
            <span className="text-xs text-parallel-muted uppercase tracking-wider">Agent Arena</span>
            <span className="text-xs text-parallel-muted ml-auto">
              {activeAgents.size} active / {completedAgents.size} done
            </span>
          </div>
          <div className="flex-1 min-h-0">
            <AgentArena
              messages={agentMessages}
              activeAgents={activeAgents}
              completedAgents={completedAgents}
              vulnAgents={vulnAgents}
            />
          </div>
        </div>

        {/* Right: Agent Chat (40%) */}
        <div className="w-[40%] bg-parallel-surface border border-parallel-border rounded-lg overflow-hidden flex flex-col">
          <AgentChat messages={agentMessages} />
        </div>
      </div>

      {/* Results Panel — visible when vulns found or scan complete */}
      {(confirmedVulns.length > 0 || isComplete) && (
        <div className={`bg-parallel-surface border border-parallel-border rounded-lg overflow-hidden transition-all ${
          showReport ? 'max-h-[500px]' : 'max-h-[200px]'
        }`}>
          {/* Tab header */}
          <div className="px-4 py-2 border-b border-parallel-border flex items-center gap-4">
            <button
              onClick={() => { setActiveTab('vulns'); setShowReport(true) }}
              className={`text-xs uppercase tracking-wider font-medium transition-colors ${
                activeTab === 'vulns' ? 'text-parallel-red' : 'text-parallel-muted hover:text-parallel-text'
              }`}
            >
              Vulnerabilities ({confirmedVulns.length})
            </button>
            {isComplete && (
              <>
                <button
                  onClick={() => { setActiveTab('report'); setShowReport(true) }}
                  className={`text-xs uppercase tracking-wider font-medium transition-colors ${
                    activeTab === 'report' ? 'text-parallel-blue' : 'text-parallel-muted hover:text-parallel-text'
                  }`}
                >
                  Report
                </button>
                <a
                  href={`${API_BASE}/reports/${scanId}/download`}
                  download
                  className="text-xs uppercase tracking-wider font-medium text-parallel-muted hover:text-parallel-green transition-colors flex items-center gap-1"
                >
                  ↓ Download .md
                </a>
              </>
            )}
            <button
              onClick={() => setShowReport(!showReport)}
              className="ml-auto text-parallel-muted hover:text-parallel-text text-xs transition-colors"
            >
              {showReport ? '▼ Collapse' : '▲ Expand'}
            </button>
          </div>

          {showReport && (
            <div className="p-4 overflow-y-auto max-h-[450px]">
              {activeTab === 'vulns' && (
                <div className="space-y-2">
                  {confirmedVulns.length === 0 ? (
                    <span className="text-parallel-muted text-xs">No vulnerabilities confirmed.</span>
                  ) : (
                    confirmedVulns.map((v: any, i: number) => (
                      <div key={i} className="flex items-start gap-3 p-3 bg-parallel-bg rounded-lg border border-parallel-border">
                        <span className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded shrink-0 mt-0.5 ${
                          v.severity === 'critical' ? 'bg-red-900/40 text-red-400' :
                          v.severity === 'high' ? 'bg-red-900/20 text-red-400' :
                          v.severity === 'medium' ? 'bg-amber-900/20 text-amber-400' :
                          'bg-gray-800 text-gray-400'
                        }`}>
                          {v.severity}
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="text-parallel-text text-sm font-medium">
                            {v.vulnType || v.type}
                          </div>
                          <div className="text-parallel-muted text-xs font-mono mt-0.5">
                            {v.method} {v.endpoint}
                          </div>
                          {v.proof && (
                            <div className="text-parallel-muted text-xs mt-1 opacity-70">
                              {v.proof}
                            </div>
                          )}
                        </div>
                        {v.cwe && (
                          <span className="text-[10px] text-parallel-muted font-mono shrink-0">{v.cwe}</span>
                        )}
                      </div>
                    ))
                  )}
                </div>
              )}

              {activeTab === 'report' && (
                <div className="report-content">
                  {report ? (
                    <Markdown
                      components={{
                        h1: ({ children }) => <h1 className="text-xl font-bold text-parallel-text mb-4 pb-2 border-b border-parallel-border">{children}</h1>,
                        h2: ({ children }) => <h2 className="text-lg font-semibold text-parallel-text mt-6 mb-3 pb-1 border-b border-parallel-border/50">{children}</h2>,
                        h3: ({ children }) => <h3 className="text-sm font-semibold text-parallel-text mt-4 mb-2">{children}</h3>,
                        h4: ({ children }) => {
                          const text = String(children)
                          const isCritical = text.includes('🔴')
                          const isHigh = text.includes('🟠')
                          return <h4 className={`text-sm font-semibold mt-4 mb-2 ${isCritical ? 'text-red-400' : isHigh ? 'text-orange-400' : 'text-parallel-text'}`}>{children}</h4>
                        },
                        p: ({ children }) => <p className="text-xs text-parallel-text/85 leading-relaxed mb-2">{children}</p>,
                        strong: ({ children }) => <strong className="text-parallel-text font-semibold">{children}</strong>,
                        code: ({ children, className }) => {
                          const isBlock = className?.includes('language-')
                          if (isBlock) {
                            return <code className="block bg-parallel-bg rounded p-3 text-xs font-mono text-parallel-amber mb-2 overflow-x-auto">{children}</code>
                          }
                          return <code className="bg-parallel-bg px-1.5 py-0.5 rounded text-xs font-mono text-parallel-amber">{children}</code>
                        },
                        pre: ({ children }) => <pre className="bg-parallel-bg rounded-lg p-3 mb-3 overflow-x-auto border border-parallel-border">{children}</pre>,
                        table: ({ children }) => <table className="w-full text-xs mb-3 border-collapse">{children}</table>,
                        thead: ({ children }) => <thead className="border-b border-parallel-border">{children}</thead>,
                        th: ({ children }) => <th className="text-left py-1.5 px-2 text-parallel-muted font-medium text-[11px] uppercase tracking-wider">{children}</th>,
                        td: ({ children }) => <td className="py-1.5 px-2 text-parallel-text/85 border-b border-parallel-border/30">{children}</td>,
                        ul: ({ children }) => <ul className="list-disc list-inside text-xs text-parallel-text/85 mb-2 space-y-0.5">{children}</ul>,
                        ol: ({ children }) => <ol className="list-decimal list-inside text-xs text-parallel-text/85 mb-2 space-y-1">{children}</ol>,
                        li: ({ children }) => <li className="leading-relaxed">{children}</li>,
                        blockquote: ({ children }) => <blockquote className="border-l-2 border-parallel-amber/50 pl-3 my-2 text-xs text-parallel-muted italic">{children}</blockquote>,
                        hr: () => <hr className="border-parallel-border/50 my-4" />,
                        a: ({ href, children }) => <a href={href} target="_blank" rel="noopener noreferrer" className="text-parallel-blue underline hover:text-parallel-text transition-colors">{children}</a>,
                      }}
                    >
                      {report}
                    </Markdown>
                  ) : (
                    <span className="text-parallel-muted text-xs">Loading report...</span>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Critical Alert Overlay */}
      {alertVuln && (
        <CriticalAlert vuln={alertVuln} onDismiss={() => setAlertVuln(null)} />
      )}
    </div>
  )
}
