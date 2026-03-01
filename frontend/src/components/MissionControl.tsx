import { useQuery } from 'convex/react'
import { api } from '../../convex/_generated/api'
import { useState, useEffect, useMemo, useRef } from 'react'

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

export default function MissionControl({ scanId, targetUrl, isReplay, onBack }: Props) {
  const rawEvents = useQuery(api.queries.getScanEvents, { scanId })
  const events: ScanEvent[] = (rawEvents ?? []) as ScanEvent[]
  const scan = useQuery(api.queries.getScan, { scanId }) as { riskScore?: number; status?: string } | null

  const feedRef = useRef<HTMLDivElement>(null)

  // Derive data from events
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

  const getLastThoughtForAgent = (agentKey: string): string => {
    const agentNames: Record<string, string> = {
      'RECON': '[Recon]',
      'INJECTION': '[Injection]',
      'XSS': '[XSS]',
      'AUTH': '[Auth]',
      'SSRF/IDOR': '[SSRF]|[IDOR]',
      'REPORT': '[Report]',
    }
    const pattern = agentNames[agentKey]
    if (!pattern) return '—'

    for (let i = thoughts.length - 1; i >= 0; i--) {
      const thought = thoughts[i].thought
      if (pattern.includes('|')) {
        // Multiple patterns
        const patterns = pattern.split('|')
        if (patterns.some(p => thought.includes(p))) {
          return thought.replace(/^\[.*?\]\s*/, '').slice(0, 40)
        }
      } else {
        if (thought.includes(pattern)) {
          return thought.replace(/^\[.*?\]\s*/, '').slice(0, 40)
        }
      }
    }
    return '—'
  }

  // Auto-scroll agent comms feed
  useEffect(() => {
    if (feedRef.current) {
      feedRef.current.scrollTo({ top: feedRef.current.scrollHeight, behavior: 'smooth' })
    }
  }, [agentMessages.length])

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

  return (
    <div className="flex flex-col h-screen bg-[#080808]">
      {/* Top Bar */}
      <div className="h-11 shrink-0 border-b border-[#1a1a1a] flex items-center px-4 gap-4">
        {/* Left */}
        <div className="flex items-center gap-3">
          <button
            onClick={onBack}
            className="text-[#52525b] hover:text-white cursor-pointer font-terminal text-sm transition-colors"
          >
            ←
          </button>
          <div className="w-px h-4 bg-[#1a1a1a]" />
          <span className="font-terminal text-xs text-[#a1a1aa] truncate max-w-xs">{targetUrl}</span>
        </div>

        {/* Middle - Risk Score */}
        <div className="flex-1 flex justify-center">
          <div className="flex items-center gap-1">
            <span className="font-terminal text-xs text-[#52525b]">RISK&nbsp;</span>
            <span className="font-terminal text-sm font-semibold" style={{ color: riskColor }}>
              {latestRisk}
            </span>
            <span className="font-terminal text-xs text-[#52525b]">/100</span>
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
            <button
              onClick={() => window.open(`${API_BASE}/reports/${scanId}/download`)}
              className="font-terminal text-[10px] px-2.5 py-1 border border-[#1a1a1a] text-[#a1a1aa] hover:border-[#2a2a2a] hover:text-white rounded cursor-pointer transition-colors"
            >
              DOWNLOAD REPORT
            </button>
          )}
        </div>
      </div>

      {/* Main Content */}
      <div className="flex-1 flex overflow-hidden">
        {/* Left Sidebar */}
        <div className="w-56 shrink-0 border-r border-[#1a1a1a] flex flex-col overflow-hidden">
          {/* Agents Section */}
          <div className="px-3 pt-3 pb-3 border-b border-[#1a1a1a]">
            <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">AGENTS</div>

            {/* Recon */}
            <div className="flex items-start gap-2 mb-2">
              <div className={`w-1.5 h-1.5 rounded-full mt-1 shrink-0 ${isAgentActive('Recon') ? 'bg-green-500 pulse' : 'bg-[#27272a]'}`} />
              <div>
                <div className="font-terminal text-[10px] text-[#e4e4e7]">RECON</div>
                <div className="font-terminal text-[10px] text-[#71717a] truncate w-40">
                  {getLastThoughtForAgent('RECON')}
                </div>
              </div>
            </div>

            {/* Injection */}
            <div className="flex items-start gap-2 mb-2">
              <div className={`w-1.5 h-1.5 rounded-full mt-1 shrink-0 ${isAgentActive('Injection Analyzer') ? 'bg-green-500 pulse' : 'bg-[#27272a]'}`} />
              <div>
                <div className="font-terminal text-[10px] text-[#e4e4e7]">INJECTION</div>
                <div className="font-terminal text-[10px] text-[#71717a] truncate w-40">
                  {getLastThoughtForAgent('INJECTION')}
                </div>
              </div>
            </div>

            {/* XSS */}
            <div className="flex items-start gap-2 mb-2">
              <div className={`w-1.5 h-1.5 rounded-full mt-1 shrink-0 ${isAgentActive('XSS Analyzer') ? 'bg-green-500 pulse' : 'bg-[#27272a]'}`} />
              <div>
                <div className="font-terminal text-[10px] text-[#e4e4e7]">XSS</div>
                <div className="font-terminal text-[10px] text-[#71717a] truncate w-40">
                  {getLastThoughtForAgent('XSS')}
                </div>
              </div>
            </div>

            {/* Auth */}
            <div className="flex items-start gap-2 mb-2">
              <div className={`w-1.5 h-1.5 rounded-full mt-1 shrink-0 ${isAgentActive('Auth Analyzer') ? 'bg-green-500 pulse' : 'bg-[#27272a]'}`} />
              <div>
                <div className="font-terminal text-[10px] text-[#e4e4e7]">AUTH</div>
                <div className="font-terminal text-[10px] text-[#71717a] truncate w-40">
                  {getLastThoughtForAgent('AUTH')}
                </div>
              </div>
            </div>

            {/* SSRF/IDOR */}
            <div className="flex items-start gap-2 mb-2">
              <div className={`w-1.5 h-1.5 rounded-full mt-1 shrink-0 ${isAgentActive('SSRF Analyzer') || isAgentActive('IDOR Analyzer') ? 'bg-green-500 pulse' : 'bg-[#27272a]'}`} />
              <div>
                <div className="font-terminal text-[10px] text-[#e4e4e7]">SSRF/IDOR</div>
                <div className="font-terminal text-[10px] text-[#71717a] truncate w-40">
                  {getLastThoughtForAgent('SSRF/IDOR')}
                </div>
              </div>
            </div>

            {/* Report */}
            <div className="flex items-start gap-2 mb-2">
              <div className={`w-1.5 h-1.5 rounded-full mt-1 shrink-0 ${isAgentActive('Report Agent') ? 'bg-green-500 pulse' : 'bg-[#27272a]'}`} />
              <div>
                <div className="font-terminal text-[10px] text-[#e4e4e7]">REPORT</div>
                <div className="font-terminal text-[10px] text-[#71717a] truncate w-40">
                  {getLastThoughtForAgent('REPORT')}
                </div>
              </div>
            </div>
          </div>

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

          {/* Sandbox Placeholder */}
          <div className="border-t border-[#1a1a1a] px-3 py-3 shrink-0">
            <div className="font-terminal text-[10px] text-[#a1a1aa] mb-1.5 tracking-widest">SANDBOX</div>
            <div className="border border-dashed border-[#1a1a1a] rounded p-2 text-center">
              <div className="font-terminal text-[9px] text-[#71717a]">LIVE EXPLOIT</div>
              <div className="font-terminal text-[9px] text-[#52525b]">coming soon</div>
            </div>
          </div>
        </div>

        {/* Center Panel - Agent Communications */}
        <div className="flex-1 flex flex-col border-r border-[#1a1a1a]">
          {/* Agent Comms Header */}
          <div className="flex-1 overflow-y-auto p-4">
            <div className="flex items-center justify-between mb-3">
              <span className="font-terminal text-[10px] text-[#a1a1aa] tracking-widest">AGENT COMMUNICATIONS</span>
              {isRunning && (
                <span className="flex items-center gap-1.5 font-terminal text-[10px] text-red-400">
                  <span className="w-1.5 h-1.5 rounded-full bg-red-500 pulse" />
                  LIVE
                </span>
              )}
            </div>

            {/* Messages Feed */}
            <div ref={feedRef} className="space-y-1.5">
              {agentMessages.length === 0 ? (
                <div className="font-terminal text-[10px] text-[#71717a]">
                  awaiting agent communications<span className="blink">▊</span>
                </div>
              ) : (
                agentMessages.map((msg, i) => {
                  const time = new Date(msg.timestamp).toLocaleTimeString('en-US', { hour12: false })
                  const fromColor = getAgentColor(msg.from)
                  const borderClass = msg.messageType === 'alert' ? 'border-l-2 border-red-500/50 pl-2' : msg.messageType === 'finding' ? 'border-l-2 border-amber-500/50 pl-2' : 'pl-2'

                  return (
                    <div key={i} className={`mb-1.5 slide-up ${borderClass}`}>
                      <span className="font-terminal text-[10px] text-[#52525b]">[{time}]&nbsp;</span>
                      <span className="font-terminal text-[10px] font-medium" style={{ color: fromColor }}>{msg.from}</span>
                      <span className="font-terminal text-[10px] text-[#52525b]">&nbsp;→&nbsp;</span>
                      <span className="font-terminal text-[10px] text-[#71717a]">{msg.to}</span>
                      <span className="font-terminal text-[10px] text-[#a1a1aa]">:&nbsp;{msg.message}</span>
                    </div>
                  )
                })
              )}
            </div>
          </div>

          {/* Exploit Log */}
          <div className="h-36 shrink-0 border-t border-[#1a1a1a] p-3 overflow-y-auto">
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

          {/* Live Exploitation Placeholder */}
          <div className="border-t border-[#1a1a1a] px-3 py-3 shrink-0">
            <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">
              LIVE EXPLOITATION
            </div>
            <div className="border border-dashed border-[#1a1a1a] rounded p-3">
              <div className="font-terminal text-[9px] text-[#71717a] leading-relaxed">
                When a vulnerability is confirmed, an AI agent will<br />
                exploit it live in an isolated sandbox environment.
              </div>
              <div className="font-terminal text-[9px] text-[#52525b] mt-2">— coming next —</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
