import { useEffect, useRef } from 'react'

interface ScanEvent {
  type: string
  payload: any
  timestamp: number
}

interface Props {
  events: ScanEvent[]
}

const EVENT_CONFIG: Record<string, { icon: string; color: string; label: string }> = {
  endpoint_discovered: { icon: '>', color: 'text-parallel-green', label: 'Endpoint Found' },
  exploit_attempt: { icon: '!', color: 'text-parallel-amber', label: 'Exploit Attempt' },
  vuln_confirmed: { icon: '!', color: 'text-parallel-red', label: 'VULN CONFIRMED' },
  screenshot: { icon: '#', color: 'text-parallel-muted', label: 'Screenshot' },
  agent_thought: { icon: '*', color: 'text-blue-400', label: 'Agent' },
  risk_score_update: { icon: '~', color: 'text-parallel-amber', label: 'Risk Update' },
  scan_complete: { icon: '=', color: 'text-parallel-green', label: 'Scan Complete' },
}

function formatTime(ts: number): string {
  const d = new Date(ts)
  return d.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

function getEventDescription(event: ScanEvent): string {
  const p = event.payload
  switch (event.type) {
    case 'endpoint_discovered':
      return `${p.method || 'GET'} ${p.path || p.url || 'unknown'}`
    case 'exploit_attempt':
      return `Testing ${p.vulnType || 'vuln'} on ${p.endpoint || 'unknown'}`
    case 'vuln_confirmed':
      return `${(p.severity || '').toUpperCase()} ${p.vulnType || p.type || 'vuln'} at ${p.endpoint}`
    case 'agent_thought':
      return typeof p === 'string' ? p : p.thought || 'Thinking...'
    case 'risk_score_update':
      return `Risk score: ${p.score}/100`
    case 'scan_complete':
      return `Scan complete — ${p.vulnCount || 0} vulnerabilities found`
    case 'screenshot':
      return 'Browser screenshot captured'
    default:
      return JSON.stringify(p).slice(0, 80)
  }
}

export default function AttackTimeline({ events }: Props) {
  const bottomRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [events.length])

  return (
    <div className="h-full overflow-y-auto p-3 font-mono text-xs">
      {events.length === 0 && (
        <div className="text-parallel-muted animate-pulse">Waiting for scan events...</div>
      )}
      {events.map((event, i) => {
        const config = EVENT_CONFIG[event.type] || { icon: '?', color: 'text-parallel-muted', label: event.type }
        return (
          <div key={i} className="flex gap-2 mb-1.5 animate-slide-up">
            <span className="text-parallel-muted shrink-0">{formatTime(event.timestamp)}</span>
            <span className={`shrink-0 font-bold ${config.color}`}>[{config.icon}]</span>
            <span className={config.color}>
              {event.type === 'vuln_confirmed' ? (
                <strong>{getEventDescription(event)}</strong>
              ) : (
                getEventDescription(event)
              )}
            </span>
          </div>
        )
      })}
      <div ref={bottomRef} />
    </div>
  )
}
