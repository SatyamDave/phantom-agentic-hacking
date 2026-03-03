import { useEffect, useRef } from 'react'

interface AgentEvent {
  workerId: string
  workerType: string
  eventType: string
  payload: any
  timestamp: number
}

interface Props {
  events: AgentEvent[]
}

const AGENT_COLORS: Record<string, string> = {
  orchestrator: 'text-blue-400',
  scout_web: 'text-green-400',
  scout_news: 'text-green-400',
  scout_social: 'text-green-400',
  scout_academic: 'text-green-400',
  analyst: 'text-purple-400',
  devils_advocate: 'text-red-400',
  synthesizer: 'text-yellow-400',
}

const AGENT_LABELS: Record<string, string> = {
  orchestrator: 'Orchestrator',
  scout_web: 'Web Scout',
  scout_news: 'News Scout',
  scout_social: 'Social Scout',
  scout_academic: 'Academic Scout',
  analyst: 'Analyst',
  devils_advocate: "Devil's Advocate",
  synthesizer: 'Synthesizer',
}

const EVENT_ICONS: Record<string, string> = {
  agent_started: '\u25B6',
  thinking: '\u{1F4AD}',
  finding: '\u{1F4A1}',
  message_to: '\u2192',
  source_scraped: '\u{1F310}',
  analysis: '\u{1F4CA}',
  recommendation: '\u2B50',
  agent_complete: '\u2713',
  error: '\u2717',
}

export default function EventFeed({ events }: Props) {
  const scrollRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight
    }
  }, [events.length])

  function formatTime(ts: number) {
    const d = new Date(ts)
    return d.toLocaleTimeString('en-US', { hour12: false })
  }

  function getMessage(event: AgentEvent): string {
    const payload = event.payload || {}
    if (event.eventType === 'message_to') {
      const toLabel = AGENT_LABELS[payload.to] || payload.to
      return `\u2192 ${toLabel}: ${payload.message || ''}`
    }
    return payload.message || payload.summary || event.eventType
  }

  return (
    <div className="h-full flex flex-col bg-parallel-bg rounded-lg border border-parallel-border overflow-hidden">
      <div className="px-3 py-2 border-b border-parallel-border">
        <span className="text-parallel-muted text-xs uppercase tracking-wider font-sans">
          Event Feed
        </span>
      </div>
      <div ref={scrollRef} className="flex-1 overflow-y-auto p-3 space-y-1.5">
        {events.length === 0 && (
          <div className="text-parallel-muted text-sm text-center mt-8 font-sans">
            Events will appear here as agents work...
          </div>
        )}
        {events.map((event, i) => (
          <div key={i} className="flex items-start gap-2 text-xs animate-slide-up">
            <span className="text-parallel-muted font-mono shrink-0 mt-0.5">
              {formatTime(event.timestamp)}
            </span>
            <span className="shrink-0">{EVENT_ICONS[event.eventType] || '\u25CF'}</span>
            <span className={`font-semibold shrink-0 ${AGENT_COLORS[event.workerType] || 'text-parallel-muted'}`}>
              {AGENT_LABELS[event.workerType] || event.workerType}
            </span>
            <span className="text-parallel-text break-words font-sans">
              {getMessage(event)}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}
