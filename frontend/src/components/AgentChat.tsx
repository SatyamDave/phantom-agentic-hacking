import { useEffect, useRef, useCallback, useState } from 'react'
import { getAgentId } from './AgentArena'

interface AgentMessage {
  from: string
  to: string
  message: string
  messageType: 'finding' | 'handoff' | 'request' | 'alert'
  timestamp: number
}

interface Props {
  messages: AgentMessage[]
}

const AGENT_COLORS: Record<string, string> = {
  recon: '#3b82f6',
  injection: '#f59e0b',
  xss: '#a855f7',
  auth: '#06b6d4',
  ssrf: '#f97316',
  idor: '#ec4899',
  architecture: '#10b981',
  headers: '#10b981',
  report: '#6366f1',
}

const MESSAGE_TYPE_STYLES: Record<string, { bg: string; text: string; label: string }> = {
  finding: { bg: 'bg-green-900/30', text: 'text-green-400', label: 'FINDING' },
  handoff: { bg: 'bg-blue-900/30', text: 'text-blue-400', label: 'HANDOFF' },
  request: { bg: 'bg-amber-900/30', text: 'text-amber-400', label: 'REQUEST' },
  alert: { bg: 'bg-red-900/30', text: 'text-red-400', label: 'ALERT' },
}

function getColor(name: string): string {
  return AGENT_COLORS[getAgentId(name)] || '#9ca3af'
}

function formatTime(ts: number): string {
  const d = new Date(ts)
  return d.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

export default function AgentChat({ messages }: Props) {
  const scrollRef = useRef<HTMLDivElement>(null)
  const [userScrolled, setUserScrolled] = useState(false)
  const lastLengthRef = useRef(0)

  const handleScroll = useCallback(() => {
    const el = scrollRef.current
    if (!el) return
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 60
    setUserScrolled(!atBottom)
  }, [])

  // Auto-scroll to bottom on new messages unless user scrolled up
  useEffect(() => {
    if (messages.length > lastLengthRef.current && !userScrolled) {
      scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: 'smooth' })
    }
    lastLengthRef.current = messages.length
  }, [messages.length, userScrolled])

  return (
    <div className="flex flex-col h-full">
      {/* Header */}
      <div className="px-3 py-2 border-b border-parallel-border flex items-center gap-2 shrink-0">
        <div className="w-2 h-2 rounded-full bg-parallel-purple"></div>
        <span className="text-xs text-parallel-muted uppercase tracking-wider">Agent Comms</span>
        <span className="text-xs text-parallel-muted ml-auto">{messages.length} messages</span>
      </div>

      {/* Messages */}
      <div
        ref={scrollRef}
        onScroll={handleScroll}
        className="flex-1 overflow-y-auto p-3 space-y-2 min-h-0"
      >
        {messages.length === 0 && (
          <div className="text-parallel-muted text-xs text-center py-8">
            Waiting for agent communication...
          </div>
        )}

        {messages.map((msg, i) => {
          const typeStyle = MESSAGE_TYPE_STYLES[msg.messageType] || MESSAGE_TYPE_STYLES.request
          const fromColor = getColor(msg.from)
          const toColor = getColor(msg.to)

          return (
            <div
              key={i}
              className="animate-slide-up"
              style={{ animationDelay: `${Math.min(i * 20, 200)}ms` }}
            >
              <div className="flex items-start gap-2 text-xs">
                {/* Timestamp */}
                <span className="text-parallel-muted shrink-0 font-mono text-[10px] mt-0.5">
                  {formatTime(msg.timestamp)}
                </span>

                {/* From agent dot + name */}
                <div className="flex items-center gap-1 shrink-0">
                  <div
                    className="w-2 h-2 rounded-full shrink-0"
                    style={{ backgroundColor: fromColor }}
                  />
                  <span className="font-semibold" style={{ color: fromColor }}>
                    {msg.from}
                  </span>
                </div>

                {/* Arrow */}
                <span className="text-parallel-muted shrink-0">→</span>

                {/* To agent */}
                <span className="font-medium shrink-0" style={{ color: toColor }}>
                  {msg.to}
                </span>

                {/* Message type badge */}
                <span className={`${typeStyle.bg} ${typeStyle.text} px-1.5 py-0.5 rounded text-[10px] font-bold uppercase shrink-0`}>
                  {typeStyle.label}
                </span>
              </div>

              {/* Message text */}
              <div className="text-parallel-text text-xs ml-[72px] mt-0.5 leading-relaxed opacity-90">
                {msg.message}
              </div>
            </div>
          )
        })}
      </div>

      {/* Scroll indicator */}
      {userScrolled && messages.length > 0 && (
        <button
          onClick={() => {
            scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: 'smooth' })
            setUserScrolled(false)
          }}
          className="mx-3 mb-2 py-1 text-xs text-center bg-parallel-border rounded text-parallel-muted hover:text-parallel-text transition-colors"
        >
          ↓ New messages
        </button>
      )}
    </div>
  )
}
