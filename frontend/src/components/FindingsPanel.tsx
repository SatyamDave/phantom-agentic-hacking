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

const SOURCE_COLORS: Record<string, string> = {
  scout_web: 'border-green-500/30 bg-green-500/5',
  scout_news: 'border-blue-500/30 bg-blue-500/5',
  scout_social: 'border-purple-500/30 bg-purple-500/5',
  scout_academic: 'border-yellow-500/30 bg-yellow-500/5',
}

const SOURCE_LABELS: Record<string, string> = {
  scout_web: 'Web',
  scout_news: 'News',
  scout_social: 'Social',
  scout_academic: 'Academic',
}

export default function FindingsPanel({ events }: Props) {
  const findings = events.filter((e) => e.eventType === 'finding')
  const sources = events.filter((e) => e.eventType === 'source_scraped')

  if (findings.length === 0 && sources.length === 0) return null

  return (
    <div className="bg-parallel-surface rounded-lg border border-parallel-border overflow-hidden animate-fade-in">
      <div className="px-4 py-3 border-b border-parallel-border">
        <h3 className="text-parallel-text text-sm font-semibold font-sans">
          Scout Findings
        </h3>
        <p className="text-parallel-muted text-xs mt-0.5 font-sans">
          {sources.length} sources scraped across {findings.length} scouts
        </p>
      </div>
      <div className="p-4 grid grid-cols-1 md:grid-cols-2 gap-3">
        {findings.map((finding, i) => (
          <div
            key={i}
            className={`rounded-lg border p-3 ${SOURCE_COLORS[finding.workerType] || 'border-parallel-border bg-parallel-bg'}`}
          >
            <div className="flex items-center gap-2 mb-2">
              <span className="text-xs font-semibold text-parallel-text font-sans">
                {SOURCE_LABELS[finding.workerType] || finding.workerType}
              </span>
              <span className="text-xs text-parallel-muted font-sans">
                {finding.payload?.sources_count || 0} sources
              </span>
            </div>
            <p className="text-xs text-parallel-text/80 font-sans leading-relaxed">
              {finding.payload?.summary || finding.payload?.message || 'Processing...'}
            </p>
          </div>
        ))}
      </div>
    </div>
  )
}
