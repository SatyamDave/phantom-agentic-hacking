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

export default function RecommendationPanel({ events }: Props) {
  const recommendation = events.find(
    (e) => e.workerType === 'synthesizer' && e.eventType === 'recommendation'
  )

  const analysis = events.find(
    (e) => e.workerType === 'analyst' && e.eventType === 'analysis'
  )

  const counterpoint = events.find(
    (e) => e.workerType === 'devils_advocate' && e.eventType === 'analysis'
  )

  if (!recommendation && !analysis) return null

  return (
    <div className="bg-parallel-surface rounded-lg border border-parallel-border overflow-hidden animate-fade-in">
      {/* Analysis Section */}
      {analysis && (
        <div className="p-4 border-b border-parallel-border">
          <div className="flex items-center gap-2 mb-2">
            <div className="w-2 h-2 rounded-full bg-purple-400" />
            <h3 className="text-purple-400 text-sm font-semibold font-sans">
              Analyst's Assessment
            </h3>
          </div>
          <p className="text-xs text-parallel-text/80 font-sans leading-relaxed whitespace-pre-wrap">
            {analysis.payload?.analysis || ''}
          </p>
        </div>
      )}

      {/* Devil's Advocate */}
      {counterpoint && (
        <div className="p-4 border-b border-parallel-border">
          <div className="flex items-center gap-2 mb-2">
            <div className="w-2 h-2 rounded-full bg-red-400" />
            <h3 className="text-red-400 text-sm font-semibold font-sans">
              Devil's Advocate
            </h3>
          </div>
          <p className="text-xs text-parallel-text/80 font-sans leading-relaxed whitespace-pre-wrap">
            {counterpoint.payload?.analysis || ''}
          </p>
        </div>
      )}

      {/* Final Recommendation */}
      {recommendation && (
        <div className="p-4 bg-gradient-to-br from-yellow-500/5 to-transparent">
          <div className="flex items-center gap-2 mb-2">
            <div className="w-2 h-2 rounded-full bg-yellow-400" />
            <h3 className="text-yellow-400 text-sm font-semibold font-sans">
              Final Recommendation
            </h3>
          </div>
          <div className="text-sm text-parallel-text font-sans leading-relaxed whitespace-pre-wrap">
            {recommendation.payload?.recommendation || ''}
          </div>
        </div>
      )}
    </div>
  )
}
