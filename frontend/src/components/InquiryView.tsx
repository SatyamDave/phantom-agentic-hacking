import { useQuery } from 'convex/react'
import { api } from '../../convex/_generated/api'
import WorkerTopology from './WorkerTopology'
import EventFeed from './EventFeed'
import FindingsPanel from './FindingsPanel'
import RecommendationPanel from './RecommendationPanel'

interface Props {
  sessionId: string
  onBack: () => void
}

export default function InquiryView({ sessionId, onBack }: Props) {
  const session = useQuery(api.queries.getInquiry, { inquiryId: sessionId })
  const events = useQuery(api.queries.getInquirySignals, { inquiryId: sessionId }) || []

  const agentCount = new Set(events.map((e: any) => e.workerType)).size
  const isComplete = session?.status === 'complete'
  const isFailed = session?.status === 'failed'

  return (
    <div className="min-h-screen bg-parallel-bg flex flex-col">
      {/* Top bar */}
      <div className="border-b border-parallel-border px-4 py-3 flex items-center gap-4">
        <button
          onClick={onBack}
          className="text-parallel-muted hover:text-parallel-text text-sm font-sans transition-colors"
        >
          &larr; Back
        </button>
        <div className="flex-1 min-w-0">
          <h1 className="text-parallel-text text-sm font-semibold truncate font-sans">
            {session?.question || 'Loading...'}
          </h1>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          <span className="text-parallel-muted text-xs font-mono">
            {agentCount} agents
          </span>
          <StatusIndicator status={session?.status || 'running'} />
        </div>
      </div>

      {/* Main content */}
      <div className="flex-1 flex flex-col lg:flex-row gap-0 overflow-hidden">
        {/* Left: Agent Graph */}
        <div className="lg:w-[60%] h-[50vh] lg:h-auto p-3">
          <WorkerTopology events={events as any} />
        </div>

        {/* Right: Event Feed */}
        <div className="lg:w-[40%] h-[50vh] lg:h-auto p-3 pl-0">
          <EventFeed events={events as any} />
        </div>
      </div>

      {/* Bottom panels */}
      <div className="px-3 pb-3 space-y-3">
        <FindingsPanel events={events as any} />
        <RecommendationPanel events={events as any} />
      </div>

      {/* Error banner */}
      {isFailed && (
        <div className="mx-3 mb-3 p-3 rounded-lg bg-red-900/20 border border-red-500/30 text-red-400 text-sm font-sans">
          Research session failed. Check backend logs for details.
        </div>
      )}
    </div>
  )
}

function StatusIndicator({ status }: { status: string }) {
  if (status === 'running') {
    return (
      <div className="flex items-center gap-1.5">
        <div className="w-2 h-2 rounded-full bg-parallel-blue animate-pulse" />
        <span className="text-parallel-blue text-xs font-sans">Running</span>
      </div>
    )
  }
  if (status === 'complete') {
    return (
      <div className="flex items-center gap-1.5">
        <div className="w-2 h-2 rounded-full bg-parallel-green" />
        <span className="text-parallel-green text-xs font-sans">Complete</span>
      </div>
    )
  }
  return (
    <div className="flex items-center gap-1.5">
      <div className="w-2 h-2 rounded-full bg-parallel-red" />
      <span className="text-parallel-red text-xs font-sans">Failed</span>
    </div>
  )
}
