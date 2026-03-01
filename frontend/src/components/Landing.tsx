import { useState } from 'react'
import { useQuery } from 'convex/react'
import { api } from '../../convex/_generated/api'

interface Props {
  onStartSession: (question: string) => void
  onSelectSession: (sessionId: string) => void
}

export default function Landing({ onStartSession, onSelectSession }: Props) {
  const [question, setQuestion] = useState('')
  const [isStarting, setIsStarting] = useState(false)
  const sessions = useQuery(api.queries.listSessions, {})

  async function handleStart() {
    if (!question.trim() || isStarting) return
    setIsStarting(true)
    try {
      onStartSession(question.trim())
    } finally {
      setIsStarting(false)
    }
  }

  return (
    <div className="min-h-screen bg-parallel-bg flex flex-col items-center justify-center px-4">
      <div className="w-full max-w-2xl">
        {/* Header */}
        <div className="text-center mb-12">
          <h1 className="text-5xl font-bold mb-3 tracking-tight font-sans">
            <span className="bg-gradient-to-r from-parallel-blue to-parallel-purple bg-clip-text text-transparent">
              PARALLEL
            </span>
          </h1>
          <p className="text-parallel-muted text-sm tracking-widest uppercase font-sans">
            AI-Powered Parallel Research Swarm
          </p>
        </div>

        {/* Search Input */}
        <div className="bg-parallel-surface border border-parallel-border rounded-xl p-6 shadow-lg shadow-black/20">
          <label className="block text-parallel-muted text-xs uppercase tracking-wider mb-2 font-sans">
            Research Question
          </label>
          <div className="flex gap-3">
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="What do you want to research?"
              className="flex-1 bg-parallel-bg border border-parallel-border rounded-lg px-4 py-3 text-parallel-text font-sans text-sm focus:outline-none focus:border-parallel-blue transition-colors placeholder:text-parallel-muted/50"
              onKeyDown={(e) => e.key === 'Enter' && handleStart()}
            />
            <button
              onClick={handleStart}
              disabled={isStarting || !question.trim()}
              className="bg-gradient-to-r from-parallel-blue to-parallel-purple hover:from-blue-600 hover:to-purple-600 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold px-6 py-3 rounded-lg transition-all text-sm font-sans"
            >
              {isStarting ? 'Starting...' : 'Research'}
            </button>
          </div>
          <p className="text-parallel-muted text-xs mt-3 font-sans">
            Parallel deploys AI scout agents to search, analyze, debate, and synthesize answers from across the web.
          </p>
        </div>

        {/* Past Sessions */}
        {sessions && sessions.length > 0 && (
          <div className="mt-8">
            <h2 className="text-parallel-muted text-xs uppercase tracking-wider mb-3 font-sans">
              Recent Sessions
            </h2>
            <div className="space-y-2">
              {sessions.map((session) => (
                <button
                  key={session.sessionId}
                  onClick={() => onSelectSession(session.sessionId)}
                  className="w-full text-left bg-parallel-surface border border-parallel-border rounded-lg px-4 py-3 hover:border-parallel-blue/50 transition-colors group"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-parallel-text text-sm font-sans truncate mr-4">
                      {session.question}
                    </span>
                    <div className="flex items-center gap-2 shrink-0">
                      <StatusBadge status={session.status} />
                      <span className="text-parallel-muted text-xs font-mono">
                        {new Date(session.createdAt).toLocaleDateString()}
                      </span>
                    </div>
                  </div>
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Footer */}
        <div className="text-center mt-10 text-parallel-muted text-xs font-sans">
          Parallel — AI Research Swarm | Built by Udaya, Satyam, Varun
        </div>
      </div>
    </div>
  )
}

function StatusBadge({ status }: { status: string }) {
  const colors: Record<string, string> = {
    running: 'bg-parallel-blue/20 text-parallel-blue border-parallel-blue/30',
    complete: 'bg-parallel-green/20 text-parallel-green border-parallel-green/30',
    failed: 'bg-parallel-red/20 text-parallel-red border-parallel-red/30',
  }
  return (
    <span className={`text-xs px-2 py-0.5 rounded-full border ${colors[status] || colors.running}`}>
      {status}
    </span>
  )
}
