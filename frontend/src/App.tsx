import { useState, useEffect, Component, type ReactNode } from 'react'
import { useQuery } from 'convex/react'
import { api } from '../convex/_generated/api'
import MissionControl from './components/MissionControl'
import SessionView from './components/SessionView'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

type Mode = 'home' | 'scan' | 'research'

class ErrorBoundary extends Component<{ children: ReactNode }, { error: string | null }> {
  state = { error: null as string | null }
  static getDerivedStateFromError(error: Error) {
    return { error: error.message }
  }
  render() {
    if (this.state.error) {
      return (
        <div className="min-h-screen bg-[#09090b] flex items-center justify-center text-white font-sans p-8">
          <div className="max-w-lg">
            <h1 className="text-xl font-bold text-red-400 mb-2">Something went wrong</h1>
            <pre className="text-sm text-gray-400 whitespace-pre-wrap">{this.state.error}</pre>
            <button onClick={() => { this.setState({ error: null }); window.location.reload() }}
              className="mt-4 px-4 py-2 bg-blue-600 rounded text-sm">Reload</button>
          </div>
        </div>
      )
    }
    return this.props.children
  }
}

function AppInner() {
  const [mode, setMode] = useState<Mode>('home')
  const [scanId, setScanId] = useState<string | null>(null)
  const [sessionId, setSessionId] = useState<string | null>(null)
  const [targetUrl, setTargetUrl] = useState('')
  const [isStarting, setIsStarting] = useState(false)

  const sessions = useQuery(api.queries.listSessions, {})

  // Deep linking
  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const urlSession = params.get('session')
    const urlScan = params.get('scanId')

    if (urlSession) {
      setSessionId(urlSession)
      setMode('research')
    } else if (urlScan) {
      setScanId(urlScan)
      setMode('scan')
    }
  }, [])

  // Update URL
  useEffect(() => {
    if (mode === 'research' && sessionId) {
      window.history.replaceState(null, '', `?session=${sessionId}`)
    } else if (mode === 'scan' && scanId) {
      window.history.replaceState(null, '', `?scanId=${scanId}`)
    } else if (mode === 'home') {
      window.history.replaceState(null, '', window.location.pathname)
    }
  }, [mode, sessionId, scanId])

  async function startScan() {
    if (!targetUrl.trim()) return
    setIsStarting(true)
    try {
      const res = await fetch(`${API_BASE}/scans`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: targetUrl, email: 'demo@example.com' }),
      })
      const data = await res.json()
      setScanId(data.scanId)
      setMode('scan')
    } catch (err) {
      console.error('Failed to start scan:', err)
    } finally {
      setIsStarting(false)
    }
  }

  async function startResearch(question: string) {
    try {
      const res = await fetch(`${API_BASE}/sessions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question }),
      })
      const data = await res.json()
      setSessionId(data.sessionId)
      setMode('research')
    } catch (err) {
      console.error('Failed to start research:', err)
    }
  }

  // Scan mode
  if (mode === 'scan' && scanId) {
    return (
      <div>
        <button
          onClick={() => { setMode('home'); setScanId(null) }}
          className="fixed top-4 left-4 z-50 text-parallel-muted hover:text-parallel-text text-sm font-sans bg-parallel-surface/80 backdrop-blur px-3 py-1.5 rounded-lg border border-parallel-border transition-colors"
        >
          &larr; Back
        </button>
        <MissionControl scanId={scanId} targetUrl={targetUrl || 'Target'} isReplay={false} />
      </div>
    )
  }

  // Research mode
  if (mode === 'research' && sessionId) {
    return (
      <SessionView
        sessionId={sessionId}
        onBack={() => { setMode('home'); setSessionId(null) }}
      />
    )
  }

  // Home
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
            AI-Powered Research & Security Platform
          </p>
        </div>

        {/* Research Section */}
        <div className="bg-parallel-surface border border-parallel-border rounded-xl p-6 shadow-lg shadow-black/20 mb-4">
          <div className="flex items-center gap-2 mb-3">
            <div className="w-2 h-2 rounded-full bg-parallel-blue" />
            <label className="text-parallel-text text-sm font-semibold font-sans">
              Research Swarm
            </label>
          </div>
          <ResearchInput onStart={startResearch} />
          <p className="text-parallel-muted text-xs mt-3 font-sans">
            Deploy AI scout agents to search, analyze, debate, and synthesize answers from across the web.
          </p>
        </div>

        {/* Pentest Section */}
        <div className="bg-parallel-surface border border-parallel-border rounded-xl p-6 shadow-lg shadow-black/20">
          <div className="flex items-center gap-2 mb-3">
            <div className="w-2 h-2 rounded-full bg-parallel-red" />
            <label className="text-parallel-text text-sm font-semibold font-sans">
              Security Scan
            </label>
          </div>
          <div className="flex gap-3">
            <input
              type="url"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://target.example.com"
              className="flex-1 bg-parallel-bg border border-parallel-border rounded-lg px-4 py-3 text-parallel-text font-mono text-sm focus:outline-none focus:border-parallel-red transition-colors placeholder:text-parallel-muted/50"
              onKeyDown={(e) => e.key === 'Enter' && startScan()}
            />
            <button
              onClick={startScan}
              disabled={isStarting || !targetUrl.trim()}
              className="bg-parallel-red hover:bg-red-600 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold px-6 py-3 rounded-lg transition-colors text-sm font-sans"
            >
              {isStarting ? 'Starting...' : 'Scan'}
            </button>
          </div>
          <p className="text-parallel-muted text-xs mt-3 font-sans">
            Autonomous black-box pentesting — crawl, analyze, and exploit vulnerabilities with zero source code.
          </p>
        </div>

        {/* Past Research Sessions */}
        {sessions && sessions.length > 0 && (
          <div className="mt-6">
            <h2 className="text-parallel-muted text-xs uppercase tracking-wider mb-3 font-sans">
              Recent Research Sessions
            </h2>
            <div className="space-y-2">
              {sessions.map((session) => (
                <button
                  key={session.sessionId}
                  onClick={() => { setSessionId(session.sessionId); setMode('research') }}
                  className="w-full text-left bg-parallel-surface border border-parallel-border rounded-lg px-4 py-3 hover:border-parallel-blue/50 transition-colors"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-parallel-text text-sm font-sans truncate mr-4">
                      {session.question}
                    </span>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className={`text-xs px-2 py-0.5 rounded-full border ${
                        session.status === 'complete'
                          ? 'bg-parallel-green/20 text-parallel-green border-parallel-green/30'
                          : session.status === 'failed'
                            ? 'bg-parallel-red/20 text-parallel-red border-parallel-red/30'
                            : 'bg-parallel-blue/20 text-parallel-blue border-parallel-blue/30'
                      }`}>
                        {session.status}
                      </span>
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
          Parallel — AI Research & Security Platform | Built by Udaya, Satyam, Varun
        </div>
      </div>
    </div>
  )
}

function ResearchInput({ onStart }: { onStart: (q: string) => void }) {
  const [question, setQuestion] = useState('')

  return (
    <div className="flex gap-3">
      <input
        type="text"
        value={question}
        onChange={(e) => setQuestion(e.target.value)}
        placeholder="What do you want to research?"
        className="flex-1 bg-parallel-bg border border-parallel-border rounded-lg px-4 py-3 text-parallel-text font-sans text-sm focus:outline-none focus:border-parallel-blue transition-colors placeholder:text-parallel-muted/50"
        onKeyDown={(e) => {
          if (e.key === 'Enter' && question.trim()) onStart(question.trim())
        }}
      />
      <button
        onClick={() => question.trim() && onStart(question.trim())}
        disabled={!question.trim()}
        className="bg-gradient-to-r from-parallel-blue to-parallel-purple hover:from-blue-600 hover:to-purple-600 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold px-6 py-3 rounded-lg transition-all text-sm font-sans"
      >
        Research
      </button>
    </div>
  )
}

function App() {
  return (
    <ErrorBoundary>
      <AppInner />
    </ErrorBoundary>
  )
}

export default App
