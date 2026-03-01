import { useState, useEffect, Component, type ReactNode } from 'react'
import { useQuery } from 'convex/react'
import { api } from '../convex/_generated/api'
import MissionControl from './components/MissionControl'
import SessionView from './components/SessionView'
import BreachPage from './components/BreachPage'
import PoCPage from './components/PoCPage'
import { Shield, Search, Terminal, Zap, AlertTriangle, Lock, Github, Radio } from 'lucide-react'
import { motion } from 'framer-motion'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

type Mode = 'home' | 'scan' | 'research' | 'breach' | 'poc'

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
      // Restore targetUrl from sessionStorage if page was refreshed
      const saved = sessionStorage.getItem(`scan_url_${urlScan}`)
      if (saved) setTargetUrl(saved)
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
      sessionStorage.setItem(`scan_url_${data.scanId}`, targetUrl)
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

  // Breach demo mode
  if (mode === 'breach' && scanId) {
    return (
      <BreachPage
        scanId={scanId}
        targetUrl={targetUrl || 'Target'}
        onBack={() => setMode('scan')}
      />
    )
  }

  // PoC replay mode
  if (mode === 'poc' && scanId) {
    return (
      <PoCPage
        scanId={scanId}
        targetUrl={targetUrl || 'Target'}
        onBack={() => setMode('scan')}
      />
    )
  }

  // Scan mode
  if (mode === 'scan' && scanId) {
    return (
      <MissionControl
        scanId={scanId}
        targetUrl={targetUrl || 'Target'}
        isReplay={false}
        onBack={() => { setMode('home'); setScanId(null) }}
        onBreachDemo={() => setMode('breach')}
        onPoCDemo={() => setMode('poc')}
      />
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
  return <CyberpunkHomePage
    onStartScan={startScan}
    onStartResearch={startResearch}
    targetUrl={targetUrl}
    setTargetUrl={setTargetUrl}
    isStarting={isStarting}
    sessions={sessions || []}
    onSelectSession={(sid) => { setSessionId(sid); setMode('research') }}
  />
}

// Mock agent messages
const AGENT_MESSAGES = [
  { from: 'SCOUT', to: 'ALL', message: 'Initiating crawl on target domain', color: '#3b82f6' },
  { from: 'SCOUT', to: 'ANALYST', message: 'Discovered 14 endpoints, 3 unauthenticated', color: '#3b82f6' },
  { from: 'ANALYST', to: 'SCOUT', message: 'Pull full response headers for /api/users', color: '#8b5cf6' },
  { from: 'ANALYST', to: 'ALL', message: 'SQL injection surface detected on search param', color: '#8b5cf6' },
  { from: 'DEVIL\'S ADVOCATE', to: 'ANALYST', message: 'Verify — could be WAF false positive', color: '#f59e0b' },
  { from: 'SCOUT', to: 'DEVIL\'S_ADVOCATE', message: 'Confirmed — bypass with Unicode encoding', color: '#3b82f6' },
  { from: 'ANALYST', to: 'SYNTHESIZER', message: 'Escalating to HIGH severity finding', color: '#8b5cf6' },
  { from: 'SYNTHESIZER', to: 'ALL', message: 'Finding documented — CVE pattern match: SQLi via param pollution', color: '#10b981' },
  { from: 'SCOUT', to: 'ALL', message: 'Moving to subdomain enumeration phase', color: '#3b82f6' },
  { from: 'ANALYST', to: 'SCOUT', message: 'Check for exposed .git directory', color: '#8b5cf6' },
  { from: 'SCOUT', to: 'ANALYST', message: '.git/config exposed — credentials possibly leaked', color: '#3b82f6' },
  { from: 'DEVIL\'S ADVOCATE', to: 'ALL', message: 'Cross-check against known benign configs before flagging', color: '#f59e0b' },
  { from: 'SYNTHESIZER', to: 'ALL', message: '3 findings queued for report. Confidence avg: 91%', color: '#10b981' },
]

interface CyberpunkHomePageProps {
  onStartScan: () => void
  onStartResearch: (q: string) => void
  targetUrl: string
  setTargetUrl: (url: string) => void
  isStarting: boolean
  sessions: any[]
  onSelectSession: (sid: string) => void
}

function CyberpunkHomePage({
  onStartScan,
  onStartResearch,
  targetUrl,
  setTargetUrl,
  isStarting,
  sessions,
  onSelectSession
}: CyberpunkHomePageProps) {
  const [messages, setMessages] = useState<typeof AGENT_MESSAGES>([])
  const [stats, setStats] = useState({ scans: 0, vulns: 0, agents: 0, avgTime: 0 })
  const [question, setQuestion] = useState('')
  const [scanMode, setScanMode] = useState<'passive' | 'active' | 'full'>('active')

  // Animate stats counting up
  useEffect(() => {
    const targets = { scans: 1247, vulns: 8392, agents: 23891, avgTime: 4.2 }
    const duration = 2000
    const steps = 60
    const interval = duration / steps

    let step = 0
    const timer = setInterval(() => {
      step++
      const progress = step / steps
      setStats({
        scans: Math.floor(targets.scans * progress),
        vulns: Math.floor(targets.vulns * progress),
        agents: Math.floor(targets.agents * progress),
        avgTime: parseFloat((targets.avgTime * progress).toFixed(1))
      })
      if (step >= steps) clearInterval(timer)
    }, interval)

    return () => clearInterval(timer)
  }, [])

  // Simulate agent feed
  useEffect(() => {
    let index = 0
    const timer = setInterval(() => {
      setMessages(prev => {
        const newMessages = [...prev, AGENT_MESSAGES[index % AGENT_MESSAGES.length]]
        return newMessages.slice(-8) // Keep last 8 messages
      })
      index++
    }, 2500)

    return () => clearInterval(timer)
  }, [])

  return (
    <div className="min-h-screen bg-[#09090b] text-white relative overflow-hidden">
      {/* Animated grid background */}
      <div className="fixed inset-0 bg-[linear-gradient(rgba(59,130,246,0.03)_1px,transparent_1px),linear-gradient(90deg,rgba(59,130,246,0.03)_1px,transparent_1px)] bg-[size:50px_50px] [mask-image:radial-gradient(ellipse_80%_50%_at_50%_50%,black,transparent)]" />

      {/* Gradient orbs */}
      <div className="fixed top-0 left-1/4 w-96 h-96 bg-blue-500/20 rounded-full blur-[128px] animate-pulse" />
      <div className="fixed bottom-0 right-1/4 w-96 h-96 bg-purple-500/20 rounded-full blur-[128px] animate-pulse" style={{ animationDelay: '1s' }} />

      <div className="relative z-10 max-w-7xl mx-auto px-6 py-12">
        {/* Header */}
        <motion.div
          initial={{ opacity: 0, y: -20 }}
          animate={{ opacity: 1, y: 0 }}
          className="text-center mb-8"
        >
          <div className="flex items-center justify-center gap-3 mb-4">
            <Shield className="w-10 h-10 text-cyan-400" />
            <h1 className="text-6xl font-black tracking-tighter bg-gradient-to-r from-cyan-400 via-blue-500 to-purple-600 bg-clip-text text-transparent">
              PHANTOM
            </h1>
          </div>
          <p className="text-gray-400 text-sm tracking-[0.3em] uppercase font-mono">
            Autonomous Multi-Agent Security Platform
          </p>
        </motion.div>

        {/* Stats Bar */}
        <motion.div
          initial={{ opacity: 0, scale: 0.95 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ delay: 0.2 }}
          className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8 bg-gradient-to-r from-gray-900/50 to-gray-800/50 backdrop-blur-xl border border-gray-800 rounded-2xl p-6"
        >
          <div className="text-center">
            <div className="text-3xl font-bold text-cyan-400 font-mono">{stats.scans.toLocaleString()}</div>
            <div className="text-xs text-gray-500 uppercase tracking-wider mt-1">Scans Completed</div>
          </div>
          <div className="text-center">
            <div className="text-3xl font-bold text-red-400 font-mono">{stats.vulns.toLocaleString()}</div>
            <div className="text-xs text-gray-500 uppercase tracking-wider mt-1">Vulns Found</div>
          </div>
          <div className="text-center">
            <div className="text-3xl font-bold text-purple-400 font-mono">{stats.agents.toLocaleString()}</div>
            <div className="text-xs text-gray-500 uppercase tracking-wider mt-1">Agents Deployed</div>
          </div>
          <div className="text-center">
            <div className="text-3xl font-bold text-green-400 font-mono">{stats.avgTime}</div>
            <div className="text-xs text-gray-500 uppercase tracking-wider mt-1">Avg Scan (min)</div>
          </div>
        </motion.div>

        {/* Main Grid */}
        <div className="grid lg:grid-cols-3 gap-6 mb-8">
          {/* Left Column - Agent Feed */}
          <motion.div
            initial={{ opacity: 0, x: -20 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ delay: 0.3 }}
            className="lg:col-span-2 bg-gradient-to-br from-gray-900/90 to-gray-800/50 backdrop-blur-xl border border-gray-800 rounded-2xl p-6 relative overflow-hidden"
          >
            {/* Scanline effect */}
            <div className="absolute inset-0 bg-[linear-gradient(transparent_50%,rgba(59,130,246,0.02)_50%)] bg-[length:100%_4px] pointer-events-none" />

            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-2">
                <Radio className="w-5 h-5 text-cyan-400 animate-pulse" />
                <h2 className="text-lg font-bold font-mono text-cyan-400">AGENT COMMUNICATIONS</h2>
              </div>
              <div className="flex gap-2">
                <div className="flex items-center gap-1.5">
                  <div className="w-2 h-2 rounded-full bg-blue-500 animate-pulse" />
                  <span className="text-xs text-gray-500">SCOUT</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <div className="w-2 h-2 rounded-full bg-purple-500 animate-pulse" style={{ animationDelay: '0.3s' }} />
                  <span className="text-xs text-gray-500">ANALYST</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <div className="w-2 h-2 rounded-full bg-amber-500 animate-pulse" style={{ animationDelay: '0.6s' }} />
                  <span className="text-xs text-gray-500">ADVOCATE</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <div className="w-2 h-2 rounded-full bg-green-500 animate-pulse" style={{ animationDelay: '0.9s' }} />
                  <span className="text-xs text-gray-500">SYNTH</span>
                </div>
              </div>
            </div>

            {/* Messages Feed */}
            <div className="space-y-2 font-mono text-sm h-64 overflow-y-auto scrollbar-thin scrollbar-track-gray-900 scrollbar-thumb-gray-700">
              {messages.map((msg, i) => (
                <motion.div
                  key={i}
                  initial={{ opacity: 0, x: -10 }}
                  animate={{ opacity: 1, x: 0 }}
                  className="flex items-start gap-2 p-2 rounded bg-gray-900/50 hover:bg-gray-900/70 transition-colors"
                >
                  <Terminal className="w-4 h-4 mt-0.5 shrink-0" style={{ color: msg.color }} />
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      <span className="font-bold" style={{ color: msg.color }}>{msg.from}</span>
                      <span className="text-gray-600">→</span>
                      <span className="text-gray-400 text-xs">{msg.to}</span>
                    </div>
                    <p className="text-gray-300 text-xs leading-relaxed">{msg.message}</p>
                  </div>
                </motion.div>
              ))}
            </div>
          </motion.div>

          {/* Right Column - Input Modules */}
          <div className="space-y-6">
            {/* Research Module */}
            <motion.div
              initial={{ opacity: 0, x: 20 }}
              animate={{ opacity: 1, x: 0 }}
              transition={{ delay: 0.4 }}
              className="bg-gradient-to-br from-blue-900/30 to-purple-900/30 backdrop-blur-xl border border-blue-500/30 rounded-2xl p-6"
            >
              <div className="flex items-center gap-2 mb-4">
                <Search className="w-5 h-5 text-blue-400" />
                <h3 className="text-sm font-bold text-blue-400 uppercase tracking-wider">Research Swarm</h3>
              </div>
              <input
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && question.trim() && onStartResearch(question.trim())}
                placeholder="Enter a research topic or question..."
                className="w-full bg-gray-900/50 border border-gray-700 rounded-lg px-4 py-3 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-blue-500 transition-colors mb-3"
              />
              <div className="flex gap-2 mb-4">
                {['Quick', 'Standard', 'Deep'].map(depth => (
                  <button key={depth} className="flex-1 px-3 py-1.5 text-xs bg-gray-800 hover:bg-gray-700 rounded-lg transition-colors border border-gray-700">
                    {depth}
                  </button>
                ))}
              </div>
              <button
                onClick={() => question.trim() && onStartResearch(question.trim())}
                disabled={!question.trim()}
                className="w-full bg-gradient-to-r from-blue-600 to-purple-600 hover:from-blue-700 hover:to-purple-700 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold px-4 py-3 rounded-lg transition-all text-sm flex items-center justify-center gap-2"
              >
                <Zap className="w-4 h-4" />
                Deploy Swarm →
              </button>
            </motion.div>

            {/* Security Scan Module */}
            <motion.div
              initial={{ opacity: 0, x: 20 }}
              animate={{ opacity: 1, x: 0 }}
              transition={{ delay: 0.5 }}
              className="bg-gradient-to-br from-red-900/30 to-orange-900/30 backdrop-blur-xl border border-red-500/30 rounded-2xl p-6"
            >
              <div className="flex items-center gap-2 mb-4">
                <Shield className="w-5 h-5 text-red-400" />
                <h3 className="text-sm font-bold text-red-400 uppercase tracking-wider">Security Scan</h3>
              </div>
              <div className="relative mb-3">
                <Lock className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500" />
                <input
                  type="url"
                  value={targetUrl}
                  onChange={(e) => setTargetUrl(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && onStartScan()}
                  placeholder="https://target.example.com"
                  className="w-full bg-gray-900/50 border border-gray-700 rounded-lg pl-10 pr-4 py-3 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-red-500 transition-colors font-mono"
                />
              </div>
              <div className="flex gap-2 mb-4">
                {(['passive', 'active', 'full'] as const).map(mode => (
                  <button
                    key={mode}
                    onClick={() => setScanMode(mode)}
                    className={`flex-1 px-2 py-1.5 text-xs rounded-lg transition-colors border capitalize ${
                      scanMode === mode
                        ? 'bg-red-600 border-red-500 text-white'
                        : 'bg-gray-800 border-gray-700 text-gray-400 hover:bg-gray-700'
                    }`}
                  >
                    {mode}
                  </button>
                ))}
              </div>
              <div className="flex items-start gap-2 mb-4 p-3 bg-yellow-900/20 border border-yellow-700/30 rounded-lg">
                <AlertTriangle className="w-4 h-4 text-yellow-500 shrink-0 mt-0.5" />
                <p className="text-xs text-yellow-200/80">Only scan systems you own or have explicit permission to test.</p>
              </div>
              <button
                onClick={onStartScan}
                disabled={isStarting || !targetUrl.trim()}
                className="w-full bg-gradient-to-r from-red-600 to-orange-600 hover:from-red-700 hover:to-orange-700 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold px-4 py-3 rounded-lg transition-all text-sm flex items-center justify-center gap-2"
              >
                <Terminal className="w-4 h-4" />
                {isStarting ? 'Initializing...' : 'Initialize Scan →'}
              </button>
            </motion.div>
          </div>
        </div>

        {/* Footer */}
        <motion.footer
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          transition={{ delay: 0.6 }}
          className="text-center text-gray-500 text-xs space-y-2"
        >
          <div className="flex items-center justify-center gap-2">
            <span>PHANTOM — AI Research & Security Platform</span>
            <span className="text-gray-700">|</span>
            <span>Built by Udaya, Satyam, Varun</span>
            <a href="https://github.com" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 hover:text-gray-400 transition-colors">
              <Github className="w-3 h-3" />
            </a>
          </div>
          <div className="flex items-center justify-center gap-4 text-gray-600">
            <a href="#" className="hover:text-gray-400 transition-colors">Docs</a>
            <a href="#" className="hover:text-gray-400 transition-colors">Privacy</a>
            <a href="#" className="hover:text-gray-400 transition-colors">Terms</a>
          </div>
        </motion.footer>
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
