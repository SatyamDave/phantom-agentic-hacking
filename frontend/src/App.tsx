import { useState, useEffect, Component, type ReactNode } from 'react'
import { useQuery } from 'convex/react'
import { api } from '../convex/_generated/api'
import MissionControl from './components/MissionControl'
import SessionView from './components/SessionView'
import BreachPage from './components/BreachPage'
import PoCPage from './components/PoCPage'
import FindingsPage from './components/FindingsPage'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

type Mode = 'home' | 'scan' | 'research' | 'breach' | 'poc' | 'findings'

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
  const scanRecord = useQuery(api.queries.getScan, scanId ? { scanId } : 'skip') as { targetUrl?: string } | null | undefined

  // Restore targetUrl from Convex scan record if not set locally
  useEffect(() => {
    if (!targetUrl && scanRecord?.targetUrl) {
      setTargetUrl(scanRecord.targetUrl)
    }
  }, [scanRecord, targetUrl])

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

  // Findings page
  if (mode === 'findings' && scanId) {
    return (
      <FindingsPage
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
        onFindings={() => setMode('findings')}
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

// Hacking code lines for the 8-bit agent animation
const HACK_LINES = [
  'nmap -sV -sC target.com -p 1-65535',
  'SELECT * FROM users WHERE 1=1--',
  'curl -X POST /api/auth -d "admin\' OR 1=1"',
  'ffuf -w wordlist.txt -u target.com/FUZZ',
  'sqlmap -u "target.com?id=1" --dump',
  'nikto -h target.com -ssl',
  'gobuster dir -u target.com -w common.txt',
  'hydra -l admin -P rockyou.txt target.com ssh',
  '> XSS payload reflected in response body',
  '> [CRITICAL] Auth bypass confirmed on /admin',
  'wfuzz -c -z file,payloads.txt target.com',
  '> S3 bucket listing enabled — 47 objects',
  'nuclei -u target.com -t cves/',
  '> SSTI: {{7*7}} evaluated to 49',
  'subfinder -d target.com -silent | httpx',
  '> [HIGH] IDOR on /api/users/{id}',
  'certutil -urlcache -split -f payload.exe',
  '> Extracting JWT secret from /api/debug...',
  'hashcat -m 0 hashes.txt rockyou.txt',
  '> Rate limit bypass via X-Forwarded-For',
]

// 8-bit pixel art agent (16x16 grid, rendered as SVG)
function PixelAgent({ className = '' }: { className?: string }) {
  return (
    <svg viewBox="0 0 16 18" className={className} shapeRendering="crispEdges">
      {/* Hair/hat */}
      <rect x="5" y="0" width="6" height="1" fill="#22c55e" />
      <rect x="4" y="1" width="8" height="1" fill="#22c55e" />
      <rect x="4" y="2" width="8" height="1" fill="#16a34a" />
      {/* Face */}
      <rect x="4" y="3" width="8" height="1" fill="#fbbf24" />
      <rect x="3" y="4" width="10" height="1" fill="#fbbf24" />
      <rect x="3" y="5" width="10" height="1" fill="#fbbf24" />
      {/* Eyes */}
      <rect x="5" y="4" width="2" height="1" fill="#080808" />
      <rect x="9" y="4" width="2" height="1" fill="#080808" />
      {/* Mouth */}
      <rect x="6" y="6" width="4" height="1" fill="#080808" />
      <rect x="3" y="6" width="10" height="1" fill="#fbbf24" />
      {/* Neck */}
      <rect x="6" y="7" width="4" height="1" fill="#fbbf24" />
      {/* Hoodie body */}
      <rect x="3" y="8" width="10" height="1" fill="#1a1a1a" />
      <rect x="2" y="9" width="12" height="1" fill="#1a1a1a" />
      <rect x="2" y="10" width="12" height="1" fill="#1a1a1a" />
      <rect x="2" y="11" width="12" height="1" fill="#111" />
      <rect x="3" y="12" width="10" height="1" fill="#111" />
      {/* Screen glow on hoodie */}
      <rect x="6" y="9" width="4" height="2" fill="#22c55e" opacity="0.3" />
      {/* Arms */}
      <rect x="1" y="9" width="1" height="3" fill="#fbbf24" />
      <rect x="14" y="9" width="1" height="3" fill="#fbbf24" />
      <rect x="0" y="11" width="2" height="1" fill="#fbbf24" />
      <rect x="14" y="11" width="2" height="1" fill="#fbbf24" />
      {/* Legs */}
      <rect x="4" y="13" width="3" height="1" fill="#27272a" />
      <rect x="9" y="13" width="3" height="1" fill="#27272a" />
      <rect x="4" y="14" width="3" height="1" fill="#27272a" />
      <rect x="9" y="14" width="3" height="1" fill="#27272a" />
      {/* Shoes */}
      <rect x="3" y="15" width="4" height="1" fill="#ef4444" />
      <rect x="9" y="15" width="4" height="1" fill="#ef4444" />
    </svg>
  )
}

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
}: CyberpunkHomePageProps) {
  const [hackLines, setHackLines] = useState<string[]>([])
  const [question, setQuestion] = useState('')
  const [scanMode, setScanMode] = useState<'passive' | 'active' | 'full'>('active')
  const [agentFrame, setAgentFrame] = useState(0)

  // Simulate hacking terminal
  useEffect(() => {
    let index = 0
    const timer = setInterval(() => {
      setHackLines(prev => {
        const next = [...prev, HACK_LINES[index % HACK_LINES.length]]
        return next.slice(-12)
      })
      index++
    }, 1800)
    return () => clearInterval(timer)
  }, [])

  // Agent idle animation (bob up and down)
  useEffect(() => {
    const timer = setInterval(() => {
      setAgentFrame(f => (f + 1) % 2)
    }, 600)
    return () => clearInterval(timer)
  }, [])

  return (
    <div className="min-h-screen bg-[#080808] text-[#e4e4e7] relative overflow-hidden">
      {/* Scanline overlay */}
      <div className="fixed inset-0 pointer-events-none opacity-[0.015]"
        style={{ backgroundImage: 'repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(255,255,255,0.03) 2px, rgba(255,255,255,0.03) 4px)' }}
      />

      {/* Top bar — matches MissionControl */}
      <div className="h-11 shrink-0 border-b border-[#1a1a1a] flex items-center px-4 gap-4">
        <div className="flex items-center gap-2">
          <div className="w-2 h-2 rounded-full bg-[#22c55e] pulse" />
          <span className="font-terminal text-xs text-[#a1a1aa] tracking-widest">PHANTOM</span>
        </div>
        <div className="w-px h-4 bg-[#1a1a1a]" />
        <span className="font-terminal text-[10px] text-[#52525b]">AUTONOMOUS SECURITY PLATFORM</span>
        <div className="flex-1" />
        <span className="font-terminal text-[10px] text-[#27272a]">v0.1.0</span>
      </div>

      <div className="relative z-10 max-w-5xl mx-auto px-6 pt-12 pb-8">
        {/* Hero section with 8-bit agent */}
        <div className="text-center mb-10">
          <div className="flex items-center justify-center gap-4 mb-4">
            <div style={{ transform: `translateY(${agentFrame === 1 ? -3 : 0}px)`, transition: 'transform 0.3s ease-in-out' }}>
              <PixelAgent className="w-16 h-16" />
            </div>
          </div>
          <h1 className="font-terminal text-4xl font-bold tracking-tight text-[#e4e4e7] mb-2">
            PHANTOM
          </h1>
          <p className="font-terminal text-xs text-[#52525b] tracking-[0.25em] uppercase">
            give it a url. watch it hack. get the report.
          </p>
        </div>

        {/* Main grid */}
        <div className="grid lg:grid-cols-5 gap-4 mb-8">

          {/* Left — Hacking terminal with agent */}
          <div className="lg:col-span-3 border border-[#1a1a1a] bg-[#0a0a0a] rounded-lg overflow-hidden">
            {/* Terminal header */}
            <div className="h-8 border-b border-[#1a1a1a] flex items-center px-3 gap-2">
              <div className="w-2 h-2 rounded-full bg-[#ef4444]" />
              <div className="w-2 h-2 rounded-full bg-[#f59e0b]" />
              <div className="w-2 h-2 rounded-full bg-[#22c55e]" />
              <span className="font-terminal text-[10px] text-[#52525b] ml-2">phantom@agent ~ %</span>
              <div className="flex-1" />
              <div className="flex items-center gap-1">
                <div className="w-1.5 h-1.5 rounded-full bg-[#22c55e] pulse" />
                <span className="font-terminal text-[10px] text-[#22c55e]">LIVE</span>
              </div>
            </div>

            {/* Terminal body with agent sitting at desk */}
            <div className="p-4 relative">
              {/* 8-bit scene: agent at desk */}
              <div className="flex items-end gap-3 mb-4 pb-3 border-b border-[#1a1a1a]">
                {/* Desk + monitor */}
                <div className="relative">
                  {/* Monitor */}
                  <div className="w-20 h-14 border-2 border-[#27272a] bg-[#0d0d0d] rounded-sm relative overflow-hidden">
                    <div className="p-1">
                      {hackLines.slice(-4).map((line, i) => (
                        <div key={i} className="font-terminal text-[4px] text-[#22c55e] truncate leading-[6px] opacity-80">
                          {line}
                        </div>
                      ))}
                    </div>
                    {/* Screen glow */}
                    <div className="absolute inset-0 bg-[#22c55e] opacity-[0.03]" />
                  </div>
                  {/* Monitor stand */}
                  <div className="w-4 h-2 bg-[#27272a] mx-auto" />
                  <div className="w-8 h-1 bg-[#27272a] mx-auto rounded-sm" />
                </div>

                {/* Agent sitting */}
                <div style={{ transform: `translateY(${agentFrame === 1 ? -1 : 0}px)`, transition: 'transform 0.3s ease-in-out' }}>
                  <PixelAgent className="w-10 h-10" />
                </div>

                {/* Keyboard */}
                <div className="self-end mb-1">
                  <div className="w-14 h-2 bg-[#1a1a1a] rounded-sm border border-[#27272a]" />
                </div>
              </div>

              {/* Scrolling hack output */}
              <div className="space-y-1 h-48 overflow-hidden">
                {hackLines.map((line, i) => (
                  <div
                    key={i}
                    className={`font-terminal text-[11px] leading-relaxed slide-up ${
                      line.startsWith('>')
                        ? line.includes('CRITICAL') ? 'text-[#ef4444]'
                        : line.includes('HIGH') ? 'text-[#f59e0b]'
                        : 'text-[#22c55e]'
                        : 'text-[#52525b]'
                    }`}
                  >
                    <span className="text-[#27272a] mr-2">{line.startsWith('>') ? '!' : '$'}</span>
                    {line}
                  </div>
                ))}
                <div className="font-terminal text-[11px] text-[#52525b]">
                  <span className="text-[#27272a] mr-2">$</span>
                  <span className="blink">_</span>
                </div>
              </div>
            </div>
          </div>

          {/* Right column — inputs */}
          <div className="lg:col-span-2 space-y-4">
            {/* Security Scan */}
            <div className="border border-[#1a1a1a] bg-[#0a0a0a] rounded-lg p-4">
              <div className="flex items-center gap-2 mb-3">
                <div className="w-1.5 h-1.5 rounded-full bg-[#ef4444]" />
                <span className="font-terminal text-[10px] text-[#a1a1aa] tracking-widest">SECURITY SCAN</span>
              </div>
              <input
                type="url"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && onStartScan()}
                placeholder="https://target.com"
                className="w-full bg-[#080808] border border-[#1a1a1a] rounded px-3 py-2.5 text-xs text-[#e4e4e7] placeholder-[#27272a] focus:outline-none focus:border-[#27272a] transition-colors font-terminal mb-3"
              />
              <div className="flex gap-1.5 mb-3">
                {(['passive', 'active', 'full'] as const).map(mode => (
                  <button
                    key={mode}
                    onClick={() => setScanMode(mode)}
                    className={`flex-1 px-2 py-1.5 font-terminal text-[10px] rounded transition-colors border capitalize ${
                      scanMode === mode
                        ? 'bg-[#ef4444] border-[#ef4444] text-white'
                        : 'bg-[#080808] border-[#1a1a1a] text-[#52525b] hover:border-[#27272a] hover:text-[#a1a1aa]'
                    }`}
                  >
                    {mode}
                  </button>
                ))}
              </div>
              <div className="flex items-start gap-2 mb-3 p-2 border border-[#1a1a1a] rounded bg-[#080808]">
                <span className="text-[#f59e0b] text-xs mt-px">!</span>
                <p className="font-terminal text-[10px] text-[#52525b] leading-relaxed">Only scan systems you own or have permission to test.</p>
              </div>
              <button
                onClick={onStartScan}
                disabled={isStarting || !targetUrl.trim()}
                className="w-full bg-[#ef4444] hover:bg-[#dc2626] disabled:opacity-30 disabled:cursor-not-allowed text-white font-terminal text-xs px-4 py-2.5 rounded transition-colors flex items-center justify-center gap-2"
              >
                {isStarting ? (
                  <>
                    <div className="w-3 h-3 border border-white/30 border-t-white rounded-full animate-spin" />
                    INITIALIZING...
                  </>
                ) : 'INITIALIZE SCAN'}
              </button>
            </div>

            {/* Research Swarm */}
            <div className="border border-[#1a1a1a] bg-[#0a0a0a] rounded-lg p-4">
              <div className="flex items-center gap-2 mb-3">
                <div className="w-1.5 h-1.5 rounded-full bg-[#3b82f6]" />
                <span className="font-terminal text-[10px] text-[#a1a1aa] tracking-widest">RESEARCH SWARM</span>
              </div>
              <input
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && question.trim() && onStartResearch(question.trim())}
                placeholder="Enter research query..."
                className="w-full bg-[#080808] border border-[#1a1a1a] rounded px-3 py-2.5 text-xs text-[#e4e4e7] placeholder-[#27272a] focus:outline-none focus:border-[#27272a] transition-colors font-terminal mb-3"
              />
              <button
                onClick={() => question.trim() && onStartResearch(question.trim())}
                disabled={!question.trim()}
                className="w-full bg-[#3b82f6] hover:bg-[#2563eb] disabled:opacity-30 disabled:cursor-not-allowed text-white font-terminal text-xs px-4 py-2.5 rounded transition-colors"
              >
                DEPLOY SWARM
              </button>
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="text-center border-t border-[#1a1a1a] pt-4 flex items-center justify-center gap-4">
          <span className="font-terminal text-[10px] text-[#27272a]">
            PHANTOM v0.1.0 — Built by Udaya, Satyam, Varun
          </span>
          <div className="flex items-center gap-1.5 px-2 py-0.5 rounded border border-[#1a1a1a]">
            <svg width="10" height="10" viewBox="0 0 24 24" fill="none">
              <path d="M12 2L2 7l10 5 10-5-10-5z" fill="#f97316" opacity="0.8"/>
              <path d="M2 17l10 5 10-5" stroke="#f97316" strokeWidth="2" fill="none" opacity="0.6"/>
              <path d="M2 12l10 5 10-5" stroke="#f97316" strokeWidth="2" fill="none" opacity="0.8"/>
            </svg>
            <span className="font-terminal text-[8px] text-[#52525b]">Real-time by</span>
            <span className="font-terminal text-[8px] text-[#f97316]">Convex</span>
          </div>
        </div>
      </div>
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
