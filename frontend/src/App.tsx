import { useState, useEffect, useMemo, Component, type ReactNode } from 'react'
import { useQuery } from 'convex/react'
import { api } from '../convex/_generated/api'
import OperationsCenter from './components/OperationsCenter'
import InquiryView from './components/InquiryView'
import IncidentView from './components/IncidentView'
import DemonstrationView from './components/DemonstrationView'
import DiscoveriesView from './components/DiscoveriesView'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

type SubView = 'main' | 'breach' | 'poc' | 'findings'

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

function timeAgo(ts: number): string {
  const diff = Date.now() - ts
  const mins = Math.floor(diff / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins}m ago`
  const hrs = Math.floor(mins / 60)
  if (hrs < 24) return `${hrs}h ago`
  const days = Math.floor(hrs / 24)
  return `${days}d ago`
}

function getHostname(url: string): string {
  try { return new URL(url).hostname } catch { return url }
}

function AppInner() {
  const [scanId, setScanId] = useState<string | null>(null)
  const [targetUrl, setTargetUrl] = useState('')
  const [subView, setSubView] = useState<SubView>('main')
  const [isStarting, setIsStarting] = useState(false)
  const [newScanUrl, setNewScanUrl] = useState('')
  const [showNewScan, setShowNewScan] = useState(false)

  // Convex queries
  const scans = useQuery(api.queries.listAssessments, {}) as any[] | undefined
  const scanRecord = useQuery(api.queries.getAssessment, scanId ? { assessmentId: scanId } : 'skip') as { targetUrl?: string; status?: string } | null | undefined

  // Restore targetUrl from Convex
  useEffect(() => {
    if (scanRecord?.targetUrl) {
      setTargetUrl(scanRecord.targetUrl)
    }
  }, [scanRecord])

  // Deep linking on mount
  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const urlScan = params.get('scanId')
    if (urlScan) {
      setScanId(urlScan)
    }
  }, [])

  // Update URL when scan changes
  useEffect(() => {
    if (scanId) {
      window.history.replaceState(null, '', `?scanId=${scanId}`)
    } else {
      window.history.replaceState(null, '', window.location.pathname)
    }
  }, [scanId])

  // Group scans by status
  const { running, completed, failed } = useMemo(() => {
    const r: any[] = [], c: any[] = [], f: any[] = []
    ;(scans || []).forEach((s: any) => {
      if (s.status === 'running') r.push(s)
      else if (s.status === 'failed') f.push(s)
      else c.push(s)
    })
    return { running: r, completed: c, failed: f }
  }, [scans])

  function selectScan(id: string) {
    setScanId(id)
    setSubView('main')
  }

  async function startScan(url?: string) {
    const scanUrl = url || newScanUrl
    if (!scanUrl.trim()) return
    setIsStarting(true)
    try {
      const res = await fetch(`${API_BASE}/scans`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: scanUrl, email: 'demo@example.com' }),
      })
      const data = await res.json()
      setScanId(data.scanId)
      setTargetUrl(scanUrl)
      setSubView('main')
      setNewScanUrl('')
      setShowNewScan(false)
    } catch (err) {
      console.error('Failed to start scan:', err)
    } finally {
      setIsStarting(false)
    }
  }

  // ── Render ────────────────────────────────────────────────────────────
  return (
    <div className="flex h-screen bg-[#080808] overflow-hidden">

      {/* ════════════════════ SIDEBAR ════════════════════ */}
      <div className="w-56 shrink-0 border-r border-[#1a1a1a] flex flex-col bg-[#060606]">

        {/* Sidebar Header */}
        <div className="h-12 shrink-0 border-b border-[#1a1a1a] flex items-center px-3 gap-2">
          <div className="w-2 h-2 rounded-full bg-[#22c55e] animate-pulse" />
          <span className="font-terminal text-xs text-[#e4e4e7] tracking-widest font-bold">PHANTOM</span>
        </div>

        {/* New Scan Button / Input */}
        <div className="shrink-0 border-b border-[#1a1a1a] p-2">
          {showNewScan ? (
            <div className="space-y-1.5">
              <input
                type="url"
                value={newScanUrl}
                onChange={(e) => setNewScanUrl(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') startScan()
                  if (e.key === 'Escape') { setShowNewScan(false); setNewScanUrl('') }
                }}
                placeholder="https://target.com"
                autoFocus
                className="w-full bg-[#080808] border border-[#27272a] rounded px-2 py-1.5 text-[10px] text-[#e4e4e7] placeholder-[#3f3f46] focus:outline-none focus:border-[#ef4444] transition-colors font-terminal"
              />
              <div className="flex gap-1">
                <button
                  onClick={() => startScan()}
                  disabled={isStarting || !newScanUrl.trim()}
                  className="flex-1 bg-[#ef4444] hover:bg-[#dc2626] disabled:opacity-30 text-white font-terminal text-[9px] px-2 py-1 rounded transition-colors"
                >
                  {isStarting ? 'STARTING...' : 'SCAN'}
                </button>
                <button
                  onClick={() => { setShowNewScan(false); setNewScanUrl('') }}
                  className="px-2 py-1 border border-[#1a1a1a] text-[#52525b] hover:text-white font-terminal text-[9px] rounded transition-colors"
                >
                  ESC
                </button>
              </div>
            </div>
          ) : (
            <button
              onClick={() => setShowNewScan(true)}
              className="w-full flex items-center justify-center gap-1.5 py-1.5 border border-dashed border-[#27272a] hover:border-[#ef4444] text-[#52525b] hover:text-[#ef4444] rounded transition-colors cursor-pointer"
            >
              <span className="text-sm">+</span>
              <span className="font-terminal text-[9px]">NEW SCAN</span>
            </button>
          )}
        </div>

        {/* Scan List */}
        <div className="flex-1 overflow-y-auto">

          {/* Running scans */}
          {running.length > 0 && (
            <div>
              <div className="px-3 pt-3 pb-1">
                <span className="font-terminal text-[8px] text-[#52525b] tracking-widest">RUNNING</span>
              </div>
              {running.map((s: any) => (
                <ScanCard key={s.scanId} scan={s} isActive={scanId === s.scanId} onClick={() => selectScan(s.scanId)} />
              ))}
            </div>
          )}

          {/* Completed scans */}
          {completed.length > 0 && (
            <div>
              <div className="px-3 pt-3 pb-1">
                <span className="font-terminal text-[8px] text-[#52525b] tracking-widest">COMPLETED</span>
              </div>
              {completed.map((s: any) => (
                <ScanCard key={s.scanId} scan={s} isActive={scanId === s.scanId} onClick={() => selectScan(s.scanId)} />
              ))}
            </div>
          )}

          {/* Failed scans */}
          {failed.length > 0 && (
            <div>
              <div className="px-3 pt-3 pb-1">
                <span className="font-terminal text-[8px] text-[#52525b] tracking-widest">FAILED</span>
              </div>
              {failed.map((s: any) => (
                <ScanCard key={s.scanId} scan={s} isActive={scanId === s.scanId} onClick={() => selectScan(s.scanId)} />
              ))}
            </div>
          )}

          {/* Empty state */}
          {!scans?.length && (
            <div className="px-3 py-8 text-center">
              <div className="font-terminal text-[10px] text-[#3f3f46]">No scans yet</div>
              <div className="font-terminal text-[8px] text-[#27272a] mt-1">Click + NEW SCAN to begin</div>
            </div>
          )}
        </div>

        {/* Sidebar Footer */}
        <div className="shrink-0 border-t border-[#1a1a1a] px-3 py-2 flex items-center gap-1.5">
          <svg width="10" height="10" viewBox="0 0 24 24" fill="none">
            <path d="M12 2L2 7l10 5 10-5-10-5z" fill="#f97316" opacity="0.8"/>
            <path d="M2 17l10 5 10-5" stroke="#f97316" strokeWidth="2" fill="none" opacity="0.6"/>
            <path d="M2 12l10 5 10-5" stroke="#f97316" strokeWidth="2" fill="none" opacity="0.8"/>
          </svg>
          <span className="font-terminal text-[7px] text-[#3f3f46]">Real-time by</span>
          <span className="font-terminal text-[7px] text-[#f97316]">Convex</span>
        </div>
      </div>

      {/* ════════════════════ MAIN AREA ════════════════════ */}
      <div className="flex-1 flex flex-col overflow-hidden">
        {scanId && subView === 'breach' ? (
          <IncidentView scanId={scanId} targetUrl={targetUrl || 'Target'} onBack={() => setSubView('main')} />
        ) : scanId && subView === 'findings' ? (
          <DiscoveriesView scanId={scanId} targetUrl={targetUrl || 'Target'} onBack={() => setSubView('main')} />
        ) : scanId && subView === 'poc' ? (
          <DemonstrationView scanId={scanId} targetUrl={targetUrl || 'Target'} onBack={() => setSubView('main')} />
        ) : scanId ? (
          <OperationsCenter
            scanId={scanId}
            targetUrl={targetUrl || 'Target'}
            isReplay={false}
            onBack={() => { setScanId(null); setSubView('main') }}
            onBreachDemo={() => setSubView('breach')}
            onPoCDemo={() => setSubView('poc')}
            onFindings={() => setSubView('findings')}
          />
        ) : (
          /* Empty state — no scan selected */
          <div className="flex-1 flex items-center justify-center">
            <div className="text-center">
              <div className="mb-6">
                <div className="w-16 h-16 mx-auto rounded-full border-2 border-[#1a1a1a] flex items-center justify-center">
                  <svg width="24" height="24" viewBox="0 0 24 24" fill="none" className="text-[#27272a]">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round"/>
                  </svg>
                </div>
              </div>
              <h2 className="font-terminal text-sm text-[#52525b] mb-1">No scan selected</h2>
              <p className="font-terminal text-[10px] text-[#3f3f46] mb-4">
                Select a scan from the sidebar or start a new one
              </p>
              <button
                onClick={() => setShowNewScan(true)}
                className="font-terminal text-[10px] px-4 py-2 bg-[#ef4444] hover:bg-[#dc2626] text-white rounded transition-colors"
              >
                + NEW SCAN
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

function ScanCard({ scan, isActive, onClick }: { scan: any; isActive: boolean; onClick: () => void }) {
  const hostname = getHostname(scan.targetUrl)
  const isRunning = scan.status === 'running'
  const isFailed = scan.status === 'failed'
  const riskColor = scan.riskScore >= 70 ? '#ef4444' : scan.riskScore >= 40 ? '#f59e0b' : '#22c55e'

  return (
    <button
      onClick={onClick}
      className={`w-full text-left px-3 py-2.5 border-l-2 transition-all cursor-pointer ${
        isActive
          ? 'bg-[#0f0f15] border-l-[#ef4444]'
          : 'border-l-transparent hover:bg-[#0a0a0f]'
      }`}
    >
      <div className="flex items-center gap-2 mb-1">
        {/* Status indicator */}
        {isRunning ? (
          <div className="w-2 h-2 rounded-full bg-[#22c55e] animate-pulse shrink-0" />
        ) : isFailed ? (
          <div className="w-2 h-2 rounded-full bg-[#ef4444] shrink-0" />
        ) : (
          <div className="w-2 h-2 rounded-full bg-[#3f3f46] shrink-0" />
        )}
        <span className={`font-terminal text-[11px] truncate ${isActive ? 'text-[#e4e4e7]' : 'text-[#a1a1aa]'}`}>
          {hostname}
        </span>
      </div>

      <div className="flex items-center gap-2 ml-4">
        {/* Status badge */}
        <span className={`font-terminal text-[8px] px-1 py-px rounded ${
          isRunning ? 'bg-green-500/10 text-green-400' :
          isFailed ? 'bg-red-500/10 text-red-400' :
          'bg-[#1a1a1a] text-[#52525b]'
        }`}>
          {scan.status?.toUpperCase() || 'UNKNOWN'}
        </span>

        {/* Vuln count */}
        {scan.vulnCount > 0 && (
          <span className="font-terminal text-[8px] text-[#71717a]">
            {scan.vulnCount}v
          </span>
        )}

        {/* Risk score mini */}
        {scan.riskScore > 0 && (
          <span className="font-terminal text-[8px] font-bold" style={{ color: riskColor }}>
            {scan.riskScore}
          </span>
        )}

        <span className="font-terminal text-[7px] text-[#27272a] ml-auto">
          {scan._creationTime ? timeAgo(scan._creationTime) : ''}
        </span>
      </div>
    </button>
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
