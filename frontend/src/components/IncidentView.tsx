import { useQuery } from 'convex/react'
import { api } from '../../convex/_generated/api'
import { useMemo, useState, useEffect, useRef } from 'react'
import { motion } from 'framer-motion'
import IncidentDetail from './IncidentDetail'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

const SANDBOX_PORTS: Record<string, number> = {
  SSRF: 4002, SQLi: 4001, XSS: 4003, Auth: 4004, IDOR: 4005,
}

function detectCategory(vulnType: string): string {
  const vt = vulnType.toLowerCase()
  if (vt.includes('ssrf')) return 'SSRF'
  if (vt.includes('sql') || vt.includes('injection')) return 'SQLi'
  if (vt.includes('xss')) return 'XSS'
  if (vt.includes('auth') || vt.includes('jwt') || vt.includes('bypass')) return 'Auth'
  if (vt.includes('idor')) return 'IDOR'
  return 'Unknown'
}

type TKind = 'divider' | 'cmd' | 'info' | 'ok' | 'err' | 'data'
type TEntry = { kind: TKind; text: string }

const KIND_CLASS: Record<TKind, string> = {
  divider: 'text-[#3f3f46] mt-2 mb-0.5 select-none',
  cmd:     'text-green-400',
  info:    'text-[#52525b]',
  ok:      'text-green-400',
  err:     'text-red-400',
  data:    'text-[#e4e4e7]',
}

interface Props {
  scanId: string
  targetUrl: string
  onBack: () => void
}

export default function IncidentView({ scanId, targetUrl, onBack }: Props) {
  const rawEvents = useQuery(api.queries.getAssessmentSignals, { assessmentId: scanId })
  const events = (rawEvents ?? []) as any[]

  const sandboxExploits = useMemo(() =>
    events.filter(e => e.type === 'exploit_attempt' && e.payload?.sandboxDemo).map(e => e.payload),
  [events])

  const sandboxBreaches = useMemo(() =>
    events.filter(e => e.type === 'vuln_confirmed' && e.payload?.sandboxDemo).map(e => e.payload),
  [events])

  const dedupedExploits = useMemo(() => {
    const seen = new Map<string, any>()
    sandboxExploits.forEach(e => seen.set(detectCategory(e.vulnType ?? ''), e))
    return Array.from(seen.values())
  }, [sandboxExploits])

  const categories = dedupedExploits.map(e => detectCategory(e.vulnType ?? ''))
  const [selectedCat, setSelectedCat] = useState<string | null>(null)
  const activeCat = selectedCat ?? categories[0] ?? null
  const sandboxPort = activeCat ? SANDBOX_PORTS[activeCat] : null
  const sandboxUrl = sandboxPort ? `http://localhost:${sandboxPort}` : null

  // Terminal state
  const [entries, setEntries] = useState<TEntry[]>([])
  const [isRunning, setIsRunning] = useState(false)
  const [isDone, setIsDone] = useState(false)
  const [replayFlash, setReplayFlash] = useState(false)
  const terminalRef = useRef<HTMLDivElement>(null)

  // Reset when category changes
  useEffect(() => {
    setEntries([])
    setIsRunning(false)
    setIsDone(false)
  }, [activeCat])

  // Auto-scroll terminal
  useEffect(() => {
    if (terminalRef.current) terminalRef.current.scrollTop = terminalRef.current.scrollHeight
  }, [entries])

  async function runExploit() {
    if (isRunning || !activeCat) return
    setIsRunning(true)
    setIsDone(false)
    setReplayFlash(false)
    setEntries([])

    const push = (e: TEntry) => setEntries(prev => [...prev, e])
    const wait = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

    try {
      if (activeCat === 'SSRF') {
        // ── STEP 1: prove ssrf-internal is unreachable directly ──────────────
        push({ kind: 'divider', text: '── STEP 1  DIRECT ACCESS ─────────────────────────' })
        await wait(80)
        push({ kind: 'cmd', text: 'curl http://ssrf-internal:8080/credentials' })

        try {
          const ctrl = new AbortController()
          setTimeout(() => ctrl.abort(), 1500)
          await fetch('http://ssrf-internal:8080/credentials', { signal: ctrl.signal })
          // Shouldn't succeed — handle gracefully
          push({ kind: 'err', text: '< unexpected 200 — check sandbox config' })
        } catch {
          await wait(750)
          push({ kind: 'err', text: 'curl: (6) Could not resolve host: ssrf-internal' })
          await wait(130)
          push({ kind: 'err', text: '✗  no host port binding — unreachable from outside Docker' })
        }

        await wait(520)

        // ── STEP 2: pivot through the SSRF vulnerability ──────────────────────
        push({ kind: 'divider', text: '── STEP 2  VIA SSRF VULNERABILITY ───────────────' })
        await wait(80)
        push({ kind: 'cmd', text: "curl 'http://localhost:4002/callback?url=http://ssrf-internal:8080/credentials'" })

        const res = await fetch(`${API_BASE}/sandbox/replay`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ category: 'SSRF' }),
        })
        const data = await res.json()

        await wait(80)
        push({ kind: data.success ? 'ok' : 'err', text: `< HTTP/1.1 ${data.statusCode} OK` })
        await wait(50)
        push({ kind: 'info', text: '< Content-Type: application/json' })

        for (const line of (data.responseBody ?? '').split('\n').filter(Boolean)) {
          await wait(40)
          push({ kind: 'data', text: line })
        }

        await wait(80)
        push({
          kind: 'ok',
          text: `✓ ${data.durationMs}ms — server pivoted through sandbox into internal network`,
        })

        if (data.success) {
          setReplayFlash(true)
          setTimeout(() => setReplayFlash(false), 1400)
        }

      } else {
        // ── Single-step proof for SQLi / XSS / Auth / IDOR ──────────────────
        push({ kind: 'info', text: 'connecting to sandbox...' })

        const res = await fetch(`${API_BASE}/sandbox/replay`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ category: activeCat }),
        })
        const data = await res.json()

        setEntries([{ kind: 'cmd', text: data.curl ?? `[${activeCat} exploit]` }])
        await wait(80)
        push({ kind: data.success ? 'ok' : 'err', text: `< HTTP/1.1 ${data.statusCode} ${data.success ? 'OK' : 'ERROR'}` })
        await wait(50)
        push({ kind: 'info', text: '< Content-Type: application/json' })

        for (const line of (data.responseBody ?? '').split('\n').filter(Boolean)) {
          await wait(40)
          push({ kind: 'data', text: line })
        }

        await wait(80)
        push({ kind: data.success ? 'ok' : 'err', text: `${data.success ? '✓' : '✗'} ${data.durationMs}ms` })

        if (data.success) {
          setReplayFlash(true)
          setTimeout(() => setReplayFlash(false), 1400)
        }
      }
    } catch (e) {
      push({ kind: 'err', text: `network error — is the backend running?` })
    }

    setIsRunning(false)
    setIsDone(true)
  }

  const btnLabel = isRunning ? '⟳ RUNNING...' : isDone ? '▶ RUN AGAIN' : '▶ RUN EXPLOIT'
  const btnClass = isRunning
    ? 'border-amber-500/40 text-amber-400 bg-amber-500/10'
    : isDone
    ? 'border-green-500/40 text-green-400 bg-green-500/10 hover:bg-green-500/20'
    : 'border-red-500/30 text-red-400 hover:bg-red-500/10'

  return (
    <div className="flex flex-col h-screen bg-[#080808]">

      {/* Header */}
      <div className="h-11 shrink-0 border-b border-[#1a1a1a] flex items-center px-4 gap-3">
        <button onClick={onBack} className="text-[#52525b] hover:text-white font-terminal text-sm transition-colors cursor-pointer">←</button>
        <div className="w-px h-4 bg-[#1a1a1a]" />
        <div className="flex items-center gap-1.5">
          <div className="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse" />
          <span className="font-terminal text-[10px] text-red-400 tracking-widest">BREACH DEMO</span>
        </div>
        <div className="w-px h-4 bg-[#1a1a1a]" />
        <span className="font-terminal text-[10px] text-[#52525b] truncate max-w-xs">{targetUrl}</span>
        <div className="ml-auto flex items-center gap-1">
          {categories.map(cat => (
            <button key={cat} onClick={() => setSelectedCat(cat)}
              className={`font-terminal text-[9px] px-2 py-0.5 rounded border transition-colors cursor-pointer ${
                activeCat === cat ? 'border-red-500/40 text-red-400 bg-red-500/10' : 'border-[#1a1a1a] text-[#52525b] hover:text-[#a1a1aa]'
              }`}>
              {cat}
            </button>
          ))}
        </div>
      </div>

      {/* Split screen */}
      <div className="flex-1 flex overflow-hidden min-h-0">

        {/* Left — sandbox iframe */}
        <div className="flex-1 border-r border-[#1a1a1a] flex flex-col min-w-0">
          <div className="h-7 shrink-0 bg-[#000] border-b border-[#1a1a1a] flex items-center px-3 gap-2">
            <div className="w-1.5 h-1.5 rounded-full bg-red-500 animate-pulse shrink-0" />
            <span className="font-terminal text-[9px] text-[#71717a]">
              LIVE SANDBOX — {activeCat ?? '...'}{sandboxPort ? ` · localhost:${sandboxPort}` : ''}
            </span>
          </div>
          {sandboxUrl ? (
            <iframe key={sandboxUrl} src={sandboxUrl} className="flex-1 w-full bg-white"
              title="Vulnerable sandbox" sandbox="allow-scripts allow-same-origin allow-forms" />
          ) : (
            <div className="flex-1 flex items-center justify-center">
              <span className="font-terminal text-[10px] text-[#52525b]">no sandbox selected...</span>
            </div>
          )}
        </div>

        {/* Right — cards + terminal */}
        <div className="w-[480px] shrink-0 flex flex-col overflow-hidden">

          {/* Right header */}
          <div className="h-7 shrink-0 bg-[#000] border-b border-[#1a1a1a] flex items-center px-3 justify-between">
            <span className="font-terminal text-[9px] text-[#71717a] tracking-widest">EXPLOITATION DATA</span>
            <button onClick={runExploit} disabled={isRunning || !activeCat}
              className={`font-terminal text-[9px] px-2.5 py-0.5 rounded border transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${btnClass}`}>
              {btnLabel}
            </button>
          </div>

          {/* Breach cards */}
          <div className="flex-1 overflow-y-auto p-3 space-y-3 min-h-0">
            {dedupedExploits.length === 0 ? (
              <div className="h-full flex items-center justify-center">
                <span className="font-terminal text-[10px] text-[#52525b]">no breach data yet...</span>
              </div>
            ) : dedupedExploits.map((exploit, i) => {
              const cat = detectCategory(exploit.vulnType ?? '')
              const isActive = activeCat === cat
              const matchingBreach = sandboxBreaches.find(b => detectCategory(b.vulnType ?? '') === cat) ?? null
              return (
                <motion.div key={i} onClick={() => setSelectedCat(cat)}
                  animate={isActive && replayFlash ? {
                    boxShadow: ['0 0 0px rgba(239,68,68,0)', '0 0 28px rgba(239,68,68,0.7)', '0 0 0px rgba(239,68,68,0)'],
                  } : {}}
                  transition={{ duration: 0.7 }}
                  className={`cursor-pointer transition-opacity rounded ${isActive ? 'ring-1 ring-red-500/30' : 'opacity-50 hover:opacity-75'}`}>
                  <IncidentDetail exploit={exploit} breach={matchingBreach} />
                </motion.div>
              )
            })}
          </div>

          {/* Terminal */}
          <div className="border-t border-[#1a1a1a] shrink-0 flex flex-col" style={{ height: '220px' }}>
            <div className="h-6 shrink-0 bg-[#000] border-b border-[#1a1a1a] flex items-center px-3 gap-2">
              <span className="font-terminal text-[9px] text-[#3f3f46] tracking-widest">TERMINAL</span>
              {activeCat === 'SSRF' && (
                <span className="font-terminal text-[9px] text-[#52525b]">· 2-step proof</span>
              )}
            </div>
            <div ref={terminalRef} className="flex-1 overflow-y-auto p-2.5 font-mono text-[11px] leading-relaxed bg-[#000]">
              {entries.length === 0 ? (
                <span className="text-[#2a2a2a]">
                  {activeCat === 'SSRF'
                    ? 'step 1: direct access → blocked  /  step 2: via SSRF → credentials exfiltrated'
                    : 'press RUN EXPLOIT to fire a live request →'}
                </span>
              ) : entries.map((e, i) => (
                <motion.div key={i} initial={{ opacity: 0 }} animate={{ opacity: 1 }}
                  transition={{ duration: 0.06 }} className={KIND_CLASS[e.kind]}>
                  {e.kind === 'cmd' && <span className="text-[#52525b] mr-1">$</span>}
                  {e.text}
                </motion.div>
              ))}
              {isRunning && entries.length > 0 && (
                <span className="text-amber-400 animate-pulse ml-0.5">▋</span>
              )}
            </div>
          </div>

        </div>
      </div>
    </div>
  )
}
