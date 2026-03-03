import { useQuery } from 'convex/react'
import { api } from '../../convex/_generated/api'
import { useMemo, useState, useEffect, useRef } from 'react'
import { motion } from 'framer-motion'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

// ── severity helpers ──────────────────────────────────────────────────────────

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 }

const SEV_BADGE: Record<string, string> = {
  critical: 'bg-red-500/20 text-red-400 border-red-500/30',
  high:     'bg-orange-500/20 text-orange-400 border-orange-500/30',
  medium:   'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  low:      'bg-[#1a1a1a] text-[#71717a] border-[#2a2a2a]',
}

const SEV_GLOW: Record<string, string> = {
  critical: 'rgba(239,68,68,0.15)',
  high:     'rgba(249,115,22,0.12)',
  medium:   'rgba(234,179,8,0.10)',
  low:      'transparent',
}

// ── terminal types ────────────────────────────────────────────────────────────

type TKind = 'divider' | 'cmd' | 'info' | 'ok' | 'err' | 'data' | 'header'
type TEntry = { kind: TKind; text: string }

const KIND_CLASS: Record<TKind, string> = {
  divider: 'text-[#3f3f46] mt-1 mb-0.5 select-none',
  cmd:     'text-green-400',
  info:    'text-[#52525b]',
  ok:      'text-green-400',
  err:     'text-red-400',
  data:    'text-[#e4e4e7]',
  header:  'text-cyan-400/70',
}

// ── iframe url builder ────────────────────────────────────────────────────────

function buildIframeUrl(targetUrl: string, finding: any): string {
  const ep = finding.endpoint || '/'
  const isFullUrl = ep.startsWith('http://') || ep.startsWith('https://')
  const base = isFullUrl
    ? ep.replace(/\/$/, '')
    : targetUrl.replace(/\/$/, '')
  const path = isFullUrl ? '' : ep
  if (finding.method === 'GET' && finding.payload) {
    const p = String(finding.payload)
    if (p.includes('=') && !p.trimStart().startsWith('<') && !p.trimStart().startsWith('{')) {
      return `${base}${path}?${p}`
    }
  }
  return `${base}${path}`
}

// ── props ─────────────────────────────────────────────────────────────────────

interface Props {
  scanId: string
  targetUrl: string
  onBack: () => void
}

// ── component ─────────────────────────────────────────────────────────────────

export default function DemonstrationView({ scanId, targetUrl: targetUrlProp, onBack }: Props) {
  const rawEvents = useQuery(api.queries.getAssessmentSignals, { assessmentId: scanId })
  const scan = useQuery(api.queries.getAssessment, { assessmentId: scanId }) as { targetUrl?: string } | null
  // Use scan record's targetUrl as source of truth, fall back to prop
  const targetUrl = (scan?.targetUrl && scan.targetUrl.startsWith('http')) ? scan.targetUrl : targetUrlProp
  const events = (rawEvents ?? []) as any[]

  // ── findings: vuln_confirmed excluding sandbox demos ─────────────────────
  const findings = useMemo(() => {
    const seen = new Map<string, any>()
    events
      .filter(e => e.type === 'vuln_confirmed' && !e.payload?.sandboxDemo)
      .forEach(e => {
        const key = `${e.payload?.vulnType}::${e.payload?.endpoint}`
        if (!seen.has(key)) seen.set(key, e.payload)
      })
    return Array.from(seen.values())
      .sort((a, b) => (SEV_ORDER[a.severity] ?? 4) - (SEV_ORDER[b.severity] ?? 4))
  }, [events])

  // ── exploit attempts: for matching raw HTTP exchange ─────────────────────
  const exploits = useMemo(() =>
    events
      .filter(e => e.type === 'exploit_attempt' && !e.payload?.sandboxDemo)
      .map(e => e.payload),
  [events])

  // ── selection + severity filter ──────────────────────────────────────────
  const [selected, setSelected] = useState<any>(null)
  const [sevFilter, setSevFilter] = useState<string>('all')

  // auto-select first finding
  useEffect(() => {
    if (findings.length > 0 && !selected) setSelected(findings[0])
  }, [findings])

  const filtered = sevFilter === 'all'
    ? findings
    : findings.filter(f => f.severity === sevFilter)

  // ── iframe src ───────────────────────────────────────────────────────────
  const iframeSrc = selected ? buildIframeUrl(targetUrl, selected) : targetUrl

  // ── terminal ─────────────────────────────────────────────────────────────
  const [entries, setEntries]   = useState<TEntry[]>([])
  const [isRunning, setRunning] = useState(false)
  const [isDone, setDone]       = useState(false)
  const [flash, setFlash]       = useState(false)
  const termRef                 = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (termRef.current) termRef.current.scrollTop = termRef.current.scrollHeight
  }, [entries])

  // Reset terminal when selection changes
  useEffect(() => {
    setEntries([])
    setRunning(false)
    setDone(false)
  }, [selected])

  async function runReplay() {
    if (!selected || isRunning) return
    setRunning(true)
    setDone(false)
    setFlash(false)
    setEntries([])

    const push = (e: TEntry) => setEntries(prev => [...prev, e])
    const wait = (ms: number) => new Promise<void>(r => setTimeout(r, ms))

    // Find the matching exploit attempt for context
    const matchedExploit = exploits.find(e =>
      e.endpoint === selected.endpoint && e.method === selected.method)

    const payload = selected.payload || matchedExploit?.payload || ''

    try {
      const res = await fetch(`${API_BASE}/poc/replay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targetUrl,
          endpoint: selected.endpoint,
          method:   selected.method || 'GET',
          payload,
        }),
      })
      const data = await res.json()

      const STATUS_TEXT: Record<number, string> = {
        200: 'OK', 201: 'Created', 204: 'No Content',
        301: 'Moved Permanently', 302: 'Found', 304: 'Not Modified',
        400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden',
        404: 'Not Found', 405: 'Method Not Allowed', 429: 'Too Many Requests',
        500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable',
      }

      push({ kind: 'cmd', text: data.curl ?? `[${selected.method} ${selected.endpoint}]` })
      await wait(80)

      // Backend hit an exception before getting any HTTP response
      if (!data.statusCode) {
        push({ kind: 'err', text: `✗ connection failed: ${data.error ?? 'no response from target'}` })
        push({ kind: 'err', text: `  check that targetUrl is reachable and the backend is running` })
        setRunning(false)
        setDone(true)
        return
      }

      const statusText = STATUS_TEXT[data.statusCode] ?? (data.statusCode < 400 ? 'OK' : 'Error')
      const httpOk = data.statusCode < 400

      const headers = data.responseHeaders ?? {}
      const securityHeaders = [
        'content-security-policy', 'strict-transport-security',
        'x-frame-options', 'x-content-type-options',
      ]

      // For "missing header" findings: confirmed if the relevant header is actually absent
      const isMissingHeaderFinding = /missing/i.test(selected.vulnType ?? '')
        || /missing security header/i.test(selected.proof ?? '')
      const anySecHeaderAbsent = securityHeaders.some(h => !headers[h])
      // If proof mentions the exact status code we got, the replay reproduces original behaviour
      const proofMentionsStatus = selected.proof
        && new RegExp(`\\b${data.statusCode}\\b`).test(selected.proof)
      const isConfirmed = isMissingHeaderFinding
        ? anySecHeaderAbsent
        : httpOk || proofMentionsStatus

      // ── Request headers ──────────────────────────────────────────────────
      const reqHeaders = data.requestHeaders ?? {}
      const SKIP_REQ = new Set(['host', 'content-length', 'transfer-encoding'])
      for (const [k, v] of Object.entries(reqHeaders)) {
        if (SKIP_REQ.has(k.toLowerCase())) continue
        await wait(20)
        push({ kind: 'info', text: `> ${k}: ${String(v).slice(0, 100)}` })
      }
      await wait(40)
      push({ kind: 'info', text: '>' })

      // ── Response status ───────────────────────────────────────────────────
      push({ kind: httpOk ? 'ok' : 'err',
             text: `< HTTP/1.1 ${data.statusCode} ${statusText}` })
      await wait(40)

      // ── All response headers — flag missing security headers inline ───────
      const allRespHeaders = Object.entries(headers)
      for (const [k, v] of allRespHeaders) {
        await wait(20)
        push({ kind: 'header', text: `< ${k}: ${String(v).slice(0, 100)}` })
      }
      // Flag security headers that are absent (only for missing-header findings)
      if (isMissingHeaderFinding) {
        for (const h of securityHeaders) {
          if (!headers[h]) {
            await wait(20)
            push({ kind: 'err', text: `< ${h}: MISSING ← vulnerability confirmed` })
          }
        }
      }

      await wait(40)
      push({ kind: 'info', text: '<' })

      // ── Response body ─────────────────────────────────────────────────────
      for (const line of (data.responseBody ?? '').split('\n').filter(Boolean)) {
        await wait(25)
        push({ kind: 'data', text: line })
      }

      await wait(80)
      push({ kind: isConfirmed ? 'ok' : 'err',
             text: `${isConfirmed ? '✓' : '✗'} ${data.durationMs}ms — ${selected.proof?.slice(0, 80) ?? ''}` })

      if (isConfirmed) { setFlash(true); setTimeout(() => setFlash(false), 1400) }

    } catch {
      push({ kind: 'err', text: 'network error — is the backend running?' })
    }

    setRunning(false)
    setDone(true)
  }

  const sevCounts = useMemo(() => {
    const c: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 }
    findings.forEach(f => { if (f.severity in c) c[f.severity]++ })
    return c
  }, [findings])

  const btnClass = isRunning
    ? 'border-amber-500/40 text-amber-400 bg-amber-500/10'
    : isDone
    ? 'border-green-500/40 text-green-400 bg-green-500/10 hover:bg-green-500/20'
    : 'border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/10'

  const btnLabel = isRunning ? '⟳ RUNNING...' : isDone ? '▶ RUN AGAIN' : '▶ RUN PROOF'

  return (
    <div className="flex flex-col h-screen bg-[#080808]">

      {/* Header */}
      <div className="h-11 shrink-0 border-b border-[#1a1a1a] flex items-center px-4 gap-3">
        <button onClick={onBack}
          className="text-[#52525b] hover:text-white font-terminal text-sm transition-colors cursor-pointer">
          ←
        </button>
        <div className="w-px h-4 bg-[#1a1a1a]" />
        <div className="flex items-center gap-1.5">
          <div className="w-1.5 h-1.5 rounded-full bg-cyan-500 animate-pulse" />
          <span className="font-terminal text-[10px] text-cyan-400 tracking-widest">POC REPLAY</span>
        </div>
        <div className="w-px h-4 bg-[#1a1a1a]" />
        <span className="font-terminal text-[10px] text-[#52525b] truncate max-w-xs">{targetUrl}</span>

        {/* Severity filter tabs */}
        <div className="ml-auto flex items-center gap-1">
          {(['all', 'critical', 'high', 'medium', 'low'] as const).map(s => (
            <button key={s} onClick={() => setSevFilter(s)}
              className={`font-terminal text-[9px] px-2 py-0.5 rounded border transition-colors cursor-pointer ${
                sevFilter === s
                  ? s === 'all' ? 'border-[#3f3f46] text-white bg-[#1a1a1a]' : `${SEV_BADGE[s]} border`
                  : 'border-[#1a1a1a] text-[#3f3f46] hover:text-[#71717a]'
              }`}>
              {s === 'all' ? `ALL (${findings.length})` : `${s.slice(0,4).toUpperCase()} (${sevCounts[s] ?? 0})`}
            </button>
          ))}
        </div>
      </div>

      {/* Split screen */}
      <div className="flex-1 flex overflow-hidden min-h-0">

        {/* Left — live target iframe */}
        <div className="flex-1 border-r border-[#1a1a1a] flex flex-col min-w-0">
          <div className="h-7 shrink-0 bg-[#000] border-b border-[#1a1a1a] flex items-center px-3 gap-2">
            <div className="w-1.5 h-1.5 rounded-full bg-cyan-500 animate-pulse shrink-0" />
            <span className="font-terminal text-[9px] text-[#71717a] truncate">
              {iframeSrc}
            </span>
          </div>
          <iframe
            key={iframeSrc}
            src={iframeSrc}
            className="flex-1 w-full bg-white"
            title="Target app"
            sandbox="allow-scripts allow-same-origin allow-forms"
          />
        </div>

        {/* Right — findings list + terminal */}
        <div className="w-[480px] shrink-0 flex flex-col overflow-hidden">

          {/* Right header */}
          <div className="h-7 shrink-0 bg-[#000] border-b border-[#1a1a1a] flex items-center px-3 justify-between">
            <span className="font-terminal text-[9px] text-[#71717a] tracking-widest">
              FINDINGS ({filtered.length})
            </span>
            <button onClick={runReplay} disabled={isRunning || !selected}
              className={`font-terminal text-[9px] px-2.5 py-0.5 rounded border transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${btnClass}`}>
              {btnLabel}
            </button>
          </div>

          {/* Findings list */}
          <div className="flex-1 overflow-y-auto min-h-0">
            {filtered.length === 0 ? (
              <div className="h-full flex items-center justify-center">
                <span className="font-terminal text-[10px] text-[#52525b]">no findings yet...</span>
              </div>
            ) : filtered.map((f, i) => {
              const isActive = selected?.vulnType === f.vulnType && selected?.endpoint === f.endpoint
              return (
                <motion.div
                  key={i}
                  onClick={() => setSelected(f)}
                  animate={isActive && flash ? {
                    backgroundColor: ['rgba(6,182,212,0)', 'rgba(6,182,212,0.08)', 'rgba(6,182,212,0)'],
                  } : {}}
                  transition={{ duration: 0.7 }}
                  className={`px-3 py-2.5 border-b border-[#0f0f0f] cursor-pointer transition-colors ${
                    isActive
                      ? 'bg-[#0f1a1f] border-l-2 border-l-cyan-500/50'
                      : 'hover:bg-[#0d0d0d] border-l-2 border-l-transparent'
                  }`}
                  style={isActive ? { boxShadow: `inset 0 0 20px ${SEV_GLOW[f.severity] ?? 'transparent'}` } : {}}
                >
                  <div className="flex items-center gap-2 mb-1">
                    <span className={`font-terminal text-[8px] px-1.5 py-0.5 rounded border ${SEV_BADGE[f.severity] ?? SEV_BADGE.low}`}>
                      {(f.severity ?? 'low').toUpperCase()}
                    </span>
                    <span className="font-terminal text-[10px] text-[#e4e4e7] truncate flex-1">
                      {f.vulnType?.replace(' — Impact Demonstrated', '') ?? 'Unknown'}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className={`font-terminal text-[9px] px-1 rounded ${
                      f.method === 'POST' ? 'text-green-400 bg-green-500/10' : 'text-blue-400 bg-blue-500/10'
                    }`}>
                      {f.method ?? 'GET'}
                    </span>
                    <span className="font-terminal text-[9px] text-[#52525b] truncate">{f.endpoint}</span>
                  </div>
                  {isActive && f.proof && (
                    <div className="mt-1.5 font-terminal text-[9px] text-[#52525b] leading-relaxed line-clamp-2">
                      {f.proof}
                    </div>
                  )}
                </motion.div>
              )
            })}
          </div>

          {/* Terminal */}
          <div className="border-t border-[#1a1a1a] shrink-0 flex flex-col" style={{ height: '200px' }}>
            <div className="h-6 shrink-0 bg-[#000] border-b border-[#1a1a1a] flex items-center px-3 justify-between">
              <span className="font-terminal text-[9px] text-[#3f3f46] tracking-widest">TERMINAL</span>
              {selected && (
                <span className="font-terminal text-[9px] text-[#3f3f46] truncate max-w-[220px]">
                  {selected.method ?? 'GET'} {selected.endpoint}
                </span>
              )}
            </div>
            <div ref={termRef} className="flex-1 overflow-y-auto p-2.5 font-mono text-[11px] leading-relaxed bg-[#000]">
              {entries.length === 0 ? (
                <span className="text-[#2a2a2a]">press RUN PROOF to fire this request against {targetUrl} →</span>
              ) : entries.map((e, i) => (
                <motion.div key={i} initial={{ opacity: 0 }} animate={{ opacity: 1 }}
                  transition={{ duration: 0.06 }} className={KIND_CLASS[e.kind]}>
                  {e.kind === 'cmd' && <span className="text-[#52525b] mr-1">$</span>}
                  {e.text}
                </motion.div>
              ))}
              {isRunning && <span className="text-amber-400 animate-pulse ml-0.5">▋</span>}
            </div>
          </div>

        </div>
      </div>
    </div>
  )
}
