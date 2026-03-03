import { useMemo, useState, useRef, useEffect } from 'react'
import { motion, AnimatePresence } from 'framer-motion'

interface ScanEvent {
  type: string
  payload: any
  timestamp: number
}

interface Props {
  events: ScanEvent[]
  scanId: string
  isRunning: boolean
}

const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:8000'

const METHOD_COLORS: Record<string, string> = {
  GET: 'text-blue-400 bg-blue-500/10',
  POST: 'text-green-400 bg-green-500/10',
  PUT: 'text-amber-400 bg-amber-500/10',
  DELETE: 'text-red-400 bg-red-500/10',
  OPTIONS: 'text-[#71717a] bg-[#18181c]',
  HEAD: 'text-[#71717a] bg-[#18181c]',
}

export default function EvidenceDisplay({ events, scanId, isRunning }: Props) {
  const [expandedRow, setExpandedRow] = useState<number | null>(null)
  const [showVideo, setShowVideo] = useState<number | null>(null)
  const networkRef = useRef<HTMLDivElement>(null)

  // --- Derive proof data from events ---
  const proofStarted = useMemo(() =>
    events.filter(e => e.type === 'proof_started').map(e => e.payload),
  [events])

  const proofScreenshots = useMemo(() =>
    events.filter(e => e.type === 'proof_screenshot').map(e => e.payload),
  [events])

  const proofCompleted = useMemo(() =>
    events.filter(e => e.type === 'proof_complete').map(e => e.payload),
  [events])

  const proofNetwork = useMemo(() =>
    events.filter(e => e.type === 'proof_network').map(e => e.payload),
  [events])

  // Current proof being shown (latest started)
  const currentProof = proofStarted[proofStarted.length - 1] ?? null
  const totalProofs = currentProof?.total ?? 0
  const currentIndex = currentProof?.vulnIndex ?? 0

  // Latest live screenshot
  const latestScreenshot = proofScreenshots[proofScreenshots.length - 1] ?? null

  // Before/after for current vuln
  const currentBefore = useMemo(() =>
    proofScreenshots.filter(s => s.vulnIndex === currentIndex && s.phase === 'before').pop(),
  [proofScreenshots, currentIndex])

  const currentAfter = useMemo(() =>
    proofScreenshots.filter(s => s.vulnIndex === currentIndex && s.phase === 'after').pop(),
  [proofScreenshots, currentIndex])

  // Completion status for current vuln
  const currentComplete = useMemo(() =>
    proofCompleted.find(c => c.vulnIndex === currentIndex),
  [proofCompleted, currentIndex])

  // Network entries for current vuln
  const currentNetwork = useMemo(() => {
    const net = proofNetwork.find(n => n.vulnIndex === currentIndex)
    return net?.entries ?? []
  }, [proofNetwork, currentIndex])

  // Pair requests with responses
  const networkPairs = useMemo(() => {
    const pairs: Array<{ request: any; response: any }> = []
    const responseMap = new Map<string, any>()
    for (const entry of currentNetwork) {
      if (entry.type === 'response') {
        responseMap.set(entry.url, entry)
      }
    }
    for (const entry of currentNetwork) {
      if (entry.type === 'request') {
        pairs.push({ request: entry, response: responseMap.get(entry.url) ?? null })
      }
    }
    return pairs
  }, [currentNetwork])

  // Auto-scroll network panel
  useEffect(() => {
    if (networkRef.current) {
      networkRef.current.scrollTop = networkRef.current.scrollHeight
    }
  }, [networkPairs.length])

  const isProving = proofStarted.length > 0 && proofCompleted.length < totalProofs

  return (
    <div className="flex-1 flex flex-col overflow-hidden bg-[#050505]">

      {/* === Section A: Live Proof Feed === */}
      <div className="flex-1 min-h-0 relative flex flex-col">

        {/* Status header */}
        <div className="shrink-0 h-8 bg-black/80 border-b border-[#1a1a1a] flex items-center px-3 gap-2">
          <div className={`w-2 h-2 rounded-full shrink-0 ${isProving ? 'bg-purple-400 animate-pulse' : proofCompleted.length > 0 ? 'bg-green-400' : 'bg-[#27272a]'}`} />
          {currentProof ? (
            <span className="font-terminal text-[10px] text-[#a1a1aa]">
              {isProving ? 'PROVING' : 'PROVED'}{' '}
              <span className="text-purple-400">{currentIndex + 1}/{totalProofs}</span>
              {' · '}
              <span className="text-white">{currentProof.vulnType}</span>
              {' on '}
              <span className="text-cyan-400">{currentProof.endpoint}</span>
            </span>
          ) : (
            <span className="font-terminal text-[10px] text-[#52525b]">
              {isRunning ? 'AWAITING PROOF PHASE...' : 'NO PROOFS YET'}
            </span>
          )}

          {/* Proof navigation pills */}
          {totalProofs > 1 && (
            <div className="ml-auto flex gap-1">
              {Array.from({ length: totalProofs }).map((_, i) => {
                const done = proofCompleted.find(c => c.vulnIndex === i)
                return (
                  <div
                    key={i}
                    className={`w-4 h-1.5 rounded-full transition-colors ${
                      i === currentIndex
                        ? 'bg-purple-400'
                        : done?.success
                          ? 'bg-green-500/50'
                          : done
                            ? 'bg-red-500/50'
                            : 'bg-[#27272a]'
                    }`}
                  />
                )
              })}
            </div>
          )}
        </div>

        {/* Screenshot display */}
        <div className="flex-1 relative overflow-hidden">
          <AnimatePresence mode="wait">
            {currentBefore && currentAfter ? (
              /* Before / After side-by-side */
              <motion.div
                key={`ba-${currentIndex}`}
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                className="absolute inset-0 flex"
              >
                <div className="flex-1 relative border-r border-[#1a1a1a]">
                  <div className="absolute top-2 left-2 z-10 font-terminal text-[9px] text-red-400 bg-black/80 px-2 py-0.5 rounded border border-red-500/20">
                    BEFORE
                  </div>
                  <img
                    src={`data:image/${currentBefore.phase === 'live' ? 'jpeg' : 'png'};base64,${currentBefore.base64}`}
                    className="w-full h-full object-contain"
                    alt="Before exploit"
                  />
                </div>
                <div className="flex-1 relative">
                  <div className="absolute top-2 left-2 z-10 font-terminal text-[9px] text-green-400 bg-black/80 px-2 py-0.5 rounded border border-green-500/20">
                    AFTER
                  </div>
                  <img
                    src={`data:image/${currentAfter.phase === 'live' ? 'jpeg' : 'png'};base64,${currentAfter.base64}`}
                    className="w-full h-full object-contain"
                    alt="After exploit"
                  />
                  {currentComplete?.success && (
                    <div className="absolute top-2 right-2 z-10 font-terminal text-[9px] text-green-400 bg-green-500/10 px-2 py-0.5 rounded border border-green-500/30">
                      EXPLOIT VERIFIED
                    </div>
                  )}
                </div>
              </motion.div>
            ) : latestScreenshot?.base64 ? (
              /* Live screenshot */
              <motion.img
                key={`live-${latestScreenshot.vulnIndex}-${latestScreenshot.phase}`}
                src={`data:image/${latestScreenshot.phase === 'live' ? 'jpeg' : 'png'};base64,${latestScreenshot.base64}`}
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                transition={{ duration: 0.3 }}
                className="absolute inset-0 w-full h-full object-contain"
                alt="Live proof"
              />
            ) : (
              /* Waiting state */
              <motion.div
                key="waiting"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                className="absolute inset-0 flex flex-col items-center justify-center"
              >
                <div className="absolute inset-0" style={{
                  backgroundImage: `
                    repeating-linear-gradient(0deg, transparent, transparent 15px, #0f0f0f 15px, #0f0f0f 16px),
                    repeating-linear-gradient(90deg, transparent, transparent 15px, #0f0f0f 15px, #0f0f0f 16px)
                  `
                }} />
                <div className="relative z-10 text-center">
                  <div className="font-terminal text-[10px] text-[#3f3f46] mb-2">
                    {isRunning ? <>PROOF AGENT STARTING<span className="blink">...</span></> : 'AWAITING PROOF PHASE'}
                  </div>
                  <div className="font-terminal text-[9px] text-[#27272a]">
                    Playwright will replay each exploit visually
                  </div>
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          {/* Scanline overlay */}
          {latestScreenshot && (
            <div className="absolute inset-0 pointer-events-none" style={{
              backgroundImage: 'repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0,0,0,0.06) 2px, rgba(0,0,0,0.06) 4px)',
            }} />
          )}

          {/* Video playback button */}
          {currentComplete?.success && (
            <button
              onClick={() => setShowVideo(showVideo === currentIndex ? null : currentIndex)}
              className="absolute bottom-3 right-3 z-10 font-terminal text-[10px] px-3 py-1.5 bg-purple-500/20 text-purple-300 border border-purple-500/30 rounded hover:bg-purple-500/30 transition-colors cursor-pointer flex items-center gap-1.5"
            >
              <span>{showVideo === currentIndex ? '■' : '▶'}</span>
              {showVideo === currentIndex ? 'CLOSE VIDEO' : 'PLAY VIDEO'}
            </button>
          )}
        </div>

        {/* Video player overlay */}
        <AnimatePresence>
          {showVideo !== null && (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              className="absolute inset-0 z-20 bg-black/95 flex items-center justify-center"
            >
              <div className="w-full max-w-4xl px-4">
                <video
                  src={`${API_BASE}/proofs/${scanId}/vuln_${showVideo}/video`}
                  controls
                  autoPlay
                  className="w-full rounded border border-[#1a1a1a]"
                />
                <div className="mt-2 text-center">
                  <button
                    onClick={() => setShowVideo(null)}
                    className="font-terminal text-[10px] text-[#52525b] hover:text-white cursor-pointer"
                  >
                    CLOSE
                  </button>
                </div>
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>

      {/* === Section B: Network Panel === */}
      <div className="shrink-0 h-48 border-t border-[#1a1a1a] flex flex-col">
        <div className="shrink-0 h-6 bg-[#0a0a0a] border-b border-[#1a1a1a] flex items-center px-3 gap-2">
          <span className="font-terminal text-[9px] text-[#71717a] tracking-widest">NETWORK</span>
          <span className="font-terminal text-[9px] text-[#3f3f46]">
            {networkPairs.length} request{networkPairs.length !== 1 ? 's' : ''}
          </span>
        </div>

        {/* Column headers */}
        <div className="shrink-0 h-5 bg-[#080808] border-b border-[#111] flex items-center px-3 gap-3">
          <span className="font-terminal text-[8px] text-[#3f3f46] w-10">METHOD</span>
          <span className="font-terminal text-[8px] text-[#3f3f46] flex-1">URL</span>
          <span className="font-terminal text-[8px] text-[#3f3f46] w-10 text-right">STATUS</span>
          <span className="font-terminal text-[8px] text-[#3f3f46] w-12 text-right">TYPE</span>
        </div>

        <div ref={networkRef} className="flex-1 overflow-y-auto">
          {networkPairs.length === 0 ? (
            <div className="flex items-center justify-center h-full">
              <span className="font-terminal text-[9px] text-[#27272a]">
                {isProving ? 'Capturing requests...' : 'No network data'}
              </span>
            </div>
          ) : networkPairs.map((pair, i) => {
            const req = pair.request
            const res = pair.response
            const status = res?.status ?? 0
            const statusColor = status >= 400 ? 'text-red-400' : status >= 300 ? 'text-amber-400' : 'text-green-400'
            const methodClass = METHOD_COLORS[req.method] || METHOD_COLORS.GET
            const isExpanded = expandedRow === i
            // Filter out noise (images, fonts, etc)
            const isNoise = ['image', 'font', 'stylesheet'].includes(req.resourceType)
            if (isNoise) return null

            return (
              <div key={i}>
                <div
                  onClick={() => setExpandedRow(isExpanded ? null : i)}
                  className={`flex items-center px-3 gap-3 h-6 cursor-pointer hover:bg-[#0e0e0e] transition-colors ${
                    isExpanded ? 'bg-[#0e0e0e]' : ''
                  }`}
                >
                  <span className={`font-terminal text-[8px] px-1 rounded w-10 text-center ${methodClass}`}>
                    {req.method}
                  </span>
                  <span className="font-terminal text-[9px] text-[#a1a1aa] flex-1 truncate">
                    {new URL(req.url).pathname}{new URL(req.url).search}
                  </span>
                  <span className={`font-terminal text-[9px] w-10 text-right ${statusColor}`}>
                    {status || '...'}
                  </span>
                  <span className="font-terminal text-[8px] text-[#3f3f46] w-12 text-right">
                    {req.resourceType}
                  </span>
                </div>

                {/* Expanded headers */}
                <AnimatePresence>
                  {isExpanded && (
                    <motion.div
                      initial={{ height: 0, opacity: 0 }}
                      animate={{ height: 'auto', opacity: 1 }}
                      exit={{ height: 0, opacity: 0 }}
                      className="overflow-hidden bg-[#0a0a0a] border-y border-[#111] px-5 py-2"
                    >
                      {/* Request headers */}
                      <div className="mb-2">
                        <div className="font-terminal text-[8px] text-[#52525b] mb-1">REQUEST HEADERS</div>
                        {Object.entries(req.headers || {}).slice(0, 10).map(([k, v]) => (
                          <div key={k} className="font-terminal text-[8px] leading-4">
                            <span className="text-cyan-400/60">{k}</span>
                            <span className="text-[#3f3f46]">: </span>
                            <span className="text-[#71717a]">{String(v).slice(0, 100)}</span>
                          </div>
                        ))}
                        {req.postData && (
                          <div className="mt-1">
                            <div className="font-terminal text-[8px] text-[#52525b] mb-0.5">BODY</div>
                            <div className="font-terminal text-[9px] text-amber-400/80 bg-[#111] px-2 py-1 rounded break-all">
                              {req.postData.slice(0, 300)}
                            </div>
                          </div>
                        )}
                      </div>

                      {/* Response headers */}
                      {res && (
                        <div>
                          <div className="font-terminal text-[8px] text-[#52525b] mb-1">RESPONSE HEADERS</div>
                          {Object.entries(res.headers || {}).slice(0, 10).map(([k, v]) => (
                            <div key={k} className="font-terminal text-[8px] leading-4">
                              <span className="text-purple-400/60">{k}</span>
                              <span className="text-[#3f3f46]">: </span>
                              <span className="text-[#71717a]">{String(v).slice(0, 100)}</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>
            )
          })}
        </div>
      </div>

      {/* === Section C: Playwright Steps Timeline === */}
      <div className="shrink-0 border-t border-[#1a1a1a] bg-[#080808]">
        <div className="px-3 py-2 flex items-center gap-2 overflow-x-auto">
          <span className="font-terminal text-[8px] text-[#3f3f46] tracking-widest shrink-0">STEPS</span>

          {/* Proof progress pills per vuln */}
          {proofStarted.map((proof, i) => {
            const complete = proofCompleted.find(c => c.vulnIndex === proof.vulnIndex)
            const isCurrent = proof.vulnIndex === currentIndex
            return (
              <div
                key={i}
                className={`shrink-0 flex items-center gap-1.5 px-2 py-1 rounded border transition-colors ${
                  isCurrent
                    ? 'border-purple-500/30 bg-purple-500/10'
                    : complete?.success
                      ? 'border-green-500/20 bg-green-500/5'
                      : complete
                        ? 'border-red-500/20 bg-red-500/5'
                        : 'border-[#1a1a1a] bg-[#0a0a0a]'
                }`}
              >
                <span className={`text-[10px] ${
                  complete?.success ? 'text-green-400' : complete ? 'text-red-400' : isCurrent ? 'text-purple-400 animate-pulse' : 'text-[#3f3f46]'
                }`}>
                  {complete?.success ? '✓' : complete ? '✗' : isCurrent ? '◉' : '○'}
                </span>
                <span className={`font-terminal text-[8px] ${isCurrent ? 'text-[#a1a1aa]' : 'text-[#52525b]'}`}>
                  {proof.vulnType?.slice(0, 20)}
                </span>
              </div>
            )
          })}

          {proofStarted.length === 0 && (
            <span className="font-terminal text-[8px] text-[#27272a]">
              awaiting proof phase...
            </span>
          )}
        </div>
      </div>
    </div>
  )
}
