import { useMemo } from 'react'
import { motion, AnimatePresence } from 'framer-motion'

interface ScanEvent {
  type: string
  payload: any
  timestamp: number
}

interface Props {
  events: ScanEvent[]
  isRunning: boolean
}

export default function LiveViewport({ events, isRunning }: Props) {
  const screenshots = useMemo(() =>
    events
      .filter(e => e.type === 'screenshot' && e.payload?.url)
      .map(e => ({ url: e.payload.url, step: e.payload.step ?? 0, ts: e.timestamp })),
  [events])

  const latestBrowserThought = useMemo(() => {
    const bt = events.filter(e =>
      e.type === 'agent_thought' && e.payload?.thought?.startsWith('[Browser]'))
    if (!bt.length) return ''
    return bt[bt.length - 1].payload.thought.replace('[Browser]', '').trim()
  }, [events])

  const latest = screenshots[screenshots.length - 1] ?? null
  const total = screenshots.length

  return (
    <div className="flex-1 relative overflow-hidden bg-[#050505] flex flex-col">

      {/* Main screenshot area */}
      <div className="flex-1 relative overflow-hidden">
        <AnimatePresence mode="wait">
          {latest ? (
            <motion.img
              key={latest.url}
              src={latest.url}
              alt={`Browser step ${latest.step}`}
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.35 }}
              className="absolute inset-0 w-full h-full object-contain"
            />
          ) : (
            <motion.div
              key="waiting"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              className="absolute inset-0 flex flex-col items-center justify-center"
            >
              {/* Pixel grid */}
              <div className="absolute inset-0" style={{
                backgroundImage: `
                  repeating-linear-gradient(0deg, transparent, transparent 15px, #0f0f0f 15px, #0f0f0f 16px),
                  repeating-linear-gradient(90deg, transparent, transparent 15px, #0f0f0f 15px, #0f0f0f 16px)
                `
              }} />
              <div className="relative z-10 text-center">
                {isRunning ? (
                  <>
                    <div className="font-terminal text-[10px] text-[#3f3f46] mb-2">
                      BROWSER AGENT STARTING<span className="blink">...</span>
                    </div>
                    <div className="font-terminal text-[9px] text-[#27272a]">
                      screenshots appear as agent navigates
                    </div>
                  </>
                ) : (
                  <div className="font-terminal text-[10px] text-[#27272a]">
                    AWAITING SCAN
                  </div>
                )}
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Step counter badge */}
        {total > 0 && (
          <div className="absolute top-2 right-2 z-10 flex items-center gap-1.5 bg-black/80 backdrop-blur-sm px-2 py-0.5 rounded border border-[#1a1a1a]">
            <div className={`w-1.5 h-1.5 rounded-full shrink-0 ${isRunning ? 'bg-cyan-400 animate-pulse' : 'bg-[#27272a]'}`} />
            <span className="font-terminal text-[9px] text-[#71717a]">
              STEP {latest?.step ?? total} · {total} FRAME{total !== 1 ? 'S' : ''}
            </span>
          </div>
        )}

        {/* Scanline overlay */}
        {latest && (
          <div className="absolute inset-0 pointer-events-none" style={{
            backgroundImage: 'repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0,0,0,0.06) 2px, rgba(0,0,0,0.06) 4px)',
          }} />
        )}

        {/* Filmstrip — last 5 thumbnails */}
        {screenshots.length > 1 && (
          <div className="absolute bottom-0 left-0 right-0 h-14 bg-gradient-to-t from-black/95 to-transparent flex items-end px-2 pb-1.5 gap-1 overflow-hidden">
            {screenshots.slice(-5).map((s) => (
              <motion.img
                key={s.url}
                src={s.url}
                initial={{ opacity: 0, scale: 0.9 }}
                animate={{
                  opacity: s.url === latest?.url ? 1 : 0.35,
                  scale: s.url === latest?.url ? 1.05 : 1,
                }}
                transition={{ duration: 0.2 }}
                className={`h-10 w-[68px] object-cover rounded border shrink-0 ${
                  s.url === latest?.url ? 'border-cyan-500/60' : 'border-[#1a1a1a]'
                }`}
                alt=""
              />
            ))}
          </div>
        )}
      </div>

      {/* Caption bar */}
      {latestBrowserThought && (
        <div className="shrink-0 h-7 bg-black border-t border-[#1a1a1a] flex items-center px-3 gap-2 overflow-hidden">
          <div className="w-1.5 h-1.5 rounded-full bg-cyan-500/70 shrink-0 animate-pulse" />
          <span className="font-terminal text-[9px] text-[#52525b] truncate">
            {latestBrowserThought.slice(0, 140)}
          </span>
        </div>
      )}
    </div>
  )
}
