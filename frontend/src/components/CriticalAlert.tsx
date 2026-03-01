import { useEffect } from 'react'

interface Props {
  vuln: {
    vulnType?: string
    type?: string
    endpoint?: string
    severity?: string
  }
  onDismiss: () => void
}

function playAlertSound() {
  try {
    const ctx = new AudioContext()
    const osc = ctx.createOscillator()
    const gain = ctx.createGain()
    osc.connect(gain)
    gain.connect(ctx.destination)

    osc.type = 'square'
    osc.frequency.setValueAtTime(880, ctx.currentTime)
    osc.frequency.setValueAtTime(440, ctx.currentTime + 0.15)
    osc.frequency.setValueAtTime(880, ctx.currentTime + 0.3)

    gain.gain.setValueAtTime(0.15, ctx.currentTime)
    gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.6)

    osc.start(ctx.currentTime)
    osc.stop(ctx.currentTime + 0.6)
  } catch {
    // Audio not supported
  }
}

export default function CriticalAlert({ vuln, onDismiss }: Props) {
  useEffect(() => {
    playAlertSound()
    const timer = setTimeout(onDismiss, 4000)
    return () => clearTimeout(timer)
  }, [onDismiss])

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center cursor-pointer"
      onClick={onDismiss}
      style={{
        background: 'radial-gradient(ellipse at center, rgba(127,29,29,0.95) 0%, rgba(30,0,0,0.98) 100%)',
        animation: 'pulse-alert 0.5s ease-in-out infinite alternate',
      }}
    >
      <style>{`
        @keyframes pulse-alert {
          from { background-color: rgba(127,29,29,0.95); }
          to { background-color: rgba(153,27,27,0.98); }
        }
        @keyframes glitch {
          0%, 100% { transform: translate(0); }
          20% { transform: translate(-2px, 1px); }
          40% { transform: translate(2px, -1px); }
          60% { transform: translate(-1px, 2px); }
          80% { transform: translate(1px, -2px); }
        }
      `}</style>
      <div className="text-center" style={{ animation: 'glitch 0.3s ease-in-out infinite' }}>
        <div className="text-red-300 text-xl uppercase tracking-[0.3em] mb-4">
          Critical Vulnerability Confirmed
        </div>
        <div className="text-white text-5xl font-bold mb-4 tracking-tight">
          {vuln.vulnType || vuln.type || 'Unknown'}
        </div>
        <div className="text-red-300 text-xl font-mono">
          {vuln.endpoint}
        </div>
        <div className="text-red-400/50 text-xs mt-8 uppercase tracking-widest">
          Click to dismiss
        </div>
      </div>
    </div>
  )
}
