import { useEffect, useRef, useState } from 'react'

interface Props {
  score: number
  vulnCount: number
}

export default function RiskScore({ score, vulnCount }: Props) {
  const [displayScore, setDisplayScore] = useState(0)
  const animRef = useRef<number>(0)

  useEffect(() => {
    const start = displayScore
    const diff = score - start
    const duration = 600
    const startTime = performance.now()

    function animate(now: number) {
      const elapsed = now - startTime
      const progress = Math.min(elapsed / duration, 1)
      const eased = 1 - Math.pow(1 - progress, 3) // ease-out cubic
      setDisplayScore(Math.round(start + diff * eased))
      if (progress < 1) {
        animRef.current = requestAnimationFrame(animate)
      }
    }

    animRef.current = requestAnimationFrame(animate)
    return () => {
      if (animRef.current) cancelAnimationFrame(animRef.current)
    }
  }, [score])

  const color =
    displayScore < 30 ? '#22c55e' :
    displayScore < 70 ? '#f59e0b' :
    '#ef4444'

  const circumference = 2 * Math.PI * 40
  const strokeDashoffset = circumference - (displayScore / 100) * circumference

  return (
    <div className="flex flex-col items-center gap-2">
      <div className="text-xs text-parallel-muted uppercase tracking-wider">Risk Score</div>
      <div className="relative w-24 h-24">
        <svg className="w-full h-full -rotate-90" viewBox="0 0 100 100">
          {/* Background circle */}
          <circle
            cx="50" cy="50" r="40"
            fill="none"
            stroke="#1e1e1e"
            strokeWidth="8"
          />
          {/* Score arc */}
          <circle
            cx="50" cy="50" r="40"
            fill="none"
            stroke={color}
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            style={{ transition: 'stroke 0.3s' }}
          />
        </svg>
        <div className="absolute inset-0 flex items-center justify-center">
          <span className="text-2xl font-bold" style={{ color }}>
            {displayScore}
          </span>
        </div>
      </div>
      <div className="text-xs text-parallel-muted">
        {vulnCount} {vulnCount === 1 ? 'vulnerability' : 'vulnerabilities'} confirmed
      </div>
    </div>
  )
}
