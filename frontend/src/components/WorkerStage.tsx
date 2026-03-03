import { useEffect, useRef, useMemo } from 'react'

interface AgentMessage {
  from: string
  to: string
  message: string
  messageType: 'finding' | 'handoff' | 'request' | 'alert'
  timestamp: number
}

interface Props {
  messages: AgentMessage[]
  activeAgents: Set<string>
  completedAgents: Set<string>
  vulnAgents: Set<string>
}

const AGENTS = [
  { id: 'recon', label: 'Recon', color: '#3b82f6' },
  { id: 'injection', label: 'Injection', color: '#f59e0b' },
  { id: 'xss', label: 'XSS', color: '#a855f7' },
  { id: 'auth', label: 'Auth', color: '#06b6d4' },
  { id: 'ssrf', label: 'SSRF', color: '#f97316' },
  { id: 'idor', label: 'IDOR', color: '#ec4899' },
  { id: 'architecture', label: 'Architect', color: '#10b981' },
  { id: 'report', label: 'Report', color: '#6366f1' },
]

const AGENT_NAME_TO_ID: Record<string, string> = {
  'Recon': 'recon',
  'Injection Analyzer': 'injection',
  'XSS Analyzer': 'xss',
  'Auth Analyzer': 'auth',
  'SSRF Analyzer': 'ssrf',
  'IDOR Analyzer': 'idor',
  'Architecture Analyzer': 'architecture',
  'Header Analyzer': 'headers',
  'Report Agent': 'report',
}

function getAgentId(name: string): string {
  return AGENT_NAME_TO_ID[name] || name.toLowerCase().replace(/\s+/g, '')
}

export { AGENT_NAME_TO_ID, getAgentId }

export default function WorkerStage({ messages, activeAgents, completedAgents, vulnAgents }: Props) {
  const svgRef = useRef<SVGSVGElement>(null)
  const particlesRef = useRef<SVGGElement>(null)
  const lastMessageCountRef = useRef(0)

  // Compute node positions in a circle
  const layout = useMemo(() => {
    const cx = 200
    const cy = 200
    const radius = 140
    const nodes = AGENTS.map((agent, i) => {
      const angle = (i / AGENTS.length) * Math.PI * 2 - Math.PI / 2
      return {
        ...agent,
        x: cx + radius * Math.cos(angle),
        y: cy + radius * Math.sin(angle),
      }
    })
    return { nodes, cx, cy }
  }, [])

  // Animate particles for new messages
  useEffect(() => {
    if (!particlesRef.current) return
    const newMessages = messages.slice(lastMessageCountRef.current)
    lastMessageCountRef.current = messages.length

    for (const msg of newMessages) {
      const fromId = getAgentId(msg.from)
      const toId = getAgentId(msg.to)
      const fromNode = layout.nodes.find(n => n.id === fromId)
      const toNode = layout.nodes.find(n => n.id === toId)
      if (!fromNode || !toNode) continue

      const particle = document.createElementNS('http://www.w3.org/2000/svg', 'circle')
      particle.setAttribute('r', '4')
      particle.setAttribute('cx', String(fromNode.x))
      particle.setAttribute('cy', String(fromNode.y))

      const particleColor = msg.messageType === 'alert' ? '#ef4444'
        : msg.messageType === 'finding' ? '#22c55e'
        : msg.messageType === 'handoff' ? '#3b82f6'
        : '#f59e0b'

      particle.setAttribute('fill', particleColor)
      particle.style.filter = `drop-shadow(0 0 6px ${particleColor})`

      particlesRef.current.appendChild(particle)

      const anim = particle.animate([
        { cx: fromNode.x, cy: fromNode.y, opacity: 1, r: 4 },
        { cx: toNode.x, cy: toNode.y, opacity: 0.3, r: 2 },
      ], { duration: 800, easing: 'ease-in-out', fill: 'forwards' })

      // Workaround: use setAttribute for SVG properties since Web Animations API
      // doesn't directly animate SVG geometry attributes in all browsers
      const startTime = performance.now()
      const duration = 800
      function animateParticle(now: number) {
        const t = Math.min((now - startTime) / duration, 1)
        const ease = t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2
        particle.setAttribute('cx', String(fromNode!.x + (toNode!.x - fromNode!.x) * ease))
        particle.setAttribute('cy', String(fromNode!.y + (toNode!.y - fromNode!.y) * ease))
        particle.setAttribute('opacity', String(1 - 0.7 * ease))
        if (t < 1) requestAnimationFrame(animateParticle)
      }
      requestAnimationFrame(animateParticle)

      anim.onfinish = () => {
        particle.remove()
      }
      // Fallback cleanup
      setTimeout(() => particle.remove(), 1000)
    }
  }, [messages.length, layout.nodes])

  return (
    <div className="w-full h-full flex items-center justify-center">
      <svg
        ref={svgRef}
        viewBox="0 0 400 400"
        className="w-full h-full max-w-[500px] max-h-[500px]"
      >
        {/* Edges between agents (subtle connections) */}
        {layout.nodes.map((from, i) =>
          layout.nodes.slice(i + 1).map((to) => {
            const fromActive = activeAgents.has(from.id) || completedAgents.has(from.id)
            const toActive = activeAgents.has(to.id) || completedAgents.has(to.id)
            const bothActive = fromActive && toActive
            return (
              <line
                key={`${from.id}-${to.id}`}
                x1={from.x}
                y1={from.y}
                x2={to.x}
                y2={to.y}
                stroke={bothActive ? '#2a2a30' : '#18181c'}
                strokeWidth={bothActive ? 1 : 0.5}
                opacity={bothActive ? 0.6 : 0.2}
              />
            )
          })
        )}

        {/* Particle layer */}
        <g ref={particlesRef} />

        {/* Agent nodes */}
        {layout.nodes.map((node) => {
          const isActive = activeAgents.has(node.id)
          const isComplete = completedAgents.has(node.id)
          const hasVuln = vulnAgents.has(node.id)
          const isIdle = !isActive && !isComplete

          const fillColor = hasVuln ? '#ef4444'
            : isActive ? node.color
            : isComplete ? node.color
            : '#3a3a42'

          const fillOpacity = isIdle ? 0.3 : 1

          return (
            <g key={node.id}>
              {/* Glow ring for active agents */}
              {isActive && (
                <circle
                  cx={node.x}
                  cy={node.y}
                  r={30}
                  fill="none"
                  stroke={hasVuln ? '#ef4444' : node.color}
                  strokeWidth={2}
                  opacity={0.4}
                >
                  <animate
                    attributeName="r"
                    values="28;34;28"
                    dur="2s"
                    repeatCount="indefinite"
                  />
                  <animate
                    attributeName="opacity"
                    values="0.4;0.15;0.4"
                    dur="2s"
                    repeatCount="indefinite"
                  />
                </circle>
              )}

              {/* Vuln glow */}
              {hasVuln && (
                <circle
                  cx={node.x}
                  cy={node.y}
                  r={32}
                  fill="none"
                  stroke="#ef4444"
                  strokeWidth={2}
                  opacity={0.6}
                >
                  <animate
                    attributeName="r"
                    values="30;38;30"
                    dur="1.5s"
                    repeatCount="indefinite"
                  />
                  <animate
                    attributeName="opacity"
                    values="0.6;0.1;0.6"
                    dur="1.5s"
                    repeatCount="indefinite"
                  />
                </circle>
              )}

              {/* Main node circle */}
              <circle
                cx={node.x}
                cy={node.y}
                r={24}
                fill={fillColor}
                opacity={fillOpacity}
                stroke={isComplete ? node.color : 'transparent'}
                strokeWidth={isComplete ? 2 : 0}
              />

              {/* Check mark for completed */}
              {isComplete && !isActive && (
                <text
                  x={node.x}
                  y={node.y + 1}
                  textAnchor="middle"
                  dominantBaseline="central"
                  fill="white"
                  fontSize="14"
                  fontWeight="bold"
                >
                  ✓
                </text>
              )}

              {/* Agent label */}
              <text
                x={node.x}
                y={node.y + 40}
                textAnchor="middle"
                fill={isIdle ? '#6b7280' : '#e5e7eb'}
                fontSize="11"
                fontFamily="Inter, system-ui, sans-serif"
                fontWeight={isActive ? '600' : '400'}
              >
                {node.label}
              </text>

              {/* First letter inside node when not complete */}
              {(!isComplete || isActive) && (
                <text
                  x={node.x}
                  y={node.y + 1}
                  textAnchor="middle"
                  dominantBaseline="central"
                  fill="white"
                  fontSize="13"
                  fontWeight="bold"
                  fontFamily="Inter, system-ui, sans-serif"
                  opacity={isIdle ? 0.5 : 1}
                >
                  {node.label[0]}
                </text>
              )}
            </g>
          )
        })}
      </svg>
    </div>
  )
}
