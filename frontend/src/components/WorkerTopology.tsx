import { useEffect, useRef, useMemo } from 'react'
import * as d3 from 'd3'

interface AgentEvent {
  workerId: string
  workerType: string
  eventType: string
  payload: any
  timestamp: number
}

interface Props {
  events: AgentEvent[]
}

const AGENT_COLORS: Record<string, string> = {
  orchestrator: '#3b82f6',
  scout_web: '#22c55e',
  scout_news: '#22c55e',
  scout_social: '#22c55e',
  scout_academic: '#22c55e',
  analyst: '#8b5cf6',
  devils_advocate: '#ef4444',
  synthesizer: '#f59e0b',
}

const AGENT_LABELS: Record<string, string> = {
  orchestrator: 'Orchestrator',
  scout_web: 'Web Scout',
  scout_news: 'News Scout',
  scout_social: 'Social Scout',
  scout_academic: 'Academic Scout',
  analyst: 'Analyst',
  devils_advocate: "Devil's Advocate",
  synthesizer: 'Synthesizer',
}

interface GraphNode {
  id: string
  type: string
  label: string
  color: string
  status: 'pending' | 'active' | 'complete' | 'error'
  x?: number
  y?: number
  fx?: number | null
  fy?: number | null
}

interface GraphEdge {
  source: string
  target: string
  label?: string
  active?: boolean
}

export default function WorkerTopology({ events }: Props) {
  const svgRef = useRef<SVGSVGElement>(null)
  const simulationRef = useRef<d3.Simulation<GraphNode, GraphEdge> | null>(null)

  // Derive nodes and edges from events
  const { nodes, edges } = useMemo(() => {
    const seenAgents = new Map<string, GraphNode>()
    const edgeList: GraphEdge[] = []
    const edgeSet = new Set<string>()

    for (const event of events) {
      const type = event.workerType
      if (!seenAgents.has(type)) {
        seenAgents.set(type, {
          id: type,
          type,
          label: AGENT_LABELS[type] || type,
          color: AGENT_COLORS[type] || '#6b7280',
          status: 'pending',
        })
      }

      const node = seenAgents.get(type)!
      if (event.eventType === 'agent_started') node.status = 'active'
      if (event.eventType === 'agent_complete') node.status = 'complete'
      if (event.eventType === 'error') node.status = 'error'

      // Message edges
      if (event.eventType === 'message_to' && event.payload?.to) {
        const toType = event.payload.to
        const edgeKey = `${type}->${toType}`
        if (!edgeSet.has(edgeKey)) {
          edgeSet.add(edgeKey)
          edgeList.push({
            source: type,
            target: toType,
            label: event.payload.message?.substring(0, 40),
            active: true,
          })
          // Ensure target node exists
          if (!seenAgents.has(toType)) {
            seenAgents.set(toType, {
              id: toType,
              type: toType,
              label: AGENT_LABELS[toType] || toType,
              color: AGENT_COLORS[toType] || '#6b7280',
              status: 'pending',
            })
          }
        }
      }
    }

    return {
      nodes: Array.from(seenAgents.values()),
      edges: edgeList.filter(
        (e) => seenAgents.has(e.source as string) && seenAgents.has(e.target as string)
      ),
    }
  }, [events])

  useEffect(() => {
    if (!svgRef.current || nodes.length === 0) return

    const svg = d3.select(svgRef.current)
    const width = svgRef.current.clientWidth
    const height = svgRef.current.clientHeight

    svg.selectAll('*').remove()

    // Arrow marker
    svg
      .append('defs')
      .append('marker')
      .attr('id', 'arrow')
      .attr('viewBox', '0 -5 10 10')
      .attr('refX', 28)
      .attr('refY', 0)
      .attr('markerWidth', 6)
      .attr('markerHeight', 6)
      .attr('orient', 'auto')
      .append('path')
      .attr('d', 'M0,-5L10,0L0,5')
      .attr('fill', '#4b5563')

    const g = svg.append('g')

    // Zoom
    const zoom = d3.zoom<SVGSVGElement, unknown>().scaleExtent([0.3, 3]).on('zoom', (event) => {
      g.attr('transform', event.transform)
    })
    svg.call(zoom)

    // Create typed copies for simulation
    const simNodes: GraphNode[] = nodes.map((n) => ({ ...n }))
    const simEdges: GraphEdge[] = edges.map((e) => ({ ...e }))

    const simulation = d3
      .forceSimulation<GraphNode>(simNodes)
      .force(
        'link',
        d3
          .forceLink<GraphNode, GraphEdge>(simEdges)
          .id((d) => d.id)
          .distance(120)
      )
      .force('charge', d3.forceManyBody().strength(-300))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('collision', d3.forceCollide().radius(40))

    simulationRef.current = simulation

    // Edges
    const link = g
      .selectAll<SVGLineElement, GraphEdge>('.link')
      .data(simEdges)
      .join('line')
      .attr('class', 'link')
      .attr('stroke', '#4b5563')
      .attr('stroke-width', 1.5)
      .attr('stroke-dasharray', '4,4')
      .attr('marker-end', 'url(#arrow)')

    // Node groups
    const nodeGroup = g
      .selectAll<SVGGElement, GraphNode>('.node')
      .data(simNodes)
      .join('g')
      .attr('class', 'node')
      .call(
        d3
          .drag<SVGGElement, GraphNode>()
          .on('start', (event, d) => {
            if (!event.active) simulation.alphaTarget(0.3).restart()
            d.fx = d.x
            d.fy = d.y
          })
          .on('drag', (event, d) => {
            d.fx = event.x
            d.fy = event.y
          })
          .on('end', (event, d) => {
            if (!event.active) simulation.alphaTarget(0)
            d.fx = null
            d.fy = null
          })
      )

    // Glow for active nodes
    nodeGroup
      .append('circle')
      .attr('r', 24)
      .attr('fill', (d) => d.color)
      .attr('opacity', (d) => (d.status === 'active' ? 0.2 : 0))
      .attr('class', (d) => (d.status === 'active' ? 'animate-pulse' : ''))

    // Main circle
    nodeGroup
      .append('circle')
      .attr('r', 18)
      .attr('fill', (d) => {
        if (d.status === 'pending') return '#374151'
        if (d.status === 'error') return '#991b1b'
        return d.color
      })
      .attr('stroke', (d) => d.color)
      .attr('stroke-width', 2)
      .attr('opacity', (d) => (d.status === 'pending' ? 0.5 : 1))

    // Icon text
    const icons: Record<string, string> = {
      orchestrator: '\u2B22',
      scout_web: '\u{1F50D}',
      scout_news: '\u{1F4F0}',
      scout_social: '\u{1F4AC}',
      scout_academic: '\u{1F393}',
      analyst: '\u{1F4CA}',
      devils_advocate: '\u{1F525}',
      synthesizer: '\u2B50',
    }
    nodeGroup
      .append('text')
      .attr('text-anchor', 'middle')
      .attr('dominant-baseline', 'central')
      .attr('font-size', '14px')
      .text((d) => icons[d.type] || '\u25CF')

    // Label
    nodeGroup
      .append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', 32)
      .attr('fill', '#9ca3af')
      .attr('font-size', '10px')
      .attr('font-family', 'Inter, system-ui, sans-serif')
      .text((d) => d.label)

    simulation.on('tick', () => {
      link
        .attr('x1', (d: any) => d.source.x)
        .attr('y1', (d: any) => d.source.y)
        .attr('x2', (d: any) => d.target.x)
        .attr('y2', (d: any) => d.target.y)

      nodeGroup.attr('transform', (d) => `translate(${d.x},${d.y})`)
    })

    return () => {
      simulation.stop()
    }
  }, [nodes, edges])

  return (
    <div className="h-full w-full bg-parallel-bg rounded-lg border border-parallel-border overflow-hidden relative">
      <div className="absolute top-3 left-3 z-10">
        <span className="text-parallel-muted text-xs uppercase tracking-wider font-sans">
          Agent Network
        </span>
      </div>
      <svg ref={svgRef} className="w-full h-full" />
      {nodes.length === 0 && (
        <div className="absolute inset-0 flex items-center justify-center text-parallel-muted text-sm font-sans">
          Waiting for agents to activate...
        </div>
      )}
    </div>
  )
}
