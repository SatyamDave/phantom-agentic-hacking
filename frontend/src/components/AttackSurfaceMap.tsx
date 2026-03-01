import { useRef, useEffect, useMemo } from 'react'
import * as d3 from 'd3'

interface Endpoint {
  path: string
  method?: string
  source?: string
  status?: string
}

interface Props {
  endpoints: Endpoint[]
  confirmedVulns: any[]
  exploitAttempts: any[]
}

interface GraphNode extends d3.SimulationNodeDatum {
  id: string
  path: string
  method: string
  status: 'undiscovered' | 'testing' | 'vulnerable' | 'clean'
  radius: number
}

interface GraphLink extends d3.SimulationLinkDatum<GraphNode> {
  source: string | GraphNode
  target: string | GraphNode
}

const STATUS_COLORS: Record<string, string> = {
  undiscovered: '#6b7280',
  testing: '#f59e0b',
  vulnerable: '#ef4444',
  clean: '#22c55e',
}

export default function AttackSurfaceMap({ endpoints, confirmedVulns, exploitAttempts }: Props) {
  const svgRef = useRef<SVGSVGElement>(null)
  const simulationRef = useRef<d3.Simulation<GraphNode, GraphLink> | null>(null)

  // Build graph data from endpoints
  const { nodes, links } = useMemo(() => {
    const vulnEndpoints = new Set(confirmedVulns.map((v) => v.endpoint))
    const testingEndpoints = new Set(exploitAttempts.map((a) => a.endpoint))

    const nodeMap = new Map<string, GraphNode>()

    // Root node
    nodeMap.set('/', {
      id: '/',
      path: '/',
      method: 'GET',
      status: 'clean',
      radius: 12,
    })

    endpoints.forEach((ep) => {
      const path = ep.path || '/'
      const status = vulnEndpoints.has(path)
        ? 'vulnerable'
        : testingEndpoints.has(path)
        ? 'testing'
        : 'clean'

      nodeMap.set(path, {
        id: path,
        path,
        method: ep.method || 'GET',
        status,
        radius: status === 'vulnerable' ? 10 : 7,
      })
    })

    const nodes = Array.from(nodeMap.values())
    const links: GraphLink[] = []

    // Create edges: connect each endpoint to its parent path
    nodes.forEach((node) => {
      if (node.id === '/') return
      const parts = node.path.split('/').filter(Boolean)
      const parentPath = parts.length > 1 ? '/' + parts.slice(0, -1).join('/') : '/'
      if (nodeMap.has(parentPath)) {
        links.push({ source: parentPath, target: node.id })
      } else {
        links.push({ source: '/', target: node.id })
      }
    })

    return { nodes, links }
  }, [endpoints, confirmedVulns, exploitAttempts])

  useEffect(() => {
    if (!svgRef.current) return

    const svg = d3.select(svgRef.current)
    const width = svgRef.current.clientWidth
    const height = svgRef.current.clientHeight

    svg.selectAll('*').remove()

    const g = svg.append('g')

    // Zoom
    const zoom = d3.zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.3, 4])
      .on('zoom', (event) => {
        g.attr('transform', event.transform)
      })
    svg.call(zoom)

    // Simulation
    const simulation = d3.forceSimulation<GraphNode>(nodes)
      .force('link', d3.forceLink<GraphNode, GraphLink>(links).id((d) => d.id).distance(60))
      .force('charge', d3.forceManyBody().strength(-120))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('collision', d3.forceCollide<GraphNode>().radius((d) => d.radius + 4))

    simulationRef.current = simulation

    // Links
    const link = g.append('g')
      .selectAll('line')
      .data(links)
      .join('line')
      .attr('stroke', '#333')
      .attr('stroke-width', 1)
      .attr('stroke-opacity', 0.6)

    // Nodes
    const node = g.append('g')
      .selectAll<SVGCircleElement, GraphNode>('circle')
      .data(nodes)
      .join('circle')
      .attr('r', (d) => d.radius)
      .attr('fill', (d) => STATUS_COLORS[d.status])
      .attr('stroke', (d) => d.status === 'vulnerable' ? '#ef4444' : 'transparent')
      .attr('stroke-width', (d) => d.status === 'vulnerable' ? 3 : 0)
      .attr('stroke-opacity', 0.5)
      .style('cursor', 'pointer')
      .style('filter', (d) => d.status === 'vulnerable' ? 'drop-shadow(0 0 6px rgba(239,68,68,0.6))' : 'none')

    // Grow-in animation
    node
      .attr('r', 0)
      .transition()
      .duration(300)
      .attr('r', (d) => d.radius)

    // Labels
    const label = g.append('g')
      .selectAll('text')
      .data(nodes)
      .join('text')
      .text((d) => {
        const parts = d.path.split('/')
        return parts[parts.length - 1] || '/'
      })
      .attr('font-size', '9px')
      .attr('fill', '#9ca3af')
      .attr('font-family', 'monospace')
      .attr('text-anchor', 'middle')
      .attr('dy', (d) => d.radius + 14)

    // Tooltip
    node.append('title').text((d) => `${d.method} ${d.path}\nStatus: ${d.status}`)

    // Drag
    const drag = d3.drag<SVGCircleElement, GraphNode>()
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

    node.call(drag)

    // Tick
    simulation.on('tick', () => {
      link
        .attr('x1', (d: any) => d.source.x)
        .attr('y1', (d: any) => d.source.y)
        .attr('x2', (d: any) => d.target.x)
        .attr('y2', (d: any) => d.target.y)

      node
        .attr('cx', (d) => d.x!)
        .attr('cy', (d) => d.y!)

      label
        .attr('x', (d) => d.x!)
        .attr('y', (d) => d.y!)
    })

    return () => {
      simulation.stop()
    }
  }, [nodes, links])

  return (
    <svg
      ref={svgRef}
      className="w-full h-full"
      style={{ background: '#0a0a0a' }}
    />
  )
}
