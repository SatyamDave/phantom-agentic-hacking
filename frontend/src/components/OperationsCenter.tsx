import { useQuery } from 'convex/react'
import { api } from '../../convex/_generated/api'
import { useState, useEffect, useMemo, useRef, useCallback } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import jsPDF from 'jspdf'
import autoTable from 'jspdf-autotable'
import ActivityConsole from './ActivityConsole'
import LiveViewport from './LiveViewport'
import EvidenceDisplay from './EvidenceDisplay'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

interface ScanEvent {
  type: string
  payload: any
  timestamp: number
}

interface Props {
  scanId: string
  targetUrl: string
  isReplay?: boolean
  onBack: () => void
  onBreachDemo: () => void
  onPoCDemo: () => void
  onFindings?: () => void
}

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

function getAgentColor(name: string): string {
  const agentId = AGENT_NAME_TO_ID[name] || name.toLowerCase().replace(/\s+/g, '')
  const colors: Record<string, string> = {
    recon: '#60a5fa',
    injection: '#ef4444',
    xss: '#f97316',
    auth: '#f59e0b',
    ssrf: '#a78bfa',
    idor: '#a78bfa',
    architecture: '#6366f1',
    headers: '#10b981',
    report: '#22c55e',
  }
  return colors[agentId] || '#a1a1aa'
}

// Analyzer display config
const ANALYZER_CONFIG: Record<string, { color: string; icon: string }> = {
  'Injection': { color: '#ef4444', icon: '💉' },
  'XSS': { color: '#f97316', icon: '⚡' },
  'Auth': { color: '#f59e0b', icon: '🔐' },
  'SSRF': { color: '#a78bfa', icon: '🌐' },
  'IDOR': { color: '#a78bfa', icon: '🔍' },
  'Architecture': { color: '#6366f1', icon: '🏗' },
}

type CenterView = 'warroom' | 'arena' | 'feed' | 'network' | 'proof'

export default function OperationsCenter({ scanId, targetUrl, isReplay, onBack, onBreachDemo, onPoCDemo, onFindings }: Props) {
  const rawEvents = useQuery(api.queries.getAssessmentSignals, { assessmentId: scanId })
  const events: ScanEvent[] = (rawEvents ?? []) as ScanEvent[]
  const scan = useQuery(api.queries.getAssessment, { assessmentId: scanId }) as { riskScore?: number; status?: string } | null

  const feedRef = useRef<HTMLDivElement>(null)
  const networkRef = useRef<HTMLDivElement>(null)
  const [centerView, setCenterView] = useState<CenterView>('warroom')

  // === Derive data from events ===
  const agentMessages = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'agent_message')
      .map((e: ScanEvent) => ({
        from: e.payload?.from || '',
        to: e.payload?.to || '',
        message: e.payload?.message || '',
        messageType: e.payload?.messageType || 'request',
        timestamp: e.timestamp,
      }))
  }, [events])

  const vulns = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'vuln_confirmed')
      .map((e: ScanEvent) => e.payload)
  }, [events])

  const endpoints = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'endpoint_discovered')
      .map((e: ScanEvent) => e.payload)
  }, [events])

  const exploits = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'exploit_attempt')
      .map((e: ScanEvent) => e.payload)
  }, [events])

  const sandboxBreaches = useMemo(() =>
    vulns.filter(v => v.sandboxDemo === true), [vulns])

  const thoughts = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'agent_thought')
      .map((e: ScanEvent) => ({ thought: e.payload?.thought || '', timestamp: e.timestamp }))
  }, [events])

  const latestRisk = useMemo(() => {
    const riskEvents = events.filter((e: ScanEvent) => e.type === 'risk_score_update')
    if (riskEvents.length > 0) {
      return riskEvents[riskEvents.length - 1].payload?.score ?? 0
    }
    return scan?.riskScore ?? 0
  }, [events, scan])

  const isComplete = events.some((e: ScanEvent) => e.type === 'scan_complete')
  const isRunning = scan?.status === 'running'

  // === NEW: Analyzer lifecycle events ===
  const analyzerStates = useMemo(() => {
    const states: Record<string, {
      status: 'queued' | 'running' | 'complete' | 'error'
      testsRun: number
      estimatedTests: number
      vulnsFound: number
      duration: number
      error?: string
    }> = {}

    // Init all analyzers as queued
    Object.keys(ANALYZER_CONFIG).forEach(name => {
      states[name] = { status: 'queued', testsRun: 0, estimatedTests: 0, vulnsFound: 0, duration: 0 }
    })

    events.forEach((e: ScanEvent) => {
      const analyzer = e.payload?.analyzer
      if (!analyzer) return

      if (e.type === 'analyzer_started') {
        states[analyzer] = {
          status: 'running',
          testsRun: 0,
          estimatedTests: e.payload?.estimatedTests || 0,
          vulnsFound: 0,
          duration: 0,
        }
      } else if (e.type === 'analyzer_progress') {
        if (states[analyzer]) {
          states[analyzer].testsRun = e.payload?.testsRun || states[analyzer].testsRun
          states[analyzer].vulnsFound = e.payload?.vulnsFound || states[analyzer].vulnsFound
        }
      } else if (e.type === 'analyzer_complete') {
        if (states[analyzer]) {
          states[analyzer].status = e.payload?.error ? 'error' : 'complete'
          states[analyzer].vulnsFound = e.payload?.vulnsFound || 0
          states[analyzer].duration = e.payload?.duration || 0
          states[analyzer].error = e.payload?.error
          // Set tests to estimated when complete
          states[analyzer].testsRun = states[analyzer].estimatedTests || states[analyzer].testsRun
        }
      }
    })

    return states
  }, [events])

  // === NEW: Recon summary ===
  const reconSummary = useMemo(() => {
    const summaryEvents = events.filter((e: ScanEvent) => e.type === 'recon_summary')
    return summaryEvents.length > 0 ? summaryEvents[summaryEvents.length - 1].payload : null
  }, [events])

  // === NEW: HTTP requests for network waterfall ===
  const httpRequests = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'http_request')
      .map((e: ScanEvent) => ({
        method: e.payload?.method || 'GET',
        endpoint: e.payload?.endpoint || '/',
        status: e.payload?.status || 0,
        durationMs: e.payload?.durationMs || 0,
        analyzer: e.payload?.analyzer || '',
        anomaly: e.payload?.anomaly || '',
        timestamp: e.timestamp,
      }))
  }, [events])

  // === NEW: Claude reasoning events ===
  const claudeReasoning = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'claude_reasoning')
      .map((e: ScanEvent) => ({
        analyzer: e.payload?.analyzer || '',
        phase: e.payload?.phase || '',
        message: e.payload?.message || '',
        findingCount: e.payload?.findingCount,
        timestamp: e.timestamp,
      }))
  }, [events])

  // === Agentic: Strategy planner events ===
  const strategyPlan = useMemo(() => {
    const planEvents = events.filter((e: ScanEvent) => e.type === 'strategy_planned')
    return planEvents.length > 0 ? planEvents[planEvents.length - 1].payload : null
  }, [events])

  const strategyReasoning = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'strategy_reasoning')
      .map((e: ScanEvent) => ({
        analyzer: e.payload?.analyzer || '',
        priority: e.payload?.priority || 99,
        reasoning: e.payload?.reasoning || '',
      }))
  }, [events])

  // === Agentic: Exploit chain events ===
  const chainEvents = useMemo(() => {
    const chains: Record<string, { name: string; steps: any[]; success?: boolean; impact?: string }> = {}
    events.forEach((e: ScanEvent) => {
      if (e.type === 'sequence_started') {
        chains[e.payload?.chain_name] = {
          name: e.payload?.chain_name, steps: [], impact: e.payload?.impact,
        }
      } else if (e.type === 'sequence_step' && chains[e.payload?.chain_name]) {
        chains[e.payload?.chain_name].steps.push(e.payload)
      } else if (e.type === 'sequence_complete' && chains[e.payload?.chain_name]) {
        chains[e.payload?.chain_name].success = e.payload?.success
      }
    })
    return Object.values(chains)
  }, [events])

  // === Agentic: Verification results ===
  const verificationResults = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'validation_result')
      .map((e: ScanEvent) => e.payload)
  }, [events])

  // === Agentic: WAF events ===
  const wafEvents = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'waf_detected' || e.type === 'waf_bypass_attempt')
      .map((e: ScanEvent) => ({ type: e.type, ...e.payload, timestamp: e.timestamp }))
  }, [events])

  // === Agentic: Intel shared events ===
  const intelEvents = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'intel_shared' || e.type === 'intel_consumed')
      .map((e: ScanEvent) => ({ type: e.type, ...e.payload, timestamp: e.timestamp }))
  }, [events])

  // === Agentic v2: ReAct loop events ===
  const reactEvents = useMemo(() => {
    return events
      .filter((e: ScanEvent) => ['probe_thought', 'probe_action', 'probe_observation', 'probe_escalation'].includes(e.type))
      .map((e: ScanEvent) => ({ type: e.type, ...e.payload, timestamp: e.timestamp }))
  }, [events])

  // === Agentic v2: Iterative deepening events ===
  const deepenEvents = useMemo(() => {
    return events
      .filter((e: ScanEvent) => ['explore_started', 'explore_target', 'explore_result'].includes(e.type))
      .map((e: ScanEvent) => ({ type: e.type, ...e.payload, timestamp: e.timestamp }))
  }, [events])

  // === Agentic v2: Adversarial critique events ===
  const adversarialEvents = useMemo(() => {
    return events
      .filter((e: ScanEvent) => ['skeptic_challenge', 'skeptic_verdict'].includes(e.type))
      .map((e: ScanEvent) => ({ type: e.type, ...e.payload, timestamp: e.timestamp }))
  }, [events])

  // === Agentic v2: Scope expansion events ===
  const scopeEvents = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'surface_discovery')
      .map((e: ScanEvent) => ({ ...e.payload, timestamp: e.timestamp }))
  }, [events])

  // === Agentic v2: Task delegation events ===
  const taskDelegations = useMemo(() => {
    return events
      .filter((e: ScanEvent) => e.type === 'task_delegated')
      .map((e: ScanEvent) => ({ ...e.payload, timestamp: e.timestamp }))
  }, [events])

  // === Agentic v2: Technique memory events ===
  const techniqueEvents = useMemo(() => {
    return events
      .filter((e: ScanEvent) => ['technique_recalled', 'technique_learned'].includes(e.type))
      .map((e: ScanEvent) => ({ type: e.type, ...e.payload, timestamp: e.timestamp }))
  }, [events])

  // === NEW: Security posture from recon_summary ===
  const securityPosture = useMemo(() => {
    if (!reconSummary?.securityHeaders) return null
    return reconSummary.securityHeaders as Record<string, Record<string, boolean>>
  }, [reconSummary])

  // Agent activity tracking
  const lastActiveTime: Record<string, number> = useMemo(() => {
    const times: Record<string, number> = {}
    agentMessages.forEach(msg => {
      const from = msg.from
      if (!times[from] || msg.timestamp > times[from]) {
        times[from] = msg.timestamp
      }
    })
    return times
  }, [agentMessages])

  const isAgentActive = (name: string) => {
    const last = lastActiveTime[name]
    return last && (Date.now() - last < 10000)
  }

  // === PDF Report Generator (from Convex events) ===
  const downloadPDF = useCallback(() => {
    if (!events.length) return

    const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 }
    const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' })
    const pageWidth = doc.internal.pageSize.getWidth()
    const mg = 18
    const cw = pageWidth - mg * 2
    let y = mg

    const addPage = () => { doc.addPage(); y = mg }
    const checkPage = (needed: number) => { if (y + needed > 275) addPage() }

    // ── Cover ──────────────────────────────────────────────────────────
    doc.setFillColor(15, 15, 35)
    doc.rect(0, 0, pageWidth, 55, 'F')
    doc.setFillColor(231, 76, 60)
    doc.rect(0, 55, pageWidth, 1.5, 'F')

    doc.setTextColor(231, 76, 60)
    doc.setFontSize(28)
    doc.setFont('helvetica', 'bold')
    doc.text('PHANTOM', pageWidth / 2, 25, { align: 'center' })
    doc.setTextColor(160, 160, 180)
    doc.setFontSize(10)
    doc.setFont('helvetica', 'normal')
    doc.text('Autonomous Security Assessment Report', pageWidth / 2, 33, { align: 'center' })
    doc.setTextColor(100, 100, 120)
    doc.setFontSize(8)
    doc.text('CONFIDENTIAL', pageWidth / 2, 42, { align: 'center' })
    y = 65

    // ── Scan Summary ───────────────────────────────────────────────────
    const sevCounts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 }
    vulns.forEach(v => { const s = (v.severity || 'medium').toLowerCase(); if (s in sevCounts) sevCounts[s]++ })

    const scanComplete = events.find(e => e.type === 'scan_complete')
    const duration = scanComplete?.payload?.duration ? `${Math.round(scanComplete.payload.duration)}s` : '—'

    doc.setTextColor(30, 30, 50)
    doc.setFontSize(14)
    doc.setFont('helvetica', 'bold')
    doc.text('Executive Summary', mg, y)
    y += 8

    autoTable(doc, {
      startY: y, margin: { left: mg, right: mg },
      head: [['Parameter', 'Value']],
      body: [
        ['Target', targetUrl],
        ['Risk Score', `${latestRisk}/100`],
        ['Duration', duration],
        ['Total Vulnerabilities', String(vulns.length)],
        ['Critical', String(sevCounts.critical)],
        ['High', String(sevCounts.high)],
        ['Medium', String(sevCounts.medium)],
        ['Low', String(sevCounts.low)],
        ['Endpoints Discovered', String(endpoints.length)],
        ['Exploit Attempts', String(exploits.length)],
        ['Total Events', String(events.length)],
        ['Scan ID', scanId],
        ['Date', new Date().toLocaleString()],
      ],
      theme: 'grid',
      headStyles: { fillColor: [26, 26, 46], textColor: [255, 255, 255], fontSize: 9, fontStyle: 'bold' },
      bodyStyles: { fontSize: 8.5, textColor: [40, 40, 60] },
      alternateRowStyles: { fillColor: [248, 248, 252] },
      columnStyles: { 0: { fontStyle: 'bold', cellWidth: 45 } },
    })
    y = (doc as any).lastAutoTable.finalY + 10

    // ── Risk banner ────────────────────────────────────────────────────
    checkPage(20)
    const rc = latestRisk >= 70 ? [231, 76, 60] : latestRisk >= 40 ? [243, 156, 18] : [39, 174, 96]
    doc.setFillColor(rc[0], rc[1], rc[2])
    doc.roundedRect(mg, y, cw, 14, 2, 2, 'F')
    doc.setTextColor(255, 255, 255)
    doc.setFontSize(11)
    doc.setFont('helvetica', 'bold')
    doc.text(`RISK SCORE: ${latestRisk}/100`, pageWidth / 2, y + 9, { align: 'center' })
    y += 22

    // ── Agentic Features Summary ───────────────────────────────────────
    const agenticTypes = [
      'probe_thought', 'probe_action', 'probe_observation', 'probe_escalation',
      'explore_started', 'explore_target', 'explore_result',
      'skeptic_challenge', 'skeptic_verdict',
      'surface_discovery', 'task_delegated', 'technique_recalled', 'technique_learned',
      'strategy_planned', 'strategy_reasoning',
      'validation_started', 'validation_result',
      'sequence_started', 'sequence_step', 'sequence_complete',
    ]
    const agenticCounts: Record<string, number> = {}
    events.forEach(e => { if (agenticTypes.includes(e.type)) agenticCounts[e.type] = (agenticCounts[e.type] || 0) + 1 })
    const totalAgentic = Object.values(agenticCounts).reduce((a, b) => a + b, 0)

    if (totalAgentic > 0) {
      checkPage(30)
      doc.setTextColor(30, 30, 50)
      doc.setFontSize(14)
      doc.setFont('helvetica', 'bold')
      doc.text('Agentic Analysis Summary', mg, y)
      y += 8

      autoTable(doc, {
        startY: y, margin: { left: mg, right: mg },
        head: [['Feature', 'Events', 'Description']],
        body: [
          ['Adaptive Probes', String((agenticCounts['probe_thought'] || 0) + (agenticCounts['probe_action'] || 0) + (agenticCounts['probe_observation'] || 0)), 'Multi-turn autonomous attack reasoning'],
          ['Skeptical Review', String((agenticCounts['skeptic_challenge'] || 0) + (agenticCounts['skeptic_verdict'] || 0)), 'AI skeptic validates findings'],
          ['Progressive Exploration', String((agenticCounts['explore_started'] || 0) + (agenticCounts['explore_target'] || 0) + (agenticCounts['explore_result'] || 0)), 'Deep-dive on promising targets'],
          ['Surface Discovery', String(agenticCounts['surface_discovery'] || 0), 'Hidden path & config discovery'],
          ['Issue Sequences', String((agenticCounts['sequence_started'] || 0) + (agenticCounts['sequence_step'] || 0) + (agenticCounts['sequence_complete'] || 0)), 'Multi-step vulnerability chains'],
          ['Validation', String((agenticCounts['validation_started'] || 0) + (agenticCounts['validation_result'] || 0)), 'Variant payload confirmation'],
          ['Technique Memory', String((agenticCounts['technique_recalled'] || 0) + (agenticCounts['technique_learned'] || 0)), 'Cross-scan attack learning'],
          ['Strategy Planning', String((agenticCounts['strategy_planned'] || 0) + (agenticCounts['strategy_reasoning'] || 0)), 'AI-driven attack planning'],
        ].filter(row => parseInt(row[1]) > 0),
        theme: 'grid',
        headStyles: { fillColor: [26, 26, 46], textColor: [255, 255, 255], fontSize: 8, fontStyle: 'bold' },
        bodyStyles: { fontSize: 8, textColor: [40, 40, 60] },
        alternateRowStyles: { fillColor: [248, 248, 252] },
        columnStyles: { 0: { fontStyle: 'bold', cellWidth: 40 }, 1: { cellWidth: 18, halign: 'center' } },
      })
      y = (doc as any).lastAutoTable.finalY + 12
    }

    // ── Vulnerability Overview Table ───────────────────────────────────
    const sorted = [...vulns].sort((a, b) =>
      (SEV_ORDER[(a.severity || '').toLowerCase()] ?? 9) - (SEV_ORDER[(b.severity || '').toLowerCase()] ?? 9)
    )

    checkPage(15)
    doc.setTextColor(30, 30, 50)
    doc.setFontSize(14)
    doc.setFont('helvetica', 'bold')
    doc.text('Vulnerability Findings', mg, y)
    y += 3

    if (sorted.length > 0) {
      autoTable(doc, {
        startY: y, margin: { left: mg, right: mg },
        head: [['#', 'Severity', 'Vulnerability', 'Endpoint', 'Payload']],
        body: sorted.map((v, i) => [
          `F-${i + 1}`,
          (v.severity || 'medium').toUpperCase(),
          v.vulnType || v.type || 'Unknown',
          `${v.method || 'GET'} ${v.endpoint || '—'}`,
          (v.payload || '—').slice(0, 60) + ((v.payload || '').length > 60 ? '...' : ''),
        ]),
        theme: 'grid',
        headStyles: { fillColor: [26, 26, 46], textColor: [255, 255, 255], fontSize: 8, fontStyle: 'bold' },
        bodyStyles: { fontSize: 7, textColor: [40, 40, 60] },
        alternateRowStyles: { fillColor: [248, 248, 252] },
        columnStyles: { 0: { cellWidth: 12 }, 1: { cellWidth: 18 }, 4: { cellWidth: 45 } },
        didParseCell: (hookData: any) => {
          if (hookData.section === 'body' && hookData.column.index === 1) {
            const sev = String(hookData.cell.raw).toLowerCase()
            if (sev === 'critical') hookData.cell.styles.textColor = [231, 76, 60]
            else if (sev === 'high') hookData.cell.styles.textColor = [230, 126, 34]
            else if (sev === 'medium') hookData.cell.styles.textColor = [241, 196, 15]
            else hookData.cell.styles.textColor = [52, 152, 219]
            hookData.cell.styles.fontStyle = 'bold'
          }
        },
      })
      y = (doc as any).lastAutoTable.finalY + 12
    }

    // ── Detailed Findings ──────────────────────────────────────────────
    sorted.forEach((v, idx) => {
      checkPage(55)
      const sevColors: Record<string, number[]> = {
        critical: [231, 76, 60], high: [230, 126, 34], medium: [241, 196, 15], low: [52, 152, 219]
      }
      const sc = sevColors[(v.severity || '').toLowerCase()] ?? [100, 100, 100]

      // Header bar
      doc.setFillColor(sc[0], sc[1], sc[2])
      doc.rect(mg, y, cw, 9, 'F')
      doc.setTextColor(255, 255, 255)
      doc.setFontSize(10)
      doc.setFont('helvetica', 'bold')
      doc.text(`F-${idx + 1}  ${v.vulnType || v.type || 'Unknown'}`, mg + 3, y + 6.5)
      doc.setFontSize(8)
      doc.setFont('helvetica', 'normal')
      doc.text((v.severity || 'medium').toUpperCase(), pageWidth - mg - 3, y + 6.5, { align: 'right' })
      y += 12

      // Metadata table
      const metaRows: string[][] = [
        ['Endpoint', `${v.method || 'GET'} ${v.endpoint || '—'}`],
        ['Payload', v.payload || '—'],
      ]
      if (v.cwe) metaRows.push(['CWE', v.cwe])
      if (v.cvss) metaRows.push(['CVSS', `${v.cvss}`])
      if (v.verification) metaRows.push(['Verification', v.verification])

      autoTable(doc, {
        startY: y, margin: { left: mg, right: mg },
        body: metaRows,
        theme: 'plain',
        bodyStyles: { fontSize: 8, textColor: [40, 40, 60], cellPadding: 2 },
        columnStyles: { 0: { fontStyle: 'bold', cellWidth: 25, textColor: [80, 80, 100] } },
      })
      y = (doc as any).lastAutoTable.finalY + 3

      // Evidence / proof
      if (v.proof) {
        checkPage(25)
        doc.setFillColor(245, 245, 250)
        const proofLines = doc.splitTextToSize(String(v.proof), cw - 8)
        const proofH = Math.min(proofLines.length * 3.8 + 10, 55)
        doc.roundedRect(mg, y, cw, proofH, 1, 1, 'F')
        doc.setTextColor(80, 80, 100)
        doc.setFontSize(7)
        doc.setFont('helvetica', 'bold')
        doc.text('EVIDENCE', mg + 4, y + 5)
        doc.setFont('courier', 'normal')
        doc.setFontSize(7)
        doc.setTextColor(60, 60, 80)
        const visible = proofLines.slice(0, Math.floor((proofH - 10) / 3.8))
        doc.text(visible, mg + 4, y + 10)
        y += proofH + 3
      }

      y += 6
    })

    // ── Endpoints Discovered ───────────────────────────────────────────
    if (endpoints.length > 0) {
      checkPage(20)
      doc.setTextColor(30, 30, 50)
      doc.setFontSize(14)
      doc.setFont('helvetica', 'bold')
      doc.text('Endpoints Discovered', mg, y)
      y += 3

      autoTable(doc, {
        startY: y, margin: { left: mg, right: mg },
        head: [['#', 'Path', 'Method', 'Status', 'Type']],
        body: endpoints.slice(0, 50).map((ep, i) => [
          String(i + 1),
          ep.path || ep.url || '—',
          ep.method || 'GET',
          ep.status ? String(ep.status) : '—',
          ep.type || '—',
        ]),
        theme: 'grid',
        headStyles: { fillColor: [26, 26, 46], textColor: [255, 255, 255], fontSize: 7.5, fontStyle: 'bold' },
        bodyStyles: { fontSize: 7, textColor: [40, 40, 60] },
        alternateRowStyles: { fillColor: [248, 248, 252] },
        columnStyles: { 0: { cellWidth: 10 } },
      })
      y = (doc as any).lastAutoTable.finalY + 12
    }

    // ── Footer on every page ───────────────────────────────────────────
    const totalPages = doc.getNumberOfPages()
    for (let i = 1; i <= totalPages; i++) {
      doc.setPage(i)
      doc.setFillColor(15, 15, 35)
      doc.rect(0, 287, pageWidth, 10, 'F')
      doc.setTextColor(120, 120, 140)
      doc.setFontSize(6.5)
      doc.setFont('helvetica', 'normal')
      doc.text(`PHANTOM Autonomous Security Assessment — ${targetUrl} — CONFIDENTIAL`, pageWidth / 2, 293, { align: 'center' })
      doc.text(`Page ${i} of ${totalPages}`, pageWidth - mg, 293, { align: 'right' })
    }

    // ── Save ───────────────────────────────────────────────────────────
    try {
      const hostname = new URL(targetUrl).hostname || 'target'
      doc.save(`phantom-assessment-${hostname}-${scanId.slice(0, 8)}.pdf`)
    } catch {
      doc.save(`phantom-assessment-${scanId.slice(0, 8)}.pdf`)
    }
  }, [events, vulns, endpoints, exploits, latestRisk, targetUrl, scanId])

  // Auto-scroll
  useEffect(() => {
    if (feedRef.current) {
      feedRef.current.scrollTo({ top: feedRef.current.scrollHeight, behavior: 'smooth' })
    }
  }, [agentMessages.length])

  useEffect(() => {
    if (networkRef.current) {
      networkRef.current.scrollTo({ top: networkRef.current.scrollHeight, behavior: 'smooth' })
    }
  }, [httpRequests.length])

  const hasScreenshots = useMemo(() =>
    events.some(e => e.type === 'screenshot' && e.payload?.url), [events])

  // Auto-switch to browser feed when first screenshot arrives
  useEffect(() => {
    if (hasScreenshots && centerView === 'warroom') setCenterView('feed')
  }, [hasScreenshots])

  const hasProofs = useMemo(() =>
    events.some(e => e.type === 'proof_started' || e.type === 'proof_screenshot'), [events])

  // Auto-switch to proof tab when proofs start
  useEffect(() => {
    if (hasProofs && centerView !== 'proof') setCenterView('proof')
  }, [hasProofs])

  // Severity summary
  const severityCounts = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 }
    vulns.forEach(v => {
      const sev = v.severity?.toLowerCase()
      if (sev === 'critical') counts.critical++
      else if (sev === 'high') counts.high++
      else if (sev === 'medium') counts.medium++
      else if (sev === 'low') counts.low++
    })
    return counts
  }, [vulns])

  const riskColor = latestRisk === 0 ? '#52525b' : latestRisk <= 30 ? '#22c55e' : latestRisk <= 60 ? '#f59e0b' : '#ef4444'

  // Risk breakdown
  const riskBreakdown = useMemo(() => ({
    critical: { count: severityCounts.critical, pts: severityCounts.critical * 20 },
    high: { count: severityCounts.high, pts: severityCounts.high * 10 },
    medium: { count: severityCounts.medium, pts: severityCounts.medium * 5 },
    low: { count: severityCounts.low, pts: severityCounts.low * 2 },
  }), [severityCounts])

  // Total request counter
  const totalRequests = httpRequests.length + exploits.length

  // Active analyzers count
  const activeAnalyzers = Object.values(analyzerStates).filter(a => a.status === 'running').length
  const completeAnalyzers = Object.values(analyzerStates).filter(a => a.status === 'complete').length
  const totalAnalyzers = Object.keys(ANALYZER_CONFIG).length

  return (
    <div className="flex flex-col h-screen bg-[#080808]">
      {/* Top Bar */}
      <div className="h-12 shrink-0 border-b border-[#1a1a1a] flex items-center px-4 gap-4">
        {/* Left */}
        <div className="flex items-center gap-3">
          <button
            onClick={onBack}
            className="text-[#52525b] hover:text-white cursor-pointer font-terminal text-sm transition-colors"
          >
            ←
          </button>
          <div className="w-px h-4 bg-[#1a1a1a]" />
          <span className="font-terminal text-xs text-[#a1a1aa] truncate max-w-[200px]">{targetUrl}</span>
        </div>

        {/* Center Stats Row */}
        <div className="flex-1 flex justify-center items-center gap-6">
          {/* Risk Score with mini gauge */}
          <div className="flex items-center gap-2">
            <div className="relative w-8 h-8">
              <svg className="w-full h-full -rotate-90" viewBox="0 0 36 36">
                <circle cx="18" cy="18" r="14" fill="none" stroke="#1a1a1a" strokeWidth="3" />
                <circle
                  cx="18" cy="18" r="14" fill="none"
                  stroke={riskColor}
                  strokeWidth="3"
                  strokeLinecap="round"
                  strokeDasharray={`${(latestRisk / 100) * 88} 88`}
                  style={{ transition: 'all 0.5s ease-out' }}
                />
              </svg>
              <div className="absolute inset-0 flex items-center justify-center">
                <span className="font-terminal text-[9px] font-bold" style={{ color: riskColor }}>{latestRisk}</span>
              </div>
            </div>
            <div className="font-terminal text-[9px] text-[#52525b]">RISK</div>
          </div>

          <div className="w-px h-4 bg-[#1a1a1a]" />

          {/* Request counter */}
          <div className="flex items-center gap-1.5">
            <span className="font-terminal text-xs font-semibold text-[#60a5fa]">{totalRequests}</span>
            <span className="font-terminal text-[9px] text-[#52525b]">REQS</span>
          </div>

          <div className="w-px h-4 bg-[#1a1a1a]" />

          {/* Analyzer progress */}
          <div className="flex items-center gap-1.5">
            <span className="font-terminal text-xs font-semibold text-[#a78bfa]">
              {completeAnalyzers}/{totalAnalyzers}
            </span>
            <span className="font-terminal text-[9px] text-[#52525b]">AGENTS</span>
          </div>

          <div className="w-px h-4 bg-[#1a1a1a]" />

          {/* Findings counter */}
          <div className="flex items-center gap-1.5">
            {severityCounts.critical > 0 && <span className="font-terminal text-[10px] text-red-400">{severityCounts.critical}C</span>}
            {severityCounts.high > 0 && <span className="font-terminal text-[10px] text-orange-400">{severityCounts.high}H</span>}
            {severityCounts.medium > 0 && <span className="font-terminal text-[10px] text-amber-400">{severityCounts.medium}M</span>}
            {severityCounts.low > 0 && <span className="font-terminal text-[10px] text-blue-400">{severityCounts.low}L</span>}
            {vulns.length === 0 && <span className="font-terminal text-[10px] text-[#52525b]">0</span>}
            <span className="font-terminal text-[9px] text-[#52525b]">VULNS</span>
          </div>
        </div>

        {/* Right */}
        <div className="flex items-center gap-3">
          {/* Convex real-time indicator */}
          <div className="flex items-center gap-1.5 px-2 py-0.5 rounded border border-[#1a1a1a] bg-[#0a0a0a]">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" className="shrink-0">
              <path d="M12 2L2 7l10 5 10-5-10-5z" fill="#f97316" opacity="0.8"/>
              <path d="M2 17l10 5 10-5" stroke="#f97316" strokeWidth="2" fill="none" opacity="0.6"/>
              <path d="M2 12l10 5 10-5" stroke="#f97316" strokeWidth="2" fill="none" opacity="0.8"/>
            </svg>
            <span className="font-terminal text-[8px] text-[#f97316]">CONVEX</span>
            <span className="font-terminal text-[8px] text-[#52525b]">{events.length}</span>
            {isRunning && <div className="w-1 h-1 rounded-full bg-[#f97316] animate-pulse" />}
          </div>

          <div className="flex items-center gap-1.5 font-terminal text-xs">
            <div className={`w-2 h-2 rounded-full ${isRunning ? 'bg-red-500 pulse' : isComplete ? 'bg-green-500' : 'bg-[#27272a]'}`} />
            <span className={isRunning ? 'text-red-400' : isComplete ? 'text-green-400' : 'text-[#52525b]'}>
              {isRunning ? 'SCANNING' : isComplete ? 'COMPLETE' : 'IDLE'}
            </span>
          </div>

          {isComplete && (
            <div className="flex items-center gap-2">
              {onFindings && (
                <button
                  onClick={onFindings}
                  className="font-terminal text-[10px] px-2.5 py-1 border border-violet-500/30 text-violet-400 hover:bg-violet-500/10 rounded cursor-pointer transition-colors"
                >
                  FINDINGS →
                </button>
              )}
              <button
                onClick={onPoCDemo}
                className="font-terminal text-[10px] px-2.5 py-1 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/10 rounded cursor-pointer transition-colors"
              >
                POC REPLAY →
              </button>
              <button
                onClick={downloadPDF}
                className="font-terminal text-[10px] px-2.5 py-1 border border-[#1a1a1a] text-[#a1a1aa] hover:border-[#2a2a2a] hover:text-white rounded cursor-pointer transition-colors"
              >
                DOWNLOAD PDF
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Main Content */}
      <div className="flex-1 flex overflow-hidden">
        {/* Left Sidebar — Attack Surface + Recon Summary */}
        <div className="w-56 shrink-0 border-r border-[#1a1a1a] flex flex-col overflow-hidden">
          {/* Recon Summary Stats */}
          {reconSummary && (
            <div className="px-3 pt-3 pb-2 border-b border-[#1a1a1a]">
              <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">RECON SUMMARY</div>
              <div className="grid grid-cols-3 gap-1">
                {[
                  { label: 'EP', value: reconSummary.endpoints, color: '#60a5fa' },
                  { label: 'FORMS', value: reconSummary.forms, color: '#22c55e' },
                  { label: 'API', value: reconSummary.apiRoutes, color: '#a78bfa' },
                  { label: 'AUTH', value: reconSummary.authFlows, color: '#f59e0b' },
                  { label: 'SUB', value: reconSummary.subdomains, color: '#f97316' },
                  { label: 'COOK', value: reconSummary.cookies, color: '#ef4444' },
                ].map(({ label, value, color }) => (
                  <div key={label} className="text-center py-1 rounded bg-[#0e0e0e] border border-[#1a1a1a]">
                    <div className="font-terminal text-sm font-bold" style={{ color }}>{value || 0}</div>
                    <div className="font-terminal text-[7px] text-[#52525b]">{label}</div>
                  </div>
                ))}
              </div>

              {/* Tech Stack */}
              {reconSummary.techStack && Object.keys(reconSummary.techStack).length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1">
                  {Object.entries(reconSummary.techStack).slice(0, 6).map(([tech, version]) => (
                    <span key={tech} className="font-terminal text-[8px] px-1.5 py-0.5 rounded bg-[#0e0e0e] border border-[#1a1a1a] text-[#71717a]">
                      {tech}{version && version !== 'true' ? ` ${String(version).slice(0, 6)}` : ''}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Attack Surface */}
          <div className="px-3 pt-3 flex-1 overflow-y-auto">
            <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">
              SURFACE <span className="text-[#71717a]">({endpoints.length})</span>
            </div>

            {endpoints.length === 0 ? (
              <div className="font-terminal text-[10px] text-[#71717a]">awaiting recon...</div>
            ) : (
              <>
                {endpoints.slice(-40).reverse().map((ep, i) => {
                  const method = ep.method || 'GET'
                  const path = ep.path || '/'
                  const methodColors: Record<string, string> = {
                    GET: 'text-blue-400 bg-blue-500/10',
                    POST: 'text-green-400 bg-green-500/10',
                    PUT: 'text-amber-400 bg-amber-500/10',
                    DELETE: 'text-red-400 bg-red-500/10',
                  }
                  const methodClass = methodColors[method] || 'text-[#71717a] bg-[#18181c]'
                  return (
                    <div key={i} className="flex items-center gap-1.5 mb-1 slide-up">
                      <span className={`font-terminal text-[9px] px-1 rounded ${methodClass}`}>
                        {method}
                      </span>
                      <span className="font-terminal text-[10px] text-[#71717a] truncate">{path}</span>
                    </div>
                  )
                })}
                {endpoints.length > 40 && (
                  <div className="font-terminal text-[10px] text-[#71717a]">+{endpoints.length - 40} more</div>
                )}
              </>
            )}
          </div>

          {/* Security Posture Heatmap */}
          {securityPosture && Object.keys(securityPosture).length > 0 && (
            <div className="border-t border-[#1a1a1a] px-3 py-2 shrink-0 max-h-40 overflow-y-auto">
              <div className="font-terminal text-[10px] text-[#a1a1aa] mb-1.5 tracking-widest">SECURITY HEADERS</div>
              <div className="space-y-1">
                {Object.entries(securityPosture).slice(0, 8).map(([path, headers]) => {
                  const headerChecks = ['hsts', 'csp', 'xfo', 'xcto']
                  const present = headerChecks.filter(h => headers[h]).length
                  const grade = present === 4 ? 'A' : present === 3 ? 'B' : present === 2 ? 'C' : present === 1 ? 'D' : 'F'
                  const gradeColor = present >= 3 ? '#22c55e' : present >= 2 ? '#f59e0b' : '#ef4444'
                  return (
                    <div key={path} className="flex items-center gap-1">
                      <span className="font-terminal text-[8px] font-bold w-3" style={{ color: gradeColor }}>{grade}</span>
                      <div className="flex gap-px">
                        {headerChecks.map(h => (
                          <div key={h} className={`w-2 h-2 rounded-sm ${headers[h] ? 'bg-green-500/60' : 'bg-red-500/40'}`}
                            title={`${h.toUpperCase()}: ${headers[h] ? 'Present' : 'Missing'}`} />
                        ))}
                      </div>
                      <span className="font-terminal text-[8px] text-[#52525b] truncate flex-1">{path}</span>
                    </div>
                  )
                })}
              </div>
              {(() => {
                const allEntries = Object.values(securityPosture)
                const missingHsts = allEntries.filter(h => !h.hsts).length
                const missingCsp = allEntries.filter(h => !h.csp).length
                const total = allEntries.length
                return (
                  <div className="mt-1 font-terminal text-[8px] text-[#52525b]">
                    {missingHsts > 0 && <span className="text-red-400/70">No HSTS: {missingHsts}/{total}</span>}
                    {missingHsts > 0 && missingCsp > 0 && <span> · </span>}
                    {missingCsp > 0 && <span className="text-red-400/70">No CSP: {missingCsp}/{total}</span>}
                  </div>
                )
              })()}
            </div>
          )}

          {/* Sandbox Breach Status */}
          <div className="border-t border-[#1a1a1a] px-3 py-2 shrink-0">
            <div className="font-terminal text-[10px] text-[#a1a1aa] mb-1.5 tracking-widest">SANDBOX</div>
            {sandboxBreaches.length === 0 ? (
              <div className="font-terminal text-[9px] text-[#52525b]">awaiting breach...</div>
            ) : (
              <div className={isComplete ? 'cursor-pointer' : ''} onClick={() => isComplete && onBreachDemo()}>
                {sandboxBreaches.map((b, i) => (
                  <div key={i} className="flex items-center gap-1.5 mb-1">
                    <div className="w-1 h-1 rounded-full bg-red-500 animate-pulse shrink-0" />
                    <span className="font-terminal text-[9px] text-red-400 truncate">
                      {(b.vulnType ?? 'BREACH').replace(' \u2014 Impact Demonstrated', '')}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Center Panel */}
        <div className="flex-1 flex flex-col border-r border-[#1a1a1a] bg-[#0a0a0a] overflow-hidden">
          {/* Center Panel Header — Tab Row */}
          <div className="h-8 shrink-0 bg-[#000000] border-b border-[#1a1a1a] flex items-center px-3 justify-between">
            <div className="flex items-center gap-1">
              {([
                { id: 'warroom' as CenterView, label: 'WAR ROOM', color: 'text-red-400 bg-red-500/10 border-red-500/20', dot: activeAnalyzers > 0 },
                { id: 'arena' as CenterView, label: 'ACTIVITY', color: 'text-[#22c55e] bg-green-500/10 border-green-500/20' },
                { id: 'feed' as CenterView, label: 'BROWSER', color: 'text-cyan-400 bg-cyan-500/10 border-cyan-500/20', dot: hasScreenshots },
                { id: 'network' as CenterView, label: 'NETWORK', color: 'text-amber-400 bg-amber-500/10 border-amber-500/20', dot: httpRequests.length > 0 },
                { id: 'proof' as CenterView, label: 'PROOF', color: 'text-purple-400 bg-purple-500/10 border-purple-500/20', dot: hasProofs },
              ]).map(tab => (
                <button
                  key={tab.id}
                  onClick={() => setCenterView(tab.id)}
                  className={`font-terminal text-[9px] px-2 py-0.5 rounded transition-colors cursor-pointer flex items-center gap-1 ${
                    centerView === tab.id
                      ? `${tab.color} border`
                      : 'text-[#3f3f46] hover:text-[#71717a]'
                  }`}
                >
                  {tab.dot && <div className="w-1 h-1 rounded-full bg-current animate-pulse" />}
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2">
              {isRunning && (
                <div className="flex items-center gap-1">
                  <div className="w-1 h-1 bg-red-500 animate-pulse" />
                  <span className="font-terminal text-[8px] text-red-400">LIVE</span>
                </div>
              )}
              {isComplete && sandboxBreaches.length > 0 && (
                <button
                  onClick={onBreachDemo}
                  className="font-terminal text-[8px] px-2 py-0.5 rounded border transition-colors cursor-pointer border-red-500/30 text-red-400 hover:bg-red-500/10"
                >
                  BREACH DEMO ({sandboxBreaches.length}) →
                </button>
              )}
            </div>
          </div>

          <>

          {/* === WAR ROOM VIEW === */}
          {centerView === 'warroom' && (
            <div className="flex-1 overflow-y-auto p-3 space-y-3">
              {/* Strategy Panel (Feature 1) */}
              {strategyPlan && (
                <div className="p-3 rounded bg-[#0e0e0e] border border-[#1a1a1a]">
                  <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest flex items-center gap-2">
                    STRATEGY
                    <span className="text-[#52525b]">
                      {strategyPlan.analyzers?.length || 0} selected · {strategyPlan.skipped?.length || 0} skipped
                    </span>
                  </div>
                  <div className="space-y-1">
                    {strategyReasoning.sort((a: any, b: any) => a.priority - b.priority).map((s: any, i: number) => (
                      <div key={i} className="flex items-center gap-2 px-2 py-1 rounded bg-[#0a0a0a] border border-[#141414]">
                        <span className="font-terminal text-[9px] text-cyan-400 w-4">P{s.priority}</span>
                        <span className="font-terminal text-[10px] w-20 truncate" style={{ color: ANALYZER_CONFIG[s.analyzer]?.color || '#a1a1aa' }}>
                          {s.analyzer}
                        </span>
                        <span className="font-terminal text-[8px] text-[#71717a] flex-1 truncate">{s.reasoning}</span>
                      </div>
                    ))}
                    {strategyPlan.skipped?.map((s: any, i: number) => (
                      <div key={`skip-${i}`} className="flex items-center gap-2 px-2 py-1 rounded bg-[#0a0a0a] border border-[#141414] opacity-40">
                        <span className="font-terminal text-[9px] text-[#52525b] w-4">--</span>
                        <span className="font-terminal text-[10px] w-20 truncate text-[#52525b]">{s.name}</span>
                        <span className="font-terminal text-[8px] text-[#3f3f46] flex-1 truncate">{s.reason}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Agent War Room Grid */}
              <div>
                <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest flex items-center gap-2">
                  AGENT WAR ROOM
                  <span className="text-[#52525b]">{activeAnalyzers} active · {completeAnalyzers} done</span>
                </div>
                <div className="space-y-1">
                  {Object.entries(ANALYZER_CONFIG).map(([name, config]) => {
                    const state = analyzerStates[name]
                    if (!state) return null
                    const progress = state.estimatedTests > 0
                      ? Math.min(100, Math.round((state.testsRun / state.estimatedTests) * 100))
                      : state.status === 'complete' ? 100 : 0

                    return (
                      <div key={name} className="flex items-center gap-2 px-2 py-1.5 rounded bg-[#0e0e0e] border border-[#1a1a1a]">
                        {/* Status dot */}
                        <div className={`w-2 h-2 rounded-full shrink-0 ${
                          state.status === 'running' ? 'bg-green-500 pulse' :
                          state.status === 'complete' ? 'bg-[#52525b]' :
                          state.status === 'error' ? 'bg-red-500' :
                          'bg-[#27272a]'
                        }`} />

                        {/* Agent name */}
                        <span className="font-terminal text-[10px] w-24 truncate" style={{ color: config.color }}>
                          {name}
                        </span>

                        {/* Progress bar */}
                        <div className="flex-1 h-1.5 bg-[#1a1a1a] rounded-full overflow-hidden">
                          <motion.div
                            className="h-full rounded-full"
                            style={{ backgroundColor: config.color }}
                            initial={{ width: 0 }}
                            animate={{ width: `${progress}%` }}
                            transition={{ duration: 0.3 }}
                          />
                        </div>

                        {/* Tests count */}
                        <span className="font-terminal text-[9px] text-[#71717a] w-10 text-right">
                          {state.testsRun > 0 ? state.testsRun : '-'}
                        </span>

                        {/* Vulns found */}
                        <span className={`font-terminal text-[9px] w-6 text-right ${state.vulnsFound > 0 ? 'text-red-400 font-bold' : 'text-[#52525b]'}`}>
                          {state.vulnsFound > 0 ? state.vulnsFound : '-'}
                        </span>

                        {/* Duration / Status */}
                        <span className="font-terminal text-[8px] text-[#52525b] w-12 text-right">
                          {state.status === 'complete' ? `${state.duration}s` :
                           state.status === 'running' ? `${progress}%` :
                           state.status === 'error' ? 'ERR' :
                           'Queue'}
                        </span>
                      </div>
                    )
                  })}
                </div>

                {/* Column headers */}
                <div className="flex items-center gap-2 px-2 mt-1">
                  <div className="w-2" />
                  <span className="font-terminal text-[7px] text-[#3f3f46] w-24">AGENT</span>
                  <span className="font-terminal text-[7px] text-[#3f3f46] flex-1">PROGRESS</span>
                  <span className="font-terminal text-[7px] text-[#3f3f46] w-10 text-right">TESTS</span>
                  <span className="font-terminal text-[7px] text-[#3f3f46] w-6 text-right">VULNS</span>
                  <span className="font-terminal text-[7px] text-[#3f3f46] w-12 text-right">TIME</span>
                </div>
              </div>

              {/* Risk Score Breakdown */}
              <div className="p-3 rounded bg-[#0e0e0e] border border-[#1a1a1a]">
                <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">RISK BREAKDOWN</div>

                {/* Score bar */}
                <div className="flex items-center gap-3 mb-2">
                  <span className="font-terminal text-lg font-bold" style={{ color: riskColor }}>{latestRisk}</span>
                  <div className="flex-1">
                    <div className="h-2 bg-[#1a1a1a] rounded-full overflow-hidden flex">
                      {riskBreakdown.critical.pts > 0 && (
                        <div className="h-full bg-red-500" style={{ width: `${riskBreakdown.critical.pts}%` }} />
                      )}
                      {riskBreakdown.high.pts > 0 && (
                        <div className="h-full bg-orange-500" style={{ width: `${riskBreakdown.high.pts}%` }} />
                      )}
                      {riskBreakdown.medium.pts > 0 && (
                        <div className="h-full bg-amber-500" style={{ width: `${riskBreakdown.medium.pts}%` }} />
                      )}
                      {riskBreakdown.low.pts > 0 && (
                        <div className="h-full bg-blue-500" style={{ width: `${riskBreakdown.low.pts}%` }} />
                      )}
                    </div>
                  </div>
                  <span className="font-terminal text-[9px] text-[#52525b]">/100</span>
                </div>

                {/* Breakdown rows */}
                <div className="space-y-1">
                  {[
                    { label: 'Critical', count: riskBreakdown.critical.count, pts: riskBreakdown.critical.pts, color: '#ef4444', weight: 20 },
                    { label: 'High', count: riskBreakdown.high.count, pts: riskBreakdown.high.pts, color: '#f97316', weight: 10 },
                    { label: 'Medium', count: riskBreakdown.medium.count, pts: riskBreakdown.medium.pts, color: '#f59e0b', weight: 5 },
                    { label: 'Low', count: riskBreakdown.low.count, pts: riskBreakdown.low.pts, color: '#60a5fa', weight: 2 },
                  ].map(({ label, count, pts, color, weight }) => (
                    <div key={label} className="flex items-center gap-2">
                      <span className="font-terminal text-[9px] w-14" style={{ color }}>{label} ({count})</span>
                      <div className="flex-1 h-1 bg-[#1a1a1a] rounded-full overflow-hidden">
                        <div className="h-full rounded-full" style={{ backgroundColor: color, width: `${Math.min(100, pts)}%` }} />
                      </div>
                      <span className="font-terminal text-[8px] text-[#52525b] w-8 text-right">{pts}pt</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Exploit Chains (Feature 2) */}
              {chainEvents.length > 0 && (
                <div className="p-3 rounded bg-[#0e0e0e] border border-[#1a1a1a]">
                  <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">EXPLOIT CHAINS</div>
                  <div className="space-y-2">
                    {chainEvents.map((chain, i) => (
                      <div key={i} className={`p-2 rounded border ${chain.success ? 'border-red-500/30 bg-red-500/5' : 'border-[#1a1a1a]'}`}>
                        <div className="flex items-center gap-2 mb-1.5">
                          <span className={`font-terminal text-[10px] font-bold ${chain.success ? 'text-red-400' : 'text-[#71717a]'}`}>
                            {chain.name}
                          </span>
                          <span className={`font-terminal text-[8px] px-1.5 py-0.5 rounded ${
                            chain.success === undefined ? 'bg-amber-500/10 text-amber-400' :
                            chain.success ? 'bg-red-500/10 text-red-400' : 'bg-[#1a1a1a] text-[#52525b]'
                          }`}>
                            {chain.success === undefined ? 'IN PROGRESS' : chain.success ? 'CHAINED' : 'FAILED'}
                          </span>
                        </div>
                        <div className="space-y-1 pl-2 border-l border-[#1a1a1a]">
                          {chain.steps.map((step: any, j: number) => (
                            <div key={j} className="flex items-center gap-1.5">
                              <div className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                                step.status === 'success' ? 'bg-green-500' :
                                step.status === 'failed' ? 'bg-red-500' :
                                'bg-amber-500 animate-pulse'
                              }`} />
                              <span className="font-terminal text-[9px] text-[#a1a1aa]">
                                Step {j + 1}: {step.action?.slice(0, 60) || 'executing...'}
                              </span>
                            </div>
                          ))}
                        </div>
                        {chain.impact && (
                          <div className="font-terminal text-[8px] text-[#52525b] mt-1 pl-2">{chain.impact}</div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Claude Reasoning Feed */}
              {claudeReasoning.length > 0 && (
                <div>
                  <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">CLAUDE REASONING</div>
                  <div className="space-y-1 max-h-48 overflow-y-auto">
                    {claudeReasoning.slice(-10).map((r, i) => (
                      <div key={i} className="px-2 py-1.5 rounded bg-[#0e0e0e] border border-[#1a1a1a] slide-up">
                        <div className="flex items-center gap-1.5 mb-0.5">
                          <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                            r.phase === 'analyzing' ? 'bg-amber-500 animate-pulse' :
                            r.phase === 'reasoning' ? 'bg-blue-500 animate-pulse' :
                            'bg-green-500'
                          }`} />
                          <span className="font-terminal text-[9px]" style={{ color: ANALYZER_CONFIG[r.analyzer]?.color || '#a1a1aa' }}>
                            {r.analyzer}
                          </span>
                          <span className="font-terminal text-[8px] text-[#52525b]">
                            {r.phase === 'analyzing' ? 'analyzing...' : r.phase === 'reasoning' ? 'reasoning' : 'done'}
                          </span>
                        </div>
                        <div className="font-terminal text-[9px] text-[#71717a] leading-relaxed pl-3">
                          {r.message.length > 200 ? r.message.slice(0, 197) + '...' : r.message}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* === NETWORK WATERFALL VIEW === */}
          {centerView === 'network' && (
            <div className="flex-1 overflow-y-auto" ref={networkRef}>
              <div className="p-3">
                <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">
                  NETWORK ACTIVITY <span className="text-[#52525b]">{httpRequests.length} requests</span>
                </div>
                {httpRequests.length === 0 ? (
                  <div className="font-terminal text-[10px] text-[#71717a] animate-pulse">waiting for HTTP activity...</div>
                ) : (
                  <div className="space-y-px">
                    {httpRequests.slice(-100).map((req, i) => {
                      const maxDur = 5000
                      const barWidth = Math.min(100, (req.durationMs / maxDur) * 100)
                      const isAnomaly = !!req.anomaly
                      const statusColor = req.status < 300 ? '#22c55e' : req.status < 400 ? '#f59e0b' : req.status < 500 ? '#f97316' : '#ef4444'

                      return (
                        <div key={i} className={`flex items-center gap-1 px-2 py-0.5 rounded text-[9px] font-terminal ${isAnomaly ? 'bg-red-500/5 border border-red-500/20' : 'hover:bg-[#0e0e0e]'}`}>
                          <span className={`w-8 ${req.method === 'POST' ? 'text-green-400' : req.method === 'GET' ? 'text-blue-400' : 'text-amber-400'}`}>
                            {req.method}
                          </span>
                          <span className="text-[#71717a] truncate flex-1 max-w-[200px]">{req.endpoint}</span>
                          <span style={{ color: statusColor }} className="w-6 text-right">{req.status}</span>
                          <span className="text-[#52525b] w-10 text-right">{req.durationMs}ms</span>
                          <div className="w-24 h-1 bg-[#1a1a1a] rounded-full overflow-hidden">
                            <div
                              className={`h-full rounded-full ${isAnomaly ? 'bg-red-500' : req.durationMs > 2000 ? 'bg-amber-500' : 'bg-green-500/50'}`}
                              style={{ width: `${barWidth}%` }}
                            />
                          </div>
                          {isAnomaly && (
                            <span className="text-red-400 text-[8px] truncate max-w-[100px]">{req.anomaly}</span>
                          )}
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Browser Feed */}
          {centerView === 'feed' && (
            <LiveViewport events={events} isRunning={isRunning} />
          )}

          {/* Proof Viewer */}
          {centerView === 'proof' && (
            <EvidenceDisplay events={events} scanId={scanId} isRunning={isRunning} />
          )}

          {/* Agent Activity Feed */}
          {centerView === 'arena' && (
          <div className="flex-1 overflow-y-auto p-3" ref={feedRef}>
            <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest flex items-center gap-2">
              AGENT ACTIVITY
              <span className="text-[#52525b]">{agentMessages.length + thoughts.length} events</span>
              {isRunning && <div className="w-1 h-1 bg-red-500 animate-pulse rounded-full" />}
            </div>

            {agentMessages.length === 0 && thoughts.length === 0 ? (
              <div className="flex items-center justify-center h-32">
                <div className="text-center">
                  <div className="font-terminal text-[10px] text-[#3f3f46] mb-1">WAITING FOR AGENTS...</div>
                  <div className="w-16 h-0.5 bg-[#1a1a1a] mx-auto" />
                </div>
              </div>
            ) : (
              <div className="space-y-1">
                {/* Merge agent_messages and agent_thoughts into a unified timeline */}
                {(() => {
                  const allActivity = [
                    ...agentMessages.map(m => ({
                      type: 'message' as const,
                      agent: m.from,
                      text: m.message,
                      messageType: m.messageType,
                      timestamp: m.timestamp,
                    })),
                    ...thoughts.map(t => ({
                      type: 'thought' as const,
                      agent: 'Phantom',
                      text: t.thought,
                      messageType: 'thought',
                      timestamp: t.timestamp,
                    })),
                    ...claudeReasoning.map(r => ({
                      type: 'reasoning' as const,
                      agent: r.analyzer,
                      text: r.message,
                      messageType: r.phase,
                      timestamp: r.timestamp,
                    })),
                    // WAF events (Feature 3)
                    ...wafEvents.map(w => ({
                      type: 'waf' as const,
                      agent: w.category || 'WAF',
                      text: w.type === 'waf_detected'
                        ? `WAF detected on ${w.endpoint} (${w.method})`
                        : `Bypass ${w.technique}: ${w.success ? 'SUCCESS' : 'blocked'} (HTTP ${w.status})`,
                      messageType: w.success ? 'bypass_success' : 'waf',
                      timestamp: w.timestamp,
                    })),
                    // Intel events (Feature 6)
                    ...intelEvents.map(ie => ({
                      type: 'intel' as const,
                      agent: ie.from || ie.consumer || 'Intel',
                      text: ie.type === 'intel_shared'
                        ? `INTEL: ${ie.from} shared ${ie.type === 'intel_shared' ? (ie.data?.type || ie.intel_type || 'data') : 'intel'} — ${JSON.stringify(ie.data?.data || ie.data || '').slice(0, 80)}`
                        : `Consumed ${ie.intel_type} intel (${ie.count} items)`,
                      messageType: 'intel',
                      timestamp: ie.timestamp,
                    })),
                    // ReAct loop events
                    ...reactEvents.map(r => ({
                      type: 'react' as const,
                      agent: r.analyzer || 'ReAct',
                      text: r.type === 'probe_thought' ? `[Turn ${r.turn}] ${r.reasoning || ''}`
                        : r.type === 'probe_action' ? `${r.action} ${r.method || ''} ${r.path || ''}`
                        : r.type === 'probe_escalation' ? `ESCALATE: ${r.technique} → ${r.target}`
                        : `Observed: ${(r.observation || '').slice(0, 100)}`,
                      messageType: r.type === 'probe_escalation' ? 'escalation' : 'probe',
                      timestamp: r.timestamp,
                    })),
                    // Adversarial critique events
                    ...adversarialEvents.map(a => ({
                      type: 'adversarial' as const,
                      agent: 'Critic',
                      text: a.type === 'skeptic_challenge'
                        ? `${a.verdict} [${a.confidence}%]: ${a.vuln_type} — ${(a.reasoning || '').slice(0, 80)}`
                        : `Review complete: ${a.rejected} rejected, ${a.downgraded} downgraded, ${a.remaining} confirmed`,
                      messageType: a.verdict === 'REJECT' ? 'reject' : a.verdict === 'DOWNGRADE' ? 'downgrade' : 'confirm',
                      timestamp: a.timestamp,
                    })),
                    // Scope expansion events
                    ...scopeEvents.map(s => ({
                      type: 'scope' as const,
                      agent: 'Scope',
                      text: `Discovered: ${s.path} (HTTP ${s.status}, ${s.size || 0}b)`,
                      messageType: 'scope',
                      timestamp: s.timestamp,
                    })),
                    // Iterative deepening events
                    ...deepenEvents.map(d => ({
                      type: 'deepen' as const,
                      agent: 'Deepen',
                      text: d.type === 'explore_target' ? `Investigating ${d.endpoint}: ${(d.reason || '').slice(0, 80)}`
                        : d.type === 'explore_result' ? `Exploration found ${d.new_vulns} new vulns at ${d.endpoint}`
                        : `Progressive exploration started (${d.vuln_count} vulns, ${d.evidence_categories} categories)`,
                      messageType: d.new_vulns > 0 ? 'finding' : 'explore',
                      timestamp: d.timestamp,
                    })),
                    // Task delegation events
                    ...taskDelegations.map(t => ({
                      type: 'delegation' as const,
                      agent: t.from || 'Agent',
                      text: `Delegated to ${t.to}: ${(t.task || '').slice(0, 80)}`,
                      messageType: 'delegation',
                      timestamp: t.timestamp,
                    })),
                    // Technique memory events
                    ...techniqueEvents.map(t => ({
                      type: 'technique' as const,
                      agent: t.analyzer || 'Memory',
                      text: t.type === 'technique_recalled'
                        ? `Recalled techniques: ${(t.techniques || '').slice(0, 80)}`
                        : `Learned ${t.successful_count} effective, ${t.failed_count} ineffective techniques`,
                      messageType: 'technique',
                      timestamp: t.timestamp,
                    })),
                  ].sort((a, b) => a.timestamp - b.timestamp)

                  return allActivity.slice(-80).map((item, i) => {
                    const agentColor = item.type === 'intel' ? '#c084fc'
                      : item.type === 'waf' ? '#fb923c'
                      : item.type === 'react' ? '#38bdf8'
                      : item.type === 'adversarial' ? '#f472b6'
                      : item.type === 'scope' ? '#34d399'
                      : item.type === 'deepen' ? '#818cf8'
                      : item.type === 'delegation' ? '#fbbf24'
                      : item.type === 'technique' ? '#a78bfa'
                      : getAgentColor(item.agent)
                    const isVuln = /critical|high|confirmed|vulnerable/i.test(item.text)
                    const isError = /error|fail|exception/i.test(item.text)
                    const isSuccess = /complete|success|done|finished/i.test(item.text)
                    const isIntel = item.type === 'intel'
                    const isWaf = item.type === 'waf'
                    const isReact = item.type === 'react'
                    const isAdversarial = item.type === 'adversarial'
                    const isScope = item.type === 'scope'
                    const isDeepen = item.type === 'deepen'

                    return (
                      <motion.div
                        key={`${item.timestamp}-${i}`}
                        initial={{ opacity: 0, x: -8 }}
                        animate={{ opacity: 1, x: 0 }}
                        transition={{ duration: 0.15 }}
                        className={`flex items-start gap-2 px-2 py-1.5 rounded ${
                          isReact ? 'bg-sky-500/5 border border-sky-500/15' :
                          isAdversarial ? 'bg-pink-500/5 border border-pink-500/15' :
                          isScope ? 'bg-emerald-500/5 border border-emerald-500/15' :
                          isDeepen ? 'bg-indigo-500/5 border border-indigo-500/15' :
                          isIntel ? 'bg-purple-500/5 border border-purple-500/20' :
                          isWaf ? 'bg-orange-500/5 border border-orange-500/15' :
                          isVuln ? 'bg-red-500/5 border border-red-500/20' :
                          isError ? 'bg-orange-500/5 border border-orange-500/10' :
                          isSuccess ? 'bg-green-500/5 border border-green-500/10' :
                          'bg-[#0e0e0e] border border-[#141414]'
                        }`}
                      >
                        {/* Agent indicator */}
                        <div className="flex items-center gap-1.5 shrink-0 w-24">
                          <div className="w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: agentColor }} />
                          <span className="font-terminal text-[9px] truncate" style={{ color: agentColor }}>
                            {item.agent.replace(' Analyzer', '').replace(' Agent', '')}
                          </span>
                        </div>

                        {/* Type badge */}
                        <span className={`font-terminal text-[7px] px-1 py-px rounded shrink-0 ${
                          item.type === 'react' ? 'bg-sky-500/10 text-sky-400' :
                          item.type === 'adversarial' ? 'bg-pink-500/10 text-pink-400' :
                          item.type === 'scope' ? 'bg-emerald-500/10 text-emerald-400' :
                          item.type === 'deepen' ? 'bg-indigo-500/10 text-indigo-400' :
                          item.type === 'delegation' ? 'bg-yellow-500/10 text-yellow-400' :
                          item.type === 'technique' ? 'bg-violet-500/10 text-violet-400' :
                          item.type === 'intel' ? 'bg-purple-500/10 text-purple-400' :
                          item.type === 'waf' ? 'bg-orange-500/10 text-orange-400' :
                          item.type === 'reasoning' ? 'bg-blue-500/10 text-blue-400' :
                          item.type === 'thought' ? 'bg-purple-500/10 text-purple-400' :
                          item.messageType === 'response' ? 'bg-green-500/10 text-green-400' :
                          'bg-[#1a1a1a] text-[#52525b]'
                        }`}>
                          {item.type === 'react' ? 'REACT' :
                           item.type === 'adversarial' ? 'CRITIC' :
                           item.type === 'scope' ? 'SCOPE' :
                           item.type === 'deepen' ? 'DEEP' :
                           item.type === 'delegation' ? 'TASK' :
                           item.type === 'technique' ? 'MEM' :
                           item.type === 'intel' ? 'INTEL' :
                           item.type === 'waf' ? 'WAF' :
                           item.type === 'reasoning' ? 'AI' :
                           item.type === 'thought' ? 'SYS' :
                           item.messageType === 'response' ? 'RES' : 'REQ'}
                        </span>

                        {/* Message */}
                        <span className={`font-terminal text-[9px] leading-relaxed flex-1 ${
                          isReact ? 'text-sky-300' :
                          isAdversarial ? 'text-pink-300' :
                          isScope ? 'text-emerald-300' :
                          isDeepen ? 'text-indigo-300' :
                          isIntel ? 'text-purple-300' :
                          isWaf ? 'text-orange-300' :
                          isVuln ? 'text-red-300' :
                          isError ? 'text-orange-300' :
                          isSuccess ? 'text-green-300' :
                          'text-[#a1a1aa]'
                        }`}>
                          {item.text.length > 150 ? item.text.slice(0, 147) + '...' : item.text}
                        </span>
                      </motion.div>
                    )
                  })
                })()}
              </div>
            )}
          </div>
          )}

          {/* Exploit Log — always visible at bottom */}
          <div className="h-32 shrink-0 border-t border-[#1a1a1a] p-3 overflow-y-auto">
            <div className="font-terminal text-[10px] text-[#a1a1aa] mb-2 tracking-widest">EXPLOIT LOG</div>
            {exploits.length === 0 ? (
              <span className="font-terminal text-[10px] text-[#71717a]">no exploits attempted</span>
            ) : (
              exploits.slice(-20).reverse().map((exploit, i) => {
                const success = exploit.success
                return (
                  <div key={i} className="font-terminal text-[10px] mb-0.5">
                    {success ? (
                      <span className="text-green-400">✓</span>
                    ) : (
                      <span className="text-[#52525b]">✗</span>
                    )}
                    <span className="text-[#71717a]"> {exploit.method || 'POST'} </span>
                    <span className={success ? 'text-[#e4e4e7]' : 'text-[#71717a]'}>{exploit.endpoint}</span>
                    <span className="text-[#52525b]"> — </span>
                    <span className={success ? 'text-amber-500' : 'text-[#52525b]'}>{exploit.payload ? String(exploit.payload).slice(0, 30) : ''}</span>
                  </div>
                )
              })
            )}
          </div>
          </>
        </div>

        {/* Right Panel - Findings */}
        <div className="w-72 shrink-0 flex flex-col overflow-hidden">
          <div className="px-3 pt-3 flex-1 overflow-y-auto">
            <div className="flex items-center justify-between mb-3">
              <span className="font-terminal text-[10px] text-[#a1a1aa] tracking-widest">
                FINDINGS <span className="text-[#71717a]">({vulns.length})</span>
              </span>
              {vulns.length > 0 && (
                <div className="font-terminal text-[9px]">
                  {severityCounts.critical > 0 && <span className="text-red-400">{severityCounts.critical} CRIT</span>}
                  {severityCounts.high > 0 && <span className="text-orange-400 ml-1">{severityCounts.high} HIGH</span>}
                </div>
              )}
            </div>

            {vulns.length === 0 ? (
              <div className="h-full flex flex-col items-center justify-center text-center">
                <div className="font-terminal text-[10px] text-[#71717a] mb-1">NO FINDINGS</div>
                <div className="font-terminal text-[9px] text-[#52525b]">
                  {isRunning ? 'scan in progress...' : 'initialize a scan to begin'}
                </div>
              </div>
            ) : (
              vulns.slice().reverse().map((vuln, i) => {
                const severity = vuln.severity?.toLowerCase() || 'low'
                const severityClass =
                  severity === 'critical' ? 'bg-red-500/10 text-red-400 border-red-500/20' :
                    severity === 'high' ? 'bg-orange-500/10 text-orange-400 border-orange-500/20' :
                      severity === 'medium' ? 'bg-amber-500/10 text-amber-400 border-amber-500/20' :
                        'bg-blue-500/10 text-blue-400 border-blue-500/20'

                return (
                  <div key={i} className="mb-2 p-3 rounded bg-[#0e0e0e] border border-[#1a1a1a] slide-up hover:border-[#242424] cursor-default transition-colors">
                    <div className="flex items-center gap-2 mb-1.5">
                      <span className={`font-terminal text-[9px] px-1.5 py-0.5 rounded border uppercase ${severityClass}`}>
                        {severity}
                      </span>
                      <span className="font-terminal text-xs text-[#e4e4e7] font-medium">{vuln.vulnType}</span>
                    </div>
                    <div className="font-terminal text-[10px] text-[#a1a1aa] mb-1">
                      {vuln.method} {vuln.endpoint}
                    </div>
                    <div className="font-terminal text-[10px] text-[#71717a] leading-relaxed">
                      {vuln.proof ? vuln.proof.slice(0, 90) + (vuln.proof.length > 90 ? '...' : '') : ''}
                    </div>
                    <div className="mt-1.5 flex items-center justify-between">
                      <div className="flex items-center gap-1">
                        {vuln.cwe && (
                          <span className="font-terminal text-[9px] text-[#52525b] border border-[#1a1a1a] px-1 rounded">{vuln.cwe}</span>
                        )}
                        {/* Verification badge (Feature 5) */}
                        {(() => {
                          const vr = verificationResults.find((r: any) => r.vuln_index === vulns.length - 1 - i)
                          if (vr?.confidence === 'double-verified') {
                            return <span className="font-terminal text-[8px] px-1 py-px rounded bg-green-500/10 text-green-400 border border-green-500/20">VERIFIED</span>
                          } else if (vr?.confidence === 'single-verified') {
                            return <span className="font-terminal text-[8px] px-1 py-px rounded bg-amber-500/10 text-amber-400 border border-amber-500/20">PARTIAL</span>
                          }
                          return vuln.verification === 'double-verified'
                            ? <span className="font-terminal text-[8px] px-1 py-px rounded bg-green-500/10 text-green-400 border border-green-500/20">VERIFIED</span>
                            : vuln.verification === 'single-verified'
                            ? <span className="font-terminal text-[8px] px-1 py-px rounded bg-amber-500/10 text-amber-400 border border-amber-500/20">PARTIAL</span>
                            : null
                        })()}
                        {/* Adversarial critic badge */}
                        {vuln.adversarial_verdict === 'confirmed' && (
                          <span className="font-terminal text-[8px] px-1 py-px rounded bg-pink-500/10 text-pink-400 border border-pink-500/20">CRITIC OK</span>
                        )}
                        {vuln.adversarial_verdict === 'downgraded' && (
                          <span className="font-terminal text-[8px] px-1 py-px rounded bg-amber-500/10 text-amber-400 border border-amber-500/20">DOWNGRADED</span>
                        )}
                      </div>
                      <span className="font-terminal text-[9px] text-[#52525b]">{vuln.payload ? String(vuln.payload).slice(0, 20) : ''}</span>
                    </div>
                  </div>
                )
              })
            )}
          </div>

          {/* Live Exploitation — Sandbox Terminal */}
          <div className="border-t border-[#1a1a1a] shrink-0 h-48 flex flex-col">
            <div className="px-3 py-2 flex items-center gap-2 shrink-0">
              <div className={`w-1.5 h-1.5 rounded-full ${exploits.length > 0 ? 'bg-red-500 animate-pulse' : 'bg-[#27272a]'}`} />
              <span className="font-terminal text-[10px] text-[#a1a1aa] tracking-widest">LIVE EXPLOITATION</span>
              {exploits.length > 0 && (
                <span className="ml-auto font-terminal text-[9px] text-red-400">{exploits.length} attempts</span>
              )}
            </div>
            <div className="flex-1 min-h-0 overflow-hidden">
              <ActivityConsole attempts={exploits} vulns={vulns} />
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
