import { useState, useEffect, useMemo, useCallback } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import jsPDF from 'jspdf'
import autoTable from 'jspdf-autotable'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

// ── types ────────────────────────────────────────────────────────────────────

interface ComplianceItem {
  control?: string
  section?: string
  criteria?: string
  title: string
  detail: string
}

interface CVERef { id: string; desc: string; cvss: number }

interface Finding {
  id: string
  vulnType: string
  severity: string
  endpoint: string
  method: string
  payload: string
  proof: string
  cwe: string
  cvss: { score: number; range: string; vector: string }
  cves: CVERef[]
  remediation: string
  compliance: { iso27001: ComplianceItem[]; hipaa: ComplianceItem[]; soc2: ComplianceItem[] }
  proof_data: { has_video: boolean; has_screenshots: boolean }
}

interface ComplianceSummary {
  iso27001: { framework: string; controls_violated: number; controls: string[] }
  hipaa: { framework: string; sections_violated: number; sections: string[] }
  soc2: { framework: string; criteria_violated: number; criteria: string[] }
}

interface FindingsData {
  scanId: string
  targetUrl: string
  status: string
  riskScore: number
  findings: Finding[]
  totalFindings: number
  severityCounts: Record<string, number>
  totalCVEs: number
  compliance: ComplianceSummary
  completedAt: string
}

interface Props { scanId: string; targetUrl: string; onBack: () => void }

// ── severity config ──────────────────────────────────────────────────────────

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 }

const SEV_BADGE: Record<string, string> = {
  critical: 'bg-red-500/20 text-red-400 border-red-500/30',
  high:     'bg-orange-500/20 text-orange-400 border-orange-500/30',
  medium:   'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  low:      'bg-[#1a1a1a] text-[#71717a] border-[#2a2a2a]',
}

const SEV_GLOW: Record<string, string> = {
  critical: 'rgba(239,68,68,0.12)',
  high:     'rgba(249,115,22,0.08)',
  medium:   'rgba(234,179,8,0.06)',
  low:      'transparent',
}

const SEV_DOT: Record<string, string> = {
  critical: 'bg-red-500',
  high:     'bg-orange-500',
  medium:   'bg-amber-500',
  low:      'bg-[#52525b]',
}

const FW_CONFIG: Record<string, { label: string; color: string; dotColor: string }> = {
  iso27001: { label: 'ISO 27001',  color: 'text-blue-400',    dotColor: 'bg-blue-500'    },
  hipaa:    { label: 'HIPAA',      color: 'text-emerald-400', dotColor: 'bg-emerald-500'  },
  soc2:     { label: 'SOC 2',     color: 'text-violet-400',  dotColor: 'bg-violet-500'   },
}

type DetailTab = 'evidence' | 'cves' | 'compliance'

// ── component ────────────────────────────────────────────────────────────────

export default function DiscoveriesView({ scanId, targetUrl, onBack }: Props) {
  const [data, setData] = useState<FindingsData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<Finding | null>(null)
  const [sevFilter, setSevFilter] = useState<string>('all')
  const [detailTab, setDetailTab] = useState<DetailTab>('evidence')

  useEffect(() => {
    (async () => {
      try {
        const res = await fetch(`${API_BASE}/findings/${scanId}`)
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        setData(await res.json())
      } catch (e: any) { setError(e.message) }
      finally { setLoading(false) }
    })()
  }, [scanId])

  // Auto-select first finding
  useEffect(() => {
    if (data?.findings.length && !selected) setSelected(data.findings[0])
  }, [data])

  const filtered = useMemo(() => {
    if (!data) return []
    return sevFilter === 'all' ? data.findings : data.findings.filter(f => f.severity === sevFilter)
  }, [data, sevFilter])

  const sevCounts = useMemo(() => {
    const c: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 }
    data?.findings.forEach(f => { if (f.severity in c) c[f.severity]++ })
    return c
  }, [data])

  const totalCompliance = useMemo(() => {
    if (!data) return 0
    return (data.compliance.iso27001.controls_violated || 0) +
           (data.compliance.hipaa.sections_violated || 0) +
           (data.compliance.soc2.criteria_violated || 0)
  }, [data])

  const downloadPDF = useCallback(() => {
    if (!data) return

    const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' })
    const pageWidth = doc.internal.pageSize.getWidth()
    const margin = 18
    const contentWidth = pageWidth - margin * 2
    let y = margin

    const addPage = () => { doc.addPage(); y = margin }
    const checkPage = (needed: number) => { if (y + needed > 275) addPage() }

    // ── Cover / Title ─────────────────────────────────────────────────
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

    // ── Summary table ─────────────────────────────────────────────────
    doc.setTextColor(30, 30, 50)
    doc.setFontSize(14)
    doc.setFont('helvetica', 'bold')
    doc.text('Executive Summary', margin, y)
    y += 8

    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      head: [['Parameter', 'Value']],
      body: [
        ['Target', data.targetUrl],
        ['Risk Score', `${data.riskScore}/100`],
        ['Total Findings', String(data.totalFindings)],
        ['Critical', String(data.severityCounts?.critical ?? sevCounts.critical)],
        ['High', String(data.severityCounts?.high ?? sevCounts.high)],
        ['Medium', String(data.severityCounts?.medium ?? sevCounts.medium)],
        ['Low', String(data.severityCounts?.low ?? sevCounts.low)],
        ['CVE References', String(data.totalCVEs)],
        ['Compliance Violations', String(totalCompliance)],
        ['Assessment Date', data.completedAt ? new Date(data.completedAt).toLocaleString() : new Date().toLocaleString()],
        ['Scan ID', data.scanId],
      ],
      theme: 'grid',
      headStyles: { fillColor: [26, 26, 46], textColor: [255, 255, 255], fontSize: 9, fontStyle: 'bold' },
      bodyStyles: { fontSize: 8.5, textColor: [40, 40, 60] },
      alternateRowStyles: { fillColor: [248, 248, 252] },
      columnStyles: { 0: { fontStyle: 'bold', cellWidth: 45 } },
    })

    y = (doc as any).lastAutoTable.finalY + 12

    // ── Risk Score Visual ─────────────────────────────────────────────
    checkPage(20)
    const riskCol = data.riskScore >= 70 ? [231, 76, 60] : data.riskScore >= 40 ? [243, 156, 18] : [39, 174, 96]
    doc.setFillColor(riskCol[0], riskCol[1], riskCol[2])
    doc.roundedRect(margin, y, contentWidth, 14, 2, 2, 'F')
    doc.setTextColor(255, 255, 255)
    doc.setFontSize(11)
    doc.setFont('helvetica', 'bold')
    doc.text(`RISK SCORE: ${data.riskScore}/100`, pageWidth / 2, y + 9, { align: 'center' })
    y += 22

    // ── Findings ──────────────────────────────────────────────────────
    const sortedFindings = [...data.findings].sort((a, b) =>
      (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9)
    )

    checkPage(12)
    doc.setTextColor(30, 30, 50)
    doc.setFontSize(14)
    doc.setFont('helvetica', 'bold')
    doc.text('Vulnerability Findings', margin, y)
    y += 3

    // Findings overview table
    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      head: [['#', 'Severity', 'Vulnerability', 'Endpoint', 'CVSS', 'CWE']],
      body: sortedFindings.map((f, i) => [
        f.id || `F-${i + 1}`,
        f.severity.toUpperCase(),
        f.vulnType,
        `${f.method} ${f.endpoint}`,
        f.cvss.score.toFixed(1),
        f.cwe || '—',
      ]),
      theme: 'grid',
      headStyles: { fillColor: [26, 26, 46], textColor: [255, 255, 255], fontSize: 8, fontStyle: 'bold' },
      bodyStyles: { fontSize: 7.5, textColor: [40, 40, 60] },
      alternateRowStyles: { fillColor: [248, 248, 252] },
      columnStyles: {
        0: { cellWidth: 12 },
        1: { cellWidth: 18 },
        4: { cellWidth: 12, halign: 'center' },
        5: { cellWidth: 22 },
      },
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

    // ── Detailed findings ─────────────────────────────────────────────
    sortedFindings.forEach((f, idx) => {
      checkPage(60)

      // Finding header bar
      const sevColors: Record<string, number[]> = {
        critical: [231, 76, 60], high: [230, 126, 34], medium: [241, 196, 15], low: [52, 152, 219]
      }
      const sc = sevColors[f.severity] ?? [100, 100, 100]

      doc.setFillColor(sc[0], sc[1], sc[2])
      doc.rect(margin, y, contentWidth, 9, 'F')
      doc.setTextColor(255, 255, 255)
      doc.setFontSize(10)
      doc.setFont('helvetica', 'bold')
      doc.text(`${f.id || `F-${idx + 1}`}  ${f.vulnType}`, margin + 3, y + 6.5)

      doc.setFontSize(8)
      doc.setFont('helvetica', 'normal')
      doc.text(`CVSS ${f.cvss.score.toFixed(1)} | ${f.severity.toUpperCase()}`, pageWidth - margin - 3, y + 6.5, { align: 'right' })

      y += 12

      // Metadata
      autoTable(doc, {
        startY: y,
        margin: { left: margin, right: margin },
        body: [
          ['Endpoint', `${f.method} ${f.endpoint}`],
          ['CWE', f.cwe || '—'],
          ['CVSS', `${f.cvss.score.toFixed(1)} (${f.cvss.range}) ${f.cvss.vector || ''}`],
          ['Payload', f.payload || '—'],
        ],
        theme: 'plain',
        bodyStyles: { fontSize: 8, textColor: [40, 40, 60], cellPadding: 2 },
        columnStyles: { 0: { fontStyle: 'bold', cellWidth: 25, textColor: [80, 80, 100] } },
      })
      y = (doc as any).lastAutoTable.finalY + 3

      // Evidence
      if (f.proof) {
        checkPage(25)
        doc.setFillColor(245, 245, 250)
        const proofLines = doc.splitTextToSize(f.proof, contentWidth - 8)
        const proofHeight = Math.min(proofLines.length * 3.8 + 10, 60)
        doc.roundedRect(margin, y, contentWidth, proofHeight, 1, 1, 'F')
        doc.setTextColor(80, 80, 100)
        doc.setFontSize(7)
        doc.setFont('helvetica', 'bold')
        doc.text('EVIDENCE', margin + 4, y + 5)
        doc.setFont('courier', 'normal')
        doc.setFontSize(7)
        doc.setTextColor(60, 60, 80)
        const visibleLines = proofLines.slice(0, Math.floor((proofHeight - 10) / 3.8))
        doc.text(visibleLines, margin + 4, y + 10)
        y += proofHeight + 3
      }

      // Remediation
      if (f.remediation) {
        checkPage(20)
        doc.setFillColor(236, 253, 245)
        const remLines = doc.splitTextToSize(f.remediation, contentWidth - 8)
        const remHeight = Math.min(remLines.length * 3.8 + 10, 40)
        doc.roundedRect(margin, y, contentWidth, remHeight, 1, 1, 'F')
        doc.setTextColor(21, 128, 61)
        doc.setFontSize(7)
        doc.setFont('helvetica', 'bold')
        doc.text('REMEDIATION', margin + 4, y + 5)
        doc.setFont('helvetica', 'normal')
        doc.setFontSize(7)
        doc.setTextColor(40, 80, 50)
        const visibleRem = remLines.slice(0, Math.floor((remHeight - 10) / 3.8))
        doc.text(visibleRem, margin + 4, y + 10)
        y += remHeight + 3
      }

      // CVEs
      if (f.cves.length > 0) {
        checkPage(15)
        autoTable(doc, {
          startY: y,
          margin: { left: margin, right: margin },
          head: [['CVE ID', 'CVSS', 'Description']],
          body: f.cves.map(c => [c.id, String(c.cvss), c.desc]),
          theme: 'grid',
          headStyles: { fillColor: [44, 62, 80], textColor: [255, 255, 255], fontSize: 7, fontStyle: 'bold' },
          bodyStyles: { fontSize: 7, textColor: [40, 40, 60] },
          columnStyles: { 0: { cellWidth: 30 }, 1: { cellWidth: 12, halign: 'center' } },
        })
        y = (doc as any).lastAutoTable.finalY + 3
      }

      y += 6
    })

    // ── Compliance Section ─────────────────────────────────────────────
    checkPage(20)
    doc.setTextColor(30, 30, 50)
    doc.setFontSize(14)
    doc.setFont('helvetica', 'bold')
    doc.text('Compliance Impact', margin, y)
    y += 8

    const frameworks = [
      { key: 'iso27001' as const, label: 'ISO 27001', color: [59, 130, 246] },
      { key: 'hipaa' as const, label: 'HIPAA', color: [16, 185, 129] },
      { key: 'soc2' as const, label: 'SOC 2', color: [139, 92, 246] },
    ]

    frameworks.forEach(fw => {
      const fwData = data.compliance[fw.key]
      const violations = fw.key === 'iso27001'
        ? (fwData as ComplianceSummary['iso27001']).controls_violated
        : fw.key === 'hipaa'
          ? (fwData as ComplianceSummary['hipaa']).sections_violated
          : (fwData as ComplianceSummary['soc2']).criteria_violated
      const controls = fw.key === 'iso27001'
        ? (fwData as ComplianceSummary['iso27001']).controls
        : fw.key === 'hipaa'
          ? (fwData as ComplianceSummary['hipaa']).sections
          : (fwData as ComplianceSummary['soc2']).criteria

      if (violations === 0) return

      checkPage(15)
      doc.setFillColor(fw.color[0], fw.color[1], fw.color[2])
      doc.rect(margin, y, 2, 6, 'F')
      doc.setTextColor(fw.color[0], fw.color[1], fw.color[2])
      doc.setFontSize(10)
      doc.setFont('helvetica', 'bold')
      doc.text(`${fw.label} — ${violations} violation${violations !== 1 ? 's' : ''}`, margin + 5, y + 5)
      y += 9

      autoTable(doc, {
        startY: y,
        margin: { left: margin, right: margin },
        head: [['Control', 'Related Findings']],
        body: controls.map((controlId: string) => {
          const related = data.findings.filter(f =>
            f.compliance[fw.key].some((item: ComplianceItem) =>
              (item.control || item.section || item.criteria) === controlId
            )
          )
          return [controlId, related.map(f => `${f.id} (${f.severity})`).join(', ') || '—']
        }),
        theme: 'grid',
        headStyles: { fillColor: [fw.color[0], fw.color[1], fw.color[2]], textColor: [255, 255, 255], fontSize: 8, fontStyle: 'bold' },
        bodyStyles: { fontSize: 7.5, textColor: [40, 40, 60] },
        columnStyles: { 0: { cellWidth: 35, fontStyle: 'bold' } },
      })

      y = (doc as any).lastAutoTable.finalY + 8
    })

    // ── Footer on every page ──────────────────────────────────────────
    const totalPages = doc.getNumberOfPages()
    for (let i = 1; i <= totalPages; i++) {
      doc.setPage(i)
      doc.setFillColor(15, 15, 35)
      doc.rect(0, 287, pageWidth, 10, 'F')
      doc.setTextColor(120, 120, 140)
      doc.setFontSize(6.5)
      doc.setFont('helvetica', 'normal')
      doc.text(`PHANTOM Autonomous Security Assessment — ${data.targetUrl} — CONFIDENTIAL`, pageWidth / 2, 293, { align: 'center' })
      doc.text(`Page ${i} of ${totalPages}`, pageWidth - margin, 293, { align: 'right' })
    }

    // ── Save ──────────────────────────────────────────────────────────
    const hostname = new URL(data.targetUrl).hostname || 'target'
    doc.save(`phantom-assessment-${hostname}-${data.scanId.slice(0, 8)}.pdf`)
  }, [data, sevCounts, totalCompliance])

  // ── loading / error ────────────────────────────────────────────────────────

  if (loading) {
    return (
      <div className="h-screen bg-[#080808] flex items-center justify-center">
        <div className="w-5 h-5 border-2 border-[#22c55e]/30 border-t-[#22c55e] rounded-full animate-spin" />
      </div>
    )
  }

  if (error || !data) {
    return (
      <div className="h-screen bg-[#080808] flex items-center justify-center">
        <div className="text-center">
          <div className="font-terminal text-[10px] text-red-400 mb-2">FAILED TO LOAD FINDINGS</div>
          <div className="font-terminal text-[9px] text-[#52525b] mb-3">{error}</div>
          <button onClick={onBack} className="font-terminal text-[9px] px-3 py-1 border border-[#1a1a1a] text-[#a1a1aa] hover:border-[#2a2a2a] rounded cursor-pointer transition-colors">
            ← BACK
          </button>
        </div>
      </div>
    )
  }

  const riskColor = data.riskScore >= 70 ? '#ef4444' : data.riskScore >= 40 ? '#f59e0b' : '#22c55e'

  return (
    <div className="flex flex-col h-screen bg-[#080808]">

      {/* ── Header ────────────────────────────────────────────────────────── */}
      <div className="h-11 shrink-0 border-b border-[#1a1a1a] flex items-center px-4 gap-3">
        <button onClick={onBack}
          className="text-[#52525b] hover:text-white font-terminal text-sm transition-colors cursor-pointer">
          ←
        </button>
        <div className="w-px h-4 bg-[#1a1a1a]" />
        <div className="flex items-center gap-1.5">
          <div className="w-1.5 h-1.5 rounded-full bg-violet-500" />
          <span className="font-terminal text-[10px] text-violet-400 tracking-widest">FINDINGS</span>
        </div>
        <div className="w-px h-4 bg-[#1a1a1a]" />
        <span className="font-terminal text-[10px] text-[#52525b] truncate max-w-xs">{targetUrl}</span>

        {/* Stats row */}
        <div className="ml-auto flex items-center gap-4">
          {/* Risk gauge */}
          <div className="flex items-center gap-1.5">
            <div className="relative w-7 h-7">
              <svg className="w-full h-full -rotate-90" viewBox="0 0 36 36">
                <circle cx="18" cy="18" r="14" fill="none" stroke="#1a1a1a" strokeWidth="2.5" />
                <circle cx="18" cy="18" r="14" fill="none" stroke={riskColor} strokeWidth="2.5" strokeLinecap="round"
                  strokeDasharray={`${(data.riskScore / 100) * 88} 88`}
                  style={{ transition: 'all 0.5s ease-out' }} />
              </svg>
              <div className="absolute inset-0 flex items-center justify-center">
                <span className="font-terminal text-[8px] font-bold" style={{ color: riskColor }}>{data.riskScore}</span>
              </div>
            </div>
            <span className="font-terminal text-[8px] text-[#52525b]">RISK</span>
          </div>

          <div className="w-px h-4 bg-[#1a1a1a]" />

          {/* Severity pills */}
          <div className="flex items-center gap-1">
            {sevCounts.critical > 0 && <span className="font-terminal text-[9px] text-red-400">{sevCounts.critical}C</span>}
            {sevCounts.high > 0 && <span className="font-terminal text-[9px] text-orange-400">{sevCounts.high}H</span>}
            {sevCounts.medium > 0 && <span className="font-terminal text-[9px] text-amber-400">{sevCounts.medium}M</span>}
            {sevCounts.low > 0 && <span className="font-terminal text-[9px] text-blue-400">{sevCounts.low}L</span>}
          </div>

          <div className="w-px h-4 bg-[#1a1a1a]" />

          <div className="flex items-center gap-1">
            <span className="font-terminal text-[9px] text-cyan-400">{data.totalCVEs}</span>
            <span className="font-terminal text-[8px] text-[#52525b]">CVEs</span>
          </div>

          <div className="w-px h-4 bg-[#1a1a1a]" />

          <div className="flex items-center gap-1">
            <span className="font-terminal text-[9px] text-violet-400">{totalCompliance}</span>
            <span className="font-terminal text-[8px] text-[#52525b]">VIOLATIONS</span>
          </div>

          <div className="w-px h-4 bg-[#1a1a1a]" />

          <button
            onClick={downloadPDF}
            className="font-terminal text-[9px] px-2 py-0.5 border border-[#1a1a1a] text-[#71717a] hover:border-[#2a2a2a] hover:text-white rounded cursor-pointer transition-colors"
          >
            DOWNLOAD PDF
          </button>
        </div>
      </div>

      {/* ── Body: three panels ────────────────────────────────────────────── */}
      <div className="flex-1 flex overflow-hidden min-h-0">

        {/* ── LEFT: Findings list ─────────────────────────────────────────── */}
        <div className="w-72 shrink-0 border-r border-[#1a1a1a] flex flex-col overflow-hidden">
          {/* Filter bar */}
          <div className="h-7 shrink-0 bg-[#000] border-b border-[#1a1a1a] flex items-center px-3 gap-1">
            {(['all', 'critical', 'high', 'medium', 'low'] as const).map(s => (
              <button key={s} onClick={() => setSevFilter(s)}
                className={`font-terminal text-[8px] px-1.5 py-px rounded border transition-colors cursor-pointer ${
                  sevFilter === s
                    ? s === 'all' ? 'border-[#3f3f46] text-white bg-[#1a1a1a]' : `${SEV_BADGE[s]} border`
                    : 'border-transparent text-[#3f3f46] hover:text-[#71717a]'
                }`}>
                {s === 'all' ? `ALL ${data.totalFindings}` : `${s.slice(0,4).toUpperCase()} ${sevCounts[s] ?? 0}`}
              </button>
            ))}
          </div>

          {/* List */}
          <div className="flex-1 overflow-y-auto">
            {filtered.length === 0 ? (
              <div className="h-full flex items-center justify-center">
                <span className="font-terminal text-[10px] text-[#52525b]">no findings</span>
              </div>
            ) : filtered.map((f) => {
              const isActive = selected?.id === f.id
              return (
                <motion.div
                  key={f.id}
                  onClick={() => { setSelected(f); setDetailTab('evidence') }}
                  initial={{ opacity: 0, x: -4 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ duration: 0.1 }}
                  className={`px-3 py-2.5 border-b border-[#0f0f0f] cursor-pointer transition-colors ${
                    isActive
                      ? 'bg-[#0f1218] border-l-2 border-l-violet-500/50'
                      : 'hover:bg-[#0d0d0d] border-l-2 border-l-transparent'
                  }`}
                  style={isActive ? { boxShadow: `inset 0 0 20px ${SEV_GLOW[f.severity] ?? 'transparent'}` } : {}}
                >
                  <div className="flex items-center gap-2 mb-1">
                    <span className={`font-terminal text-[8px] px-1.5 py-0.5 rounded border ${SEV_BADGE[f.severity] ?? SEV_BADGE.low}`}>
                      {f.severity.toUpperCase()}
                    </span>
                    <span className="font-terminal text-[10px] text-[#e4e4e7] truncate flex-1">
                      {f.vulnType}
                    </span>
                    <span className={`font-terminal text-[8px] font-bold ${
                      f.cvss.score >= 9 ? 'text-red-400' : f.cvss.score >= 7 ? 'text-orange-400' : f.cvss.score >= 4 ? 'text-amber-400' : 'text-[#71717a]'
                    }`}>{f.cvss.score.toFixed(1)}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className={`font-terminal text-[9px] px-1 rounded ${
                      f.method === 'POST' ? 'text-green-400 bg-green-500/10' : f.method === 'PUT' ? 'text-amber-400 bg-amber-500/10' : 'text-blue-400 bg-blue-500/10'
                    }`}>{f.method}</span>
                    <span className="font-terminal text-[9px] text-[#52525b] truncate">{f.endpoint}</span>
                  </div>
                  {isActive && f.cwe && (
                    <div className="mt-1 flex items-center gap-1.5">
                      <span className="font-terminal text-[8px] text-[#3f3f46] border border-[#1a1a1a] px-1 rounded">{f.cwe}</span>
                      {f.cves.length > 0 && <span className="font-terminal text-[8px] text-cyan-400/60">{f.cves.length} CVEs</span>}
                    </div>
                  )}
                </motion.div>
              )
            })}
          </div>
        </div>

        {/* ── CENTER: Detail view ─────────────────────────────────────────── */}
        <div className="flex-1 flex flex-col overflow-hidden border-r border-[#1a1a1a]">
          {selected ? (
            <>
              {/* Detail header */}
              <div className="shrink-0 bg-[#000] border-b border-[#1a1a1a]">
                <div className="px-4 py-3">
                  <div className="flex items-center gap-2 mb-1.5">
                    <div className={`w-2 h-2 rounded-full ${SEV_DOT[selected.severity] ?? 'bg-[#52525b]'}`} />
                    <span className="font-terminal text-sm text-[#e4e4e7]">{selected.vulnType}</span>
                    <span className="font-terminal text-[9px] text-[#3f3f46]">{selected.id}</span>
                  </div>
                  <div className="flex items-center gap-3 font-terminal text-[9px]">
                    <span className="text-[#52525b]">{selected.method} {selected.endpoint}</span>
                    <span className="text-[#3f3f46]">|</span>
                    <span className="text-[#52525b]">{selected.cwe}</span>
                    <span className="text-[#3f3f46]">|</span>
                    <span className={`font-bold ${
                      selected.cvss.score >= 9 ? 'text-red-400' : selected.cvss.score >= 7 ? 'text-orange-400' : 'text-amber-400'
                    }`}>CVSS {selected.cvss.score.toFixed(1)}</span>
                    <span className="text-[#3f3f46]">{selected.cvss.range}</span>
                  </div>
                </div>

                {/* Sub-tabs */}
                <div className="px-4 flex items-center gap-1 pb-0">
                  {([
                    { id: 'evidence' as DetailTab, label: 'EVIDENCE' },
                    { id: 'cves' as DetailTab, label: `CVEs (${selected.cves.length})` },
                    { id: 'compliance' as DetailTab, label: 'COMPLIANCE' },
                  ]).map(tab => (
                    <button key={tab.id} onClick={() => setDetailTab(tab.id)}
                      className={`font-terminal text-[8px] px-2 py-1 rounded-t border-b-2 transition-colors cursor-pointer ${
                        detailTab === tab.id
                          ? 'text-[#e4e4e7] border-violet-500'
                          : 'text-[#3f3f46] border-transparent hover:text-[#71717a]'
                      }`}>
                      {tab.label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Detail content */}
              <div className="flex-1 overflow-y-auto p-4 space-y-4">
                <AnimatePresence mode="wait">

                  {/* ── EVIDENCE TAB ── */}
                  {detailTab === 'evidence' && (
                    <motion.div key="evidence" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
                      transition={{ duration: 0.1 }} className="space-y-4">

                      {/* Remediation */}
                      <div className="rounded border border-green-500/20 bg-green-500/[0.03]">
                        <div className="px-3 py-2 border-b border-green-500/10 flex items-center gap-1.5">
                          <div className="w-1.5 h-1.5 rounded-full bg-green-500" />
                          <span className="font-terminal text-[9px] text-green-400 tracking-widest">FIX</span>
                        </div>
                        <div className="px-3 py-2.5 font-terminal text-[10px] text-[#a1a1aa] leading-relaxed">
                          {selected.remediation}
                        </div>
                      </div>

                      {/* Evidence */}
                      <div className="rounded border border-[#1a1a1a]">
                        <div className="px-3 py-1.5 border-b border-[#1a1a1a] bg-[#000]">
                          <span className="font-terminal text-[8px] text-[#52525b] tracking-widest">EVIDENCE</span>
                        </div>
                        <div className="px-3 py-2.5 font-terminal text-[10px] text-[#a1a1aa] leading-relaxed whitespace-pre-wrap max-h-48 overflow-y-auto bg-[#060606]">
                          {selected.proof || 'No evidence captured'}
                        </div>
                      </div>

                      {/* Payload */}
                      {selected.payload && (
                        <div className="rounded border border-[#1a1a1a]">
                          <div className="px-3 py-1.5 border-b border-[#1a1a1a] bg-[#000]">
                            <span className="font-terminal text-[8px] text-[#52525b] tracking-widest">PAYLOAD</span>
                          </div>
                          <div className="px-3 py-2.5 font-terminal text-[10px] text-red-400 break-all bg-[#060606]">
                            {selected.payload}
                          </div>
                        </div>
                      )}

                      {/* Proof artifacts */}
                      {(selected.proof_data.has_video || selected.proof_data.has_screenshots) && (
                        <div className="rounded border border-[#1a1a1a]">
                          <div className="px-3 py-1.5 border-b border-[#1a1a1a] bg-[#000]">
                            <span className="font-terminal text-[8px] text-[#52525b] tracking-widest">PROOF ARTIFACTS</span>
                          </div>
                          <div className="px-3 py-2.5 flex gap-3 items-start">
                            {selected.proof_data.has_screenshots && (
                              <>
                                <div className="space-y-1">
                                  <div className="font-terminal text-[7px] text-[#3f3f46] uppercase">Before</div>
                                  <img
                                    src={`${API_BASE}/proofs/${scanId}/vuln_${parseInt(selected.id.replace('F-', '')) - 1}/before.png`}
                                    alt="Before" className="h-28 rounded border border-[#1a1a1a] object-cover"
                                    onError={(e) => (e.currentTarget.style.display = 'none')} />
                                </div>
                                <div className="space-y-1">
                                  <div className="font-terminal text-[7px] text-[#3f3f46] uppercase">After</div>
                                  <img
                                    src={`${API_BASE}/proofs/${scanId}/vuln_${parseInt(selected.id.replace('F-', '')) - 1}/after.png`}
                                    alt="After" className="h-28 rounded border border-[#1a1a1a] object-cover"
                                    onError={(e) => (e.currentTarget.style.display = 'none')} />
                                </div>
                              </>
                            )}
                            {selected.proof_data.has_video && (
                              <button
                                onClick={() => window.open(`${API_BASE}/proofs/${scanId}/vuln_${parseInt(selected.id.replace('F-', '')) - 1}/video`)}
                                className="font-terminal text-[9px] px-3 py-1.5 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/10 rounded cursor-pointer transition-colors self-center">
                                PLAY VIDEO
                              </button>
                            )}
                          </div>
                        </div>
                      )}

                      {/* CVSS detail */}
                      <div className="rounded border border-[#1a1a1a]">
                        <div className="px-3 py-1.5 border-b border-[#1a1a1a] bg-[#000]">
                          <span className="font-terminal text-[8px] text-[#52525b] tracking-widest">CVSS 3.1</span>
                        </div>
                        <div className="px-3 py-2.5 flex items-center gap-4">
                          <div className={`font-terminal text-2xl font-bold ${
                            selected.cvss.score >= 9 ? 'text-red-400' : selected.cvss.score >= 7 ? 'text-orange-400' : 'text-amber-400'
                          }`}>{selected.cvss.score.toFixed(1)}</div>
                          <div>
                            <div className="font-terminal text-[9px] text-[#71717a]">Range: {selected.cvss.range}</div>
                            {selected.cvss.vector && (
                              <div className="font-terminal text-[8px] text-[#3f3f46] mt-0.5 break-all">{selected.cvss.vector}</div>
                            )}
                          </div>
                          {/* Score bar */}
                          <div className="flex-1 h-1.5 bg-[#1a1a1a] rounded-full overflow-hidden">
                            <div className={`h-full rounded-full ${
                              selected.cvss.score >= 9 ? 'bg-red-500' : selected.cvss.score >= 7 ? 'bg-orange-500' : selected.cvss.score >= 4 ? 'bg-amber-500' : 'bg-blue-500'
                            }`} style={{ width: `${(selected.cvss.score / 10) * 100}%` }} />
                          </div>
                        </div>
                      </div>
                    </motion.div>
                  )}

                  {/* ── CVEs TAB ── */}
                  {detailTab === 'cves' && (
                    <motion.div key="cves" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
                      transition={{ duration: 0.1 }} className="space-y-2">
                      {selected.cves.length === 0 ? (
                        <div className="py-8 text-center font-terminal text-[10px] text-[#52525b]">
                          No known CVEs mapped to this vulnerability class
                        </div>
                      ) : selected.cves.map(cve => (
                        <div key={cve.id} className="rounded border border-[#1a1a1a] bg-[#060606] hover:border-[#2a2a2a] transition-colors">
                          <div className="px-3 py-2.5">
                            <div className="flex items-center justify-between mb-1.5">
                              <span className="font-terminal text-[11px] text-cyan-400 font-medium">{cve.id}</span>
                              <div className="flex items-center gap-1.5">
                                <div className="w-10 h-1 bg-[#1a1a1a] rounded-full overflow-hidden">
                                  <div className={`h-full rounded-full ${
                                    cve.cvss >= 9 ? 'bg-red-500' : cve.cvss >= 7 ? 'bg-orange-500' : 'bg-amber-500'
                                  }`} style={{ width: `${(cve.cvss / 10) * 100}%` }} />
                                </div>
                                <span className={`font-terminal text-[9px] font-bold ${
                                  cve.cvss >= 9 ? 'text-red-400' : cve.cvss >= 7 ? 'text-orange-400' : 'text-amber-400'
                                }`}>{cve.cvss}</span>
                              </div>
                            </div>
                            <div className="font-terminal text-[9px] text-[#71717a] leading-relaxed">{cve.desc}</div>
                          </div>
                        </div>
                      ))}
                    </motion.div>
                  )}

                  {/* ── COMPLIANCE TAB ── */}
                  {detailTab === 'compliance' && (
                    <motion.div key="compliance" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}
                      transition={{ duration: 0.1 }} className="space-y-3">
                      {Object.entries(FW_CONFIG).map(([key, cfg]) => {
                        const items = selected.compliance[key as keyof typeof selected.compliance]
                        if (items.length === 0) return null
                        return (
                          <div key={key} className="rounded border border-[#1a1a1a]">
                            <div className="px-3 py-1.5 border-b border-[#1a1a1a] bg-[#000] flex items-center gap-1.5">
                              <div className={`w-1.5 h-1.5 rounded-full ${cfg.dotColor}`} />
                              <span className={`font-terminal text-[8px] ${cfg.color} tracking-widest`}>{cfg.label}</span>
                              <span className="font-terminal text-[8px] text-[#3f3f46]">{items.length} violations</span>
                            </div>
                            <div className="divide-y divide-[#0f0f0f]">
                              {items.map((item, i) => (
                                <div key={i} className="px-3 py-2">
                                  <div className="flex items-center gap-2 mb-0.5">
                                    <span className={`font-terminal text-[10px] font-medium ${cfg.color}`}>
                                      {item.control || item.section || item.criteria}
                                    </span>
                                    <span className="font-terminal text-[9px] text-[#71717a]">{item.title}</span>
                                  </div>
                                  <div className="font-terminal text-[9px] text-[#52525b]">{item.detail}</div>
                                </div>
                              ))}
                            </div>
                          </div>
                        )
                      })}
                      {Object.entries(FW_CONFIG).every(([key]) =>
                        selected.compliance[key as keyof typeof selected.compliance].length === 0
                      ) && (
                        <div className="py-8 text-center font-terminal text-[10px] text-[#52525b]">
                          No compliance mappings for this vulnerability
                        </div>
                      )}
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>
            </>
          ) : (
            <div className="flex-1 flex items-center justify-center">
              <span className="font-terminal text-[10px] text-[#52525b]">select a finding</span>
            </div>
          )}
        </div>

        {/* ── RIGHT: Compliance overview ──────────────────────────────────── */}
        <div className="w-64 shrink-0 flex flex-col overflow-hidden">
          <div className="h-7 shrink-0 bg-[#000] border-b border-[#1a1a1a] flex items-center px-3">
            <span className="font-terminal text-[8px] text-[#52525b] tracking-widest">COMPLIANCE OVERVIEW</span>
          </div>

          <div className="flex-1 overflow-y-auto">
            {/* Framework summary cards */}
            {Object.entries(FW_CONFIG).map(([key, cfg]) => {
              const fw = data.compliance[key as keyof typeof data.compliance]
              const violations = key === 'iso27001'
                ? (fw as ComplianceSummary['iso27001']).controls_violated
                : key === 'hipaa'
                  ? (fw as ComplianceSummary['hipaa']).sections_violated
                  : (fw as ComplianceSummary['soc2']).criteria_violated
              const controls = key === 'iso27001'
                ? (fw as ComplianceSummary['iso27001']).controls
                : key === 'hipaa'
                  ? (fw as ComplianceSummary['hipaa']).sections
                  : (fw as ComplianceSummary['soc2']).criteria

              return (
                <div key={key} className="border-b border-[#1a1a1a]">
                  <div className="px-3 py-2.5 flex items-center justify-between">
                    <div className="flex items-center gap-1.5">
                      <div className={`w-1.5 h-1.5 rounded-full ${cfg.dotColor}`} />
                      <span className={`font-terminal text-[10px] ${cfg.color}`}>{cfg.label}</span>
                    </div>
                    <span className={`font-terminal text-sm font-bold ${violations > 0 ? cfg.color : 'text-green-400'}`}>
                      {violations}
                    </span>
                  </div>

                  {violations > 0 && (
                    <div className="px-3 pb-2.5 space-y-1">
                      {controls.map((controlId: string) => {
                        // Find findings that reference this control
                        const relatedFindings = data.findings.filter(f => {
                          const items = f.compliance[key as keyof typeof f.compliance]
                          return items.some((item: ComplianceItem) =>
                            (item.control || item.section || item.criteria) === controlId
                          )
                        })

                        return (
                          <div key={controlId}
                            className="px-2 py-1.5 rounded bg-[#060606] border border-[#141414] hover:border-[#1a1a1a] transition-colors">
                            <span className={`font-terminal text-[9px] ${cfg.color}`}>{controlId}</span>
                            <div className="flex flex-wrap gap-1 mt-1">
                              {relatedFindings.map(f => (
                                <button key={f.id}
                                  onClick={() => { setSelected(f); setDetailTab('compliance') }}
                                  className={`font-terminal text-[7px] px-1 py-px rounded ${SEV_BADGE[f.severity] ?? SEV_BADGE.low} border cursor-pointer hover:opacity-80 transition-opacity`}>
                                  {f.id}
                                </button>
                              ))}
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  )}
                </div>
              )
            })}

            {/* Scan metadata */}
            <div className="px-3 py-3 space-y-2">
              <div className="font-terminal text-[8px] text-[#3f3f46] tracking-widest">SCAN INFO</div>
              <div className="space-y-1.5">
                {[
                  { label: 'FINDINGS', value: String(data.totalFindings), color: 'text-[#a1a1aa]' },
                  { label: 'CVE REFS', value: String(data.totalCVEs), color: 'text-cyan-400' },
                  { label: 'SCAN ID', value: data.scanId, color: 'text-[#52525b]' },
                  { label: 'DATE', value: data.completedAt ? new Date(data.completedAt).toLocaleDateString() : '—', color: 'text-[#52525b]' },
                ].map(row => (
                  <div key={row.label} className="flex items-center justify-between">
                    <span className="font-terminal text-[8px] text-[#3f3f46]">{row.label}</span>
                    <span className={`font-terminal text-[9px] ${row.color}`}>{row.value}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
