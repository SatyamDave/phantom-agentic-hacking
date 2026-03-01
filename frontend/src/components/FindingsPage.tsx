import { useState, useEffect } from 'react'

const API_BASE = import.meta.env.VITE_API_URL || '/api'

interface ComplianceItem {
  control?: string
  section?: string
  criteria?: string
  title: string
  detail: string
}

interface Finding {
  id: string
  vulnType: string
  severity: string
  endpoint: string
  method: string
  payload: string
  proof: string
  cwe: string
  compliance: {
    iso27001: ComplianceItem[]
    hipaa: ComplianceItem[]
    soc2: ComplianceItem[]
  }
  proof_data: {
    has_video: boolean
    has_screenshots: boolean
  }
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
  compliance: ComplianceSummary
  completedAt: string
}

interface Props {
  scanId: string
  targetUrl: string
  onBack: () => void
}

const SEVERITY_CONFIG: Record<string, { color: string; bg: string; border: string; label: string }> = {
  critical: { color: 'text-red-400', bg: 'bg-red-500/10', border: 'border-red-500/20', label: 'CRITICAL' },
  high: { color: 'text-orange-400', bg: 'bg-orange-500/10', border: 'border-orange-500/20', label: 'HIGH' },
  medium: { color: 'text-amber-400', bg: 'bg-amber-500/10', border: 'border-amber-500/20', label: 'MEDIUM' },
  low: { color: 'text-blue-400', bg: 'bg-blue-500/10', border: 'border-blue-500/20', label: 'LOW' },
}

const FRAMEWORK_CONFIG = {
  iso27001: { label: 'ISO 27001', color: 'text-blue-400', bg: 'bg-blue-500/10', border: 'border-blue-500/20', icon: '🛡' },
  hipaa: { label: 'HIPAA', color: 'text-emerald-400', bg: 'bg-emerald-500/10', border: 'border-emerald-500/20', icon: '🏥' },
  soc2: { label: 'SOC 2', color: 'text-violet-400', bg: 'bg-violet-500/10', border: 'border-violet-500/20', icon: '🔒' },
}

export default function FindingsPage({ scanId, targetUrl, onBack }: Props) {
  const [data, setData] = useState<FindingsData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [expandedFinding, setExpandedFinding] = useState<string | null>(null)
  const [activeTab, setActiveTab] = useState<'findings' | 'compliance'>('findings')
  const [severityFilter, setSeverityFilter] = useState<string | null>(null)

  useEffect(() => {
    async function fetchFindings() {
      try {
        const res = await fetch(`${API_BASE}/findings/${scanId}`)
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        const json = await res.json()
        setData(json)
      } catch (e: any) {
        setError(e.message)
      } finally {
        setLoading(false)
      }
    }
    fetchFindings()
  }, [scanId])

  if (loading) {
    return (
      <div className="min-h-screen bg-[#080808] flex items-center justify-center">
        <div className="text-center">
          <div className="w-6 h-6 border-2 border-[#22c55e]/30 border-t-[#22c55e] rounded-full animate-spin mx-auto mb-3" />
          <div className="font-terminal text-xs text-[#52525b]">LOADING FINDINGS...</div>
        </div>
      </div>
    )
  }

  if (error || !data) {
    return (
      <div className="min-h-screen bg-[#080808] flex items-center justify-center">
        <div className="text-center">
          <div className="font-terminal text-xs text-red-400 mb-2">FAILED TO LOAD FINDINGS</div>
          <div className="font-terminal text-[10px] text-[#52525b] mb-4">{error}</div>
          <button onClick={onBack} className="font-terminal text-[10px] px-3 py-1.5 border border-[#1a1a1a] text-[#a1a1aa] hover:border-[#2a2a2a] rounded">
            BACK TO SCAN
          </button>
        </div>
      </div>
    )
  }

  const filteredFindings = severityFilter
    ? data.findings.filter(f => f.severity === severityFilter)
    : data.findings

  const totalCompliance =
    (data.compliance.iso27001.controls_violated || 0) +
    (data.compliance.hipaa.sections_violated || 0) +
    (data.compliance.soc2.criteria_violated || 0)

  return (
    <div className="min-h-screen bg-[#080808] text-[#e4e4e7]">
      {/* Scanline overlay */}
      <div className="fixed inset-0 pointer-events-none opacity-[0.015]"
        style={{ backgroundImage: 'repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(255,255,255,0.03) 2px, rgba(255,255,255,0.03) 4px)' }}
      />

      {/* Top Bar */}
      <div className="h-11 shrink-0 border-b border-[#1a1a1a] flex items-center px-4 gap-4 sticky top-0 bg-[#080808] z-20">
        <button onClick={onBack} className="font-terminal text-[10px] text-[#52525b] hover:text-[#a1a1aa] transition-colors">
          ← BACK
        </button>
        <div className="w-px h-4 bg-[#1a1a1a]" />
        <div className="flex items-center gap-2">
          <div className="w-2 h-2 rounded-full bg-[#22c55e]" />
          <span className="font-terminal text-xs text-[#a1a1aa] tracking-widest">PHANTOM</span>
        </div>
        <div className="w-px h-4 bg-[#1a1a1a]" />
        <span className="font-terminal text-[10px] text-[#52525b]">FINDINGS REPORT</span>
        <div className="flex-1" />
        <button
          onClick={() => window.open(`${API_BASE}/reports/${scanId}/download`)}
          className="font-terminal text-[10px] px-2.5 py-1 border border-[#1a1a1a] text-[#a1a1aa] hover:border-[#2a2a2a] hover:text-white rounded cursor-pointer transition-colors"
        >
          DOWNLOAD REPORT
        </button>
      </div>

      <div className="max-w-6xl mx-auto px-6 py-6">
        {/* Header Cards */}
        <div className="grid grid-cols-4 gap-3 mb-6">
          {/* Risk Score */}
          <div className="border border-[#1a1a1a] bg-[#0a0a0a] rounded-lg p-4">
            <div className="font-terminal text-[10px] text-[#52525b] tracking-widest mb-2">RISK SCORE</div>
            <div className={`font-terminal text-3xl font-bold ${
              data.riskScore >= 70 ? 'text-red-400' : data.riskScore >= 40 ? 'text-amber-400' : 'text-green-400'
            }`}>
              {data.riskScore}<span className="text-base text-[#52525b]">/100</span>
            </div>
          </div>

          {/* Total Findings */}
          <div className="border border-[#1a1a1a] bg-[#0a0a0a] rounded-lg p-4">
            <div className="font-terminal text-[10px] text-[#52525b] tracking-widest mb-2">TOTAL FINDINGS</div>
            <div className="font-terminal text-3xl font-bold text-[#e4e4e7]">{data.totalFindings}</div>
            <div className="flex gap-2 mt-1">
              {data.severityCounts.critical > 0 && <span className="font-terminal text-[9px] text-red-400">{data.severityCounts.critical} CRIT</span>}
              {data.severityCounts.high > 0 && <span className="font-terminal text-[9px] text-orange-400">{data.severityCounts.high} HIGH</span>}
              {data.severityCounts.medium > 0 && <span className="font-terminal text-[9px] text-amber-400">{data.severityCounts.medium} MED</span>}
              {data.severityCounts.low > 0 && <span className="font-terminal text-[9px] text-blue-400">{data.severityCounts.low} LOW</span>}
            </div>
          </div>

          {/* Compliance Impact */}
          <div className="border border-[#1a1a1a] bg-[#0a0a0a] rounded-lg p-4">
            <div className="font-terminal text-[10px] text-[#52525b] tracking-widest mb-2">COMPLIANCE IMPACT</div>
            <div className="font-terminal text-3xl font-bold text-violet-400">{totalCompliance}</div>
            <div className="font-terminal text-[9px] text-[#52525b]">controls violated</div>
          </div>

          {/* Target */}
          <div className="border border-[#1a1a1a] bg-[#0a0a0a] rounded-lg p-4">
            <div className="font-terminal text-[10px] text-[#52525b] tracking-widest mb-2">TARGET</div>
            <div className="font-terminal text-xs text-[#a1a1aa] break-all">{targetUrl}</div>
            {data.completedAt && (
              <div className="font-terminal text-[9px] text-[#52525b] mt-1">
                {new Date(data.completedAt).toLocaleDateString()}
              </div>
            )}
          </div>
        </div>

        {/* Tab bar */}
        <div className="flex items-center gap-1 mb-4 border-b border-[#1a1a1a] pb-2">
          <button
            onClick={() => setActiveTab('findings')}
            className={`font-terminal text-[10px] px-3 py-1.5 rounded-t transition-colors ${
              activeTab === 'findings'
                ? 'text-[#e4e4e7] bg-[#1a1a1a] border border-[#2a2a2a] border-b-0'
                : 'text-[#52525b] hover:text-[#a1a1aa]'
            }`}
          >
            FINDINGS ({data.totalFindings})
          </button>
          <button
            onClick={() => setActiveTab('compliance')}
            className={`font-terminal text-[10px] px-3 py-1.5 rounded-t transition-colors ${
              activeTab === 'compliance'
                ? 'text-[#e4e4e7] bg-[#1a1a1a] border border-[#2a2a2a] border-b-0'
                : 'text-[#52525b] hover:text-[#a1a1aa]'
            }`}
          >
            COMPLIANCE ({totalCompliance})
          </button>

          {activeTab === 'findings' && (
            <div className="flex items-center gap-1 ml-4">
              <button
                onClick={() => setSeverityFilter(null)}
                className={`font-terminal text-[9px] px-2 py-1 rounded transition-colors ${
                  !severityFilter ? 'bg-[#1a1a1a] text-[#e4e4e7]' : 'text-[#52525b] hover:text-[#a1a1aa]'
                }`}
              >ALL</button>
              {['critical', 'high', 'medium', 'low'].map(sev => {
                const count = data.severityCounts[sev] || 0
                if (count === 0) return null
                const cfg = SEVERITY_CONFIG[sev]
                return (
                  <button
                    key={sev}
                    onClick={() => setSeverityFilter(severityFilter === sev ? null : sev)}
                    className={`font-terminal text-[9px] px-2 py-1 rounded transition-colors ${
                      severityFilter === sev ? `${cfg.bg} ${cfg.color} border ${cfg.border}` : 'text-[#52525b] hover:text-[#a1a1aa]'
                    }`}
                  >{cfg.label} ({count})</button>
                )
              })}
            </div>
          )}
        </div>

        {/* Findings Tab */}
        {activeTab === 'findings' && (
          <div className="space-y-3">
            {filteredFindings.map(finding => {
              const isExpanded = expandedFinding === finding.id
              const sev = SEVERITY_CONFIG[finding.severity] || SEVERITY_CONFIG.low

              return (
                <div
                  key={finding.id}
                  className={`border rounded-lg transition-all ${
                    isExpanded ? 'border-[#2a2a2a] bg-[#0d0d0d]' : 'border-[#1a1a1a] bg-[#0a0a0a] hover:border-[#242424]'
                  }`}
                >
                  {/* Finding header - always visible */}
                  <button
                    onClick={() => setExpandedFinding(isExpanded ? null : finding.id)}
                    className="w-full text-left p-4 flex items-center gap-3"
                  >
                    <span className={`font-terminal text-[9px] px-2 py-0.5 rounded border uppercase shrink-0 ${sev.bg} ${sev.color} ${sev.border}`}>
                      {sev.label}
                    </span>
                    <span className="font-terminal text-[10px] text-[#52525b] shrink-0">{finding.id}</span>
                    <span className="font-terminal text-sm text-[#e4e4e7] font-medium">{finding.vulnType}</span>
                    <span className="font-terminal text-[10px] text-[#52525b] ml-auto shrink-0">
                      {finding.method} {finding.endpoint}
                    </span>
                    {finding.cwe && (
                      <span className="font-terminal text-[9px] text-[#52525b] border border-[#1a1a1a] px-1.5 py-0.5 rounded shrink-0">
                        {finding.cwe}
                      </span>
                    )}
                    <span className="font-terminal text-[10px] text-[#52525b] shrink-0">
                      {isExpanded ? '▲' : '▼'}
                    </span>
                  </button>

                  {/* Expanded detail */}
                  {isExpanded && (
                    <div className="px-4 pb-4 border-t border-[#1a1a1a] pt-4 space-y-4">
                      {/* Evidence */}
                      <div>
                        <div className="font-terminal text-[10px] text-[#a1a1aa] tracking-widest mb-2">EVIDENCE</div>
                        <div className="bg-[#080808] border border-[#1a1a1a] rounded p-3 font-terminal text-[11px] text-[#a1a1aa] leading-relaxed whitespace-pre-wrap">
                          {finding.proof || 'No proof data available'}
                        </div>
                      </div>

                      {/* Payload */}
                      {finding.payload && (
                        <div>
                          <div className="font-terminal text-[10px] text-[#a1a1aa] tracking-widest mb-2">PAYLOAD</div>
                          <div className="bg-[#080808] border border-[#1a1a1a] rounded p-3 font-terminal text-[11px] text-red-400 break-all">
                            {finding.payload}
                          </div>
                        </div>
                      )}

                      {/* Compliance mapping */}
                      {(finding.compliance.iso27001.length > 0 || finding.compliance.hipaa.length > 0 || finding.compliance.soc2.length > 0) && (
                        <div>
                          <div className="font-terminal text-[10px] text-[#a1a1aa] tracking-widest mb-2">COMPLIANCE IMPACT</div>
                          <div className="grid grid-cols-3 gap-3">
                            {Object.entries(FRAMEWORK_CONFIG).map(([key, cfg]) => {
                              const items = finding.compliance[key as keyof typeof finding.compliance]
                              if (items.length === 0) return null
                              return (
                                <div key={key} className={`border rounded-lg p-3 ${cfg.bg} ${cfg.border}`}>
                                  <div className="flex items-center gap-1.5 mb-2">
                                    <span>{cfg.icon}</span>
                                    <span className={`font-terminal text-[10px] ${cfg.color} tracking-widest`}>{cfg.label}</span>
                                  </div>
                                  {items.map((item, i) => (
                                    <div key={i} className="mb-1.5 last:mb-0">
                                      <div className="font-terminal text-[10px] text-[#e4e4e7]">
                                        {item.control || item.section || item.criteria}
                                      </div>
                                      <div className="font-terminal text-[9px] text-[#a1a1aa]">{item.title}</div>
                                      <div className="font-terminal text-[9px] text-[#52525b]">{item.detail}</div>
                                    </div>
                                  ))}
                                </div>
                              )
                            })}
                          </div>
                        </div>
                      )}

                      {/* Proof artifacts */}
                      {(finding.proof_data.has_video || finding.proof_data.has_screenshots) && (
                        <div>
                          <div className="font-terminal text-[10px] text-[#a1a1aa] tracking-widest mb-2">PROOF ARTIFACTS</div>
                          <div className="flex gap-2">
                            {finding.proof_data.has_screenshots && (
                              <div className="flex gap-2">
                                <img
                                  src={`${API_BASE}/proofs/${scanId}/vuln_${parseInt(finding.id.replace('F-', '')) - 1}/before.png`}
                                  alt="Before"
                                  className="h-32 rounded border border-[#1a1a1a] object-cover"
                                  onError={(e) => (e.currentTarget.style.display = 'none')}
                                />
                                <img
                                  src={`${API_BASE}/proofs/${scanId}/vuln_${parseInt(finding.id.replace('F-', '')) - 1}/after.png`}
                                  alt="After"
                                  className="h-32 rounded border border-[#1a1a1a] object-cover"
                                  onError={(e) => (e.currentTarget.style.display = 'none')}
                                />
                              </div>
                            )}
                            {finding.proof_data.has_video && (
                              <button
                                onClick={() => window.open(`${API_BASE}/proofs/${scanId}/vuln_${parseInt(finding.id.replace('F-', '')) - 1}/video`)}
                                className="font-terminal text-[10px] px-3 py-1.5 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/10 rounded transition-colors"
                              >
                                PLAY VIDEO
                              </button>
                            )}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )
            })}

            {filteredFindings.length === 0 && (
              <div className="text-center py-12">
                <div className="font-terminal text-xs text-[#52525b]">
                  {severityFilter ? `No ${severityFilter.toUpperCase()} findings` : 'No findings recorded'}
                </div>
              </div>
            )}
          </div>
        )}

        {/* Compliance Tab */}
        {activeTab === 'compliance' && (
          <div className="space-y-6">
            {Object.entries(FRAMEWORK_CONFIG).map(([key, cfg]) => {
              const framework = data.compliance[key as keyof typeof data.compliance]
              const violations = key === 'iso27001'
                ? (framework as ComplianceSummary['iso27001']).controls_violated
                : key === 'hipaa'
                  ? (framework as ComplianceSummary['hipaa']).sections_violated
                  : (framework as ComplianceSummary['soc2']).criteria_violated
              const items = key === 'iso27001'
                ? (framework as ComplianceSummary['iso27001']).controls
                : key === 'hipaa'
                  ? (framework as ComplianceSummary['hipaa']).sections
                  : (framework as ComplianceSummary['soc2']).criteria

              // Collect all findings that violate this framework
              const affectedFindings = data.findings.filter(f =>
                f.compliance[key as keyof typeof f.compliance].length > 0
              )

              return (
                <div key={key} className="border border-[#1a1a1a] bg-[#0a0a0a] rounded-lg overflow-hidden">
                  {/* Framework header */}
                  <div className={`p-4 border-b border-[#1a1a1a] ${cfg.bg}`}>
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <span className="text-lg">{cfg.icon}</span>
                        <div>
                          <div className={`font-terminal text-sm font-medium ${cfg.color}`}>{cfg.label}</div>
                          <div className="font-terminal text-[10px] text-[#52525b]">{framework.framework}</div>
                        </div>
                      </div>
                      <div className="text-right">
                        <div className={`font-terminal text-2xl font-bold ${violations > 0 ? cfg.color : 'text-green-400'}`}>
                          {violations}
                        </div>
                        <div className="font-terminal text-[9px] text-[#52525b]">
                          {violations > 0 ? 'VIOLATIONS' : 'COMPLIANT'}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Violated controls */}
                  {violations > 0 && (
                    <div className="p-4">
                      <div className="font-terminal text-[10px] text-[#a1a1aa] tracking-widest mb-3">
                        VIOLATED CONTROLS
                      </div>
                      <div className="space-y-2">
                        {items.map((controlId: string) => {
                          // Find all findings that reference this control
                          const relatedFindings = affectedFindings.filter(f => {
                            const complianceItems = f.compliance[key as keyof typeof f.compliance]
                            return complianceItems.some((item: ComplianceItem) =>
                              (item.control || item.section || item.criteria) === controlId
                            )
                          })

                          // Get the detail from the first matching finding
                          let controlTitle = ''
                          let controlDetail = ''
                          for (const f of relatedFindings) {
                            const complianceItems = f.compliance[key as keyof typeof f.compliance]
                            const match = complianceItems.find((item: ComplianceItem) =>
                              (item.control || item.section || item.criteria) === controlId
                            )
                            if (match) {
                              controlTitle = match.title
                              controlDetail = match.detail
                              break
                            }
                          }

                          return (
                            <div key={controlId} className="border border-[#1a1a1a] rounded p-3 bg-[#080808]">
                              <div className="flex items-center gap-2 mb-1">
                                <span className={`font-terminal text-[11px] font-medium ${cfg.color}`}>{controlId}</span>
                                <span className="font-terminal text-[10px] text-[#a1a1aa]">{controlTitle}</span>
                              </div>
                              <div className="font-terminal text-[9px] text-[#52525b] mb-2">{controlDetail}</div>
                              <div className="flex flex-wrap gap-1">
                                {relatedFindings.map(f => {
                                  const s = SEVERITY_CONFIG[f.severity] || SEVERITY_CONFIG.low
                                  return (
                                    <button
                                      key={f.id}
                                      onClick={() => { setActiveTab('findings'); setExpandedFinding(f.id) }}
                                      className={`font-terminal text-[9px] px-1.5 py-0.5 rounded border ${s.bg} ${s.color} ${s.border} hover:opacity-80 transition-opacity`}
                                    >
                                      {f.id}: {f.vulnType}
                                    </button>
                                  )
                                })}
                              </div>
                            </div>
                          )
                        })}
                      </div>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}

        {/* Footer */}
        <div className="text-center border-t border-[#1a1a1a] mt-8 pt-4">
          <span className="font-terminal text-[10px] text-[#27272a]">
            PHANTOM v0.1.0 — Automated Security Assessment
          </span>
        </div>
      </div>
    </div>
  )
}
