import { motion } from 'framer-motion'

interface ExploitPayload {
  vulnType: string
  endpoint: string
  method: string
  payload: string
  statusCode: number
  response: string
  sandboxDemo?: boolean
}

interface BreachPayload {
  vulnType: string
  severity: string
  proof: string
}

interface Props {
  exploit: ExploitPayload
  breach: BreachPayload | null
}

function detectCategory(vulnType: string): string {
  const vt = vulnType.toLowerCase()
  if (vt.includes('ssrf')) return 'SSRF'
  if (vt.includes('sql') || vt.includes('injection')) return 'SQLi'
  if (vt.includes('xss')) return 'XSS'
  if (vt.includes('auth') || vt.includes('jwt') || vt.includes('bypass')) return 'Auth'
  if (vt.includes('idor')) return 'IDOR'
  return 'Unknown'
}

function tryParseJSON(s: string): any {
  try { return JSON.parse(s) } catch { return null }
}

function Row({ k, v, highlight = false }: { k: string; v: string; highlight?: boolean }) {
  return (
    <div className="flex items-start gap-3 py-1.5 border-b border-[#1a1a1a] last:border-0">
      <span className="font-terminal text-[10px] text-[#71717a] w-36 shrink-0">{k}</span>
      <span className={`font-mono text-xs break-all ${highlight ? 'text-red-300' : 'text-[#e4e4e7]'}`}>{v}</span>
    </div>
  )
}

function SSRFContent({ response }: { response: string }) {
  const creds = tryParseJSON(response) ?? {}
  const entries = Object.entries(creds)
  return (
    <div className="p-3 space-y-0">
      {entries.length > 0 ? (
        entries.map(([k, v]) => (
          <Row key={k} k={k} v={String(v)} highlight />
        ))
      ) : (
        <Row k="response" v={response.slice(0, 200)} highlight />
      )}
    </div>
  )
}

function SQLiContent({ response, payload }: { response: string; payload: string }) {
  const data = tryParseJSON(response) ?? {}
  return (
    <div className="p-3 space-y-0">
      <Row k="payload" v={payload.replace('username=', '')} highlight />
      <Row k="status" v="HTTP 200 OK" highlight />
      {data.role && <Row k="role" v={data.role} highlight />}
      {data.token && <Row k="token" v={String(data.token).slice(0, 60) + '...'} highlight />}
      {data.user && <Row k="user" v={data.user} highlight />}
      {!data.role && !data.token && <Row k="result" v={response.slice(0, 200)} highlight />}
    </div>
  )
}

function XSSContent({ payload }: { payload: string }) {
  const script = payload.replace('q=', '')
  return (
    <div className="p-3 space-y-0">
      <Row k="endpoint" v="/search?q=..." />
      <Row k="reflected script" v={script.slice(0, 100)} highlight />
      <Row k="effect" v="Executes in every visitor's browser" highlight />
      <Row k="data stolen" v="document.cookie → http://attacker.com/steal" highlight />
    </div>
  )
}

function AuthContent({ response, payload }: { response: string; payload: string }) {
  return (
    <div className="p-3 space-y-0">
      <Row k="token (forged)" v={payload.replace('Authorization: Bearer ', '').slice(0, 60) + '...'} highlight />
      <Row k="algorithm" v="none (unsigned)" highlight />
      <Row k="endpoint" v="GET /admin" />
      <Row k="status" v="HTTP 200 OK — Admin panel accessed" highlight />
      <Row k="response" v={response.slice(0, 120)} highlight />
    </div>
  )
}

function IDORContent({ response }: { response: string }) {
  const records = tryParseJSON(response)
  const list = Array.isArray(records) ? records : records ? [records] : []
  return (
    <div className="p-3 space-y-0">
      {list.slice(0, 4).map((rec: any, i: number) => (
        <div key={i} className="py-1.5 border-b border-[#1a1a1a] last:border-0">
          <div className="flex flex-wrap gap-3">
            {Object.entries(rec).map(([k, v]) => (
              <span key={k} className="font-terminal text-[9px]">
                <span className="text-[#71717a]">{k}: </span>
                <span className="text-red-300">{String(v)}</span>
              </span>
            ))}
          </div>
        </div>
      ))}
      {list.length === 0 && <Row k="response" v={response.slice(0, 200)} highlight />}
    </div>
  )
}

const TITLES: Record<string, string> = {
  SSRF:    'INTERNAL INFRASTRUCTURE BREACH',
  SQLi:    'DATABASE AUTH BYPASS CONFIRMED',
  XSS:     'SCRIPT EXECUTING IN VICTIM BROWSER',
  Auth:    'ADMIN PANEL ACCESSED — NO PASSWORD',
  IDOR:    'USER RECORDS EXFILTRATED',
  Unknown: 'SANDBOX BREACH CONFIRMED',
}

export default function IncidentDetail({ exploit, breach }: Props) {
  const category = detectCategory(exploit.vulnType)
  const title = TITLES[category]

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3 }}
      className="rounded border border-red-500/20 bg-[#0a0a0a] overflow-hidden"
      style={{ boxShadow: '0 0 20px rgba(239,68,68,0.08)' }}
    >
      {/* Header */}
      <div className="bg-red-500/10 px-3 py-2 flex items-center justify-between">
        <div>
          <div className="font-terminal text-[10px] text-red-400 tracking-widest">{title}</div>
          <div className="font-terminal text-[9px] text-[#71717a] mt-0.5">
            {exploit.method} {exploit.endpoint} → HTTP {exploit.statusCode} · sandbox impact demo
          </div>
        </div>
        <div className="w-2 h-2 rounded-full bg-red-500 animate-pulse shrink-0" />
      </div>

      {/* Body */}
      {category === 'SSRF'    && <SSRFContent response={exploit.response} />}
      {category === 'SQLi'    && <SQLiContent response={exploit.response} payload={exploit.payload} />}
      {category === 'XSS'     && <XSSContent payload={exploit.payload} />}
      {category === 'Auth'    && <AuthContent response={exploit.response} payload={exploit.payload} />}
      {category === 'IDOR'    && <IDORContent response={exploit.response} />}
      {category === 'Unknown' && <div className="p-3"><Row k="response" v={exploit.response.slice(0, 300)} highlight /></div>}

      {/* Proof footer */}
      {breach?.proof && (
        <div className="px-3 py-2 border-t border-red-500/10 bg-red-500/5">
          <span className="font-terminal text-[9px] text-red-400/70">{breach.proof.slice(0, 120)}</span>
        </div>
      )}
    </motion.div>
  )
}
