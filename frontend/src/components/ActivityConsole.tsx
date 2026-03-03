import { useEffect, useRef } from 'react'

interface Props {
  attempts: any[]
  vulns: any[]
}

export default function ActivityConsole({ attempts, vulns }: Props) {
  const bottomRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [attempts.length, vulns.length])

  // Merge attempts and vulns into timeline order
  const entries = [
    ...attempts.map((a) => ({ ...a, _type: 'attempt' as const })),
    ...vulns.map((v) => ({ ...v, _type: 'vuln' as const })),
  ]

  return (
    <div className="h-full overflow-y-auto p-3 font-mono text-xs bg-[#050505]">
      <div className="text-parallel-muted mb-2">
        root@parallel:~# <span className="text-parallel-green">exploit-engine</span> --auto
      </div>

      {entries.length === 0 && (
        <div className="text-parallel-muted animate-pulse">
          <span className="inline-block w-2 h-3 bg-parallel-muted animate-pulse mr-1" />
          Waiting for exploit phase...
        </div>
      )}

      {entries.map((entry, i) => {
        if (entry._type === 'attempt') {
          return (
            <div key={`a-${i}`} className="mb-3 animate-slide-up">
              <div className="text-parallel-amber">
                {'>'} {entry.method || 'POST'} {entry.endpoint}
              </div>
              {entry.payload && (
                <div className="text-parallel-text ml-2 opacity-80">
                  {typeof entry.payload === 'string'
                    ? entry.payload
                    : JSON.stringify(entry.payload, null, 2)}
                </div>
              )}
              {entry.statusCode && (
                <div className={entry.statusCode < 400 ? 'text-parallel-green ml-2' : 'text-parallel-red ml-2'}>
                  HTTP {entry.statusCode}
                </div>
              )}
              {entry.response && (
                <div className="text-parallel-muted ml-2 truncate max-w-lg">
                  {typeof entry.response === 'string'
                    ? entry.response.slice(0, 120)
                    : JSON.stringify(entry.response).slice(0, 120)}
                </div>
              )}
            </div>
          )
        }

        // Confirmed vuln
        return (
          <div key={`v-${i}`} className="mb-3 animate-slide-up">
            <div className="text-parallel-red font-bold">
              [!] {(entry.severity || 'HIGH').toUpperCase()}: {entry.vulnType || entry.type} confirmed
            </div>
            <div className="text-parallel-red ml-4">
              Endpoint: {entry.method || 'POST'} {entry.endpoint}
            </div>
            {entry.payload && (
              <div className="text-parallel-red ml-4 opacity-80">
                Payload: {typeof entry.payload === 'string' ? entry.payload : JSON.stringify(entry.payload)}
              </div>
            )}
            {entry.proof && (
              <div className="text-parallel-amber ml-4">
                Proof: {entry.proof}
              </div>
            )}
          </div>
        )
      })}

      <div ref={bottomRef} />
    </div>
  )
}
