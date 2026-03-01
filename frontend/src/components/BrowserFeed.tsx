interface Props {
  screenshots: any[]
  thoughts: { thought: string; timestamp: number }[]
}

export default function BrowserFeed({ screenshots, thoughts }: Props) {
  const latestScreenshot = screenshots.length > 0 ? screenshots[screenshots.length - 1] : null

  const imgSrc = latestScreenshot?.base64
    ? `data:image/png;base64,${latestScreenshot.base64}`
    : latestScreenshot?.url || null

  return (
    <div className="h-full flex flex-col">
      {/* Screenshot area */}
      <div className="flex-1 flex items-center justify-center bg-[#050505] relative overflow-hidden">
        {imgSrc ? (
          <img
            src={imgSrc}
            alt="Browser view"
            className="max-w-full max-h-full object-contain"
          />
        ) : (
          <div className="text-parallel-muted text-xs text-center px-4">
            <div className="text-3xl mb-3 opacity-20">
              <svg className="w-10 h-10 mx-auto" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1} d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9" />
              </svg>
            </div>
            <div>Browser agent active</div>
            <div className="opacity-50 mt-1">Screenshots stream here during crawl</div>
          </div>
        )}

        {/* Scanline effect */}
        <div
          className="absolute inset-0 pointer-events-none opacity-[0.03]"
          style={{
            backgroundImage: 'repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(255,255,255,0.05) 2px, rgba(255,255,255,0.05) 4px)',
          }}
        />
      </div>

      {/* Agent thoughts */}
      <div className="border-t border-parallel-border p-2 max-h-28 overflow-y-auto">
        {thoughts.length === 0 ? (
          <div className="text-parallel-muted text-xs animate-pulse">
            Agent initializing...
          </div>
        ) : (
          thoughts.slice(-8).map((t, i) => (
            <div key={i} className="text-xs text-blue-400/80 mb-0.5 font-mono truncate">
              <span className="text-parallel-muted mr-1">{'>'}</span>
              {t.thought}
            </div>
          ))
        )}
      </div>
    </div>
  )
}
