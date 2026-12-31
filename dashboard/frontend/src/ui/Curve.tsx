import { useId, useMemo, useState } from 'react'

export type Series = { name: string; red?: boolean; fill?: boolean; pts: { t: number; v: number }[] }

const W = 860, H = 280, L = 54, R = 16, T = 14, B = 30

const nice = (max: number) => {
  const p = Math.pow(10, Math.floor(Math.log10(max)))
  const m = max / p
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p
}

export default function Curve({ series, unit = '', tmax }: { series: Series[]; unit?: string; tmax?: number }) {
  const uid = useId().replace(/:/g, '')
  const [hover, setHover] = useState<number | null>(null)
  const xMax = tmax ?? Math.max(...series.flatMap(s => s.pts.map(p => p.t)))
  const yMax = nice(Math.max(...series.flatMap(s => s.pts.map(p => p.v))) * 1.04)
  const x = (t: number) => L + (t / xMax) * (W - L - R)
  const y = (v: number) => T + (1 - v / yMax) * (H - T - B)
  const paths = useMemo(() => series.map(s => {
    const d = s.pts.map((p, i) => `${i ? 'L' : 'M'}${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`).join('')
    const last = s.pts[s.pts.length - 1]
    return { d, area: `${d}L${x(last.t).toFixed(1)},${y(0)}L${x(s.pts[0].t).toFixed(1)},${y(0)}Z` }
  }), [series, xMax, yMax]) // eslint-disable-line react-hooks/exhaustive-deps
  const yt = [0, 1, 2, 3, 4].map(i => (yMax / 4) * i)
  const xt = [0, 1, 2, 3, 4, 5].map(i => (xMax / 5) * i)
  const lead = series[0].pts
  const hi = hover === null ? null : Math.max(0, Math.min(lead.length - 1, hover))
  const tAt = hi === null ? 0 : lead[hi].t

  return (
    <svg className="chart" viewBox={`0 0 ${W} ${H}`} width="100%" style={{ display: 'block', overflow: 'visible' }}
      onMouseLeave={() => setHover(null)}
      onMouseMove={e => {
        const r = e.currentTarget.getBoundingClientRect()
        const px = ((e.clientX - r.left) / r.width) * W
        const t = ((px - L) / (W - L - R)) * xMax
        let best = 0
        lead.forEach((p, i) => { if (Math.abs(p.t - t) < Math.abs(lead[best].t - t)) best = i })
        setHover(best)
      }}>
      <defs>
        <pattern id={`h${uid}`} width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="5" stroke="#16140f" strokeWidth=".9" /></pattern>
        <pattern id={`hr${uid}`} width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="5" stroke="#a8322d" strokeWidth=".9" /></pattern>
      </defs>
      {yt.map((v, i) => (
        <g key={i}>
          <line x1={L} x2={W - R} y1={y(v)} y2={y(v)} stroke="#16140f" strokeOpacity={i ? .18 : 1} strokeWidth={i ? 1 : 1.5} strokeDasharray={i ? '1 4' : undefined} />
          <text x={L - 10} y={y(v) + 3} textAnchor="end">{v >= 1000 ? `${(v / 1000).toFixed(v % 1000 ? 1 : 0)}k` : Math.round(v)}</text>
        </g>
      ))}
      {xt.map((t, i) => <text key={i} x={x(t)} y={H - 8} textAnchor="middle">{Math.round(t)}s</text>)}
      {series.map((s, i) => s.fill && (
        <path key={'a' + i} d={paths[i].area} fill={`url(#${s.red ? 'hr' : 'h'}${uid})`} opacity={.32} style={{ animation: 'rise 1.4s .5s both' }} />
      ))}
      {series.map((s, i) => (
        <path key={'l' + i} d={paths[i].d} fill="none" stroke={s.red ? '#a8322d' : '#16140f'} strokeWidth={s.red ? 2.2 : 1.6}
          strokeLinejoin="round" pathLength={1} strokeDasharray={1} strokeDashoffset={1}
          style={{ animation: `draw 1.8s ${i * 0.25}s cubic-bezier(.3,.6,.2,1) forwards` }} />
      ))}
      {hi !== null && (
        <g className="tip">
          <line x1={x(tAt)} x2={x(tAt)} y1={T} y2={H - B} stroke="#16140f" strokeWidth=".8" />
          {series.map((s, i) => {
            const p = s.pts.reduce((a, b) => (Math.abs(b.t - tAt) < Math.abs(a.t - tAt) ? b : a))
            return <rect key={i} x={x(p.t) - 3.5} y={y(p.v) - 3.5} width={7} height={7} fill={s.red ? '#a8322d' : '#16140f'} />
          })}
          <g transform={`translate(${Math.min(x(tAt) + 10, W - 150)},${T + 6})`}>
            <rect width="140" height={14 + series.length * 14} fill="#16140f" />
            <text x="8" y="14" style={{ fill: '#dfd8c4' }}>{tAt}s</text>
            {series.map((s, i) => {
              const p = s.pts.reduce((a, b) => (Math.abs(b.t - tAt) < Math.abs(a.t - tAt) ? b : a))
              return <text key={i} x="8" y={28 + i * 14} style={{ fill: s.red ? '#ff8a8e' : '#dfd8c4' }}>{s.name}  {p.v.toLocaleString('en-US')}{unit}</text>
            })}
          </g>
        </g>
      )}
    </svg>
  )
}
