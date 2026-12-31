import { useEffect, useMemo, useState } from 'react'
import { n0, useApi, type Compare as Cmp } from '../lib/api'
import { Section, Seg, Title, stagger } from '../ui/kit'
import Curve from '../ui/Curve'
import type { ViewProps } from '../App'

export default function Compare({ runs }: ViewProps) {
  const opts = useMemo(() => runs.flatMap(r => (r.sides ?? []).map(s => ({ v: `${r.id}@${s}`, l: `${r.run} · ${r.firmware} · ${s}`, run: r.id, side: s }))), [runs])
  const [a, setA] = useState('')
  const [b, setB] = useState('')
  const [mode, setMode] = useState<'cov' | 'rate'>('cov')
  useEffect(() => {
    if (a || !opts.length) return
    const both = opts.find(o => o.side === 'ours' && opts.some(p => p.run === o.run && p.side === 'stock'))
    const first = both ?? opts[0]
    setA(first.v)
    setB((both ? `${first.run}@stock` : opts[1]?.v) ?? '')
  }, [opts, a])
  const { data: c, error } = useApi<Cmp>(a && b ? `/api/compare?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}` : null)

  if (!opts.length) return <><Title>Compare</Title><div className="empty">No run has a campaign to compare.</div></>
  const pts = (s: Cmp['a']['series']) => s.map(p => ({ t: p.t, v: mode === 'cov' ? p.edges : p.execs_ps }))
  const rows: [string, number, number][] = c ? [['Edges', c.a.totals.edges, c.b.totals.edges], ['Execs', c.a.totals.execs, c.b.totals.execs], ['Execs / s', c.a.totals.execs_ps, c.b.totals.execs_ps], ['Bugs', c.a.totals.groups, c.b.totals.groups]] : []
  const select = (v: string, set: (s: string) => void) => (
    <select className="input wide" value={v} onChange={e => set(e.target.value)} style={{ width: '100%' }}>{opts.map(o => <option key={o.v} value={o.v}>{o.l}</option>)}</select>
  )
  return (<>
    <Title>Compare</Title>
    <div className="grid-2 rise" style={{ gap: 24, marginBottom: 8, ...stagger(2) }}>{select(a, setA)}{select(b, setB)}</div>
    {error && <div className="empty">{error}</div>}
    {c && (<>
      <Section title="A / B" i={1} aside={
        <div style={{ display: 'flex', gap: 24, alignItems: 'center' }}>
          <div className="legend label"><span><i className="r" />A</span><span><i />B</span></div>
          <Seg value={mode} onChange={setMode} options={[{ v: 'cov', l: 'Edges' }, { v: 'rate', l: 'Execs / s' }]} />
        </div>}>
        <Curve key={mode + a + b} series={[{ name: 'A', red: true, fill: true, pts: pts(c.a.series) }, { name: 'B', pts: pts(c.b.series) }]} />
      </Section>
      <Section title="Totals" i={3}>
        <table className="ledger"><thead><tr><th>&nbsp;</th><th className="num">A</th><th className="num">B</th></tr></thead><tbody>
          {rows.map(([k, x, y], i) => (
            <tr key={k} className="rise" style={stagger(i)}><td>{k}</td><td className="num m" style={{ color: x > y ? 'var(--red)' : undefined }}>{n0(Math.round(x * 10) / 10)}</td><td className="num m">{n0(Math.round(y * 10) / 10)}</td></tr>
          ))}
          <tr><td>Only A / both / only B</td><td className="num m" colSpan={2}>{c.only_a.length} / {c.both.length} / {c.only_b.length}</td></tr>
        </tbody></table>
      </Section>
    </>)}
  </>)
}
