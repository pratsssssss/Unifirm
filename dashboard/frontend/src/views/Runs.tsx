import { useState } from 'react'
import { n0 } from '../lib/api'
import { Seg, Title, stagger } from '../ui/kit'
import type { ViewProps } from '../App'

export default function Runs({ runs, go }: ViewProps) {
  const [src, setSrc] = useState<'all' | 'own' | 'imported'>('all')
  const rows = runs.filter(r => src === 'all' || r.source === src)
  const nm = (s: string) => s
  return (<>
    <Title>Runs</Title>
    <div className="rise" style={{ marginBottom: 22, ...stagger(2) }}>
      <Seg value={src} onChange={setSrc} options={[{ v: 'all', l: 'All' }, { v: 'own', l: 'Own' }, { v: 'imported', l: 'Imported' }]} />
    </div>
    {!rows.length ? <div className="empty">No runs.</div> : (
      <table className="ledger">
        <thead><tr><th>Run</th><th>Firmware</th><th className="num">Cores</th><th className="num">Time</th><th className="num">Edges</th><th className="num">Findings</th><th>State</th></tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={r.id} className="click rise" style={stagger(Math.min(i, 14) / 1.8)} onClick={() => go(r.state === 'running' || r.state === 'queued' ? 'live' : 'results', r.id)}>
              <td className="m">{r.run}</td>
              <td>{nm(r.firmware)}</td>
              <td className="num m">{r.cores}</td>
              <td className="num m">{r.budget_secs ? `${r.budget_secs} s` : '—'}</td>
              <td className="num m">{r.edges != null ? n0(r.edges) : '—'}</td>
              <td className="num" style={{ color: (r.findings ?? 0) > 0 ? 'var(--red)' : undefined, fontSize: 18 }}>{r.findings ?? '—'}</td>
              <td><span className={'stamp' + (r.state === 'running' ? ' fillred' : ' soft')}>{r.state}</span></td>
            </tr>
          ))}
        </tbody>
      </table>
    )}
  </>)
}
