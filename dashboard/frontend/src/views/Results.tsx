import { useMemo, useState } from 'react'
import { useApi, type FindingDetail, type FindingRow, type Metrics, type Overview, type PatchDiff, type RunDetail } from '../lib/api'
import { Btn, Help, HexView, Md, Section, Stamp, Stat, Title, stagger } from '../ui/kit'
import { HELP, cweHelp } from '../lib/glossary'
import Curve from '../ui/Curve'
import type { ViewProps } from '../App'

type SortKey = 'id' | 'cwe' | 'endpoint' | 'cvss'
type Sub = 'Overview' | 'Findings' | 'Root cause' | 'Metrics' | 'Patch diff' | 'Files'
const FAM: Record<string, string> = { 'A cmd-injection': 'Command injection', 'B mem-overflow': 'Memory overflow' }
const CweTag = ({ id }: { id: string }) => {
  const h = cweHelp(id)
  return <span style={{ whiteSpace: 'nowrap' }}><Stamp kind={id === 'CWE-78' ? 'fillred' : undefined}>{id}</Stamp><Help title={`${id}: ${h.name}`} text={h.short} long={h.long} /></span>
}
const Cwe = ({ f }: { f: FindingRow }) => <CweTag id={f.cwe ?? '?'} />
const access = (f: FindingRow) => f.login_needed === 'yes' ? 'login' : f.login_needed === 'no' ? 'open' : (f.auth === 'pre' ? 'open' : f.auth === 'post' ? 'login' : 'n/a')

function Detail({ rid, id, onClose }: { rid: string; id: string; onClose: () => void }) {
  const { data: d, error } = useApi<FindingDetail>(`/api/runs/${rid}/findings/${id}`)
  const [tab, setTab] = useState<'trail' | 'input' | 'repro' | 'report'>('trail')
  const hits = useMemo(() => {
    if (!d) return []
    const text = d.input_hex.map(r => r.txt).join('')
    const prm = d.row?.param && d.row.param !== '-' ? d.row.param : ''
    const at = prm ? text.indexOf(prm.slice(0, 6)) : -1
    return at < 0 ? [] : Array.from({ length: Math.min(prm.length, 12) }, (_, i) => at + i)
  }, [d])
  if (error) return <aside className="page panel"><div className="in">{error}</div></aside>
  if (!d) return <aside className="page panel"><div className="in">…</div></aside>
  const f = d.row ?? ({} as FindingRow)
  const det = d.detail ?? {}
  return (
    <aside className="page panel" key={id}>
      {f.reproduced === 'yes' && <div className="seal">Reproduced</div>}
      <div className="in">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline' }}>
          <span className="label red">Finding {f.id}</span>
          <Btn ghost sm onClick={onClose}>Close ✕</Btn>
        </div>
        <h3 className="h2" style={{ fontSize: 30, margin: '14px 0 4px', paddingRight: 130, lineHeight: 1.05 }}>{FAM[f.family ?? ''] ?? cweHelp(f.cwe ?? '').name}</h3>
        <div className="mono" style={{ fontSize: 14, marginBottom: 18 }}>{f.method} {f.endpoint}{f.param && f.param !== '-' && <span className="red"> · {f.param}</span>}</div>
        <dl className="kv">
          <dt>Weakness</dt><dd><Cwe f={f} />{f.cvss31_score && <span className="mono" style={{ fontSize: 13.5, marginLeft: 10 }}>CVSS {f.cvss31_score}</span>}</dd>
          {f.target && <><dt>Target</dt><dd>{det.target ?? f.target}</dd></>}
          {(det.affected || det['root cause']) && <><dt>Affected</dt><dd className="mono" style={{ fontSize: 13 }}>{det.affected ?? det['root cause']}</dd></>}
          <dt>Access<Help title="Access" text={HELP.access} /></dt><dd>{access(f)}</dd>
          {det.reachability && <><dt>Reachability</dt><dd style={{ fontSize: 15 }}>{det.reachability}</dd></>}
          {det['prior art'] && <><dt>Prior art</dt><dd style={{ fontSize: 15 }}>{det['prior art']}</dd></>}
        </dl>
        <div className="tabs-sm" style={{ marginTop: 28, gap: 18 }}>
          {([['trail', 'Trail'], ['input', 'Input'], ['repro', 'Repro'], ['report', 'Report']] as const).map(([k, l]) => (
            <button key={k} aria-current={tab === k} onClick={() => setTab(k)} style={{ fontSize: 17 }}>{l}</button>
          ))}
        </div>
        {tab === 'trail' && (
          <div className="chain">
            <span className="nd">{f.method} {f.endpoint}</span>
            {d.reach.map((c, i) => <span key={i} style={{ display: 'contents' }}><span className="ar">→</span><span className={'nd' + (i === d.reach.length - 1 ? ' end' : '')}>{c.replace(/\s*@.*$/, '').replace(/\s*\[.*\]$/, '')}</span></span>)}
          </div>
        )}
        {tab === 'input' && (<><div className="label" style={{ marginBottom: 10 }}>{d.input_size} bytes</div><HexView rows={d.input_hex.slice(0, 12)} hits={hits} /></>)}
        {tab === 'repro' && (<>
          <pre className="pre" style={{ maxHeight: 260 }}>{d.repro}</pre>
          <div style={{ marginTop: 12 }}><Btn sm onClick={() => navigator.clipboard?.writeText(d.repro ?? '')}>Copy</Btn></div>
        </>)}
        {tab === 'report' && <div style={{ maxHeight: 340, overflow: 'auto', paddingRight: 8 }}><Md src={d.report ?? ''} /></div>}
      </div>
    </aside>
  )
}

function Overview({ ov }: { ov: Overview }) {
  const cwe = Object.entries(ov.by_cwe).sort((a, b) => b[1] - a[1])
  return (<>
    <div className="tally">
      <Stat i={0} label="Findings" value={ov.findings} red />
      <Stat i={1} label="Reproduced" help={HELP.reproduced} value={ov.reproduced} unit={`/ ${ov.findings}`} />
      <Stat i={2} label="Edges" help={HELP.edges} value={ov.totals?.edges ?? 0} />
      <Stat i={3} label="Execs / s" help={HELP.execs} value={ov.totals?.execs_ps ?? 0} decimals={1} />
    </div>
    <div className="grid-2">
      <Section title="Weakness" i={2}>
        {cwe.map(([k, n], i) => (
          <div key={k} style={{ display: 'grid', gridTemplateColumns: '130px 1fr 34px', gap: 14, alignItems: 'center', padding: '7px 0' }}>
            <span className="mono" style={{ fontSize: 13 }}><CweTag id={k} /></span>
            <div className="bar-h"><i className={'grow' + (k === 'CWE-78' ? ' r' : '')} style={{ width: `${(n / ov.findings) * 100}%`, ...stagger(i) }} /></div>
            <span style={{ textAlign: 'right' }}>{n}</span>
          </div>
        ))}
      </Section>
      <Section title="Stages" i={3}>
        {ov.stages.map((s, i) => (
          <div key={s.stage} className="rise" style={{ ...stagger(i / 2), display: 'flex', justifyContent: 'space-between', padding: '5px 0', borderBottom: '1px solid rgba(22,20,15,.15)' }}>
            <span className="mono" style={{ fontSize: 13.5 }}>{s.stage}</span><span className="mono dim" style={{ fontSize: 13.5 }}>{s.seconds}s</span>
          </div>
        ))}
      </Section>
    </div>
  </>)
}

function Findings({ rid }: { rid: string }) {
  const { data, loading } = useApi<FindingRow[]>(`/api/runs/${rid}/findings`)
  const [sel, setSel] = useState<string | null>(null)
  const [q, setQ] = useState('')
  const [cwe, setCwe] = useState('all')
  const [sort, setSort] = useState<{ k: SortKey; dir: 1 | -1 }>({ k: 'id', dir: 1 })
  const all = useMemo(() => data ?? [], [data])
  const cwes = useMemo(() => ['all', ...Array.from(new Set(all.map(f => f.cwe)))], [all])
  const hasCvss = useMemo(() => all.some(f => f.cvss31_score), [all])   // the final pipeline scores few findings
  const rows = useMemo(() => {
    const val = (f: FindingRow) => (sort.k === 'cvss' ? Number(f.cvss31_score || 0) : sort.k === 'id' ? f.id : sort.k === 'cwe' ? (f.cwe ?? '') : (f.endpoint ?? ''))
    return all.filter(f => (cwe === 'all' || f.cwe === cwe) && ((f.endpoint ?? '') + (f.param ?? '') + (f.id ?? '') + (f.target ?? '')).toLowerCase().includes(q.toLowerCase()))
      .sort((a, b) => (val(a) > val(b) ? 1 : val(a) < val(b) ? -1 : 0) * sort.dir)
  }, [all, q, cwe, sort])
  const th = (k: SortKey, l: string, cls = '') => (
    <th className={'sortable ' + cls} onClick={() => setSort(s => ({ k, dir: s.k === k ? (-s.dir as 1 | -1) : 1 }))}>
      {l}{sort.k === k && <span className="arr">{sort.dir === 1 ? '↑' : '↓'}</span>}
    </th>
  )
  if (!loading && !all.length) return <div className="empty">No findings.</div>
  return (
    <div style={{ display: 'grid', gridTemplateColumns: sel ? 'minmax(0,1fr) minmax(0,500px)' : '1fr', gap: 36, alignItems: 'start' }}>
      <div style={{ minWidth: 0, overflowX: 'auto' }}>
        <div style={{ display: 'flex', gap: 22, alignItems: 'center', marginBottom: 20, flexWrap: 'wrap' }}>
          <input className="input" style={{ width: 240 }} placeholder="filter" value={q} onChange={e => setQ(e.target.value)} />
          <div className="seg">{cwes.map(c => <button key={c} aria-pressed={cwe === c} onClick={() => setCwe(c)}>{c}</button>)}</div>
        </div>
        <table className="ledger">
          <thead><tr>{th('id', 'No.')}{th('cwe', 'Weakness')}{th('endpoint', 'Endpoint / input')}<th>Parameter</th><th>Access<Help title="Access" text={HELP.access} /></th>{hasCvss && th('cvss', 'CVSS', 'num')}</tr></thead>
          <tbody>
            {rows.map((f, i) => (
              <tr key={f.id} className="click rise" style={stagger(Math.min(i, 12) / 1.6)} aria-selected={sel === f.id} onClick={() => setSel(f.id)}>
                <td className="m">{f.id}</td>
                <td><Cwe f={f} /></td>
                <td className="m">{(f.endpoint ?? '').replace('/goform/', '')}</td>
                <td className="m dim">{f.param ?? '-'}</td>
                <td><Stamp kind="soft">{access(f)}</Stamp></td>
                {hasCvss && <td className="num m">{f.cvss31_score || <span className="dim">—</span>}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {sel && <Detail rid={rid} id={sel} onClose={() => setSel(null)} />}
    </div>
  )
}

function RootCause({ rid }: { rid: string }) {
  const { data, loading } = useApi<{ groups: { scheme: string; groups: number }[]; shared: { site: string; function: string; handlers: string[]; findings: string[] }[] } | null>(`/api/runs/${rid}/rootcause`)
  if (loading) return null
  if (!data) return <div className="empty">Not produced.</div>
  const max = Math.max(...data.groups.map(g => g.groups), 1)
  return (
    <div className="grid-2">
      <Section title="Groups" i={0}>
        {data.groups.map((g, i) => (
          <div key={g.scheme} style={{ display: 'grid', gridTemplateColumns: '210px 1fr 30px', gap: 14, alignItems: 'center', padding: '9px 0', borderBottom: '1px solid rgba(22,20,15,.2)' }}>
            <span style={{ fontSize: 15 }}>{g.scheme.replace(/\s*[[(].*$/, '')}</span>
            <div className="bar-h"><i className={'grow' + (g.scheme.startsWith('root-cause key') ? ' r' : '')} style={{ width: `${(g.groups / max) * 100}%`, ...stagger(i) }} /></div>
            <span style={{ textAlign: 'right' }}>{g.groups}</span>
          </div>
        ))}
      </Section>
      <Section title="Shared sink" i={1}>
        {data.shared.length ? data.shared.map(s => (
          <div key={s.site} style={{ marginBottom: 22 }}>
            <div className="mono" style={{ fontSize: 13, marginBottom: 14 }}>{s.site}</div>
            <div className="chain">{s.handlers.map(h => <span key={h} className="nd">{h}</span>)}<span className="ar">→</span><span className="nd end">{s.function}</span></div>
          </div>
        )) : <div className="empty">None.</div>}
      </Section>
    </div>
  )
}

function MetricsView({ rid }: { rid: string }) {
  const { data, loading } = useApi<Metrics>(`/api/runs/${rid}/metrics`)
  if (loading) return null
  const series = data ? Object.values(data.coverage).find(s => s.length) : undefined
  if (!series) return <div className="empty">Not produced.</div>
  return (
    <div className="grid-2">
      <Section title="Edges" i={0}><Curve series={[{ name: 'edges', red: true, fill: true, pts: series.map(c => ({ t: c.t, v: c.edges })) }]} /></Section>
      <Section title="Execs / s" i={1}><Curve series={[{ name: 'execs/s', pts: series.map(c => ({ t: c.t, v: c.execs_ps })) }]} /></Section>
    </div>
  )
}


const VERDICT: Record<string, 'fill' | 'fillred' | 'soft'> = { FIXED: 'fill', 'FIXED (route removed)': 'fill', 'STILL VULNERABLE': 'fillred', 'STILL VULNERABLE (flaky)': 'fillred', REGRESSION: 'fillred' }

function PatchDiffView({ rid }: { rid: string }) {
  const { data: d, loading } = useApi<PatchDiff | null>(`/api/runs/${rid}/patchdiff`)
  if (loading) return null
  if (!d) return <div className="empty">Not produced.</div>
  const n = (k: string) => Number(d.summary[k] ?? 0)
  return (<>
    <div className="mono dim" style={{ fontSize: 13.5, marginBottom: 20 }}>{d.summary.old} → {d.summary.new}</div>
    <div className="tally">
      <Stat i={0} label="Fixed" value={n('fixed')} />
      <Stat i={1} label="Still vulnerable" value={n('still')} red />
      <Stat i={2} label="Regression" value={n('regression')} red />
      <Stat i={3} label="Functions changed" value={n('funcs_changed')} />
      <Stat i={4} label="Files changed" value={n('files_changed')} />
    </div>
    <Section title="Findings, old against new" i={1}>
      {d.matrix.length ? (
        <table className="ledger">
          <thead><tr><th>No.</th><th>From</th><th>Route</th><th>Parameter</th><th>Weakness</th><th>Verdict</th></tr></thead>
          <tbody>{d.matrix.map((m, i) => (
            <tr key={m.from + m.finding} className="rise" style={stagger(i / 2)}>
              <td className="m">{m.finding}</td><td className="m dim">{m.from}</td><td className="m">{m.route}</td><td className="m dim">{m.param}</td>
              <td><Stamp>{m.cwe}</Stamp></td><td><Stamp kind={VERDICT[m.verdict] ?? 'soft'}>{m.verdict}</Stamp></td>
            </tr>))}</tbody>
        </table>
      ) : <div className="empty">None.</div>}
    </Section>
    <div className="grid-2">
      <Section title="Changed functions" i={2}>
        <table className="ledger">
          <thead><tr><th>#</th><th>Function</th><th>Signals</th><th className="num">Score</th></tr></thead>
          <tbody>{d.candidates.slice(0, 12).map(c => (
            <tr key={c.rank + c.function}><td className="m dim">{c.rank}</td><td className="m">{c.function}{c.route && <div className="dim" style={{ fontSize: 12 }}>{c.route}</div>}</td><td className="m dim">{c.signals.replace(/;/g, ' ')}</td><td className="num m">{c.score}</td></tr>
          ))}</tbody>
        </table>
      </Section>
      <Section title="Routes" i={3}>
        {d.routes.length ? (
          <table className="ledger"><tbody>{d.routes.slice(0, 20).map(r => (
            <tr key={r.route}><td className="m">{r.route}</td><td><Stamp kind={r.status === 'removed' ? 'fillred' : 'soft'}>{r.status.replace('_', ' ')}</Stamp></td></tr>
          ))}</tbody></table>
        ) : <div className="empty">No route changed.</div>}
      </Section>
    </div>
  </>)
}

type Entry = { name: string; kind: string; size: number | null }
function Files({ rid }: { rid: string }) {
  const [path, setPath] = useState('')
  const [view, setView] = useState<string | null>(null)
  const { data } = useApi<{ entries: Entry[] }>(`/api/runs/${rid}/files?path=${encodeURIComponent(path)}`)
  const open = (e: Entry) => {
    const p = path ? `${path}/${e.name}` : e.name
    if (e.kind === 'dir') { setPath(p); setView(null) } else if (e.kind === 'file') {
      fetch(`/api/runs/${rid}/files?path=${encodeURIComponent(p)}`).then(async r => {
        if (r.headers.get('content-type')?.startsWith('text/plain')) setView(await r.text())
        else location.href = `/api/runs/${rid}/files?path=${encodeURIComponent(p)}&download=1`
      })
    }
  }
  const dl = [['findings', 'Findings'], ['csaf', 'CSAF'], ['all', 'Whole run']]
  return (
    <div className="grid-2" style={{ gridTemplateColumns: '1fr 1fr' }}>
      <div>
        <div className="mono" style={{ fontSize: 13.5, marginBottom: 12 }}>
          <button className="btn ghost sm" onClick={() => { setPath(''); setView(null) }}>/</button>
          {path && <> {path} <button className="btn ghost sm" onClick={() => { setPath(path.split('/').slice(0, -1).join('/')); setView(null) }}>↑</button></>}
        </div>
        <table className="ledger"><tbody>
          {(data?.entries ?? []).map(e => (
            <tr key={e.name} className={e.kind === 'link' ? '' : 'click'} onClick={() => open(e)}>
              <td className="m">{e.name}{e.kind === 'dir' ? '/' : ''}</td><td className="num m dim">{e.size ?? ''}</td>
            </tr>
          ))}
        </tbody></table>
      </div>
      <div>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 18 }}>
          {dl.map(([k, l]) => <a key={k} href={`/api/runs/${rid}/download?what=${k}`}><Btn sm arrow>{l}</Btn></a>)}
        </div>
        {view !== null && <pre className="pre" style={{ maxHeight: 520, overflow: 'auto' }}>{view}</pre>}
      </div>
    </div>
  )
}

export default function Results({ rid, runs }: ViewProps) {
  const id = rid ?? runs.find(r => r.finished && r.findings)?.id ?? runs.find(r => r.finished)?.id ?? null
  const { data, error } = useApi<RunDetail>(id ? `/api/runs/${id}` : null)
  const ov = data?.overview
  const tabs: Sub[] = useMemo(() => {
    const t: Sub[] = []
    if (!ov || ov.has_findings || ov.layout === 'old') t.push('Overview', 'Findings', 'Root cause', 'Metrics')
    if (ov?.has_patchdiff) t.push('Patch diff')
    t.push('Files')
    return t
  }, [ov])
  const [pick, setPick] = useState<Sub | null>(null)
  const sub = pick && tabs.includes(pick) ? pick : tabs[0]
  if (!id) return <><Title>Results</Title><div className="empty">No runs yet.</div></>
  if (error) return <><Title>Results</Title><div className="empty">{error}</div></>
  return (<>
    <Title aside={ov && <span className="mono dim" style={{ fontSize: 13.5 }}>{ov.firmware}</span>}>Results</Title>
    <div className="tabs-sm rise" style={stagger(3)}>
      {tabs.map(s => <button key={s} aria-current={sub === s} onClick={() => setPick(s)}>{s}</button>)}
    </div>
    <div key={sub}>
      {sub === 'Overview' && ov && (ov.layout === 'old' ? <div className="empty">Old layout. Open Files.</div> : <Overview ov={ov} />)}
      {sub === 'Findings' && <Findings rid={id} />}
      {sub === 'Root cause' && <RootCause rid={id} />}
      {sub === 'Metrics' && <MetricsView rid={id} />}
      {sub === 'Patch diff' && <PatchDiffView rid={id} />}
      {sub === 'Files' && <Files rid={id} />}
    </div>
  </>)
}
