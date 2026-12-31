import { useEffect, useMemo, useRef, useState } from 'react'
import router from '../assets/router.png'
import { api, clock, mb, short, useApi, type Eta, type Firmware, type System } from '../lib/api'
import { Btn, Check, Help, Section, Seg, Title, stagger } from '../ui/kit'
import { HELP } from '../lib/glossary'
import type { ViewProps } from '../App'

export default function NewRun({ go, runs }: ViewProps) {
  const lib = useApi<Firmware[]>('/api/firmware')
  const sys = useApi<System>('/api/system').data
  const [pick, setPick] = useState<string | null>(null)
  const [over, setOver] = useState(false)
  const [secs, setSecs] = useState(300)
  const [scope, setScope] = useState<'all' | 'network' | 'nonnet'>('all')
  const [engine, setEngine] = useState<'ours' | 'persist' | 'baseline' | 'multinode' | 'both'>('ours')
  const [llm, setLlm] = useState(false)
  const [mut, setMut] = useState(true)
  const [sched, setSched] = useState(false)
  const [seqs, setSeqs] = useState(true)
  const [rc, setRc] = useState(true)
  const inited = useRef(false)
  const [cores, setCores] = useState(4)
  const [diff, setDiff] = useState<'off' | 'patchdiff' | 'diffonly'>('off')
  const [prev, setPrev] = useState('')
  const olds = useMemo(() => runs.filter(r => r.finished && (r.findings ?? 0) > 0), [runs])
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const file = useRef<HTMLInputElement>(null)
  const items = lib.data ?? []
  const fw = items.find(f => f.sha256 === pick) ?? items[0]
  const max = sys?.cpus ?? 12
  const compare = engine === 'both' && diff === 'off'
  const prevId = diff === 'off' ? undefined : (prev || olds[0]?.id)
  const tags = useMemo(() => diff === 'diffonly' ? ['diffonly'] : compare ? [] : [scope !== 'all' && scope, engine !== 'ours' && engine, llm && 'llm', diff === 'patchdiff' && 'patchdiff'].filter(Boolean) as string[], [diff, compare, scope, engine, llm])
  const env = useMemo(() => ({ CUSTOM_MUTATOR: mut ? '1' : '0', SCHED: mut && sched ? '1' : '0', STATEFUL: seqs ? '1' : '0', RCTRIAGE: rc ? '1' : '0' }), [mut, sched, seqs, rc])
  const [cmd, setCmd] = useState('')
  const [estimate, setEstimate] = useState<Eta | null>(null)
  useEffect(() => {
    if (!fw) { setCmd(''); setEstimate(null); return }
    const t = setTimeout(() => {
      api<{ command: string; estimate?: Eta }>('/api/runs', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ sha256: fw.sha256, secs, tags, cores, compare, prev: prevId, env, dry_run: true }) })
        .then(r => { setCmd(r.command); setEstimate(r.estimate ?? null) }, e => { setCmd(String(e.message)); setEstimate(null) })
    }, 200)
    return () => clearTimeout(t)
  }, [fw, secs, tags, cores, compare, prevId, env])
  useEffect(() => {
    const d = sys?.defaults
    if (!d || inited.current) return
    inited.current = true
    setMut(d.CUSTOM_MUTATOR !== '0'); setSched(d.SCHED === '1'); setSeqs(d.STATEFUL !== '0'); setRc(d.RCTRIAGE !== '0')
  }, [sys])
  const ready = !!sys && sys.core_found && sys.docker && !!sys.image
  const queued = !!sys?.queue.running

  const upload = async (f: File) => {
    setErr(null)
    const fd = new FormData(); fd.append('file', f)
    try {
      const m = await api<{ sha256: string }>('/api/firmware', { method: 'POST', body: fd })
      lib.reload(); setPick(m.sha256)
    } catch (e) { setErr((e as Error).message) }
  }
  const start = async () => {
    if (!fw) return
    setBusy(true); setErr(null)
    try {
      const r = await api<{ run_id: string }>('/api/runs', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ sha256: fw.sha256, secs, tags, cores, compare, prev: prevId, env }) })
      go('live', r.run_id)
    } catch (e) { setErr((e as Error).message); setBusy(false) }
  }

  return (<>
    <Title>New <em>run</em></Title>
    <div className="grid-2" style={{ gridTemplateColumns: '1fr 1.15fr', alignItems: 'start' }}>
      <div>
        <div className={'drop rise' + (over ? ' over' : '')} style={stagger(2)} onClick={() => file.current?.click()}
          onDragOver={e => { e.preventDefault(); setOver(true) }} onDragLeave={() => setOver(false)}
          onDrop={e => { e.preventDefault(); setOver(false); const f = e.dataTransfer.files[0]; if (f) upload(f) }}>
          <img src={router} alt="" />
          <div className="big">Drop firmware</div>
          <input ref={file} type="file" hidden onChange={e => e.target.files?.[0] && upload(e.target.files[0])} />
        </div>
        <Section title="Library" i={3}>
          {items.length ? (
            <table className="ledger"><tbody>
              {items.map(l => (
                <tr key={l.sha256} className="click" aria-selected={fw?.sha256 === l.sha256} onClick={() => setPick(l.sha256)}>
                  <td className="m" style={{ fontSize: 13.5 }}>{l.name}<div className="dim" style={{ fontSize: 12 }}>{short(l.sha256)}{l.runs ? ` · ${l.runs} runs` : ''}</div></td>
                  <td className="num m dim" style={{ whiteSpace: 'nowrap' }}>{mb(l.size)} MB</td>
                </tr>
              ))}
            </tbody></table>
          ) : <div className="empty">Empty.</div>}
        </Section>
      </div>
      <div className="rise" style={stagger(3)}>
        <div className="field"><div className="what">Time<Help title="Time" text={HELP.time} /></div>
          <div style={{ display: 'flex', gap: 14, alignItems: 'center' }}>
            <Seg value={String(secs)} onChange={v => setSecs(+v)} options={[{ v: '300', l: '5 min' }, { v: '1800', l: '30 min' }, { v: '3600', l: '1 h' }]} />
            <input className="input" value={secs} onChange={e => setSecs(+e.target.value.replace(/\D/g, '') || 0)} aria-label="seconds" />
          </div></div>
        <div className="field"><div className="what">Scope<Help title="Scope" text={HELP.scope} /></div>
          <Seg value={scope} onChange={setScope} options={[{ v: 'all', l: 'All' }, { v: 'network', l: 'Web server' }, { v: 'nonnet', l: 'Non-network' }]} /></div>
        <div className="field"><div className="what">Engine<Help title="Engine" text={HELP.engine} /></div>
          <Seg value={engine} onChange={setEngine} options={[{ v: 'ours', l: 'Ours' }, { v: 'persist', l: 'Ours, persistent' }, { v: 'baseline', l: 'Stock AFL++' }, { v: 'multinode', l: 'Multi-node' }, { v: 'both', l: 'Ours + stock' }]} /></div>
        <div className="field"><div className="what">Custom mutator<Help title="Custom mutator" text={HELP.mutator} /></div><Check on={mut} onChange={setMut} /></div>
        <div className="field"><div className="what">Scheduler<Help title="Scheduler" text={HELP.sched} /></div><Check on={mut && sched} onChange={v => mut && setSched(v)} /></div>
        <div className="field"><div className="what">Sequences<Help title="Sequences" text={HELP.sequences} /></div><Check on={seqs} onChange={setSeqs} /></div>
        <div className="field"><div className="what">Root cause<Help title="Root cause" text={HELP.rootcauseRun} /></div><Check on={rc} onChange={setRc} /></div>
        <div className="field"><div className="what">LLM seeds<Help title="LLM seeds" text={HELP.llm} /></div><Check on={llm} onChange={setLlm} /></div>
        <div className="field"><div className="what">Patch diff<Help title="Patch diff" text={HELP.patchdiff} /></div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, minWidth: 0 }}>
            <Seg value={diff} onChange={setDiff} options={[{ v: 'off', l: 'Off' }, { v: 'patchdiff', l: 'Full run + diff' }, { v: 'diffonly', l: 'Diff only' }]} />
            {diff !== 'off' && (
              <select className="input wide" value={prevId ?? ''} onChange={e => setPrev(e.target.value)} style={{ width: '100%' }} aria-label="older run">
                {olds.map(r => <option key={r.id} value={r.id}>{r.run} · {r.firmware}</option>)}
              </select>
            )}
          </div></div>
        <div className="field"><div className="what">Cores<Help title="Cores" text={HELP.cores} /></div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
            <input type="range" min={1} max={max} value={Math.min(cores, max)} onChange={e => setCores(+e.target.value)} style={{ accentColor: '#a8322d', width: 220 }} />
            <span className="mono" style={{ fontSize: 14 }}>{Math.min(cores, max)}</span>
          </div></div>
        <div className="cmd" style={{ marginTop: 28 }}>{cmd || '—'}<span className="cursor" style={{ marginLeft: 6, background: '#e08a86' }} /></div>
        {estimate && (
          <div className="mono" style={{ fontSize: 13, color: '#8f8977', marginTop: 10 }} title={estimate.per_stage.map(p => `${p.stage}: ~${clock(p.seconds)} ${p.tag}`).join('\n')}>
            estimated total: ~{clock(estimate.total)} (fuzz {clock(secs)} + prep/post ~{clock(Math.max(0, estimate.total - secs))}; hover for the per-stage breakdown)
          </div>
        )}
        <div style={{ marginTop: 22, display: 'flex', gap: 20, alignItems: 'center' }}>
          <Btn red arrow disabled={!fw || !ready || busy || (diff !== 'off' && !prevId)} onClick={start}>{queued ? 'Queue' : 'Start'}</Btn>
          {sys && !ready && <span className="red mono" style={{ fontSize: 13.5 }}>{!sys.core_found ? 'core not found' : !sys.docker ? 'docker not found' : `image ${sys.image_name} not loaded`}</span>}
          {err && <span className="red mono" style={{ fontSize: 13.5 }}>{err}</span>}
        </div>
      </div>
    </div>
  </>)
}
