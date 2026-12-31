import { useEffect, useRef, useState } from 'react'
import { api, clock, useApi, type RunDetail, type Snapshot } from '../lib/api'
import { Btn, Help, Section, Stat, Title, useTick } from '../ui/kit'
import { HELP } from '../lib/glossary'
import Curve from '../ui/Curve'
import StageRail from '../ui/StageRail'
import type { ViewProps } from '../App'

export default function Live({ rid, runs }: ViewProps) {
  const id = rid ?? runs.find(r => r.state === 'running')?.id ?? runs.find(r => r.state === 'queued')?.id ?? runs[0]?.id ?? null
  const { data: detail } = useApi<RunDetail>(id ? `/api/runs/${id}` : null)
  const [snap, setSnap] = useState<Snapshot | null>(null)
  const [log, setLog] = useState<string[]>([])
  const [err, setErr] = useState<string | null>(null)
  const box = useRef<HTMLDivElement>(null)
  useTick(1000)

  useEffect(() => {
    if (!id) return
    setSnap(null); setLog([]); setErr(null)
    let off = 0
    const es = new EventSource(`/api/runs/${id}/events`)
    es.onmessage = e => {
      const s: Snapshot = JSON.parse(e.data)
      off = s.log_offset
      setSnap(s)
      if (s.log.length) setLog(l => [...l, ...s.log].slice(-1500))
    }
    es.onerror = () => { es.close(); if (!off) setErr(null) }
    return () => es.close()
  }, [id])
  useEffect(() => { box.current?.scrollTo({ top: 1e6 }) }, [log.length])

  if (!id) return <><Title>Live run</Title><div className="empty">No runs yet.</div></>
  const state = snap?.state ?? detail?.state ?? '…'
  const running = state === 'running'
  const series = snap?.live ? Object.values(snap.live.series).find(s => s.length) ?? [] : []
  const last = series[series.length - 1]
  const inst = snap?.live?.instances ?? []
  const execsPs = inst.reduce((a, i) => a + Number(i.execs_per_sec ?? 0), 0) || last?.execs_ps || 0
  const execs = inst.reduce((a, i) => a + Number(i.execs_done ?? 0), 0) || last?.execs || 0
  const crashes = inst.reduce((a, i) => a + i.crash_files, 0)
  const stages = snap?.stages ?? detail?.stages ?? []
  const tmax = snap?.budget ? snap.budget + 60 : Math.max(60, ...series.map(p => p.t))
  const failed = state === 'failed' || state === 'unsupported'
  const eta = snap?.eta ?? detail?.eta ?? null
  // remaining recomputed from finish_utc every tick (useTick(1000) above), not the stale
  // value from the last SSE push (which only arrives every ~2s): stays smooth, and still
  // self-corrects on each push since finish_utc is server-computed from real elapsed time.
  const etaRemaining = eta?.finish_utc ? Math.max(0, (Date.parse(eta.finish_utc) - Date.now()) / 1000) : null
  const etaPct = eta && eta.total > 0 ? Math.min(1, Math.max(0, (eta.total - (etaRemaining ?? eta.total)) / eta.total)) : 0

  return (<>
    <Title aside={running || state === 'queued'
      ? <Btn sm onClick={() => api(`/api/runs/${id}/stop`, { method: 'POST' }).catch(e => setErr(String(e.message)))}>Stop</Btn>
      : null}>
      Live <em>{running ? 'run' : state}</em>
    </Title>
    {err && <div className="red mono" style={{ fontSize: 13.5, marginBottom: 16 }}>{err}</div>}
    <StageRail stages={stages} now={Date.now()} />
    {eta && running && (
      <div className="mono" style={{ fontSize: 13, color: '#8f8977', marginTop: 10, display: 'flex', gap: 14, alignItems: 'center' }}>
        <span style={{ flex: '0 0 auto' }}>whole run: ~{clock(eta.total)} total</span>
        <span style={{ flex: 1, height: 4, background: 'rgba(143,137,119,.25)', borderRadius: 2, overflow: 'hidden' }}>
          <span style={{ display: 'block', height: '100%', width: `${etaPct * 100}%`, background: '#8f8977' }} />
        </span>
        <span style={{ flex: '0 0 auto' }}>
          {etaRemaining != null ? `~${clock(etaRemaining)} left` : ''} — finish ~{eta.finish_utc ? new Date(eta.finish_utc).toLocaleTimeString() : '—'}
        </span>
      </div>
    )}
    <div className="tally" style={{ marginTop: 44 }}>
      <Stat i={1} label="Execs / s" help={HELP.execs} value={execsPs} decimals={1} />
      <Stat i={2} label="Edges" help={HELP.edges} value={last?.edges ?? 0} />
      <Stat i={3} label="Execs" value={execs} />
      <Stat i={4} label="Crashes" help={HELP.crashes} value={crashes || last?.crashes || 0} red />
    </div>
    <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: 8 }}>
      <Section title={<>Edges<Help title="Edges" text={HELP.edges} /></>} i={2}>
        {series.length ? <Curve series={[{ name: 'edges', red: true, fill: true, pts: series.map(c => ({ t: c.t, v: c.edges })) }]} tmax={tmax} /> : <div className="empty">—</div>}
      </Section>
      <Section title="Log" i={3}>
        <div className="logbox" ref={box}>
          {!log.length && !running && <div className="ln" style={{ color: '#8f8977', fontStyle: 'italic' }}>No log for this run: it was started outside the dashboard (its files are under Results &gt; Files).</div>}
          {(failed ? log.slice(-30) : log).map((x, i) => <div key={i} className={'ln' + (/^={5,}|^====/.test(x) ? ' hd' : '')}>{x}</div>)}
          {running && <span className="cursor" />}
        </div>
      </Section>
    </div>
  </>)
}
