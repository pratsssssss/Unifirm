import { STAGE_INFO, clock, type StageRow } from '../lib/api'

export default function StageRail({ stages, now }: { stages: StageRow[]; now: number }) {
  const run = stages.findIndex(s => s.state === 'run')
  const done = stages.filter(s => s.state === 'done').length
  const at = run >= 0 ? run : Math.max(0, done - 1)
  const pct = stages.length > 1 ? at / (stages.length - 1) : 0
  return (
    <div className="rail">
      <div className="fill" style={{ width: `calc((100% - 12px) * ${pct})` }} />
      {stages.map((s, i) => {
        const title = s.tag ? `${STAGE_INFO[s.stage]} — ${s.tag}` : STAGE_INFO[s.stage]
        const sec = s.state === 'done' ? clock(s.seconds ?? 0)
          : s.state === 'run' && s.since ? `${clock((now - Date.parse(s.since)) / 1000)}${s.est_seconds ? ` / ~${clock(s.est_seconds)}` : ''}`
          : s.est_seconds != null ? `~${clock(s.est_seconds)}` : '—'
        return (
          <div key={s.stage} className={`stg ${s.state} rise`} style={{ ['--i' as string]: i }} title={title}>
            <span className="sq" />
            <span className="nm">{s.stage}</span>
            <span className="sec2">{sec}</span>
          </div>
        )
      })}
    </div>
  )
}
