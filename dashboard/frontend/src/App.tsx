import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useApi, type Run } from './lib/api'
import NewRun from './views/NewRun'
import Live from './views/Live'
import Results from './views/Results'
import Runs from './views/Runs'
import Compare from './views/Compare'
import Registry from './views/Registry'

export type ViewProps = { rid: string | null; runs: Run[]; go: (tab: string, rid?: string) => void }

const TABS: { id: string; label: string; C: (p: ViewProps) => React.ReactNode }[] = [
  { id: 'new', label: 'New run', C: NewRun },
  { id: 'live', label: 'Live', C: Live },
  { id: 'results', label: 'Results', C: Results },
  { id: 'runs', label: 'Runs', C: Runs },
  { id: 'compare', label: 'Compare', C: Compare },
  { id: 'registry', label: 'Registry', C: Registry },
]

const parse = () => {
  const [, tab, rid] = location.hash.split('/')
  return { tab: TABS.some(t => t.id === tab) ? tab : 'results', rid: rid ? decodeURIComponent(rid) : null }
}

function Mark() {
  return (
    <svg width="34" height="34" viewBox="0 0 34 34" aria-hidden>
      {[3, 8, 12, 17, 21, 26, 30].map((x, i) => <rect key={x} x={x - 1} y={i % 3 === 0 ? 4 : i % 3 === 1 ? 9 : 1} width="2" height={i % 3 === 0 ? 26 : i % 3 === 1 ? 17 : 32} fill="#16140f" />)}
      <rect x="14.5" y="14" width="5" height="6" fill="#a8322d" />
    </svg>
  )
}

export default function App() {
  const [loc, setLoc] = useState(parse)
  const { data, reload } = useApi<Run[]>('/api/runs', 4000)
  const runs = data ?? []
  const navRef = useRef<HTMLElement>(null)
  const [slide, setSlide] = useState({ left: 0, width: 0 })

  useEffect(() => {
    const on = () => { setLoc(parse()); reload(); scrollTo({ top: 0 }) }
    addEventListener('hashchange', on)
    return () => removeEventListener('hashchange', on)
  }, [reload])
  useLayoutEffect(() => {
    const b = navRef.current?.querySelector<HTMLElement>('[aria-current="page"]')
    if (b) setSlide({ left: b.offsetLeft, width: b.offsetWidth - 18 })
  }, [loc.tab])

  const go = (tab: string, rid?: string) => { location.hash = `#/${tab}${rid ? '/' + encodeURIComponent(rid) : ''}` }
  const running = runs.some(r => r.state === 'running')
  const View = TABS.find(t => t.id === loc.tab)!.C

  return (
    <div className="shell">
      <div className="wrap">
        <div className="mast">
          <button className="mark" onClick={() => go('results')}><Mark /><b>UniFirm</b></button>
        </div>
        <nav className="nav" ref={navRef} aria-label="Sections">
          {TABS.map((t, i) => (
            <button key={t.id} aria-current={loc.tab === t.id ? 'page' : undefined} onClick={() => go(t.id)}>
              <span className="n">{String(i + 1).padStart(2, '0')}</span>
              <span className="t">{t.label}</span>
              {t.id === 'live' && running && <span className="live-dot" />}
            </button>
          ))}
          <span className="slider" style={slide} />
        </nav>
        <main key={loc.tab + (loc.rid ?? '')}><View rid={loc.rid} runs={runs} go={go} /></main>
      </div>
    </div>
  )
}
