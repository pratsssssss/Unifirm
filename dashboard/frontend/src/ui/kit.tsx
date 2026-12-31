import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react'
import { createPortal } from 'react-dom'

export const stagger = (i: number): CSSProperties => ({ ['--i' as string]: i })

export function Label({ children, red, style }: { children: ReactNode; red?: boolean; style?: CSSProperties }) {
  return <span className={'label' + (red ? ' red' : '')} style={style}>{children}</span>
}

export function Title({ children, sub, aside }: { children: ReactNode; sub?: ReactNode; aside?: ReactNode }) {
  return (
    <header className="head">
      <div>
        <h1 className="title rise">{children}</h1>
        {sub && <p className="sub rise" style={stagger(2)}>{sub}</p>}
      </div>
      {aside && <div className="aside rise" style={stagger(3)}>{aside}</div>}
    </header>
  )
}

export function useCountUp(target: number, ms = 1100, decimals = 0) {
  const [v, setV] = useState(0)
  const cur = useRef(0)
  useEffect(() => {
    const from = cur.current
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) { cur.current = target; setV(target); return }
    let raf = 0
    const t0 = performance.now()
    const tick = (t: number) => {
      const p = Math.min(1, (t - t0) / ms)
      cur.current = from + (target - from) * (1 - Math.pow(1 - p, 3))
      setV(cur.current)
      if (p < 1) raf = requestAnimationFrame(tick)
    }
    raf = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(raf)
  }, [target, ms])
  return decimals ? v.toFixed(decimals) : Math.round(v).toLocaleString('en-US')
}

export function Stat({ label, value, unit, note, red, decimals = 0, i = 0, help }: { label: string; value: number; unit?: string; note?: ReactNode; red?: boolean; decimals?: number; i?: number; help?: string }) {
  const v = useCountUp(value, 700, decimals)
  return (
    <div className="stat rise" style={stagger(i)}>
      <Label>{label}</Label>{help && <Help title={label} text={help} />}
      <div className={'v' + (red ? ' red' : '')}>{v}{unit && <small>{unit}</small>}</div>
      {note && <div className="note">{note}</div>}
    </div>
  )
}

export function Stamp({ children, kind }: { children: ReactNode; kind?: 'red' | 'fill' | 'fillred' | 'soft' }) {
  return <span className={'stamp' + (kind ? ' ' + kind : '')}>{children}</span>
}

export function Btn({ children, red, sm, ghost, arrow, ...p }: { children: ReactNode; red?: boolean; sm?: boolean; ghost?: boolean; arrow?: boolean } & React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button {...p} className={['btn', red && 'red', sm && 'sm', ghost && 'ghost', p.className].filter(Boolean).join(' ')}>
      {children}{arrow && <span className="ar">→</span>}
    </button>
  )
}

export function Seg<T extends string>({ value, onChange, options }: { value: T; onChange: (v: T) => void; options: { v: T; l: string }[] }) {
  return (
    <div className="seg" role="group">
      {options.map(o => <button key={o.v} aria-pressed={value === o.v} onClick={() => onChange(o.v)}>{o.l}</button>)}
    </div>
  )
}

export function Check({ on, onChange, children }: { on: boolean; onChange: (v: boolean) => void; children?: ReactNode }) {
  return (
    <button className="check" role="switch" aria-checked={on} onClick={() => onChange(!on)}>
      <span className="box" />{children}
    </button>
  )
}

export function Section({ title, aside, children, i = 0 }: { title: ReactNode; aside?: ReactNode; children: ReactNode; i?: number }) {
  return (
    <section className="sec rise" style={stagger(i)}>
      <div className="sec-head"><h2 className="h2">{title}</h2>{aside && <div>{aside}</div>}</div>
      {children}
    </section>
  )
}

/** Types text out once, then keeps a cursor. */
export function Typed({ text, speed = 22, cursor = true }: { text: string; speed?: number; cursor?: boolean }) {
  const [n, setN] = useState(0)
  useEffect(() => {
    setN(0)
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) { setN(text.length); return }
    const id = setInterval(() => setN(x => (x >= text.length ? (clearInterval(id), x) : x + 1)), speed)
    return () => clearInterval(id)
  }, [text, speed])
  return <>{text.slice(0, n)}{cursor && <span className="cursor" />}</>
}

export function useTick(ms: number, on = true) {
  const [t, setT] = useState(0)
  const ref = useRef(0)
  useEffect(() => {
    if (!on) return
    const id = setInterval(() => setT(++ref.current), ms)
    return () => clearInterval(id)
  }, [ms, on])
  return t
}

export function HexView({ rows, hits = [] }: { rows: { off: string; hex: string[]; txt: string }[]; hits?: number[] }) {
  return (
    <div className="hex">
      {rows.map((r, ri) => (
        <div className="row" key={r.off}>
          <span className="off">{r.off}</span>
          <span>{r.hex.map((h, i) => <span key={i} className={'b' + (hits.includes(ri * 16 + i) ? ' hit' : '')}>{h}</span>)}</span>
          <span className="txt">{r.txt}</span>
        </div>
      ))}
    </div>
  )
}

/** Small safe markdown: headings, lists, tables, quotes, fences, inline code. Never raw HTML. */
export function Md({ src }: { src: string }) {
  const out: ReactNode[] = []
  const lines = src.split('\n')
  const inline = (s: string) => s.split(/(`[^`]+`|\*\*[^*]+\*\*)/g).map((p, i) =>
    p.startsWith('`') ? <code key={i}>{p.slice(1, -1)}</code> : p.startsWith('**') ? <b key={i}>{p.slice(2, -2)}</b> : p)
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]
    if (l.startsWith('```')) {
      const buf: string[] = []
      for (i++; i < lines.length && !lines[i].startsWith('```'); i++) buf.push(lines[i])
      out.push(<pre key={i}>{buf.join('\n')}</pre>)
    } else if (/^#{1,3} /.test(l)) {
      const k = l.match(/^#+/)![0].length
      const T = (['h1', 'h2', 'h3'] as const)[k - 1]
      out.push(<T key={i}>{inline(l.replace(/^#+ /, ''))}</T>)
    } else if (l.startsWith('>')) {
      out.push(<blockquote key={i}>{inline(l.replace(/^>\s?/, '').replace(/^\*\*(.*?)\*\*/, '$1'))}</blockquote>)
    } else if (l.startsWith('|')) {
      const rows: string[][] = []
      for (; i < lines.length && lines[i].startsWith('|'); i++) if (!/^\|[\s:|-]+\|?$/.test(lines[i])) rows.push(lines[i].split('|').slice(1, -1).map(c => c.trim()))
      i--
      const [h, ...b] = rows
      out.push(<table key={i}><thead><tr>{h.map((c, j) => <th key={j}>{inline(c)}</th>)}</tr></thead><tbody>{b.map((r, j) => <tr key={j}>{r.map((c, k) => <td key={k}>{inline(c)}</td>)}</tr>)}</tbody></table>)
    } else if (/^[-*] /.test(l)) {
      const items: string[] = []
      for (; i < lines.length && /^[-*] /.test(lines[i]); i++) items.push(lines[i].slice(2))
      i--
      out.push(<ul key={i}>{items.map((t, j) => <li key={j}>{inline(t)}</li>)}</ul>)
    } else if (l.trim()) out.push(<p key={i}>{inline(l)}</p>)
  }
  return <div className="md">{out}</div>
}


// Centered box over the page (enlarged help text). Fades/scales in and out; Esc, backdrop click or the x closes it.
export function Modal({ title, children, onClose }: { title?: ReactNode; children: ReactNode; onClose: () => void }) {
  const [closing, setClosing] = useState(false)
  const close = () => { setClosing(true); setTimeout(onClose, 180) }
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if (e.key === 'Escape') close() }
    addEventListener('keydown', k)
    return () => removeEventListener('keydown', k)
  })
  return createPortal(
    <div className={'modal-bg' + (closing ? ' out' : '')} onClick={close}>
      <div className="modal" role="dialog" aria-modal="true" onClick={e => e.stopPropagation()}>
        <div className="modal-head">
          <span className="h2" style={{ margin: 0 }}>{title}</span>
          <button className="btn ghost sm" onClick={close} aria-label="Close">Close ✕</button>
        </div>
        <div className="modal-body">{children}</div>
      </div>
    </div>, document.body)
}

// "?" help: tooltip on hover/focus, drawn at the top of the page (portal, fixed position next to the icon) so no table
// row, panel or animation can cover or clip it; it stays open while the pointer is on it. With `long`, a small
// maximize button opens the full text in a Modal.
export function Help({ text, title, long }: { text: string; title?: string; long?: string }) {
  const [open, setOpen] = useState(false)
  const [tip, setTip] = useState<{ x: number; y: number; up: boolean } | null>(null)
  const btn = useRef<HTMLButtonElement>(null)
  const hide = useRef<number | undefined>(undefined)
  const show = () => {
    clearTimeout(hide.current)
    const r = btn.current?.getBoundingClientRect()
    if (!r) return
    const up = r.bottom + 220 > innerHeight          // not enough room below: open above the icon
    setTip({ x: Math.max(8, Math.min(r.left - 8, innerWidth - 360)), y: up ? r.top - 8 : r.bottom + 8, up })
  }
  const later = () => { clearTimeout(hide.current); hide.current = window.setTimeout(() => setTip(null), 160) }
  useEffect(() => () => clearTimeout(hide.current), [])
  const stop = (e: React.SyntheticEvent) => e.stopPropagation()
  return (
    <span className="help" onClick={stop}>
      <button ref={btn} type="button" className="help-q" aria-label={'What is ' + (title ?? 'this') + '?'}
        onMouseEnter={show} onMouseLeave={later} onFocus={show} onBlur={later}>?</button>
      {tip && createPortal(
        <span className={'help-tip on' + (tip.up ? ' up' : '')} role="tooltip" style={{ left: tip.x, top: tip.y }}
          onMouseEnter={show} onMouseLeave={later} onClick={stop}>
          {title && <b className="help-t">{title}</b>}
          <span>{text}</span>
          {long && <button type="button" className="help-max" aria-label="Enlarge" title="Enlarge"
            onClick={() => { setTip(null); setOpen(true) }}>
            <svg width="13" height="13" viewBox="0 0 13 13" aria-hidden="true"><path d="M1 5V1h4M8 1h4v4M12 8v4H8M5 12H1V8" fill="none" stroke="currentColor" strokeWidth="1.4" /></svg>
          </button>}
        </span>, document.body)}
      {open && <Modal title={title} onClose={() => setOpen(false)}><p style={{ margin: 0 }}>{long}</p></Modal>}
    </span>
  )
}
