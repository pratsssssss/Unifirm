import { Fragment, useState } from 'react'
import { useApi, type RegistryRow } from '../lib/api'
import { Stamp, Title, stagger } from '../ui/kit'

export default function Registry() {
  const { data, loading } = useApi<RegistryRow[]>('/api/registry')
  const [open, setOpen] = useState<string | null>(null)
  const rows = data ?? []
  return (<>
    <Title>Registry</Title>
    {!loading && !rows.length ? <div className="empty">Empty.</div> : (
      <table className="ledger">
        <thead><tr><th>Id</th><th>Handler</th><th>Sink</th><th>Weakness</th><th className="num">Runs</th></tr></thead>
        <tbody>
          {rows.map((r, i) => (<Fragment key={r.key}>
            <tr className="click rise" style={stagger(i / 2)} aria-selected={open === r.key} onClick={() => setOpen(open === r.key ? null : r.key)}>
              <td className="m">{r.id}</td><td className="m">{r.handler}</td><td className="m dim">{(r.sink ?? '').replace('@plt', '')}</td>
              <td><Stamp kind={r.cwe === 'CWE-78' ? 'fillred' : undefined}>{r.cwe}</Stamp></td><td className="num">{r.runs}</td>
            </tr>
            {open === r.key && (
              <tr style={{ background: 'rgba(233,227,209,.6)' }}><td colSpan={5} style={{ padding: '16px 12px' }}>
                <dl className="kv" style={{ gridTemplateColumns: '110px 1fr' }}>
                  <dt>Key</dt><dd className="mono" style={{ fontSize: 13.5 }}>{r.key}</dd>
                  <dt>Findings</dt><dd className="mono" style={{ fontSize: 13.5 }}>{r.findings.join(' ')}</dd>
                  <dt>First seen</dt><dd className="mono" style={{ fontSize: 13.5 }}>{r.first_seen}</dd>
                </dl>
              </td></tr>
            )}
          </Fragment>))}
        </tbody>
      </table>
    )}
  </>)
}
