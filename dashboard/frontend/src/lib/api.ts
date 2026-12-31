import { useCallback, useEffect, useRef, useState } from 'react'

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, init)
  if (!r.ok) {
    let msg = r.statusText
    try { msg = (await r.json()).error ?? msg } catch { /* not json */ }
    throw new Error(msg)
  }
  return r.json()
}

/** GET a route. `poll` (ms) re-reads it; a new path resets the data. */
export function useApi<T>(path: string | null, poll = 0) {
  const [s, set] = useState<{ path: string | null; data: T | null; error: string | null }>({ path, data: null, error: null })
  const alive = useRef(true)
  const load = useCallback(() => {
    if (!path) return
    api<T>(path).then(
      data => alive.current && set({ path, data, error: null }),
      e => alive.current && set({ path, data: null, error: String(e.message ?? e) }),
    )
  }, [path])
  useEffect(() => {
    alive.current = true
    load()
    const id = poll ? setInterval(load, poll) : undefined
    return () => { alive.current = false; if (id) clearInterval(id) }
  }, [load, poll])
  const fresh = s.path === path
  return { data: fresh ? s.data : null, error: fresh ? s.error : null, loading: !!path && !(fresh && (s.data || s.error)), reload: load }
}

export type Run = {
  id: string; run: string; firmware: string; cores: number; budget_secs: number | null; findings: number | null; edges: number | null; execs: number | null
  made: string | null; source: 'own' | 'imported'; state: string; sides?: string[]; tags?: string[]; compare?: boolean; finished: boolean; sha256?: string | null
}
export type Totals = { edges: number; execs: number; execs_ps: number; crashes: number; groups: number; first_crash_s: number | null }
export type StageRow = { stage: string; state: 'done' | 'run' | 'wait'; seconds?: number; since?: string; est_seconds?: number; tag?: string }
export type EtaStage = { stage: string; seconds: number; tag: string }
export type Eta = { total: number; elapsed?: number; remaining?: number; finish_utc?: string; per_stage: EtaStage[] }
export type Overview = {
  layout: string; firmware: string; cores: number; info: Record<string, string>; totals: Totals | null; findings: number; reproduced: number
  by_cwe: Record<string, number>; stages: { stage: string; seconds: number }[]; finished: boolean
  has_findings: boolean; has_patchdiff: boolean
}
export type RunDetail = { id: string; state: string; overview: Overview | null; stages: StageRow[]; sides: string[]; job: Record<string, unknown> | null; eta: Eta | null }
export type Pt = { t: number; execs_ps: number; execs: number; edges: number; corpus: number; crashes: number }
export type FindingRow = Record<string, string>
export type FindingDetail = {
  id: string; row: FindingRow; detail: Record<string, string>; reach: string[]; input_size: number
  input_hex: { off: string; hex: string[]; txt: string }[]; repro: string | null; report: string | null
}
export type PatchDiff = {
  summary: Record<string, string>
  matrix: { finding: string; from: string; route: string; param: string; cwe: string; control_crash: string; other_version_crashes: string; route_alive_other: string; verdict: string }[]
  candidates: { rank: string; function: string; route: string; signals: string; score: string }[]
  routes: { route: string; old_handler: string; new_handler: string; status: string }[]
  files: { changed: number; added: number; removed: number }
  funcs: Record<string, number>
}
export type Metrics = { coverage: Record<string, Pt[]> }
export type Snapshot = {
  state: string; stages: StageRow[]; log: string[]; log_offset: number; budget: number | null; eta: Eta | null
  live: { instances: { name: string; execs_done?: string; execs_per_sec?: string; saved_crashes?: string; crash_files: number }[]; series: Record<string, Pt[]> } | null
}
export type System = { core_found: boolean; docker: boolean; image_name: string; image: { id: string; size: number } | null; cpus: number; queue: { running: string | null; waiting: string[] }; defaults?: Record<string, string> }
export type Firmware = { sha256: string; name: string; size: number; runs: number; last_state: string | null }
export type Side = { id: string; side: string; firmware: string; campaign: string; totals: { edges: number; execs: number; execs_ps: number; crashes: number; groups: number }; series: Pt[] }
export type Compare = { a: Side; b: Side; only_a: string[]; only_b: string[]; both: string[] }
export type RegistryRow = { id: string; key: string; cwe: string; handler: string; sink: string; source: string; poc_bytes: number; first_seen: string; runs: number; findings: string[] }

export const clock = (s: number) => {
  const m = Math.floor(s / 60), r = Math.round(s % 60)
  return m ? `${m}m ${String(r).padStart(2, '0')}s` : `${r}s`
}
export const n0 = (n: number | string) => Number(n).toLocaleString('en-US')
export const short = (sha: string) => sha.slice(0, 8)
export const mb = (b: number) => (b / 1048576).toFixed(1)
export const STAGE_INFO: Record<string, string> = {
  unpack: 'carve the root filesystem', detect: 'find the web server and its profile', bootcheck: 'does it answer one GET /', static: 'static map: endpoints, handlers, sinks', interfaces: 'real routes and form fields',
  mutator: 'seeds and the structure-aware mutator', sequences: 'multi-request seeds', llm: 'seeds from the local LLM', gradient: 'the gradient shim',
  nonnet: 'non-network binaries', nonnet_wait: 'wait for the non-network campaigns', netsvc: 'MIPS network daemons', netsvc_wait: 'wait for the network-daemon campaigns', baseline: 'stock AFL++', dispatch: 'our engine, fuzzing', multinode: 'multi-node engine', coverage: 'real coverage: replay the queue',
  triage: 'dedupe and classify crashes', patchdiff: 'old firmware against this one', rootcause: 'root cause per finding', summary: 'campaign numbers', result: 'evidence bundles',
}
