"""Dashboard ETA model. Mirrors harness/eta.sh's per-stage estimate (same cases, same
cold-start defaults, same median rule) so the dashboard's forecast agrees with the
terminal's, and both read the SAME persistent history file: <base>/eta_history.csv
(fw_sha,cores,stage,seconds), one line per finished stage of every past run against that
base -- written only by run.sh (harness/eta.sh:eta_hist_append). This module only reads
it; it never touches run inputs/outputs/scoring.

<base> is the output folder a run's own folder sits two levels under:
  <base>/<RUN>/<firmware>-<N>core/   ->  base = folder.parent.parent
For a run the dashboard itself launched, <base> == settings.RUNS_DIR (run.sh's OUTPUT=).
"""
import calendar
import time
from pathlib import Path

# Cold-start fallback (seconds) when no history exists yet for a stage -- same table as
# harness/eta.sh's eta_default().
DEFAULTS = {
    "unpack": 20, "arch": 5, "detect": 15, "bootcheck": 30, "static": 60, "interfaces": 40,
    "mutator": 30, "sequences": 300, "gradient": 5, "triage": 60, "rootcause": 180,
    "llm": 120, "summary": 5, "result": 120, "nonnet": 5, "nonnet_wait": 30, "netsvc": 5, "netsvc_wait": 30, "patchdiff": 120,
}


def base_of(folder: Path) -> Path:
    return folder.parent.parent


def _median(vals: list[int]) -> int | None:
    """Same rule as eta.sh's awk median: sorted ascending, element at 1-indexed
    position (n+1)//2 -- the lower middle for an even count, not an average."""
    if not vals:
        return None
    vals = sorted(vals)
    k = (len(vals) + 1) // 2
    return vals[k - 1]


def history(base: Path) -> dict[tuple[str, str, str], list[int]]:
    """{(fw_sha, cores, stage): [seconds, ...]} from <base>/eta_history.csv."""
    out: dict[tuple[str, str, str], list[int]] = {}
    p = base / "eta_history.csv"
    if not p.is_file():
        return out
    try:
        text = p.read_text(errors="replace")
    except OSError:
        return out
    for line in text.splitlines():
        parts = line.split(",")
        if len(parts) != 4 or not parts[3].isdigit():
            continue
        fw, cores, stage, secs = parts
        out.setdefault((fw, cores, stage), []).append(int(secs))
    return out


def hist_median(hist: dict, fw_sha: str, cores: int | str, stage: str) -> int | None:
    return _median(hist.get((fw_sha, str(cores), stage), []))


def _flag(env: dict, key: str, default: str) -> str:
    return str(env.get(key, default))


def estimate_stage(stage: str, *, secs: int, tags: list[str], env: dict, hist: dict,
                    fw_sha: str, cores: int) -> tuple[int, str]:
    """(seconds, confidence tag) for one planned stage -- same cases as eta.sh's
    eta_est()/eta_tag(). `env` is the job's extra_env (COV, STATEFUL, RCTRIAGE, ... as the
    user set them; defaults match run.sh's own `${VAR:-default}`)."""
    persist = "persist" in tags
    baseline_run = "baseline" in tags

    def hist_or(default: int) -> tuple[int, str]:
        m = hist_median(hist, fw_sha, cores, stage)
        return (m, "(measured, this firmware)") if m is not None else (default, "(~guess, refined next run)")

    if stage == "baseline":
        return secs + 60, "(budget)"
    if stage == "dispatch":
        return (secs, "(budget)") if persist else (secs + 60, "(budget)")
    if stage == "multinode":
        return secs, "(budget)"
    if stage == "nonnet":
        return DEFAULTS["nonnet"] if hist_median(hist, fw_sha, cores, "nonnet") is None else hist_median(hist, fw_sha, cores, "nonnet"), "(starts campaigns; they run next to dispatch)"
    if stage == "nonnet_wait" and "nonnet" in tags:      # tag nonnet = no web campaign next to them
        try:
            return int(env.get("NONNET_SECS", secs)) + 60, "(budget)"
        except (TypeError, ValueError):
            return secs + 60, "(budget)"
    if stage == "coverage":
        if _flag(env, "COV", "1") != "1":
            return 1, "(off: COV=0)"
        try:
            cov_secs = int(env.get("COV_SECS", 900))
        except (TypeError, ValueError):
            cov_secs = 900
        cap = cov_secs * (2 if baseline_run else 1)
        m = hist_median(hist, fw_sha, cores, "coverage")
        return (m, "(measured, capped)") if m is not None and m < cap else (cap, "(cap)")
    if stage == "sequences":
        if _flag(env, "STATEFUL", "1") == "0":
            return 1, "(off: STATEFUL=0)"
        return hist_or(DEFAULTS["sequences"])
    if stage == "rootcause":
        if _flag(env, "RCTRIAGE", "1") == "0":
            return 1, "(off: RCTRIAGE=0)"
        return hist_or(DEFAULTS["rootcause"])
    if stage == "patchdiff":
        try:
            return int(env.get("PATCHDIFF_SECS", DEFAULTS["patchdiff"])), "(budget)"
        except (TypeError, ValueError):
            return DEFAULTS["patchdiff"], "(budget)"
    return hist_or(DEFAULTS.get(stage, 30))


def plan_estimate(tags: list[str], secs: int, env: dict, hist: dict, fw_sha: str, cores: int,
                   planned_stages: list[str], unsupported: frozenset = frozenset()) -> dict:
    """Up-front schedule: what NewRun's dry-run preview shows before a run starts. `unsupported`: stages the arch stage
    found this CPU cannot run (known once the run is past `arch`): they take about a second."""
    per_stage, total = [], 0
    for s in planned_stages:
        if s in unsupported:
            est, tag = 1, "(unsupported on this CPU)"
        elif s in ("netsvc", "netsvc_wait") and "dispatch" not in unsupported:
            est, tag = 1, "(ARM image: not run)"
        elif s == "netsvc_wait":
            try:
                est, tag = int(env.get("NETSVC_SECS", secs)) + 60, "(budget)"
            except (TypeError, ValueError):
                est, tag = secs + 60, "(budget)"
        elif s == "nonnet_wait" and "dispatch" in unsupported:
            try:
                est, tag = int(env.get("NONNET_SECS", secs)) + 60, "(budget)"
            except (TypeError, ValueError):
                est, tag = secs + 60, "(budget)"
        else:
            est, tag = estimate_stage(s, secs=secs, tags=tags, env=env, hist=hist, fw_sha=fw_sha, cores=cores)
        per_stage.append({"stage": s, "seconds": est, "tag": tag})
        total += est
    return {"total": total, "per_stage": per_stage}


def _parse_iso(s: str) -> float | None:
    try:
        return calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return None


def live_eta(job: dict | None, planned_stages: list[str], hist: dict, stage_rows: list[dict] | None = None,
             unsupported: frozenset = frozenset()) -> dict | None:
    """Overall remaining/finish for a running or queued job. None when there is nothing
    honest to show yet (no job, or not started). remaining = what is left of the plan: the
    estimates of the stages that are not done, the running one reduced by the time it has run
    (same model as harness/eta.sh's eta_tick)."""
    if not job or not job.get("started"):
        return None
    started = _parse_iso(job["started"])
    if started is None:
        return None
    secs, tags, env = job["secs"], job.get("tags") or [], job.get("extra_env") or {}
    fw_sha, cores = job["firmware_sha256"], job["cores"]
    est = plan_estimate(tags, secs, env, hist, fw_sha, cores, planned_stages, unsupported)
    by_stage = {p["stage"]: p["seconds"] for p in est["per_stage"]}
    now = time.time()
    elapsed = max(0.0, now - started)
    if stage_rows is None:
        remaining = max(0, round(est["total"] - elapsed))
        total = est["total"]
    else:
        remaining = 0.0
        for r in stage_rows:
            if r["state"] == "done":
                continue
            e = by_stage.get(r["stage"], 0)
            if r["state"] == "run":                                   # the stage running now: what is left of it
                since = _parse_iso(r.get("since") or "") or started
                e = max(0, e - (now - since))
            remaining += e
        remaining = round(remaining)
        total = round(elapsed) + remaining
    return {
        "total": total, "elapsed": round(elapsed), "remaining": remaining,
        "finish_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + remaining)),
        "per_stage": est["per_stage"],
    }


def annotate_stages(stage_rows: list[dict], live: dict | None) -> list[dict]:
    """Add est_seconds/tag to the non-done rows jobs.stage_state() returned, from live's
    per_stage estimate, so a `wait` row shows a forecast instead of nothing. Done rows keep
    their real, measured `seconds` untouched."""
    if not live:
        return stage_rows
    est_by = {p["stage"]: p for p in live["per_stage"]}
    out = []
    for r in stage_rows:
        p = est_by.get(r["stage"])
        out.append({**r, "est_seconds": p["seconds"], "tag": p["tag"]} if p and r["state"] != "done" else r)
    return out
