"""Runs as jobs: queue, start, stop. One run at a time (a run takes every core). Records are data/jobs/<RUN>.json, output data/jobs/<RUN>.log."""
import json
import os
import signal
import subprocess
import threading
import time
from pathlib import Path

import settings
from runner import launch, read, stages

_lock = threading.RLock()
_jobs: dict[str, dict] = {}
_procs: dict[str, subprocess.Popen] = {}
_wake = threading.Event()
STATES_LIVE = ("queued", "running")


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _save(j: dict) -> None:
    settings.JOBS_DIR.mkdir(parents=True, exist_ok=True)
    p = settings.JOBS_DIR / f"{j['run']}.json"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(j, indent=1))
    tmp.replace(p)


def log_path(run: str) -> Path:
    return settings.JOBS_DIR / f"{run}.log"


def job_id(j: dict) -> str:
    return "job~" + j["run"] if j["compare"] else f"runs~{j['run']}~{j['name']}-{j['cores']}core"


def get(run: str) -> dict | None:
    with _lock:
        return dict(_jobs[run]) if run in _jobs else None


def all_jobs() -> list[dict]:
    with _lock:
        return [dict(j) for j in _jobs.values()]


def by_firmware(sha: str) -> list[dict]:
    return [j for j in all_jobs() if j["firmware_sha256"] == sha]


def queue_state() -> dict:
    js = all_jobs()
    return {"running": next((j["run"] for j in js if j["state"] == "running"), None), "waiting": [j["run"] for j in js if j["state"] == "queued"]}


def submit(fw: Path, sha: str, secs: int, tags: list[str], cores: int, extra: dict, compare: bool, prev: Path | None = None) -> dict:
    run = launch.new_run_id()
    launch.build(fw, run, secs, tags, cores, extra, compare, prev)  # validates
    name = launch.run_name(fw)
    j = {"run": run, "firmware_sha256": sha, "firmware": fw.name, "fw_path": str(fw), "prev": str(prev) if prev else None, "name": name, "extra_env": extra, "secs": secs, "tags": tags,
         "cores": cores, "compare": compare, "out_dir": None if compare else str(settings.RUNS_DIR / run / f"{name}-{cores}core"),
         "state": "queued", "pid": None, "queued": _now(), "started": None, "ended": None, "exit_code": None, "stop": False}
    j["id"] = job_id(j)
    with _lock:
        _jobs[run] = j
        _save(j)
    _wake.set()
    return dict(j)


def _finish(run: str, code: int | None) -> None:
    with _lock:
        j = _jobs[run]
        folder = Path(j["out_dir"]) if j["out_dir"] else None
        done = read.is_finished(folder)
        if j["stop"]:
            state = "stopped"
        elif code == 3:
            state = "unsupported"
        elif code == 0 or (code is None and done):
            state = "finished"
        else:
            state = "failed"
        j.update(state=state, ended=_now(), exit_code=code)
        _procs.pop(run, None)
        _save(j)
    _wake.set()


def _runner(run: str) -> None:
    j = get(run)
    argv, env = launch.build(Path(j["fw_path"]), run, j["secs"], j["tags"], j["cores"], j["extra_env"], j["compare"], Path(j["prev"]) if j.get("prev") else None)
    settings.JOBS_DIR.mkdir(parents=True, exist_ok=True)
    settings.RUNS_DIR.mkdir(parents=True, exist_ok=True)
    try:
        with open(log_path(run), "ab") as lf:
            p = subprocess.Popen(argv, env=env, stdout=lf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=settings.CORE_DIR, start_new_session=True)
    except OSError as e:
        log_path(run).write_text(f"cannot start: {e}\n")
        _finish(run, 127)
        return
    with _lock:
        _procs[run] = p
        _jobs[run].update(pid=p.pid, started=_now())
        _save(_jobs[run])
        stopped = _jobs[run]["stop"]
    if stopped:  # stop pressed while the process was starting
        os.killpg(os.getpgid(p.pid), signal.SIGTERM)
    _finish(run, p.wait())


def _adopt(run: str) -> None:
    """After a dashboard restart: wait for a run that is still going."""
    while True:
        try:
            os.kill(get(run)["pid"], 0)
        except OSError:
            break
        time.sleep(2)
    _finish(run, None)


def _loop() -> None:
    while True:
        _wake.wait(2)
        _wake.clear()
        with _lock:
            if any(j["state"] == "running" for j in _jobs.values()):
                continue
            nxt = next((j for j in sorted(_jobs.values(), key=lambda x: x["queued"]) if j["state"] == "queued"), None)
            if nxt is None:
                continue
            nxt["state"] = "running"  # claimed; _runner fills in the pid
            run = nxt["run"]
        threading.Thread(target=_runner, args=(run,), daemon=True).start()


def stop(run: str) -> bool:
    with _lock:
        j = _jobs.get(run)
        if not j or j["state"] not in STATES_LIVE:
            return False
        j["stop"] = True
        if j["state"] == "queued":
            j.update(state="stopped", ended=_now())
        _save(j)
        pid = j["pid"] if j["state"] == "running" else None
    if pid:
        try:
            os.killpg(os.getpgid(pid), signal.SIGTERM)
        except OSError:
            pass
        threading.Thread(target=_kill_later, args=(run, pid), daemon=True).start()
    return True


def _kill_later(run: str, pid: int) -> None:
    """SIGTERM goes to the run script, which hands it to the container. If the container is still there after 20 s, kill it."""
    time.sleep(20)
    j = get(run)
    if not j or j["state"] != "running":
        return
    try:
        for cid in subprocess.run(["docker", "ps", "-q"], capture_output=True, text=True, timeout=10).stdout.split():
            mounts = subprocess.run(["docker", "inspect", "-f", "{{range .Mounts}}{{.Source}} {{end}}", cid], capture_output=True, text=True, timeout=10).stdout
            if str(settings.RUNS_DIR) in mounts:
                subprocess.run(["docker", "kill", cid], capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        os.killpg(os.getpgid(pid), signal.SIGKILL)
    except OSError:
        pass


def start() -> None:
    """Load records, settle runs that were going when the dashboard stopped, start the queue worker."""
    settings.JOBS_DIR.mkdir(parents=True, exist_ok=True)
    for p in sorted(settings.JOBS_DIR.glob("*.json")):
        try:
            j = json.loads(p.read_text())
        except ValueError:
            continue
        _jobs[j["run"]] = j
        if j["state"] == "running":
            try:
                os.kill(j["pid"], 0)
                threading.Thread(target=_adopt, args=(j["run"],), daemon=True).start()
            except (OSError, TypeError):
                _finish(j["run"], None)
    threading.Thread(target=_loop, daemon=True).start()


def stage_state(j: dict | None, folder: Path | None) -> list[dict]:
    """Stage tracker: planned stages (from the tags); finished stages are done, the first other one is running."""
    done = {s["stage"]: s for s in read.stage_times(folder)} if folder else {}
    if j:
        plan = stages.planned(j["tags"])
    else:
        plan = ((read.info(folder).get("stages") or "").split() if folder else []) or list(done)
    live = bool(j and j["state"] == "running")
    out, seen = [], False
    last = max((s["finished"] for s in done.values()), default=None) or (j["started"] if j else None)
    for s in plan:
        if s in done:
            out.append({"stage": s, "state": "done", "seconds": done[s]["seconds"]})
        elif live and not seen:
            seen = True
            out.append({"stage": s, "state": "run", "since": last})
        else:
            out.append({"stage": s, "state": "wait"})
    return out
