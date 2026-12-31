"""Dashboard server. 127.0.0.1 only. Routes are the contract of PLAN.md section 7."""
import asyncio
from contextlib import asynccontextmanager
import json
import os
import shutil
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.background import BackgroundTask

import jobs
import runs
import settings
import store
from runner import eta, launch, read, stages

@asynccontextmanager
async def lifespan(_: FastAPI):
    for d in (settings.FIRMWARE_DIR, settings.RUNS_DIR, settings.JOBS_DIR):
        d.mkdir(parents=True, exist_ok=True)
    jobs.start()
    yield


app = FastAPI(title="Dashboard", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
ALLOWED_HOSTS = {f"127.0.0.1:{settings.PORT}", f"localhost:{settings.PORT}", "127.0.0.1:5173", "localhost:5173"}
CSP = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'"


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.headers.get("host", "") not in ALLOWED_HOSTS:  # blocks DNS rebinding
        return PlainTextResponse("bad host", status_code=403)
    origin = request.headers.get("origin")
    if request.method not in ("GET", "HEAD") and origin and origin.split("//", 1)[-1] not in ALLOWED_HOSTS:
        return PlainTextResponse("bad origin", status_code=403)
    r = await call_next(request)
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Content-Security-Policy"] = CSP
    r.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else r.headers.get("Cache-Control", "no-cache")
    return r


def _need(rid: str) -> tuple[Path | None, dict | None, str]:
    folder, job, source = runs.resolve(rid)
    if folder is None and job is None:
        raise HTTPException(404, "no such run")
    return folder, job, source or "own"


def _folder(rid: str) -> Path:
    folder, _, _ = _need(rid)
    if folder is None:
        raise HTTPException(404, "run has no output yet")
    return folder


def _state(folder: Path | None, job: dict | None, ov_finished: bool, layout: str) -> str:
    if job:
        return job["state"]
    return "finished" if ov_finished else ("old layout" if layout == "old" else "partial")


# ---------------- firmware ----------------
@app.post("/api/firmware")
def upload(file: UploadFile = File(...)):
    try:
        meta = store.save_upload(file.file, file.filename or "")
    except ValueError as e:
        raise HTTPException(413, str(e))
    meta["seen_before"] = [j["id"] for j in jobs.by_firmware(meta["sha256"])]
    return meta


@app.get("/api/firmware")
def firmware():
    out = store.library()
    for f in out:
        js = jobs.by_firmware(f["sha256"])
        f["runs"] = len(js)
        f["last_state"] = max(js, key=lambda j: j["queued"])["state"] if js else None
    return out


# ---------------- runs ----------------
class NewRun(BaseModel):
    sha256: str
    secs: int
    tags: list[str] = []
    cores: int = 1
    env: dict[str, str] = {}
    compare: bool = False
    dry_run: bool = False  # only return the command, start nothing
    prev: str | None = None  # patch diff: id of the run of the older firmware


@app.post("/api/runs")
def start_run(b: NewRun):
    fw = store.get(b.sha256)
    if fw is None:
        raise HTTPException(404, "unknown firmware")
    prev = None
    if b.prev:
        prev, _, _ = runs.resolve(b.prev)
        if prev is None:
            raise HTTPException(404, "older run not found")
    try:
        if b.dry_run:
            cmd = launch.preview(fw, b.secs, b.tags, b.cores, b.env, b.compare, prev)
            if b.compare:  # compare.sh has its own timing; no stage-based estimate for it
                return {"command": cmd}
            hist = eta.history(settings.RUNS_DIR)
            est = eta.plan_estimate(b.tags, b.secs, b.env, hist, b.sha256, b.cores, stages.planned(b.tags))
            return {"command": cmd, "estimate": est}
        j = jobs.submit(fw, b.sha256, b.secs, b.tags, b.cores, b.env, b.compare, prev)
    except ValueError as e:
        raise HTTPException(422, str(e))
    return {"run_id": j["id"], "state": j["state"]}


@app.get("/api/runs")
def list_runs():
    items, seen = [], set()
    for it in runs.listing():
        folder = it["path"]
        row = read.row_of(folder)
        job = jobs.get(it["run"]) if it["source"] == "own" else None
        row.update(id=it["id"], run=it["run"], source=it["source"], label=it["label"], mtime=folder.stat().st_mtime, sides=read.sides(folder),
                   state=_state(folder, job, row["finished"], row["layout"]))
        if job:
            seen.add(job["run"])
            row["tags"] = job["tags"]
        items.append(row)
    for j in jobs.all_jobs():  # queued runs and compare runs have no folder of their own yet
        if j["run"] not in seen and (j["compare"] or j["state"] != "finished" or not j["out_dir"] or not Path(j["out_dir"]).is_dir()):
            items.append({"id": j["id"], "run": j["run"], "firmware": j["name"], "cores": j["cores"], "budget_secs": j["secs"], "findings": None, "edges": None,
                          "execs": None, "made": j["queued"], "source": "own", "label": "runs", "state": j["state"], "tags": j["tags"],
                          "compare": j["compare"], "mtime": time.time(), "layout": "new", "finished": False, "sha256": j["firmware_sha256"]})
    return sorted(items, key=lambda r: r["mtime"], reverse=True)


def _unsupported(folder: Path | None) -> frozenset:
    """Stages this firmware's CPU cannot run (work/0_unpack/arch.env, written by the arch stage), or none."""
    if folder is None:
        return frozenset()
    try:
        for line in (folder / "work" / "0_unpack" / "arch.env").read_text().splitlines():
            if line.startswith("ARCH_UNSUPPORTED="):
                return frozenset(line.split("=", 1)[1].strip("'\" ").split())
    except (OSError, AttributeError):
        pass
    return frozenset()


def _run_eta(job: dict | None, folder: Path | None) -> tuple[list[dict], dict | None]:
    """Stage rows annotated with an estimate, plus the overall {total,remaining,finish_utc}.
    Read-only (harness/eta.sh's persistent history, never this module's to write)."""
    rows = jobs.stage_state(job, folder)
    if not job:
        return rows, None
    base = eta.base_of(folder) if folder else settings.RUNS_DIR
    hist = eta.history(base)
    planned = stages.planned(job["tags"])
    live = eta.live_eta(job, planned, hist, rows, _unsupported(folder))
    return eta.annotate_stages(rows, live), live


@app.get("/api/runs/{rid}")
def run(rid: str):
    folder, job, source = _need(rid)
    ov = read.overview(folder) if folder else None
    stage_rows, run_eta = _run_eta(job, folder)
    return {"id": rid, "source": source, "job": job, "overview": ov, "stages": stage_rows, "eta": run_eta,
            "sides": read.sides(folder) if folder else [],
            "state": _state(folder, job, bool(ov and ov["finished"]), ov["layout"] if ov else "new")}


@app.post("/api/runs/{rid}/stop")
def stop(rid: str):
    _, job, source = _need(rid)
    if source != "own" or not job or not jobs.stop(job["run"]):
        raise HTTPException(409, "not running")
    return {"ok": True}


def _log_since(path: Path, offset: int) -> tuple[list[str], int]:
    try:
        size = path.stat().st_size
        if size <= offset:
            return [], offset
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read(1 << 20)
    except OSError:
        return [], offset
    cut = data.rfind(b"\n") + 1
    if cut == 0 and len(data) < (1 << 20):
        return [], offset
    cut = cut or len(data)
    return data[:cut].decode("utf-8", "replace").splitlines(), offset + cut


def _snapshot(rid: str, offset: int) -> dict:
    folder, job, _ = _need(rid)
    lines, off = _log_since(jobs.log_path(job["run"]), offset) if job else ([], 0)
    state = _state(folder, job, read.is_finished(folder), read.layout(folder) if folder else "new")
    stage_rows, run_eta = _run_eta(job, folder)
    return {"state": state, "job": job, "stages": stage_rows, "live": read.live(folder) if folder else None,
            "log": lines, "log_offset": off, "now": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "budget": (job["secs"] if job else None), "eta": run_eta}


@app.get("/api/runs/{rid}/events")
async def events(rid: str, request: Request, offset: int = 0):
    _need(rid)

    async def gen():
        off = offset
        while not await request.is_disconnected():
            snap = await asyncio.to_thread(_snapshot, rid, off)
            off = snap["log_offset"]
            yield f"data: {json.dumps(snap)}\n\n"
            if snap["state"] not in ("running", "queued"):
                break
            await asyncio.sleep(2)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})


@app.get("/api/runs/{rid}/findings")
def run_findings(rid: str):
    return read.findings(_folder(rid))


@app.get("/api/runs/{rid}/findings/{fid}")
def finding(rid: str, fid: str):
    d = read.finding_detail(_folder(rid), fid)
    if d is None:
        raise HTTPException(404, "no such finding")
    return d


@app.get("/api/runs/{rid}/rootcause")
def rootcause(rid: str):
    return read.rootcause(_folder(rid))


@app.get("/api/runs/{rid}/patchdiff")
def patchdiff(rid: str):
    return read.patchdiff(_folder(rid))


@app.get("/api/runs/{rid}/metrics")
def metrics(rid: str):
    return read.metrics(_folder(rid))


@app.get("/api/runs/{rid}/log")
def log(rid: str, tail: int = Query(200, ge=1, le=5000)):
    _, job, _ = _need(rid)
    return {"lines": read.log_lines(jobs.log_path(job["run"]), tail) if job else []}


def _inside(folder: Path, rel: str) -> Path:
    base = folder.resolve()
    p = (base / rel).resolve()
    if not p.is_relative_to(base):
        raise HTTPException(400, "outside the run folder")
    return p


@app.get("/api/runs/{rid}/files")
def files(rid: str, path: str = "", download: bool = False):
    folder = _folder(rid)
    p = _inside(folder, path)
    if p.is_dir():
        out = []
        for c in sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name)):
            kind = "link" if c.is_symlink() else "dir" if c.is_dir() else "file"
            out.append({"name": c.name, "kind": kind, "size": c.stat().st_size if kind == "file" else None})
        return {"path": path, "entries": out}
    if not p.is_file():
        raise HTTPException(404, "not found")
    head = p.read_bytes()[:65536]
    texty = b"\0" not in head
    if texty:
        try:
            head.decode("utf-8")
        except UnicodeDecodeError:
            texty = False
    if texty and not download:  # always text/plain, never rendered
        return PlainTextResponse(p.read_bytes()[:2_000_000].decode("utf-8", "replace"))
    return FileResponse(p, media_type="application/octet-stream", filename=p.name)


@app.get("/api/runs/{rid}/download")
def download(rid: str, what: str = Query(..., pattern="^(findings|csaf|all)$")):
    folder = _folder(rid)
    settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(suffix=".zip", dir=settings.DATA_DIR)
    os.close(fd)
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        for p in read.download_files(folder, what):
            z.write(p, p.relative_to(folder).as_posix())
    return FileResponse(tmp, media_type="application/zip", filename=f"{read.firmware_of(folder)}-{what}.zip", background=BackgroundTask(os.unlink, tmp))


# ---------------- compare, registry, system ----------------
def _side(rid_side: str) -> dict:
    rid, _, which = rid_side.partition("@")
    folder = _folder(rid)
    s = read.side(folder, which or "ours")
    if s is None:
        raise HTTPException(404, f"no {which or 'ours'} campaign in that run")
    return {"id": rid, "side": which or "ours", "firmware": read.firmware_of(folder), **s}


@app.get("/api/compare")
def compare(a: str, b: str):
    A, B = _side(a), _side(b)
    ka, kb = set(A["keys"]), set(B["keys"])
    return {"a": A, "b": B, "only_a": sorted(ka - kb), "only_b": sorted(kb - ka), "both": sorted(ka & kb)}


@app.get("/api/registry")
def registry():
    rows, seen = [], set()
    for it in runs.listing():
        base = it["base"]
        if base in seen:
            continue
        seen.add(base)
        rows += [{**r, "base": base.name} for r in read.registry(base)]
    if settings.RUNS_DIR not in seen:
        rows += [{**r, "base": "runs"} for r in read.registry(settings.RUNS_DIR)]
    return rows


_image = {"t": 0.0, "v": None}


def _image_info():
    if time.time() - _image["t"] > 30:
        v = None
        if shutil.which("docker"):
            try:
                r = subprocess.run(["docker", "image", "inspect", settings.UNIFIRM_IMAGE, "--format", "{{.Id}}|{{.Size}}"], capture_output=True, text=True, timeout=10)
                if r.returncode == 0 and "|" in r.stdout:
                    i, s = r.stdout.strip().split("|")
                    v = {"id": i.replace("sha256:", "")[:12], "size": int(s)}
            except (OSError, subprocess.SubprocessError):
                pass
        _image.update(t=time.time(), v=v)
    return _image["v"]


@app.get("/api/system")
def system():
    du = shutil.disk_usage(settings.DATA_DIR if settings.DATA_DIR.exists() else settings.ROOT)
    return {"core_dir": str(settings.CORE_DIR), "core_found": launch.core_ready(), "docker": bool(shutil.which("docker")),
            "image_name": settings.UNIFIRM_IMAGE, "image": _image_info(), "cpus": os.cpu_count(), "free_gb": round(du.free / 1e9, 1),
            "queue": jobs.queue_state(), "imports": [str(p) for p in settings.IMPORT_DIRS], "max_upload_mb": settings.MAX_UPLOAD_BYTES // (1 << 20),
            "defaults": {k: os.environ.get(k, d) for k, d in (("STATEFUL", "1"), ("RCTRIAGE", "1"), ("CUSTOM_MUTATOR", "1"), ("SCHED", "0"))}}


@app.exception_handler(HTTPException)
async def _http_err(_: Request, e: HTTPException):
    return JSONResponse({"error": e.detail}, status_code=e.status_code)


if settings.DIST_DIR.is_dir():
    app.mount("/", StaticFiles(directory=settings.DIST_DIR, html=True), name="ui")
