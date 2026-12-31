# Dashboard

A local web page for the pipeline in this folder. Upload a firmware image, start a run, watch its stages, read the findings
and numbers when it ends, and look back over old runs.

It sits next to `run.sh`. It does not change anything in the code folder: it starts `run.sh` and reads the run folders that
`run.sh` writes. The judged run (`docker run ... unifirm:1.0`) does not contain the dashboard and does not need it.

## Start

```
cd dashboard
./start.sh
```

Then open **http://127.0.0.1:8000** in a browser on the same machine. Nothing opens by itself. `PORT=9000 ./start.sh` uses
another port. To reach it from another machine, use an SSH tunnel (`ssh -L 8000:127.0.0.1:8000 <host>`); the server never
listens on a public address.

### What has to be there first

| need | why | how to check |
|---|---|---|
| Python 3.10 or newer with `venv` | the server | `python3 --version` |
| Docker and the image `unifirm:1.0` | only to start runs; reading finished runs works without | `docker image inspect unifirm:1.0` |
| nothing else | the first `./start.sh` creates `dashboard/.venv` and installs the pinned packages from `dashboard/wheels/` (shipped: Python 3.10-3.14, x86_64 and arm64 Linux), no network | |

Node is not needed: the page is already built in `frontend/dist`. To rebuild it: `cd frontend && npm install && npm run build`.

If no shipped wheel fits (another Python version or CPU), `start.sh` tries pypi once; without network use `./start_docker.sh`.
A broken or half-made `.venv` is detected and rebuilt on the next start.

The dashboard finds `run.sh` by itself when this folder sits inside the code folder (as shipped). Anywhere else:
`CORE_DIR=/path/to/code ./start.sh`.

## How it works

```
browser  --HTTP + live stream-->  server (127.0.0.1:8000)  -->  run.sh  -->  docker (--network none)
                                      |                                          |
                                      '--- reads <run folder> <------------------'
```

The dashboard touches the pipeline in two ways only:

1. **Start a run.** It runs `run.sh <firmware> <secs> [tags]` (or `compare.sh`) as a child process, with the environment
   variables `RUN`, `OUTPUT`, `CORES` that it chooses. The output folder is therefore known before the run starts:
   `data/runs/<RUN>/<firmware>-<N>core`.
2. **Read the results.** It reads the files `run.sh` writes in that folder: `findings.csv`, `findings/`, `metrics/`,
   `rootcause/`, and for a running run the AFL files under `work/`.

All knowledge of those file names lives in one place, `backend/runner/`. The page only talks to the server's `/api/...` routes.

### Using it

1. **New run.** Drop a firmware image (or pick one from the library). Set time, scope, engine, LLM seeds and cores. The command
   that will run is shown. Start. If a run is already going, the new one waits (one run at a time: a run uses every core).
   **Patch diff:** choose "Full run + diff" or "Diff only" and the earlier run of the older firmware; the dashboard passes it to
   `run.sh` as `PREV` with the tag `patchdiff` or `diffonly`.
2. **Live.** Stage tracker, execs/s, edges, crashes, the edge curve and the run's own log. Stop ends the run: the run script
   gets SIGTERM, and if its container is still there after 20 s the dashboard kills that container.
3. **Results.** Overview, Findings (click a row for trail, exact input as hex, repro script, report), Root cause, Metrics,
   Patch diff (when the run has one: verdict of every old finding on the new image, changed functions ranked, removed routes),
   Files (browse the run folder; download the findings, the CSAF files, or the whole run without `work/`).
   A diff-only run has no findings, so it shows only Patch diff and Files.
4. **Runs.** Every run: those started here (`data/runs/`) and, read-only, those already in `Output/` of this folder.
5. **Compare.** Pick two campaigns (ours or stock AFL++, from any runs): curves, totals, and which bugs only one of them found.
   "Ours + stock" on the New run page starts `compare.sh`; its two run folders then appear in Runs.
6. **Registry.** One row per distinct bug across runs, from `registry.json`.

Runs in the older folder layout (`<firmware>-output-<N>core`) are listed and can be browsed in Files; their numbers are read
from `summary.txt`.

## Where files go

| path | content |
|---|---|
| `data/firmware/<sha256>/<name>` | uploaded images, stored under their hash |
| `data/runs/` | output of runs started here (`OUTPUT=` of `run.sh`) |
| `data/jobs/<RUN>.json`, `.log` | job record and the run's own output |

`data/` is created on first start. After a restart of the dashboard, runs that were going are picked up again.

## Settings

Environment variables, all optional:

| name | default |
|---|---|
| `CORE_DIR` | the folder above `dashboard/` if it has `run.sh`, else `../core` |
| `PORT` | `8000` |
| `DATA_DIR` | `dashboard/data` |
| `RUNS_DIR` | `$DATA_DIR/runs` |
| `IMPORT_DIRS` | `$CORE_DIR/Output` when it exists (colon separated list) |
| `UNIFIRM_IMAGE` | `unifirm:1.0` |
| `MAX_UPLOAD_BYTES` | 256 MB |

## Safety

- Binds to `127.0.0.1` only, and refuses requests whose `Host` is not 127.0.0.1 or localhost (against DNS rebinding).
- An uploaded image is only hashed and stored. It is unpacked and run only by `run.sh`, inside the container.
- Upload names are cleaned to letters, digits, `.`, `_`, `-`; size is limited.
- Run files are served as plain text or as a download, never as HTML. Paths are resolved and must stay inside the run folder.
- `repro.sh` and crash inputs are shown, never run, on the host.
- The only values passed to `run.sh` are a fixed list of tags and environment variables, with checked values.

## Routes

```
POST /api/firmware   GET /api/firmware
POST /api/runs       GET /api/runs          GET /api/runs/{id}          POST /api/runs/{id}/stop
GET  /api/runs/{id}/events (live stream)    /findings    /findings/{fid}    /rootcause    /metrics    /patchdiff    /log    /files    /download
GET  /api/compare    GET /api/registry      GET /api/system
```

`{id}` is `<root>~<path under it, joined with ~>`, for example `runs~2026-12-06_141500_ab12~<firmware>-4core`.
`POST /api/runs` with `"dry_run": true` returns the command without starting anything; `"prev": "<run id>"` names the older run of a patch diff.

## Folder

```
dashboard/
  start.sh          start the server (start_docker.sh: the same in a container)
  wheels/           the pinned Python packages, so the first start needs no network
  backend/          FastAPI server; runner/ is the only code that knows the pipeline's files and command line
  frontend/         React source and the built page in dist/
  data/             created at run time
```

The tag-to-stage list in `backend/runner/stages.py` follows the top of `run.sh`; change both together.
