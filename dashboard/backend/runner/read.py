"""Readers: one run folder in, plain JSON out. A missing file gives None or []. Never writes, never runs anything."""
import csv
import json
import re
from pathlib import Path

HEX_BYTES = 512
RUN_DIR = re.compile(r"-(output-)?\d+core$")
FID = re.compile(r"^F\d+$")
RESULT_COLS = ["run", "firmware", "cores", "budget_secs", "baseline_execs", "baseline_edges", "baseline_crashes", "baseline_groups",
               "engine_execs", "engine_edges", "engine_crashes", "engine_groups", "findings", "cwe121", "cwe78", "folder", "baseline"]


# ---------- small helpers ----------
def _text(p: Path, limit: int = 2_000_000) -> str | None:
    try:
        return p.read_bytes()[:limit].decode("utf-8", "replace")
    except OSError:
        return None


def _csv(p: Path) -> list[dict]:
    t = _text(p)
    return list(csv.DictReader(t.splitlines())) if t else []


def _kv(p: Path, sep: str = "=") -> dict:
    d = {}
    for line in (_text(p) or "").splitlines():
        if sep in line:
            k, v = line.split(sep, 1)
            d[k.strip()] = v.strip()
    return d


def _json(p: Path):
    t = _text(p)
    try:
        return json.loads(t) if t else None
    except ValueError:
        return None


def work_dir(folder: Path) -> Path:
    return folder / "work" if (folder / "work").is_dir() else folder  # old layout keeps stage folders at the top


def cores_of(folder: Path) -> int:
    m = re.search(r"-(\d+)core$", folder.name)
    return int(m.group(1)) if m else 1


def firmware_of(folder: Path) -> str:
    return re.sub(r"-(output-)?\d+core$", "", folder.name)


def layout(folder: Path) -> str:
    return "new" if (folder / "metrics").is_dir() or (folder / "findings.csv").is_file() else "old"


# ---------- metrics ----------
def info(folder: Path) -> dict:
    d = _kv(folder / "metrics" / "run_info.txt")
    if "firmware" in d:
        d["firmware"] = Path(d["firmware"]).name
    d.pop("code_folder", None)
    return d


def stage_times(folder: Path) -> list[dict]:
    return [{"stage": r["stage"], "seconds": int(r["seconds"]), "finished": r["finished_utc"]} for r in _csv(folder / "metrics" / "stage_times.csv")]


def summary(folder: Path) -> dict:
    """metrics/summary.txt: one line per campaign (`5_dispatch instances=1 execs_done=...`) plus triage lines."""
    t = _text(folder / "metrics" / "summary.txt") or _text(folder / "summary.txt") or ""
    campaigns, notes = {}, []
    for line in t.splitlines():
        parts = line.split()
        if parts and re.match(r"^\d+_\w+$", parts[0]) and "=" in line:
            campaigns[parts[0]] = {k: v for k, v in (p.split("=", 1) for p in parts[1:] if "=" in p)}
        elif line.strip():
            notes.append(line.strip())
    return {"campaigns": campaigns, "notes": notes}


def hardware(folder: Path):
    return _json(folder / "metrics" / "hardware.json")


def engine_rows(folder: Path) -> list[dict]:
    return _csv(folder / "metrics" / "engine.csv") or _csv(folder / "metrics" / "comparison.csv")


def _plot(p: Path) -> list[dict]:
    pts = []
    for line in (_text(p) or "").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        c = [x.strip() for x in line.split(",")]
        try:
            pts.append({"t": int(c[0]), "execs_ps": float(c[10]), "execs": int(c[11]), "edges": int(c[12]), "corpus": int(c[3]), "crashes": int(c[7])})
        except (ValueError, IndexError):
            continue
    return pts


def coverage(folder: Path) -> dict[str, list[dict]]:
    out = {p.stem.removeprefix("coverage_"): _plot(p) for p in sorted((folder / "metrics").glob("coverage_*.csv"))}
    if out:
        return out
    for sub in ("5_dispatch", "4_baseline"):  # old layout: the AFL files themselves
        for p in sorted((work_dir(folder) / sub).glob("*/plot_data")):
            out[f"{sub}_{p.parent.name}"] = _plot(p)
    return out


def totals(folder: Path) -> dict | None:
    """Engine numbers in one shape, from engine/comparison csv or, failing that, summary.txt."""
    rows = engine_rows(folder)
    if rows:
        r = rows[0]
        return {"edges": int(float(r.get("edges_found", 0))), "execs": int(float(r.get("execs_done", 0))), "execs_ps": float(r.get("execs_per_sec", 0)),
                "crashes": int(float(r.get("saved_crashes", 0))), "groups": int(float(r.get("crash_groups_reproducible", 0))),
                "first_crash_s": float(r["first_crash_s"]) if r.get("first_crash_s") not in (None, "", "n/a") else None}
    camp = summary(folder)["campaigns"]
    for k in ("5_dispatch", "4_baseline", "5_dispatch_bsp"):
        c = camp.get(k)
        if c:
            return {"edges": int(float(c.get("edges_found", 0))), "execs": int(float(c.get("execs_done", 0))), "execs_ps": float(c.get("execs_per_sec", 0)),
                    "crashes": int(float(c.get("saved_crashes", 0))), "groups": int(float(c.get("crash_groups", 0))), "first_crash_s": None}
    return None


# ---------- findings ----------
_INPUT = re.compile(r"^(\S+) (\S+), parameter (.*)$")


def _norm_row(folder: Path, r: dict) -> dict:
    """findings.csv of the final pipeline (finalize.py: id,target,cwe,input,auth,prior_art,...) -> the fields the page
    shows (method, endpoint, param, login_needed, family, cvss31_score). Rows of the older layout pass unchanged."""
    if "endpoint" in r or "input" not in r:
        return r
    x = dict(r)
    m = _INPUT.match(r.get("input", ""))
    if m:
        x.update(method=m.group(1), endpoint=m.group(2), param=m.group(3))
    else:                                   # non-network: "chkntfs (USB NTFS checker), input file"
        x.update(method="", endpoint=r.get("input", ""), param="-")
    x["login_needed"] = {"post": "yes", "pre": "no"}.get(r.get("auth", ""), "n/a")
    x.setdefault("family", r.get("cwe", ""))
    sev = ((_json(folder / "findings" / r.get("folder", "-") / "extra" / "finding.json") or {}).get("severity") or {})
    x["cvss31_score"] = str(sev["base_score"]) if isinstance(sev.get("base_score"), (int, float)) else ""
    return x


def findings(folder: Path) -> list[dict]:
    return [_norm_row(folder, r) for r in _csv(folder / "findings.csv")]


def _finding_dir(folder: Path, fid: str) -> Path | None:
    if not FID.match(fid):
        return None
    return next(iter(sorted((folder / "findings").glob(fid + "_*"))), None)


def _finding_txt(p: Path) -> dict:
    d, last = {}, None
    for line in (_text(p) or "").split("\n\nscored by")[0].split("\n"):
        m = re.match(r"^([a-z ]+):\s+(.*)$", line)
        if m:
            last = m.group(1).strip()
            d[last] = m.group(2).strip()
        elif last and line.startswith(" "):
            d[last] += " " + line.strip()
    return d


def hexdump(b: bytes) -> list[dict]:
    b = b[:HEX_BYTES]
    return [{"off": f"{i:08x}", "hex": [f"{x:02x}" for x in b[i:i + 16]], "txt": "".join(chr(x) if 32 <= x < 127 else "." for x in b[i:i + 16])} for i in range(0, len(b), 16)]


def finding_detail(folder: Path, fid: str) -> dict | None:
    d = _finding_dir(folder, fid)
    if d is None:
        return None
    raw = next((p for p in (d / "poc.raw", d / "input.raw") if p.is_file()), d / "input.raw")   # final layout: poc.raw
    size = raw.stat().st_size if raw.is_file() else 0
    row = next((r for r in findings(folder) if r["id"] == fid), {})
    return {
        "id": fid, "row": row, "detail": _finding_txt(d / "finding.txt"),
        "reach": (_json(d / "reach.json") or _json(d / "extra" / "reach.json") or {}).get("static_path", []),
        "input_size": size, "input_hex": hexdump(raw.read_bytes()[:HEX_BYTES]) if size else [],
        "repro": _text(d / "repro.sh"),
        "report": _text(d / "report.md") or _text(d / "extra" / "report.md") or _text(d / "extra" / "rootcause_report.md"),
        "csaf_valid": (_json(d / "csaf.validation.json") or {}), "files": sorted(p.name for p in d.iterdir()),
    }


def _md_table(text: str, header_start: str) -> list[list[str]]:
    rows, on = [], False
    for line in text.splitlines():
        if line.startswith("| " + header_start):
            on = True
            continue
        if on:
            if not line.startswith("|"):
                break
            if re.match(r"^\|[\s:|-]+\|?$", line):
                continue
            rows.append([c.strip() for c in line.strip().strip("|").split("|")])
    return rows


def rootcause(folder: Path) -> dict | None:
    t = _text(folder / "rootcause" / "summary.md")
    if t is None:
        return None
    return {
        "groups": [{"scheme": r[0], "groups": int(r[1])} for r in _md_table(t, "scheme") if len(r) > 1 and r[1].isdigit()],
        "shared": [{"site": r[0], "function": r[1], "handlers": [h.strip() for h in r[2].split(",")], "findings": [f.strip() for f in r[3].split(",")]}
                   for r in _md_table(t, "sink call site") if len(r) > 3],
        "text": t,
    }


def rootcause_keys(folder: Path) -> list[str]:
    """Registry key of each root-cause finding (handler | sink | input source | kind), used to match findings across runs."""
    return [k for k in (((_json(p) or {}).get("key")) for p in sorted((folder / "rootcause").glob("F*/finding.json"))) if k]


# ---------- live ----------
def _stats(p: Path) -> dict:
    d = _kv(p, ":")
    return {k: d[k] for k in ("run_time", "execs_done", "execs_per_sec", "execs_ps_last_min", "corpus_count", "saved_crashes", "saved_hangs", "bitmap_cvg", "last_find", "cycles_done") if k in d}


def live(folder: Path) -> dict:
    w = work_dir(folder)
    inst = []
    for sub in ("5_dispatch", "4_baseline"):
        for p in sorted((w / sub).glob("*/fuzzer_stats")):
            s = _stats(p)
            s["name"] = f"{sub}/{p.parent.name}"
            cdir = p.parent / "crashes"
            s["crash_files"] = sum(1 for f in cdir.iterdir() if f.name != "README.txt") if cdir.is_dir() else 0
            inst.append(s)
    series = {}
    for sub in ("5_dispatch", "4_baseline"):
        for p in sorted((w / sub).glob("*/plot_data")):
            series[f"{sub}/{p.parent.name}"] = _plot(p)
    nonnet = []
    for d in sorted((w / "8_nonnet").glob("*")) if (w / "8_nonnet").is_dir() else []:
        if d.is_dir():
            nonnet.append({"target": d.name, "crash_files": sum(1 for c in d.glob("crashes_*/*") if c.name != "README.txt")})
    return {"instances": inst, "series": series, "nonnet": nonnet}


def overview(folder: Path) -> dict:
    f = findings(folder)
    return {
        "layout": layout(folder), "firmware": firmware_of(folder), "cores": cores_of(folder), "info": info(folder),
        "totals": totals(folder), "findings": len(f),
        "reproduced": sum(1 for r in f if r.get("reproduced") == "yes"),
        "by_cwe": _count(f, "cwe"), "stages": stage_times(folder), "hardware": hardware(folder),
        "has_findings": (folder / "findings.csv").is_file(), "has_patchdiff": (folder / "patchdiff" / "summary.txt").is_file(),
        "finished": is_finished(folder),
    }


def _count(rows: list[dict], key: str) -> dict:
    out: dict = {}
    for r in rows:
        out[r.get(key, "")] = out.get(r.get(key, ""), 0) + 1
    return out


def metrics(folder: Path) -> dict:
    return {"stages": stage_times(folder), "engine": engine_rows(folder), "coverage": coverage(folder), "hardware": hardware(folder), "summary": summary(folder),
            "comparison": _csv(folder / "metrics" / "comparison.csv")}


# ---------- discovery ----------
def discover(root: Path, max_depth: int = 4) -> list[Path]:
    """Every run folder (`<firmware>-<N>core` or old `<firmware>-output-<N>core`) under root."""
    out: list[Path] = []

    def walk(d: Path, depth: int):
        try:
            kids = sorted(p for p in d.iterdir() if p.is_dir() and not p.is_symlink())
        except OSError:
            return
        for p in kids:
            if RUN_DIR.search(p.name):
                out.append(p)
            elif depth < max_depth:
                walk(p, depth + 1)

    walk(root, 1)
    return out


def row_of(folder: Path) -> dict:
    """One line for the Runs table."""
    i = info(folder)
    row = None
    r = _csv(folder / "metrics" / "row.csv")
    if not r:
        t = _text(folder / "metrics" / "row.csv")
        if t:
            vals = next(csv.reader([t.strip()]))
            row = dict(zip(RESULT_COLS[1:], vals))
    if row is None:
        for rr in _csv(folder.parent / "RESULTS.csv"):
            if rr.get("folder") == folder.name:
                row = rr
                break
    row = row or {}
    t = totals(folder)
    budget = (i.get("fuzz_budget_secs") or row.get("budget_secs") or "").split(" ")[0]
    return {
        "firmware": firmware_of(folder), "cores": cores_of(folder), "budget_secs": int(budget) if budget.isdigit() else None,
        "findings": int(row["findings"]) if str(row.get("findings", "")).isdigit() else (len(findings(folder)) if (folder / "findings.csv").is_file() else None),
        "edges": t["edges"] if t else None, "execs": t["execs"] if t else None,
        "made": i.get("made"), "sha256": i.get("sha256"), "layout": layout(folder),
        "finished": is_finished(folder),
    }


def registry(base: Path) -> list[dict]:
    d = _json(base / "registry.json") or {}
    out = []
    for k, v in d.items():
        out.append({"id": v.get("id"), "key": k, "cwe": v.get("cwe"), "handler": v.get("handler"), "sink": v.get("sink_fn"), "source": v.get("input_source"),
                    "poc_bytes": v.get("poc_bytes"), "first_seen": v.get("first_seen_utc"), "last_run": v.get("last_run"),
                    "runs": len(v.get("findings_by_run", {})), "repro": v.get("repro"), "pre_auth": v.get("pre_auth_rehost"),
                    "findings": sum(v.get("findings_by_run", {}).values(), [])})
    return sorted(out, key=lambda x: x["id"] or "")


def log_lines(path: Path, tail: int = 500) -> list[str]:
    t = _text(path, 8_000_000)
    return t.splitlines()[-tail:] if t else []


# ---------- compare: one campaign of one run ("ours" = our engine, "stock" = stock AFL++) ----------
SIDE_CAMPAIGN = {"ours": ("5_dispatch", "5_dispatch_bsp"), "stock": ("4_baseline",)}


def sides(folder: Path) -> list[str]:
    camp = summary(folder)["campaigns"]
    return [s for s, names in SIDE_CAMPAIGN.items() if any(n in camp for n in names)]


def side(folder: Path, which: str) -> dict | None:
    camp = summary(folder)["campaigns"]
    name = next((n for n in SIDE_CAMPAIGN.get(which, ()) if n in camp), None)
    if name is None:
        return None
    c = camp[name]
    key = "baseline" if which == "stock" else ("multinode" if name.endswith("bsp") else "dispatch")
    series = next((v for k, v in coverage(folder).items() if key in k), [])
    return {
        "campaign": name,
        "totals": {"edges": int(float(c.get("edges_found", 0))), "execs": int(float(c.get("execs_done", 0))), "execs_ps": float(c.get("execs_per_sec", 0)),
                   "crashes": int(float(c.get("saved_crashes", 0))), "groups": int(float(c.get("crash_groups", 0)))},
        "series": series,
        "keys": rootcause_keys(folder) if which == "ours" else [],
    }


# ---------- helpers for the rest of the server (so no other module names a core file) ----------
def is_finished(folder: Path | None) -> bool:
    if not folder:
        return False
    full = (folder / "findings.csv").is_file() and (folder / "metrics" / "run_info.txt").is_file()
    return full or (folder / "patchdiff" / "summary.txt").is_file()  # a diff-only run has no findings


def download_files(folder: Path, what: str) -> list[Path]:
    """Files for a zip: the evidence bundles, the CSAF advisories, or the whole run folder without work/."""
    if what == "findings":
        pool = (folder / "findings").rglob("*")
    elif what == "csaf":
        pool = (folder / "findings").rglob("csaf*.json")
    else:
        pool = (p for p in folder.rglob("*") if p.relative_to(folder).parts[0] != "work")
    return [p for p in pool if p.is_file() and not p.is_symlink()]


# ---------- patch diff (old firmware run against this run) ----------
def patchdiff(folder: Path, cap: int = 300) -> dict | None:
    d = folder / "patchdiff"
    t = _text(d / "summary.txt")
    if t is None:
        return None
    summ = dict(re.findall(r"(\w+)=(\S+)", t))
    files = _csv(d / "files_changed.csv")
    return {
        "summary": summ, "matrix": _csv(d / "version_matrix.csv"), "candidates": _csv(d / "candidates.csv")[:cap], "routes": _csv(d / "routes_diff.csv"),
        "files": {"changed": sum(r["status"] == "changed" for r in files), "added": sum(r["status"] == "added" for r in files),
                  "removed": sum(r["status"] == "removed" for r in files), "rows": files[:cap]},
        "funcs": _count(_csv(d / "funcs.csv"), "status"),
    }
