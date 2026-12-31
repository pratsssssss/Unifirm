"""Dashboard settings. Every one can be overridden by an environment variable of the same name."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent  # the dashboard folder


def _core() -> Path:
    if os.environ.get("CORE_DIR"):
        return Path(os.environ["CORE_DIR"]).resolve()
    if (ROOT.parent / "run.sh").is_file():  # dashboard sits inside the code folder (core/ or submit/)
        return ROOT.parent.resolve()
    return (ROOT.parent / "core").resolve()


CORE_DIR = _core()
DATA_DIR = Path(os.environ.get("DATA_DIR", ROOT / "data")).resolve()
RUNS_DIR = Path(os.environ.get("RUNS_DIR", DATA_DIR / "runs")).resolve()
FIRMWARE_DIR = DATA_DIR / "firmware"
JOBS_DIR = DATA_DIR / "jobs"


def _imports() -> list[Path]:
    if os.environ.get("IMPORT_DIRS"):
        return [Path(p).resolve() for p in os.environ["IMPORT_DIRS"].split(":") if p]
    cand = [CORE_DIR / "Output"]
    return [p.resolve() for p in cand if p.is_dir()]


IMPORT_DIRS = _imports()
UNIFIRM_IMAGE = os.environ.get("UNIFIRM_IMAGE", "unifirm:1.0")
MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_BYTES", 256 * 1024 * 1024))
HOST = "127.0.0.1"  # never changes
PORT = int(os.environ.get("PORT", 8000))
DIST_DIR = ROOT / "frontend" / "dist"
