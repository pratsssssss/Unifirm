"""Firmware library: data/firmware/<sha256>/<clean name>. Plain files, no database."""
import hashlib
import re
import shutil
import tempfile
from pathlib import Path

import settings

CLEAN = re.compile(r"[^A-Za-z0-9._-]")


def clean_name(name: str) -> str:
    n = CLEAN.sub("_", Path(name or "").name).lstrip(".") or "firmware.bin"
    return n[:120]


def save_upload(fileobj, name: str) -> dict:
    """Stream to a temp file while hashing, refuse over the size limit, then move under its sha256."""
    settings.FIRMWARE_DIR.mkdir(parents=True, exist_ok=True)
    h, size = hashlib.sha256(), 0
    with tempfile.NamedTemporaryFile(dir=settings.FIRMWARE_DIR, delete=False) as tmp:
        try:
            while chunk := fileobj.read(1 << 20):
                size += len(chunk)
                if size > settings.MAX_UPLOAD_BYTES:
                    raise ValueError("file too large")
                h.update(chunk)
                tmp.write(chunk)
        except Exception:
            Path(tmp.name).unlink(missing_ok=True)
            raise
    sha = h.hexdigest()
    dest = settings.FIRMWARE_DIR / sha
    dest.mkdir(exist_ok=True)
    target = dest / clean_name(name)
    if not any(dest.iterdir()):
        shutil.move(tmp.name, target)
    else:
        Path(tmp.name).unlink(missing_ok=True)
        target = next(dest.iterdir())
    return {"sha256": sha, "name": target.name, "size": size}


def get(sha: str) -> Path | None:
    if not re.fullmatch(r"[0-9a-f]{64}", sha or ""):
        return None
    d = settings.FIRMWARE_DIR / sha
    return next(iter(d.iterdir()), None) if d.is_dir() else None


def library() -> list[dict]:
    out = []
    if settings.FIRMWARE_DIR.is_dir():
        for d in sorted(settings.FIRMWARE_DIR.iterdir()):
            f = next(iter(d.iterdir()), None) if d.is_dir() else None
            if f and f.is_file():
                out.append({"sha256": d.name, "name": f.name, "size": f.stat().st_size})
    return out
