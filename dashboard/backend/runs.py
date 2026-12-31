"""Run ids and folders. id = <root label>~<path under that root, parts joined by ~>. Imported roots are read-only."""
from pathlib import Path

import jobs
import settings
from runner import read


def roots() -> list[tuple[str, Path, str]]:
    out = [("runs", settings.RUNS_DIR, "own")]
    used = {"runs", "job"}
    for p in settings.IMPORT_DIRS:
        label = p.name.replace("~", "-") or "import"
        while label in used:
            label += "_"
        used.add(label)
        out.append((label, p, "imported"))
    return out


def _id(label: str, root: Path, folder: Path) -> str:
    return label + "~" + "~".join(folder.relative_to(root).parts)


def listing() -> list[dict]:
    items = []
    for label, root, source in roots():
        if not root.is_dir():
            continue
        for folder in read.discover(root):
            if any("~" in part for part in folder.relative_to(root).parts):
                continue
            items.append({"id": _id(label, root, folder), "path": folder, "source": source, "label": label,
                          "run": folder.parent.name, "base": folder.parent.parent})
    return items


def resolve(rid: str) -> tuple[Path | None, dict | None, str | None]:
    """-> (run folder or None, job record or None, source). Folder is always inside its root."""
    label, *parts = rid.split("~")
    if label == "job":
        return None, jobs.get(parts[0]) if len(parts) == 1 else None, "own"
    for lab, root, source in roots():
        if lab != label or not parts:
            continue
        folder = root.joinpath(*parts)
        try:
            if not folder.resolve().is_relative_to(root.resolve()) or not read.RUN_DIR.search(folder.name):
                return None, None, None
        except OSError:
            return None, None, None
        job = jobs.get(parts[0]) if lab == "runs" else None
        if folder.is_dir() or job:
            return (folder if folder.is_dir() else None), job, source
    return None, None, None
