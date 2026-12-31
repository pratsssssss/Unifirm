"""Build the command and environment for core/run.sh or core/compare.sh. Nothing else touches core's command line."""
import os
import re
from pathlib import Path

import settings

TAGS = {"network", "nonnet", "baseline", "llm", "multinode", "persist", "cgi", "nvram", "flash", "patchdiff", "diffonly"}
ENV_KEYS = {"BASELINE", "STATEFUL", "STATEFUL_SECS", "RCTRIAGE", "SCHED", "CUSTOM_MUTATOR", "NONNET_SECS", "NONNET_LANDLOCK", "PATCHDIFF_SECS", "PATCHDIFF_REPLAY_TIMEOUT"}
VALUE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


def run_name(firmware: Path) -> str:
    """run.sh: NAME = firmware file name without its last extension."""
    return firmware.stem


def new_run_id() -> str:
    import secrets, time
    return time.strftime("%Y-%m-%d_%H%M%S") + "_" + secrets.token_hex(2)


def build(firmware: Path, run: str, secs: int, tags: list[str], cores: int, extra: dict[str, str], compare: bool, prev: Path | None = None):
    if not 10 <= secs <= 7 * 86400:
        raise ValueError("secs out of range")
    if not 1 <= cores <= (os.cpu_count() or 1):
        raise ValueError("cores out of range")
    bad = [t for t in tags if t not in TAGS]
    if bad:
        raise ValueError(f"unknown tag: {bad[0]}")
    wants_diff = any(t in ("patchdiff", "diffonly") for t in tags)
    if wants_diff and prev is None:
        raise ValueError("patch diff needs the older run")
    if wants_diff and compare:
        raise ValueError("patch diff and compare do not combine")
    env = dict(os.environ)
    env.update({"OUTPUT": str(settings.RUNS_DIR), "UNIFIRM_IMAGE": settings.UNIFIRM_IMAGE})
    for k, v in extra.items():
        if k not in ENV_KEYS or not VALUE.match(str(v)):
            raise ValueError(f"bad setting: {k}")
        env[k] = str(v)
    if compare:
        env["CPUS"] = f"0-{cores - 1}"
        return [str(settings.CORE_DIR / "compare.sh"), str(firmware), str(secs)], env
    env.update({"RUN": run, "CORES": str(cores)})
    if wants_diff:
        env["PREV"] = str(prev)
    return [str(settings.CORE_DIR / "run.sh"), str(firmware), str(secs), *tags], env


def core_ready() -> bool:
    return (settings.CORE_DIR / "run.sh").is_file() and (settings.CORE_DIR / "compare.sh").is_file()


def preview(firmware: Path, secs: int, tags: list[str], cores: int, extra: dict[str, str], compare: bool, prev: Path | None = None) -> str:
    """The command a run will use, as one line for the page (paths relative to the dashboard where possible)."""
    argv, env = build(firmware, "<run id>", secs, tags, cores, extra, compare, prev)
    shown = [f"CPUS={env['CPUS']}"] if compare else [f"CORES={cores}", "RUN=<run id>"]
    if "PREV" in env:
        shown.append(f"PREV={_rel(Path(env['PREV']))}")
    shown += [f"OUTPUT={_rel(settings.RUNS_DIR)}"] + [f"{k}={v}" for k, v in extra.items()]
    return " ".join(shown + [_rel(Path(a)) if a.startswith("/") else a for a in argv])


def _rel(p: Path) -> str:
    try:
        return os.path.relpath(p, settings.ROOT)
    except ValueError:
        return str(p)
