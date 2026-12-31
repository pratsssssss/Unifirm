"""Stateless task execution adapter for core/ UNIFIRM Layers 1-4."""

import json
import os
import platform
import re
import shutil
import subprocess
import tempfile

from ..common.hashing import derive_sub_seeds, sha256_bytes, sha256_file
from ..common.schemas import (
    CampaignConfig,
    CandidateDiscovery,
    EnvironmentAttestation,
    TaskResult,
    TaskSpec,
)


def _sha_or_empty(path: str) -> str:
    return sha256_file(path) if path and os.path.isfile(path) else ""


def compute_rootfs_digest(rootfs_dir: str) -> str:
    """Compute fast deterministic digest over firmware rootfs bin/, lib/, sbin/."""
    entries = []
    for sub in ("bin", "lib", "sbin"):
        d = os.path.join(rootfs_dir, sub)
        if not os.path.isdir(d):
            continue
        for root, _, files in os.walk(d):
            for fn in sorted(files):
                p = os.path.join(root, fn)
                if os.path.islink(p):
                    entries.append(f"L:{os.path.relpath(p, rootfs_dir)}->{os.readlink(p)}")
                elif os.path.isfile(p):
                    entries.append(f"F:{os.path.relpath(p, rootfs_dir)}:{sha256_file(p)}")
    entries.sort()
    return sha256_bytes("\n".join(entries).encode("utf-8"))


def resolve_paths(core_dir: str, rootfs_dir: str | None = None) -> dict[str, str]:
    """Locate all binaries, shims, and core/ Layer 1-4 artifacts strictly inside core/."""
    core = os.path.abspath(core_dir)
    bin_dir = os.path.join(core, "engine", "distributed", "bin")
    rootfs = os.path.abspath(rootfs_dir or os.path.join(core, "rootfs"))
    return {
        "core": core,
        "bin_dir": bin_dir,
        "rootfs": rootfs,
        "qemu": os.environ.get("AFL_QEMU_TRACE", "/afl/afl-qemu-trace"),
        "det_worker": os.path.join(bin_dir, "det_worker"),
        "det_host": os.path.join(bin_dir, "det_host.so"),
        "det_guest": os.path.join(bin_dir, "det_guest.so"),
        "libdl": os.path.join(rootfs, "lib", "libdl.so.0"),
        "dispatch_harness": os.path.join(core, "harness", "web_harness", "libharness.so"),
        "segloc": os.path.join(core, "harness", "web_harness", "segloc.so"),
        "dispatch_grad": os.path.join(core, "engine", "gradient_feedback", "libdispatch_grad.uclibc.so"),
        "dispatch_mutator": os.path.join(core, "engine", "mutator", "dispatch_mutator.so"),
        "dispatch_grammar": os.path.join(core, "engine", "static_analysis", "out", "grammar.json"),
        "dispatch_sinks": os.path.join(core, "engine", "static_analysis", "out", "sinks.json"),
        "dispatch_dict": os.path.join(core, "engine", "static_analysis", "out", "dict.txt"),
    }


def _guest_preload(paths: dict[str, str]) -> str:
    return ":".join(
        [
            paths["libdl"],
            paths["det_guest"],
            paths["dispatch_harness"],
            paths["dispatch_grad"],
        ]
    )


def capture_guest_maps(
    paths: dict[str, str],
    config: CampaignConfig,
    sample_seed: str,
) -> list[str]:
    """Capture guest /proc/self/maps via AFL_QEMU_DEBUG_MAPS=1 using exact runtime preload."""
    target = os.path.join(paths["rootfs"], config.target_relpath.lstrip("/"))
    preload = _guest_preload(paths)
    qse = f"LD_PRELOAD={preload},DET_SEED=deadbeef12345678"
    for kv in config.guest_env:
        qse += f",{kv}"
    env = {
        "PATH": os.environ.get("PATH", "/afl:/usr/local/bin:/usr/bin:/bin"),
        "QEMU_LD_PREFIX": paths["rootfs"],
        "QEMU_SET_ENV": qse,
        "QEMU_RAND_SEED": "12345",
        "AFL_QEMU_DEBUG_MAPS": "1",
    }
    if config.guest_base:
        env["QEMU_GUEST_BASE"] = config.guest_base

    stdin_bytes = b""
    if sample_seed and os.path.isfile(sample_seed):
        with open(sample_seed, "rb") as fh:
            stdin_bytes = fh.read()
    try:
        proc = subprocess.run(
            [paths["qemu"], target, *config.target_args],
            input=stdin_bytes,
            capture_output=True,
            env=env,
            timeout=4,
        )
        out = (proc.stdout + proc.stderr).decode("latin-1", errors="replace")
    except subprocess.TimeoutExpired as exc:
        out = ((exc.stdout or b"") + (exc.stderr or b"")).decode("latin-1", errors="replace")
    return [ln for ln in out.splitlines() if re.match(r"^[0-9a-f]+-[0-9a-f]+\s+", ln)]


def compute_dispatch_inst_ranges(map_lines: list[str]) -> str:
    """Compute AFL_QEMU_INST_RANGES for dispatch (excludes uClibc and det_guest.so)."""
    include = ("bin/httpd", "libcfm.so", "libcommon.so", "libdispatch_grad")
    extra = os.environ.get("UNIFIRM_INST_INCLUDE", "")
    if extra:
        include = include + tuple(x.strip().lower() for x in extra.split(",") if x.strip())

    mod: dict[str, tuple[int, int]] = {}
    for line in map_lines:
        m = re.match(r"([0-9a-f]+)-([0-9a-f]+)\s+(\S{4})\s+\S+\s+\S+\s+\S+\s+(.*)$", line)
        if not m:
            continue
        start, end = int(m.group(1), 16), int(m.group(2), 16)
        perms, path = m.group(3), m.group(4).strip()
        if "x" not in perms or not path or "det_guest" in path:
            continue
        low = path.lower()
        if not any(tok in low for tok in include):
            continue
        lo, hi = mod.get(path, (start, end))
        mod[path] = (min(lo, start), max(hi, end))
    if not mod:
        raise RuntimeError("compute_dispatch_inst_ranges: no target modules found in guest map")
    return ",".join(
        f"0x{lo:x}-0x{hi:x}" for _, (lo, hi) in sorted(mod.items(), key=lambda kv: kv[1][0])
    )


def build_attestation(
    paths: dict[str, str],
    config: CampaignConfig,
    override_paths: dict[str, str] | None = None,
) -> EnvironmentAttestation:
    """Compute worker EnvironmentAttestation for compatibility checking."""
    p = {**paths, **(override_paths or {})}
    target = os.path.join(p["rootfs"], config.target_relpath.lstrip("/"))
    return EnvironmentAttestation(
        worker_hostname=platform.node(),
        host_arch=platform.machine(),
        target_mode=config.target_mode,
        emulator_sha256=_sha_or_empty(p["qemu"]),
        target_binary_sha256=_sha_or_empty(target),
        harness_sha256=_sha_or_empty(p["dispatch_harness"]),
        shim_guest_sha256=_sha_or_empty(p["det_guest"]),
        shim_host_sha256=_sha_or_empty(p["det_host"]),
        det_worker_sha256=_sha_or_empty(p["det_worker"]),
        mutator_sha256=_sha_or_empty(p["dispatch_mutator"]),
        grad_sha256=_sha_or_empty(p["dispatch_grad"]),
        inst_ranges_sha256=sha256_bytes(config.inst_ranges.encode("utf-8")),
        rootfs_digest=compute_rootfs_digest(p["rootfs"]),
    )


def execute_task(
    spec: TaskSpec,
    config: CampaignConfig,
    attestation: EnvironmentAttestation,
    paths: dict[str, str],
    seed_file: str,
    virgin_file: str,
    splice_dir: str | None,
    sandbox_root: str,
    mutator_path: str = "",
    grammar_path: str = "",
    sinks_path: str = "",
    dict_path: str = "",
) -> tuple[TaskResult, dict[str, bytes]]:
    """Execute one immutable TaskSpec in an isolated sandbox and return (TaskResult, blobs)."""
    os.makedirs(sandbox_root, exist_ok=True)
    sandbox = tempfile.mkdtemp(dir=sandbox_root, prefix=f"ep{spec.epoch_id}_t{spec.task_idx}_")
    try:
        _, qemu_u64 = derive_sub_seeds(spec.task_prng_seed)
        target = os.path.join(paths["rootfs"], config.target_relpath.lstrip("/"))
        preload = _guest_preload(paths)
        qse = f"LD_PRELOAD={preload},DET_SEED={spec.task_prng_seed}"
        if config.overflow_oracle > 0:
            qse += f",HARNESS_OVERFLOW_ORACLE={config.overflow_oracle}"
        for kv in config.guest_env:
            qse += f",{kv}"

        env: dict[str, str] = {
            "PATH": "/afl:/usr/local/bin:/usr/bin:/bin",
            "QEMU_LD_PREFIX": paths["rootfs"],
            "QEMU_SET_ENV": qse,
            "QEMU_RAND_SEED": str(qemu_u64),
            "DET_SEED": spec.task_prng_seed,
            "LD_PRELOAD": paths["det_host"],
            "AFL_NO_UI": "1",
        }
        if config.guest_base:
            env["QEMU_GUEST_BASE"] = config.guest_base
        if config.entrypoint:
            env["AFL_ENTRYPOINT"] = config.entrypoint
        if config.inst_ranges:
            env["AFL_QEMU_INST_RANGES"] = config.inst_ranges
        else:
            env["AFL_INST_LIBS"] = "1"
        if config.use_compcov:
            env["AFL_COMPCOV_LEVEL"] = "2"
        if grammar_path and os.path.isfile(grammar_path):
            env["UNIFIRM_GRAMMAR"] = grammar_path
        if sinks_path and os.path.isfile(sinks_path):
            env["UNIFIRM_SINKS"] = sinks_path
        env["UNIFIRM_SCHED"] = "1" if config.dispatch_sched else "0"
        env["UNIFIRM_SCHED_BASE"] = str(config.base_budget)

        out_dir = os.path.join(sandbox, "out")
        cmd = [
            paths["det_worker"],
            "--target", target,
            "--qemu", paths["qemu"],
            "--seed", seed_file,
            "--prng-seed", spec.task_prng_seed,
            "--budget", str(spec.exec_budget),
            "--timeout-ms", str(config.timeout_ms),
            "--virgin-map", virgin_file,
            "--out-dir", out_dir,
            "--map-size", str(config.map_size),
            "--max-input", "65536",
        ]
        for a in config.target_args:
            cmd += ["--target-arg", a]
        if mutator_path and os.path.isfile(mutator_path):
            cmd += ["--mutator", mutator_path, "--custom-pct", "80"]
        if dict_path and os.path.isfile(dict_path):
            cmd += ["--dict", dict_path]
        if splice_dir and os.path.isdir(splice_dir):
            cmd += ["--splice-dir", splice_dir]

        proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"det_worker failed (rc={proc.returncode}): {proc.stderr[-1000:]}")

        res_path = os.path.join(out_dir, "result.json")
        raw = json.load(open(res_path, "r", encoding="utf-8"))
        discoveries: list[CandidateDiscovery] = []
        blobs: dict[str, bytes] = {}
        for d in raw.get("discoveries", []):
            disc = CandidateDiscovery.from_dict(d)
            discoveries.append(disc)
            cand_file = os.path.join(out_dir, f"cand_{disc.local_exec_offset:06d}.bin")
            with open(cand_file, "rb") as fh:
                blobs[disc.input_sha256] = fh.read()

        result = TaskResult(
            task_id=spec.task_id,
            epoch_id=spec.epoch_id,
            task_idx=spec.task_idx,
            worker_attestation_sha256=attestation.digest(),
            execs_completed=int(raw["execs_completed"]),
            bitmap_delta_sha256=str(raw["bitmap_delta_sha256"]),
            discoveries=discoveries,
        ).with_digest()
        return result, blobs
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)
