#!/usr/bin/env python3
"""External-tool validation for supported ARM and MIPS32 profiles."""
from __future__ import annotations
import argparse
import hashlib
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
ARCH = Path(__file__).resolve().parents[1]
EXPECTED_ARM_RUNNER_SHA256 = "8144b4ed15da9c2347849b1d36a0d046fcb03f131cbc984de77684050056714a"
EXPECTED_AFL_COMMIT = "c340a022e2546488c15f85593d0f37e30eeaab3a"
EXPECTED_QEMU_AFL = "ef1cd9a8cb"
EXPECTED_QEMU_AFL_COMMIT = "ef1cd9a8cb1522c918faab42805216f9a4054dda"
SAFE_ARTIFACTS_ROOT = Path("/tmp/saptang-lp03-bonus1-validation")

def run(command: list[str], *, env: dict[str, str] | None = None, input_bytes: bytes | None = None, log: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    if log:
        with log.open("wb") as stream:
            result = subprocess.run(command, env=env, input=input_bytes, stdout=stream, stderr=subprocess.STDOUT)
    else:
        result = subprocess.run(command, env=env, input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if check and result.returncode:
        output = result.stdout.decode(errors="replace") if result.stdout else log.read_text(errors="replace")
        raise RuntimeError(f"command failed ({result.returncode}): {command}\n{output[-4000:]}")
    return result

def stat_value(stats: str, key: str) -> int:
    match = re.search(rf"^{re.escape(key)}\s*:\s*(\d+)", stats, re.MULTILINE)
    if not match:
        raise RuntimeError(f"{key} missing from fuzzer_stats")
    return int(match.group(1))

def map_for(afl: Path, target: Path, seed: bytes, name: str, root: Path) -> tuple[Path, str]:
    seed_dir, map_dir = root / f"map-in-{name}", root / f"map-out-{name}"
    seed_dir.mkdir()
    (seed_dir / "seed").write_bytes(seed)
    env = os.environ.copy()
    env.update({"AFL_PATH": str(afl), "AFL_SKIP_CPUFREQ": "1", "AFL_NO_UI": "1"})
    result = run([str(afl / "afl-showmap"), "-Q", "-i", str(seed_dir), "-o", str(map_dir), "--", str(target)], env=env, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"afl-showmap failed for {name}: {result.stdout.decode(errors='replace')}")
    maps = list(map_dir.iterdir())
    if len(maps) != 1:
        raise RuntimeError(f"expected one map for {name}, got {maps}")
    return maps[0], result.stdout.decode(errors="replace")

def validate_artifacts_dir(requested: Path, *, safe_root: Path = SAFE_ARTIFACTS_ROOT,
                           protected_roots: tuple[Path, ...] = ()) -> Path:
    """Canonicalize and validate a new output path before any artifacts are created."""
    try:
        safe_argument = safe_root.expanduser().absolute()
        safe = safe_argument.resolve(strict=True)
        temporary_root = Path("/tmp").resolve(strict=True)
        raw = requested.expanduser()
        out = raw.resolve(strict=False)
        protected = tuple(path.resolve(strict=True) for path in protected_roots)
    except (OSError, RuntimeError) as exc:
        if isinstance(exc, RuntimeError) and str(exc).startswith("artifacts path"):
            raise
        raise RuntimeError(f"cannot safely resolve artifacts path {requested}: {exc}") from exc
    if safe != safe_argument:
        raise RuntimeError(f"safe artifacts root must not resolve through a symlink: {safe_argument}")
    if safe != temporary_root and temporary_root not in safe.parents:
        raise RuntimeError(f"safe artifacts root must be inside {temporary_root}: {safe}")
    if not safe.is_dir():
        raise RuntimeError(f"safe artifacts root is not a directory: {safe}")
    if out == safe or safe not in out.parents:
        raise RuntimeError(f"artifacts path must be a new directory below safe temporary root {safe}: {out}")
    for root in protected:
        if out == root or root in out.parents:
            raise RuntimeError(f"artifacts path resolves inside protected project/worktree {root}: {out}")
    if raw.exists() or raw.is_symlink() or out.exists():
        raise RuntimeError(f"artifacts path already exists; refusing to overwrite: {out}")
    return out


def build_crash_replay_command(afl: Path, target: Path, crash_testcase: Path,
                               map_dir: Path, timeout_ms: int = 10000) -> list[str]:
    """Replay one isolated crash seed with AFL++ QEMU and an explicit timeout."""
    if timeout_ms <= 0:
        raise ValueError("crash replay timeout must be positive")
    if not crash_testcase.is_file():
        raise ValueError(f"crash testcase is missing: {crash_testcase}")
    return [str(afl / "afl-showmap"), "-Q", "-t", str(timeout_ms),
            "-i", str(crash_testcase.parent), "-o", str(map_dir),
            "--", str(target)]


def classify_crash_replay(returncode: int, output: str, map_dir: Path) -> dict[str, object]:
    """Accept only a completed SIGABRT replay with a captured coverage map."""
    text = output.lower()
    if "program timed off" in text or "timed out" in text:
        raise RuntimeError(f"MIPS crash replay timed out (afl-showmap status {returncode})")
    if returncode in (1, 3):
        raise RuntimeError(
            f"MIPS crash replay launcher/infrastructure failure: afl-showmap returned "
            f"timeout status {returncode} without reporting a timeout"
        )
    if returncode == 0:
        raise RuntimeError("MIPS crash testcase exited normally; no crash was reproduced")
    if returncode != 2:
        raise RuntimeError(f"MIPS crash replay launcher/infrastructure failure (status {returncode})")
    match = re.search(r"Program killed by signal\s+(\d+)", output, re.IGNORECASE)
    if not match:
        raise RuntimeError("MIPS crash replay failed to report the child signal")
    observed_signal = int(match.group(1))
    if observed_signal != signal.SIGABRT:
        raise RuntimeError(f"MIPS crash replay observed unexpected signal {observed_signal}; expected SIGABRT (6)")
    if not map_dir.is_dir():
        raise RuntimeError(f"MIPS crash replay coverage directory is missing: {map_dir}")
    maps = [path for path in map_dir.iterdir() if path.is_file()]
    if len(maps) != 1 or maps[0].stat().st_size == 0:
        raise RuntimeError(f"MIPS crash replay did not capture exactly one non-empty coverage map: {maps}")
    return {"returncode": returncode, "signal": observed_signal,
            "coverage_map": str(maps[0]),
            "coverage_sha256": hashlib.sha256(maps[0].read_bytes()).hexdigest()}


def disable_core_dumps() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def validate_mips_r1_variants(endian: str, afl: Path, out: Path) -> None:
    """Validate static MIPS32 Release 1/o32 soft and FP32 binaries."""
    compiler = shutil.which("mipsel-linux-gnu-gcc")
    family = "le" if endian == "little" else "be"
    qemu = shutil.which("qemu-mipsel" if endian == "little" else "qemu-mips")
    endian_flag = "-EL" if endian == "little" else "-EB"
    expected_endian = "little endian" if endian == "little" else "big endian"
    profile_id = f"mips32{family}-r1-o32-static"
    if not compiler or not qemu:
        raise RuntimeError("MIPS32 R1 validation requires mipsel-linux-gnu-gcc and the matching user QEMU")
    results = {}
    variants = (
        ("soft", ["-msoft-float"], "soft", None),
        ("fp32", ["-mfp32", "-mhard-float"], "double", "DOUBLE"),
    )
    for name, fp_flags, expected_fp, fp_macro in variants:
        target = out / f"mips32{family}-r1-{name}-target"
        command = [compiler, endian_flag, "-mabi=32", "-march=mips32", *fp_flags,
                   "-O0", "-nostdlib", "-static", "-Wl,-e,_start",
                   "-Wl,--build-id=none"]
        if fp_macro:
            command.append(f"-DSAPTANG_MIPSBE_TEST_{fp_macro}=1")
        command.extend([str(ARCH / "tests/mips32be_target.c"), "-o", str(target)])
        run(command, log=out / f"mips32{family}-r1-{name}-compile.log")
        header = run(["readelf", "-h", str(target)]).stdout.decode(errors="replace")
        attributes = run(["readelf", "-A", str(target)]).stdout.decode(errors="replace")
        if not all(value in header for value in ("ELF32", expected_endian, "o32", "MIPS")):
            raise RuntimeError(f"MIPS32 {family.upper()} R1 {name} target lacks expected ELF metadata")
        resolved = __import__("json").loads(run([
            sys.executable, str(ARCH / "resolve.py"), str(target), "--json"
        ]).stdout.decode())
        if (resolved["profile"]["id"] != profile_id or
                resolved["elf"]["float_abi"] != expected_fp):
            raise RuntimeError(f"MIPS32 {family.upper()} R1 {name} target resolved to wrong capability: {resolved}")
        direct = {}
        for label, data, expected in (("zero", b"@", 0), ("alternate", b"A", 11)):
            result = subprocess.run([qemu, str(target)], input=data,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            direct[label] = result.returncode
            if result.returncode != expected:
                raise RuntimeError(f"direct {qemu} R1 {name}/{label}: {result.returncode}")
        zero_map, _ = map_for(afl, target, b"@", f"mips{family}-r1-{name}-zero", out)
        alt_map, _ = map_for(afl, target, b"A", f"mips{family}-r1-{name}-alternate", out)
        zero_hash = hashlib.sha256(zero_map.read_bytes()).hexdigest()
        alt_hash = hashlib.sha256(alt_map.read_bytes()).hexdigest()
        if zero_hash == alt_hash:
            raise RuntimeError(f"MIPS32 {family.upper()} R1 {name} AFL++ maps did not distinguish input paths")
        results[name] = {"target": str(target), "float_abi": expected_fp,
                         "direct": direct, "coverage_zero": zero_hash,
                         "coverage_alternate": alt_hash,
                         "readelf_attributes": attributes}
    (out / f"mips32{family}-r1-evidence.json").write_text(
        __import__("json").dumps(results, indent=2) + "\n")
    print(f"MIPS32{family.upper()} R1: soft and FP32/o32 direct execution plus AFL++ coverage passed")

def validate_mips_fp64_recognition_only(endian: str, afl: Path, out: Path) -> None:
    """Show FP64 metadata is identified, but pinned AFL QEMU cannot execute it."""
    compiler = shutil.which("mipsel-linux-gnu-gcc")
    qemu = shutil.which("qemu-mipsel" if endian == "little" else "qemu-mips")
    if not compiler or not qemu:
        raise RuntimeError("FP64 capability check requires the MIPS cross compiler and user QEMU")
    endian_flag = "-EL" if endian == "little" else "-EB"
    family = "le" if endian == "little" else "be"
    target = out / f"mips32{family}-fp64-unvalidated"
    run([compiler, endian_flag, "-mabi=32", "-march=mips32r2", "-mhard-float",
         "-mfp64", "-O0", "-nostdlib", "-static", "-Wl,-e,_start",
         "-Wl,--build-id=none", "-DSAPTANG_MIPSBE_TEST_DOUBLE=1",
         str(ARCH / "tests/mips32be_target.c"), "-o", str(target)],
        log=out / f"mips32{family}-fp64-compile.log")
    resolved = __import__("json").loads(run([
        sys.executable, str(ARCH / "resolve.py"), str(target), "--json"
    ]).stdout.decode())
    if (resolved["elf"]["float_abi"] != "fp64" or
            resolved["profile"]["resolution_status"] != "recognized-not-executable"):
        raise RuntimeError(f"FP64 target was not kept recognition-only: {resolved}")
    direct = {}
    for label, data, expected in (("zero", b"@", 0), ("alternate", b"A", 11)):
        result = subprocess.run([qemu, str(target)], input=data,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        direct[label] = result.returncode
        if result.returncode != expected:
            raise RuntimeError(f"system QEMU FP64 {family}/{label} failed: {result.returncode}")
    seeds = out / f"mips32{family}-fp64-seeds"
    seeds.mkdir()
    (seeds / "zero").write_bytes(b"@")
    map_dir = out / f"mips32{family}-fp64-afl-map"
    env = os.environ.copy()
    env.update({"AFL_PATH": str(afl), "AFL_SKIP_CPUFREQ": "1", "AFL_NO_UI": "1"})
    result = run([str(afl / "afl-showmap"), "-Q", "-m", "none", "-t", "2000",
                  "-i", str(seeds), "-o", str(map_dir), "--", str(target)],
                 env=env, check=False)
    text = result.stdout.decode(errors="replace")
    if result.returncode == 0 or "signal 4" not in text.lower():
        raise RuntimeError(f"expected pinned AFL QEMU FP64 rejection was not observed: {text}")
    evidence = {"target": str(target), "profile_status": resolved["profile"]["resolution_status"],
                "system_qemu_return_codes": direct, "afl_showmap_returncode": result.returncode,
                "afl_showmap_signal": 4, "reason": "pinned QEMU AFL default CPU 24Kf raises SIGILL"}
    (out / f"mips32{family}-fp64-evidence.json").write_text(
        __import__("json").dumps(evidence, indent=2) + "\n")
    print(f"MIPS32{family.upper()} FP64: recognized; system QEMU passed; AFL++ QEMU rejected SIGILL; not executable")


def validate_file_input_delivery(afl: Path, out: Path) -> None:
    """Exercise AFL++ @@ substitution with a static MIPS target that reads argv[1]."""
    compiler = shutil.which("mipsel-linux-gnu-gcc")
    if not compiler:
        raise RuntimeError("mipsel-linux-gnu-gcc is unavailable for file-input validation")
    source = out / "file reader target.c"
    source.write_text(
        "#include <stdio.h>\n"
        "__attribute__((noinline)) void odd(void){puts(\"ODD\");}"
        "__attribute__((noinline)) void even(void){puts(\"EVEN\");}"
        "int main(int argc,char **argv){if(argc!=2)return 90;"
        "FILE *f=fopen(argv[1],\"rb\");if(!f)return 91;"
        "int c=fgetc(f);fclose(f);if(c&1)odd();else even();return 0;}\n")
    target = out / "MIPS file reader target"
    run([compiler, "-O0", "-mabi=32", "-EL", "-march=mips32r2", "-static",
         str(source), "-o", str(target)])
    seeds = out / "file input seeds"
    seeds.mkdir()
    seed_a = seeds / "seed A"
    seed_a.write_bytes(b"A")
    reference_dir = out / "file reference input"
    reference_dir.mkdir()
    seed_b = reference_dir / "seed B"
    seed_b.write_bytes(b"@")
    hashes_before = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in (seed_a, seed_b)}

    def showmap(seed: Path, name: str) -> Path:
        seed_dir, map_dir = out / f"file-map-input-{name}", out / f"file-map-output-{name}"
        seed_dir.mkdir()
        (seed_dir / seed.name).write_bytes(seed.read_bytes())
        env = os.environ.copy()
        env.update({"AFL_PATH": str(afl), "AFL_SKIP_CPUFREQ": "1", "AFL_NO_UI": "1"})
        result = run([str(afl / "afl-showmap"), "-Q", "-i", str(seed_dir), "-o", str(map_dir),
                      "--", str(target), "@@"], env=env, check=False)
        if result.returncode != 0:
            raise RuntimeError(f"AFL++ QEMU @@ replay failed for {name}: {result.stdout.decode(errors='replace')}")
        maps = list(map_dir.iterdir())
        if len(maps) != 1:
            raise RuntimeError(f"expected one @@ coverage map for {name}, got {maps}")
        return maps[0]

    map_a, map_even = showmap(seed_a, "A"), showmap(seed_b, "even")
    hash_a, hash_even = hashlib.sha256(map_a.read_bytes()).hexdigest(), hashlib.sha256(map_even.read_bytes()).hexdigest()
    if hash_a == hash_even:
        raise RuntimeError("AFL++ @@ delivery did not reach distinct odd/even target paths")
    campaign = out / "file input campaign"
    command = [sys.executable, str(ARCH / "fuzz.py"), "--target", str(target),
               "--input-dir", str(seeds), "--output-dir", str(campaign), "--afl-path", str(afl),
               "--input-mode", "file", "--target-arg", "@@", "--duration", "4",
               "--timeout-ms", "1000", "--env", "AFL_NO_UI=1",
               "--env", "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1"]
    run(command, log=out / "file-input-fuzz.log")
    stats_path = campaign / "default/fuzzer_stats"
    if not stats_path.is_file():
        raise RuntimeError("file-input AFL++ campaign did not produce fuzzer_stats")
    stats = stats_path.read_text(errors="replace")
    execs, paths, edges = (stat_value(stats, key) for key in ("execs_done", "corpus_count", "edges_found"))
    queue_files = sorted((campaign / "default/queue").glob("id:*"))
    if execs < 1 or paths < 2 or edges < 2 or len(queue_files) < 2:
        raise RuntimeError(f"file-input campaign lacked mutation/path feedback: execs={execs}, paths={paths}, edges={edges}, queue={len(queue_files)}")
    mutated_even = next((p for p in queue_files
                         if p.read_bytes() != b"A" and p.read_bytes() and not (p.read_bytes()[0] & 1)), None)
    if mutated_even is None:
        raise RuntimeError("AFL++ did not retain a mutated testcase reaching the even-byte path")
    replay = showmap(mutated_even, "campaign-replay")
    if not replay.is_file() or not replay.stat().st_size:
        raise RuntimeError("independent AFL++ @@ replay produced no coverage map")
    if hashlib.sha256(replay.read_bytes()).digest() != hashlib.sha256(map_even.read_bytes()).digest():
        raise RuntimeError("mutated even-byte queue testcase did not replay the expected file-input path")
    hashes_after = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in (seed_a, seed_b)}
    if hashes_after != hashes_before:
        raise RuntimeError("file-input launcher modified its input or reference corpus")
    print(f"AFL++ @@ file delivery: execs={execs}, paths={paths}, edges={edges}; odd/even maps differ; mutated queue testcase replayed; corpus unchanged")

def validate_mipsbe_campaign(afl: Path, out: Path) -> None:
    """Build and execute a real static MIPS32BE target through the isolated runner."""
    compiler = shutil.which("mipsel-linux-gnu-gcc")
    qemu = shutil.which("qemu-mips")
    if not compiler or not qemu:
        raise RuntimeError("MIPSBE validation requires mipsel-linux-gnu-gcc and qemu-mips")
    variants = (
        ("soft", ["-msoft-float"], "soft", None),
        ("fpxx", ["-mfpxx"], "fpxx", "DOUBLE"),
        ("single", ["-mhard-float", "-msingle-float"], "single", "FLOAT"),
    )
    validate_mips_r1_variants("big", afl, out)
    targets = {}
    direct = {}
    coverage_maps = {}
    for name, fp_flags, expected_fp, fp_macro in variants:
        target = out / f"mips32be-{name}-target"
        command = [compiler, "-EB", "-mabi=32", "-march=mips32r2", *fp_flags,
                   "-O0", "-nostdlib", "-static", "-Wl,-e,_start",
                   "-Wl,--build-id=none"]
        if fp_macro:
            command.append(f"-DSAPTANG_MIPSBE_TEST_{fp_macro}=1")
        command.extend([str(ARCH / "tests/mips32be_target.c"), "-o", str(target)])
        run(command, log=out / f"mips32be-{name}-compile.log")
        header = run(["readelf", "-h", str(target)]).stdout.decode(errors="replace")
        attributes = run(["readelf", "-A", str(target)]).stdout.decode(errors="replace")
        segments = run(["readelf", "-l", str(target)]).stdout.decode(errors="replace")
        dynamic = run(["readelf", "-d", str(target)], check=False).stdout.decode(errors="replace")
        if not all(value in header for value in ("ELF32", "big endian", "o32", "mips32r2")):
            raise RuntimeError(f"MIPSBE {name} target lacks ELF32/MSB/R2/o32 metadata")
        if "INTERP" in segments or "There is no dynamic section" not in dynamic:
            raise RuntimeError(f"MIPSBE {name} target unexpectedly requires a runtime")
        resolved_text = run([sys.executable, str(ARCH / "resolve.py"), str(target), "--json"]).stdout.decode()
        resolved = __import__("json").loads(resolved_text)
        if (resolved["profile"]["id"] != "mips32be-r2-o32-static" or
                resolved["elf"]["float_abi"] != expected_fp):
            raise RuntimeError(f"MIPSBE {name} target did not resolve to its exact ABI capability: {resolved_text}")
        targets[name] = target
        direct[name] = {}
        for label, data, expected in (("zero", b"@", 0), ("alternate", b"A", 11)):
            result = subprocess.run([qemu, str(target)], input=data,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     preexec_fn=disable_core_dumps)
            direct[name][label] = result.returncode
            if result.returncode != expected:
                raise RuntimeError(f"direct qemu-mips {name}/{label}: got {result.returncode}, expected {expected}")
        map_zero, _ = map_for(afl, target, b"@", f"mipsbe-{name}-zero", out)
        map_alt, _ = map_for(afl, target, b"A", f"mipsbe-{name}-alternate", out)
        zero_hash = hashlib.sha256(map_zero.read_bytes()).hexdigest()
        alternate_hash = hashlib.sha256(map_alt.read_bytes()).hexdigest()
        if zero_hash == alternate_hash:
            raise RuntimeError(f"MIPSBE {name} AFL++ QEMU did not distinguish input paths")
        coverage_maps[name] = {"zero": zero_hash, "alternate": alternate_hash}

    validate_mips_fp64_recognition_only("big", afl, out)

    crash_result = subprocess.run([qemu, str(targets["soft"])], input=b"!",
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  preexec_fn=disable_core_dumps)
    direct["soft"]["crash"] = crash_result.returncode
    if crash_result.returncode != -signal.SIGABRT:
        raise RuntimeError(f"direct qemu-mips soft-float crash returned {crash_result.returncode}, expected SIGABRT")

    dry_inputs = out / "mips32be-dry-run-seeds"
    dry_inputs.mkdir()
    (dry_inputs / "seed").write_bytes(b"@")
    for name, target in targets.items():
        dry_output = out / f"mips32be-{name}-dry-run-output"
        dry = run([sys.executable, str(ARCH / "fuzz.py"), "--target", str(target),
                   "--input-dir", str(dry_inputs), "--output-dir", str(dry_output),
                   "--afl-path", str(afl), "--duration", "2", "--dry-run"])
        if dry_output.exists() or "mips32be-r2-o32-static" not in dry.stdout.decode(errors="replace"):
            raise RuntimeError(f"MIPSBE {name} launcher dry-run failed or created campaign output")

    seeds = out / "mips32be-seeds"
    seeds.mkdir()
    for name, data in (("zero", b"@"), ("alternate", b"A"), ("crash", b"!")):
        (seeds / name).write_bytes(data)
    campaign = out / "mips32be-campaign"
    soft_target = targets["soft"]
    run([sys.executable, str(ARCH / "fuzz.py"), "--target", str(soft_target),
         "--input-dir", str(seeds), "--output-dir", str(campaign),
         "--afl-path", str(afl), "--duration", "6", "--timeout-ms", "1500",
         "--env", "AFL_NO_UI=1",
         "--env", "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1"],
        log=out / "mips32be-fuzz.log")
    stats_path = campaign / "default/fuzzer_stats"
    if not stats_path.is_file():
        raise RuntimeError("MIPSBE AFL++ campaign did not create fuzzer_stats")
    stats = stats_path.read_text(errors="replace")
    execs, paths, edges, crashes = (stat_value(stats, key) for key in
                                    ("execs_done", "corpus_count", "edges_found", "saved_crashes"))
    if execs < 1 or paths < 1 or edges < 1 or crashes < 1:
        raise RuntimeError(f"MIPSBE campaign lacked executions, coverage, or crash: execs={execs} paths={paths} edges={edges} crashes={crashes}")
    crash_files = [item for item in (campaign / "default/crashes").iterdir()
                   if item.is_file() and item.name.startswith("id:")]
    if not crash_files:
        raise RuntimeError("MIPSBE campaign saved no crash testcase")
    crash_files.sort(key=lambda item: item.name)
    testcase = out / "mips32be-crash-replay" / crash_files[0].name
    testcase.parent.mkdir()
    shutil.copy2(crash_files[0], testcase)
    replay_map = out / "mips32be-crash-map"
    replay_command = build_crash_replay_command(afl, soft_target, testcase, replay_map, 10000)
    replay_env = os.environ.copy()
    replay_env.update({"AFL_PATH": str(afl), "AFL_SKIP_CPUFREQ": "1", "AFL_NO_UI": "1"})
    replay_log = out / "mips32be-crash-replay.log"
    with replay_log.open("wb") as stream:
        replay_result = subprocess.run(replay_command, env=replay_env, stdout=stream,
                                       stderr=subprocess.STDOUT, preexec_fn=disable_core_dumps)
    evidence = classify_crash_replay(replay_result.returncode,
                                     replay_log.read_text(errors="replace"), replay_map)
    direct_crash = subprocess.run([qemu, str(soft_target)], input=testcase.read_bytes(),
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  preexec_fn=disable_core_dumps)
    if direct_crash.returncode != -signal.SIGABRT:
        raise RuntimeError(f"independent MIPSBE QEMU replay returned {direct_crash.returncode}")
    (out / "mips32be-evidence.json").write_text(__import__("json").dumps({
        "targets": {name: str(path) for name, path in targets.items()},
        "runner": str(afl / "afl-qemu-trace"),
        "manifest": str(afl / "saptang-architecture.json"),
        "direct_exit_codes": direct, "execs": execs, "corpus_paths": paths,
        "coverage_edges": edges, "saved_crashes": crashes,
        "coverage_maps": coverage_maps,
        "crash_testcase": str(testcase),
        "crash_testcase_sha256": hashlib.sha256(testcase.read_bytes()).hexdigest(),
        "replay_command": replay_command, "replay_signal": evidence["signal"],
        "replay_timeout_ms": 10000, "replay_coverage_sha256": evidence["coverage_sha256"],
        "direct_crash_returncode": direct_crash.returncode
    }, indent=2))
    print(f"MIPS32BE QEMU/AFL++: profile=mips32be-r2-o32-static validated_fp_abis={list(targets)} execs={execs} paths={paths} edges={edges} crashes={crashes}; direct exits={direct}; replay signal={evidence['signal']} timeout=10000ms")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arm-afl-path", type=Path)
    parser.add_argument("--arm-sysroot", type=Path)
    parser.add_argument("--mips-afl-path", type=Path, required=True)
    parser.add_argument("--mipsbe-afl-path", type=Path,
                        help="isolated CPU_TARGET=mips runner for the validated big-endian profile")
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    parser.add_argument("--mips-only", action="store_true",
                        help="run only MIPS smoke, campaign, and crash replay")
    args = parser.parse_args()
    arm_afl = args.arm_afl_path.resolve() if args.arm_afl_path else None
    arm_root = args.arm_sysroot.resolve() if args.arm_sysroot else None
    mips_afl = args.mips_afl_path.resolve()
    mipsbe_afl = args.mipsbe_afl_path.resolve() if args.mipsbe_afl_path else None
    project_root = ROOT.parent.parent
    out = validate_artifacts_dir(args.artifacts_dir, safe_root=SAFE_ARTIFACTS_ROOT,
                                 protected_roots=(ROOT, project_root))
    out.mkdir(parents=True, exist_ok=False)
    arm_runner = None
    arm_hash_before = None
    if not args.mips_only:
        if arm_afl is None or arm_root is None:
            parser.error("--arm-afl-path and --arm-sysroot are required unless --mips-only is used")
        arm_runner = arm_afl / "afl-qemu-trace"
        arm_hash_before = hashlib.sha256(arm_runner.read_bytes()).hexdigest()
        if arm_hash_before != EXPECTED_ARM_RUNNER_SHA256:
            raise RuntimeError(f"ARM runner hash mismatch before validation: {arm_hash_before}")
        if (mips_afl / "afl-qemu-trace").resolve() == arm_runner.resolve():
            raise RuntimeError("MIPS and ARM runner paths must be isolated")
    afl_commit = subprocess.check_output(["git", "-C", str(mips_afl), "rev-parse", "HEAD"], text=True).strip()
    if afl_commit != EXPECTED_AFL_COMMIT:
        raise RuntimeError(f"MIPS AFL++ commit mismatch: {afl_commit}")
    qemu_version = (mips_afl / "qemu_mode/QEMUAFL_VERSION").read_text().strip()
    qemu_head = subprocess.check_output(["git", "-C", str(mips_afl / "qemu_mode/qemuafl"), "rev-parse", "--short=10", "HEAD"], text=True).strip()
    if qemu_version != EXPECTED_QEMU_AFL or qemu_head != EXPECTED_QEMU_AFL:
        raise RuntimeError(f"MIPS QemuAFL version mismatch: file={qemu_version} checkout={qemu_head}")
    manifest = __import__("json").loads((mips_afl / "saptang-architecture.json").read_text())
    expected_manifest = {
        "schema_version": 3,
        "runner_family": "mips32le",
        "architecture": "mips",
        "elf_class": 32,
        "endianness": "little",
        "qemu_cpu_target": "mipsel",
        "afl_commit": EXPECTED_AFL_COMMIT,
        "qemuafl_commit": EXPECTED_QEMU_AFL_COMMIT,
        "runner_file": "afl-qemu-trace",
    }
    for key, expected in expected_manifest.items():
        if manifest.get(key) != expected:
            raise RuntimeError(
                f"MIPS runner manifest mismatch for {key}: "
                f"expected {expected!r}, got {manifest.get(key)!r}"
            )
    if "mips32le-r2-o32-static" not in manifest.get("profile_ids", []):
        raise RuntimeError("MIPS runner manifest does not declare the static MIPS32LE capability")
    compiler = shutil.which("mipsel-linux-gnu-gcc")
    if not compiler:
        raise RuntimeError("mipsel-linux-gnu-gcc is unavailable")
    target = out / "mips32le-target"
    run([compiler, "-O2", "-mabi=32", "-EL", "-march=mips32r2", "-static", str(ARCH / "tests/mips32le_target.c"), "-o", str(target)], log=out / "mips-compile.log")
    header = run(["readelf", "-h", str(target)]).stdout.decode(errors="replace")
    program_headers = run(["readelf", "-l", str(target)]).stdout.decode(errors="replace")
    abi_report = run(["readelf", "-A", str(target)]).stdout.decode(errors="replace")
    if "ELF32" not in header or "little endian" not in header or "o32" not in header or "mips32r2" not in header:
        raise RuntimeError("compiled smoke target lacks required ELF32/LE/MIPS32R2/o32 ABI")
    if "INTERP" in program_headers:
        raise RuntimeError("smoke target unexpectedly has an INTERP segment")
    resolved = run([sys.executable, str(ARCH / "resolve.py"), str(target), "--json"]).stdout.decode()
    if '"id": "mips32le-r2-o32-static"' not in resolved:
        raise RuntimeError(f"MIPS smoke target did not resolve to the narrow profile: {resolved}")
    fp_lines = [line.strip() for line in abi_report.splitlines() if "FP ABI:" in line]
    print("MIPS ELF: ELF32 little-endian MIPS32R2/o32; no INTERP;", "; ".join(fp_lines))
    qemu = shutil.which("qemu-mipsel")
    if not qemu:
        raise RuntimeError("qemu-mipsel is unavailable")
    for data, expected in ((b"@", 0), (b"A", 11)):
        result = run([qemu, str(target)], input_bytes=data, check=False)
        if result.returncode != expected:
            raise RuntimeError(f"direct qemu-mipsel smoke failed for {data!r}: {result.returncode}")
    print("Direct qemu-mipsel execution: @ => 0, A => 11")
    validate_mips_r1_variants("little", mips_afl, out)
    validate_mips_fp64_recognition_only("little", mips_afl, out)

    map_at1, _ = map_for(mips_afl, target, b"@", "at-1", out)
    map_at2, _ = map_for(mips_afl, target, b"@", "at-2", out)
    map_a, _ = map_for(mips_afl, target, b"A", "A", out)
    hash_at1, hash_at2, hash_a = (hashlib.sha256(p.read_bytes()).hexdigest() for p in (map_at1, map_at2, map_a))
    if hash_at1 != hash_at2 or hash_at1 == hash_a:
        raise RuntimeError("MIPS coverage maps were not stable for equal input and distinct for @ versus A")
    print(f"MIPS AFL++ coverage: stable @ map {hash_at1[:16]}; distinct A map {hash_a[:16]}")

    mips_inputs = out / "mips-seeds"
    mips_inputs.mkdir()
    (mips_inputs / "at").write_bytes(b"@")
    (mips_inputs / "A").write_bytes(b"A")
    mips_campaign = out / "mips-campaign"
    # WSL's core_pattern pipes dumps to /wsl-capture-crash, which AFL++ warns
    # can delay crash reporting; this bypasses only AFL-fuzz's startup guard.
    # Replay acceptance below independently requires child SIGABRT and direct
    # QEMU SIGABRT, and the showmap replay does not inherit this variable.
    command = [sys.executable, str(ARCH / "fuzz.py"), "--target", str(target), "--input-dir", str(mips_inputs), "--output-dir", str(mips_campaign), "--afl-path", str(mips_afl), "--duration", "18", "--timeout-ms", "1000", "--env", "AFL_NO_UI=1", "--env", "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1"]
    run(command, log=out / "mips-fuzz.log")
    stats_path = mips_campaign / "default/fuzzer_stats"
    if not stats_path.is_file():
        raise RuntimeError("MIPS AFL campaign did not create fuzzer_stats")
    stats = stats_path.read_text(errors="replace")
    execs, paths, edges, crashes = (stat_value(stats, key) for key in
                                    ("execs_done", "corpus_count", "edges_found", "saved_crashes"))
    if execs < 1 or edges < 1 or crashes < 1:
        raise RuntimeError(f"MIPS fuzzing lacked feedback or crash: execs={execs} paths={paths} edges={edges} crashes={crashes}")
    crash_files = [p for p in (mips_campaign / "default/crashes").iterdir() if p.is_file() and p.name.startswith("id:")]
    if not crash_files:
        raise RuntimeError("AFL++ reports a crash but no crash testcase exists")
    crash_files.sort(key=lambda path: path.name)
    replay = out / "mips-crash-replay"
    replay.mkdir()
    crash_seed = replay / crash_files[0].name
    shutil.copy2(crash_files[0], crash_seed)
    crash_sha256 = hashlib.sha256(crash_seed.read_bytes()).hexdigest()
    replay_out = out / "mips-crash-map"
    replay_command = build_crash_replay_command(mips_afl, target, crash_seed, replay_out, 10000)
    replay_env = os.environ.copy()
    replay_env.update({"AFL_PATH": str(mips_afl), "AFL_SKIP_CPUFREQ": "1", "AFL_NO_UI": "1"})
    replay_log = out / "mips-crash-replay.log"
    with replay_log.open("wb") as stream:
        replay_result = subprocess.run(replay_command, env=replay_env, stdout=stream,
                                       stderr=subprocess.STDOUT, preexec_fn=disable_core_dumps)
    replay_text = replay_log.read_text(errors="replace")
    replay_evidence = classify_crash_replay(replay_result.returncode, replay_text, replay_out)

    # The known non-crashing '@' seed must be rejected by the same classifier.
    control_dir = out / "mips-control-replay"
    control_dir.mkdir()
    control_seed = control_dir / "control"
    control_seed.write_bytes(b"@")
    control_map = out / "mips-control-map"
    control_command = build_crash_replay_command(mips_afl, target, control_seed, control_map, 10000)
    control_log = out / "mips-control-replay.log"
    with control_log.open("wb") as stream:
        control_result = subprocess.run(control_command, env=replay_env, stdout=stream,
                                        stderr=subprocess.STDOUT, preexec_fn=disable_core_dumps)
    control_text = control_log.read_text(errors="replace")
    try:
        classify_crash_replay(control_result.returncode, control_text, control_map)
    except RuntimeError as exc:
        if "exited normally" not in str(exc):
            raise
    else:
        raise RuntimeError("non-crashing MIPS control input was accepted as a crash")

    direct = subprocess.run([qemu, str(target)], input=crash_seed.read_bytes(),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            preexec_fn=disable_core_dumps)
    if direct.returncode != -signal.SIGABRT:
        raise RuntimeError(f"direct QEMU crash replay returned {direct.returncode}, expected {-signal.SIGABRT}")
    evidence = {
        "campaign_crash_file": crash_files[0].name,
        "selected_testcase": str(crash_seed),
        "testcase_sha256": crash_sha256,
        "showmap_command": replay_command,
        "timeout_ms": 10000,
        "showmap_returncode": replay_evidence["returncode"],
        "signal": replay_evidence["signal"],
        "coverage_map": replay_evidence["coverage_map"],
        "coverage_sha256": replay_evidence["coverage_sha256"],
        "direct_qemu_returncode": direct.returncode,
        "control_returncode": control_result.returncode,
        "control_rejected_as_crash": True,
        "replay_log": str(replay_log),
    }
    (out / "mips-crash-replay-evidence.json").write_text(
        __import__("json").dumps(evidence, indent=2) + "\n")
    print(f"MIPS AFL++ QEMU fuzzing: execs={execs}, paths={paths}, edges={edges}, saved_crashes={crashes}")
    print(f"MIPS crash replay: testcase={crash_files[0].name} sha256={crash_sha256}; "
          f"afl-showmap rc={replay_result.returncode}, signal={replay_evidence['signal']}, "
          f"timeout=10000ms, map_sha256={replay_evidence['coverage_sha256']}; "
          f"direct qemu rc={direct.returncode}; non-crash control rc={control_result.returncode} rejected")
    if mipsbe_afl is not None:
        validate_mipsbe_campaign(mipsbe_afl, out)
    if args.mips_only:
        print(f"MIPS-only artifacts: {out}")
        return 0

    validate_file_input_delivery(mips_afl, out)

    # Existing HTTPD hook and ARM persistent setup remain a target-specific regression.
    assert arm_afl is not None and arm_root is not None and arm_runner is not None
    assert arm_hash_before is not None
    httpd, hh_so = arm_root / "bin/httpd", arm_root / "hh.so"
    if not httpd.is_file() or not hh_so.is_file():
        raise RuntimeError(f"ARM HTTPD regression prerequisites missing under {arm_root}")
    seed_source = ROOT / "harness/httpd/seeds/formExit.txt"
    if not seed_source.is_file():
        raise RuntimeError(f"ARM HTTPD seed unavailable: {seed_source}")
    arm_inputs = out / "arm-httpd-seeds"
    arm_inputs.mkdir()
    shutil.copy2(seed_source, arm_inputs / "formExit")
    map_env = os.environ.copy()
    map_env.update({"AFL_PATH": str(arm_afl), "HH_FORM": "formExit", "QEMU_LD_PREFIX": str(arm_root), "AFL_PRELOAD": "/hh.so", "AFL_QEMU_DEBUG_MAPS": "1"})
    debug = run([str(arm_runner), str(httpd)], env=map_env, input_bytes=b"\n", check=False).stdout.decode(errors="replace")
    match = re.search(r"^([0-9a-fA-F]+)-[^\n]*hh\.so", debug, re.MULTILINE)
    if not match:
        raise RuntimeError("ARM QEMU did not report the hh.so mapping for the existing persistent adapter")
    base = int(match.group(1), 16)
    nm = shutil.which("arm-linux-gnueabi-nm")
    if not nm:
        raise RuntimeError("arm-linux-gnueabi-nm is required by the existing HTTPD persistent adapter")
    symbols = run([nm, str(hh_so)]).stdout.decode(errors="replace")
    symbol = re.search(r"^([0-9a-fA-F]+)\s+.*\bhhRun$", symbols, re.MULTILINE)
    if not symbol:
        raise RuntimeError("hhRun symbol is not present in the ARM hook library")
    persistent_addr = f"0x{base + int(symbol.group(1), 16):x}"
    api_header = arm_afl / "qemu_mode/qemuafl/qemuafl/api.h"
    hook_source = (ROOT / "harness/afl/persist_hook.c").read_text()
    old_include = '#include "/afl/qemu_mode/qemuafl/qemuafl/api.h"'
    if old_include not in hook_source or not api_header.is_file():
        raise RuntimeError("existing ARM persistent hook source or AFL++ API header is unavailable")
    translated = out / "arm-persist-hook.c"
    translated.write_text(hook_source.replace(old_include, f'#include "{api_header}"'))
    persist_hook = out / "arm-persist-hook.so"
    run(["gcc", "-shared", "-fPIC", "-o", str(persist_hook), str(translated)], log=out / "arm-hook-build.log")
    arm_campaign = out / "arm-httpd-campaign"
    arm_command = [sys.executable, str(ARCH / "fuzz.py"), "--target", str(httpd), "--input-dir", str(arm_inputs), "--output-dir", str(arm_campaign), "--afl-path", str(arm_afl), "--sysroot", str(arm_root), "--duration", "6", "--timeout-ms", "2000", "--afl-arg=-b", "--afl-arg=2"]
    arm_env = ["HH_FORM=formExit", "AFL_PRELOAD=/hh.so", f"AFL_QEMU_PERSISTENT_ADDR={persistent_addr}", "AFL_QEMU_PERSISTENT_GPR=1", "AFL_QEMU_PERSISTENT_CNT=10000", f"AFL_QEMU_PERSISTENT_HOOK={persist_hook}", "AFL_NO_UI=1", "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1"]
    for item in arm_env:
        arm_command.extend(["--env", item])
    run(arm_command, log=out / "arm-fuzz.log")
    arm_stats_path = arm_campaign / "default/fuzzer_stats"
    if not arm_stats_path.is_file():
        raise RuntimeError("ARM regression did not create fuzzer_stats")
    arm_stats = arm_stats_path.read_text(errors="replace")
    arm_execs, arm_edges = stat_value(arm_stats, "execs_done"), stat_value(arm_stats, "edges_found")
    if arm_execs < 1 or arm_edges < 1:
        raise RuntimeError(f"ARM regression lacked execution/coverage feedback: execs={arm_execs} edges={arm_edges}")
    arm_hash_after = hashlib.sha256(arm_runner.read_bytes()).hexdigest()
    if arm_hash_after != EXPECTED_ARM_RUNNER_SHA256 or arm_hash_after != arm_hash_before:
        raise RuntimeError(f"ARM runner changed during regression: {arm_hash_after}")
    print(f"ARM32 HTTPD persistent regression: profile=arm32le execs={arm_execs} edges={arm_edges}; runner SHA256={arm_hash_after}")
    print(f"Artifacts: {out}")
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"integration validation failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
