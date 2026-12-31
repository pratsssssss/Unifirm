#!/usr/bin/env python3
"""Automatic fixes for a web server that does not boot (or crashes on plain requests) under the harness.

Every fix here is one we first found by hand on a real image; this file applies them by itself, so a new
image does not need a person to read straces. Runs inside the unifirm container, called by run.sh.

    python3 -I harness/web_harness/autofix.py boot    <target.env> <harness env> [<request file>]
    python3 -I harness/web_harness/autofix.py control <target.env> <harness env> <seeds dir>

boot:    run the server once with qemu -strace + segloc.so (the request on stdin), find the cause of the
         failure, apply ONE fix, exit 0. Exit 1 = no rule matched (or the fix was already applied).
control: replay up to 20 plain seeds. Exit 0 = fewer than half crash (setup is fine). Otherwise run the boot
         diagnosis on a crashing seed: exit 2 = a fix was applied (run.sh replays again), 1 = nothing left.

Fixes are written to target.env (AUTOFIX_FLAGS, read by run.sh's harness_env) or made in the rootfs, and
logged to 0_unpack/autofix.log, so every later stage and rerun uses them and a person can see what changed.

Rules (what the trace shows -> fix):
  open/stat/access of a file = ENOENT shortly before the crash or exit  -> create it (empty) in the rootfs
  clone() = EINVAL (qemu-user cannot run LinuxThreads) before the crash  -> HARNESS_NO_THREADS=1
  ioctl() = ENOTTY / EINVAL shortly before the crash                     -> HARNESS_IOCTL_OK=1
  fault in a NULL string right after getenv("NAME") in the server       -> NAME= (empty value)
  accept() called again and again with no request delivered (spinning)   -> HARNESS_ONE_LISTENER=1
"""
import os
import re
import shlex
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "engine", "static_analysis", "_pylibs"))
sys.path.insert(0, os.path.join(HERE, "..", "..", "engine", "static_analysis"))
from envfile import read_env, write_env  # noqa: E402

TAIL = 60                      # syscall lines before the end that count as "shortly before"
SKIP_PREFIX = ("/proc/", "/sys/", "/dev/pts", "/lib/", "/usr/lib/", "/work/", "/test/", "/out/")


def run_server(env, henv, stdin_bytes, timeout=20, trace=True):
    """One run (traced unless trace=False). Returns (combined output text, exit code)."""
    root = env["_ROOT"]
    lo, hi = env.get("CODE_LO") or "0x8000", env.get("CODE_HI") or "0x200000"
    pre = f"{root}{env.get('GUEST_LIBDL', '/lib/libdl.so.0')}:/work/harness/web_harness/segloc.so:/work/harness/web_harness/libharness.so"
    dbg = "HARNESS_DEBUG=1 " if trace else ""
    cmd = (f"env HARNESS_NOPRIME=1 {dbg}SEGLOC_LO={lo} SEGLOC_HI={hi} {henv} "
           f"timeout -s KILL {timeout} qemu-arm-static {'-strace ' if trace else ''}-L {root} -E LD_PRELOAD={pre} "
           f"{root}{env['TARGET']} {env.get('TARGET_ARGS', '')}")
    p = subprocess.run(["bash", "-c", cmd], input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.stdout.decode("latin1"), p.returncode


def syscalls(out):
    """strace lines only (qemu prints "<pid> name(args) = result")."""
    return [l for l in out.splitlines() if re.match(r"^\d+ [a-z_0-9]+\(", l)]


def getenv_name(env, pc):
    """Name passed to getenv() in the call just before return address pc (server binary, ARM mode)."""
    try:
        from elftools.elf.elffile import ELFFile
        from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    except ImportError:
        return None
    path = env["_ROOT"] + env["TARGET"]
    raw = open(path, "rb").read()
    e = ELFFile(open(path, "rb"))
    segs = [s for s in e.iter_segments() if s["p_type"] == "PT_LOAD"]

    def va2off(a):
        for s in segs:
            if s["p_vaddr"] <= a < s["p_vaddr"] + s["p_filesz"]:
                return a - s["p_vaddr"] + s["p_offset"]
        return None
    # getenv PLT stub: standard ARM PLT, 20-byte head, 12-byte entries in .rel.plt order
    plt, rel = e.get_section_by_name(".plt"), e.get_section_by_name(".rel.plt")
    if not plt or not rel:
        return None
    syms = e.get_section(rel["sh_link"])
    stub = None
    for i, r in enumerate(rel.iter_relocations()):
        if syms.get_symbol(r["r_info_sym"]).name == "getenv":
            stub = plt["sh_addr"] + 20 + i * 12
    if stub is None:
        return None
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    start = pc - 0x40
    o = va2off(start)
    if o is None:
        return None
    ins = list(md.disasm(raw[o:o + 0x44], start))
    regs = {}
    for i in ins:                                    # track r0 = string address before "bl getenv"
        if i.mnemonic in ("movw", "movt") and i.op_str.startswith("r0,"):
            v = int(i.op_str.split("#")[-1], 16)
            regs["r0"] = v if i.mnemonic == "movw" else (regs.get("r0", 0) & 0xffff) | (v << 16)
        elif i.mnemonic == "ldr" and i.op_str.startswith("r0, [pc"):
            m = re.search(r"#(0x[0-9a-f]+|\d+)", i.op_str)
            lit = i.address + 8 + (int(m.group(1), 0) if m else 0)
            lo_ = va2off(lit)
            if lo_ is not None:
                regs["r0"] = struct.unpack_from("<I", raw, lo_)[0]
        elif i.mnemonic == "bl" and int(i.op_str.lstrip("#"), 16) == stub and i.address + 4 <= pc:
            so = va2off(regs.get("r0", 0))
            if so is not None:
                name = raw[so:raw.index(b"\0", so)].decode("latin1")
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name):
                    return name
    return None


def diagnose(env, henv, stdin_bytes):
    """Returns (fix kind, value, reason) or None."""
    out, rc = run_server(env, henv, stdin_bytes)
    sc = syscalls(out)
    tail = sc[-TAIL:]
    crashed = rc in (139, 134) or "SIGSEGV" in out or "SIGBUS" in out
    accepts = out.count("[H] accept()")
    flags = env.get("AUTOFIX_FLAGS", "")

    if crashed:
        if any(re.search(r" clone\(.*= -1 errno=22", l) for l in tail) and "HARNESS_NO_THREADS" not in flags:
            return ("flag", "HARNESS_NO_THREADS=1", "clone() refused by qemu-user (LinuxThreads) before the crash")
        m = re.search(r"\[SEGLOC\] httpd_pc=0x([0-9a-f]+)", out)
        f = re.search(r"\[SEGLOC\] fault=0x([0-9a-f]+)", out)
        if m and f and int(f.group(1), 16) < 0x1000:
            name = getenv_name(env, int(m.group(1), 16))
            if name and f"{name}=" not in flags.split(" ") and not re.search(rf"(^| ){name}=", flags):
                return ("flag", f"{name}=", f"NULL from getenv(\"{name}\") used at 0x{m.group(1)}")
        if any(re.search(r" ioctl\(.*= -1 errno=(25|22)", l) for l in tail[-15:]) and "HARNESS_IOCTL_OK" not in flags:
            return ("flag", "HARNESS_IOCTL_OK=1", "ioctl() failed (no real device) right before the crash")
    if crashed or (rc not in (0,) and accepts == 0):
        for l in reversed(tail):
            m = re.search(r' (?:open|stat64|stat|access|lstat64)\("([^"]+)",.*= -1 errno=2 ', l)
            if m:
                p = m.group(1)
                if p.startswith(SKIP_PREFIX) or not p.startswith("/"):
                    continue
                if os.path.exists(env["_ROOT"] + p):
                    continue
                return ("file", p, f"{p} missing (ENOENT) shortly before the {'crash' if crashed else 'exit'}")
    if accepts > 50 and "HARNESS_ONE_LISTENER" not in flags:
        return ("flag", "HARNESS_ONE_LISTENER=1", f"accept() called {accepts} times without a request (several listeners)")
    return None


def apply(env_path, env, fix, logp):
    kind, val, why = fix
    if kind == "file":
        dst = env["_ROOT"] + val
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        open(dst, "a").close()
        action = f"created empty file {val} in rootfs"
    else:
        disk = read_env(env_path)
        disk["AUTOFIX_FLAGS"] = (disk.get("AUTOFIX_FLAGS", "") + " " + val).strip()
        write_env(env_path, disk, "harness/web_harness/autofix.py")
        action = f"AUTOFIX_FLAGS += {val}"
    with open(logp, "a") as fh:
        fh.write(f"{action}    ({why})\n")
    print(f"autofix: {action}  ({why})")


def load(env_path):
    env = read_env(env_path)
    env["_ROOT"] = os.path.join(os.path.dirname(os.path.abspath(env_path)), "rootfs")
    return env


def main():
    mode, env_path, henv = sys.argv[1], sys.argv[2], sys.argv[3]
    env = load(env_path)
    henv = henv + (" " + env["AUTOFIX_FLAGS"] if env.get("AUTOFIX_FLAGS") else "")
    logp = os.path.join(os.path.dirname(os.path.abspath(env_path)), "autofix.log")
    if mode == "boot":
        req = open(sys.argv[4], "rb").read() if len(sys.argv) > 4 else b"GET / HTTP/1.1\r\nHost: 192.168.0.1\r\n\r\n"
        fix = diagnose(env, henv, req)
        if not fix:
            print("autofix: no rule matched")
            return 1
        apply(env_path, env, fix, logp)
        return 0
    if mode == "control":
        seeds = sorted(os.path.join(sys.argv[4], f) for f in os.listdir(sys.argv[4]))[:20]
        crash = []
        for s in seeds:
            _, rc = run_server(env, henv, open(s, "rb").read(), timeout=10, trace=False)
            if rc in (139, 134):
                crash.append(s)
        print(f"autofix control: {len(crash)}/{len(seeds)} plain seeds crash")
        if not seeds or len(crash) * 2 < len(seeds):
            return 0
        fix = diagnose(env, henv, open(crash[0], "rb").read())
        if not fix:
            return 1
        apply(env_path, env, fix, logp)
        return 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
