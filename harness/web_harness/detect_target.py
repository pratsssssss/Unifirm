#!/usr/bin/env python3
"""Find the web server in an unpacked firmware and write the facts the engine needs (target.env).

    python3 -I harness/web_harness/detect_target.py <rootfs> <out target.env>

Static only (pyelftools from engine/static_analysis/_pylibs), runs in about a second. Exit 0 = supported target,
exit 3 = not supported (the reason is in target.env and on stderr).

Every value has the GoAhead (AC-series) default, so a GoAhead image gets exactly today's settings
(PROFILE=goahead). Any other ARM32 little-endian uClibc image with a socket web server gets
PROFILE=generic.
"""
import os
import re
import shlex
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "engine", "static_analysis", "_pylibs"))
from elftools.elf.elffile import ELFFile  # noqa: E402

SERVER_NAMES = ("httpd", "goahead", "webs", "boa", "lighttpd", "uhttpd", "mini_httpd", "thttpd", "jhttpd")
SEARCH_DIRS = ("bin", "sbin", "usr/bin", "usr/sbin", "www", "usr/www")
LIB_DIRS = ("lib", "usr/lib")
SYSTEM_LIBS = ("libc.", "libm.", "libdl.", "libpthread.", "libgcc_s.", "libcrypt.", "libssl.", "libcrypto.",
               "libz.", "ld-uClibc", "librt.", "libutil.", "libresolv.", "libnsl.", "libstdc++.")
# config getters seen in router web servers; only the ones the target really imports are kept
KNOWN_GETTERS = ("GetValue", "GetCfmValue", "GetUrlValue", "websGetVar", "nvram_get", "nvram_safe_get",
                 "acosNvramConfig_get", "get_cgi", "cgi_get", "find_val", "webcgi_get")
CGI_HINTS = ("htdocs/cgibin", "www/cgi-bin", "usr/www/cgi-bin", "www/cgi")


def elf_info(path):
    try:
        with open(path, "rb") as f:
            e = ELFFile(f)
            h = e.header
            info = {"class": e.elfclass, "le": e.little_endian, "machine": h["e_machine"],
                    "flags": h["e_flags"], "type": h["e_type"], "interp": "", "needed": [],
                    "imports": set(), "exports": set(), "exec_seg": None, "text_size": 0}
            for seg in e.iter_segments():
                if seg["p_type"] == "PT_INTERP":
                    info["interp"] = seg.get_interp_name()
                if seg["p_type"] == "PT_LOAD" and seg["p_flags"] & 1:
                    info["exec_seg"] = (seg["p_vaddr"], seg["p_vaddr"] + seg["p_memsz"])
            dyn = e.get_section_by_name(".dynamic")
            if dyn:
                info["needed"] = [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
            ds = e.get_section_by_name(".dynsym")
            if ds:
                for s in ds.iter_symbols():
                    if not s.name:
                        continue
                    if s["st_shndx"] == "SHN_UNDEF":
                        info["imports"].add(s.name)
                    elif s["st_info"]["type"] == "STT_FUNC":
                        info["exports"].add(s.name)
            t = e.get_section_by_name(".text")
            info["text_size"] = t["sh_size"] if t else 0
            return info
    except Exception:
        return None


def find_lib(root, name):
    for d in LIB_DIRS:
        p = os.path.join(root, d, name)
        if os.path.exists(p):
            return os.path.join(d, name)
    return None


def main(root, out):
    env = {"PROFILE": "", "SERVER_KIND": "none", "TARGET": "", "MODULES": "", "LABELS": "",
           "HANDLER_STYLE": "exports", "HANDLER_PREFIXES": "form,asp", "URL_PREFIX": "/goform/",
           "PARAM_GETTERS": "", "GUEST_LIBDL": "/lib/libdl.so.0", "CODE_LO": "", "CODE_HI": "",
           "AUTH_HEADER": "Cookie: password=adminyxt1qw", "HARNESS_NOPRIME": "", "DEFAULTS_FILE": "", "HOST_DIRS": "", "TARGET_ARGS": "", "REASON": ""}

    # 1. candidate servers: known names, ELF, import accept + listen
    cands = []
    for d in SEARCH_DIRS:
        for n in SERVER_NAMES:
            p = os.path.join(root, d, n)
            if os.path.isfile(p) and not os.path.islink(p):
                i = elf_info(p)
                if i and {"accept", "listen"} <= i["imports"]:
                    cands.append(("/" + d + "/" + n, i))
    if not cands:
        env["REASON"] = "no web server binary that listens on a socket (looked for %s in %s)" % (
            "/".join(SERVER_NAMES), " ".join(SEARCH_DIRS))
        return write(out, env, 3)
    # prefer /bin/httpd (GoAhead), then the biggest code
    cands.sort(key=lambda c: (c[0] != "/bin/httpd", -c[1]["text_size"]))
    target, ti = cands[0]
    env["TARGET"] = target

    # 2. ABI: ARM, 32-bit, little-endian, soft-float EABI5, uClibc loader (what our ARM shims are built for)
    if not (ti["machine"] == "EM_ARM" and ti["class"] == 32 and ti["le"]):
        env["REASON"] = f"{target} is {ti['machine']}/{ti['class']}-bit, not ARM32 little-endian"
        return write(out, env, 3)
    if ti["flags"] & 0x400:
        env["REASON"] = f"{target} is hard-float (e_flags 0x{ti['flags']:x}); the shims are soft-float"
        return write(out, env, 3)
    if "uClibc" not in ti["interp"]:
        env["REASON"] = f"{target} uses loader {ti['interp'] or 'none'}; only uClibc is supported now"
        return write(out, env, 3)
    if not os.path.exists(os.path.join(root, "lib/libdl.so.0")):
        env["REASON"] = "lib/libdl.so.0 missing (the shims need dlsym from it)"
        return write(out, env, 3)
    if ti["exec_seg"]:
        env["CODE_LO"], env["CODE_HI"] = "0x%x" % ti["exec_seg"][0], "0x%x" % ti["exec_seg"][1]

    # 3. CGI-style stack: a small server that runs separate CGI programs (bug is in another process)
    cgi = [h for h in CGI_HINTS if os.path.exists(os.path.join(root, h))]
    execs = {"execve", "execv", "execvp", "execl", "execlp", "execle"} & ti["imports"]
    if cgi and execs and ti["text_size"] < 256 * 1024:
        env["SERVER_KIND"] = "cgi"
        env["REASON"] = (f"{target} is a small server ({ti['text_size'] // 1024} KB of code) that starts CGI "
                         f"programs ({', '.join(cgi)}); requests are handled in another process, which this "
                         "harness does not follow")
        return write(out, env, 3)
    env["SERVER_KIND"] = "socket"

    # 4. GoAhead profile = exactly today's settings
    form = [x for x in ti["exports"] if x.startswith(("form", "asp"))]
    if target == "/bin/httpd" and find_lib(root, "libCfm.so") == "lib/libCfm.so" \
            and find_lib(root, "libcommon.so") == "lib/libcommon.so" and len(form) >= 20:
        env.update(PROFILE="goahead", MODULES="bin/httpd lib/libCfm.so lib/libcommon.so",
                   LABELS="httpd libCfm libcommon")
        factory_defaults(root, out)          # optional file, used only with FACTORY_DEFAULTS=1; target.env unchanged
        return write(out, env, 0)

    # 5. generic profile
    mods, labels = [target.lstrip("/")], [os.path.basename(target)]
    for n in ti["needed"]:
        if n.startswith(SYSTEM_LIBS):
            continue
        p = find_lib(root, n)
        if p:
            mods.append(p)
            labels.append(n)
    # factory defaults from the image's own nvram default table(s)
    libs = [m for m in mods[1:]] + [os.path.join(d, n) for d in LIB_DIRS if os.path.isdir(os.path.join(root, d))
                                    for n in sorted(os.listdir(os.path.join(root, d))) if "nvram" in n.lower()]
    defaults = {}
    for m in dict.fromkeys(libs):
        if os.path.isfile(os.path.join(root, m)) and not os.path.islink(os.path.join(root, m)):
            for k, v in string_tables(os.path.join(root, m)).items():
                defaults.setdefault(k, v)
    if defaults:
        dpath = os.path.join(os.path.dirname(os.path.abspath(out)), "nvram_defaults.txt")
        with open(dpath, "w") as fh:
            for k in sorted(defaults):
                fh.write(f"{k}={defaults[k]}\n")
        env["DEFAULTS_FILE"] = dpath
        print(f"detect: {len(defaults)} factory defaults from the image -> {dpath}")
    env["TARGET_ARGS"] = launch_args(root, os.path.basename(target))
    if env["TARGET_ARGS"]:
        print(f"detect: launch arguments from the image: {os.path.basename(target)} {env['TARGET_ARGS']}")
    made = runtime_dirs(root)
    if made:
        print("detect: created run-time folders in rootfs: " + " ".join(made))
    paths = named_paths(root, mods)
    devs = device_stubs(root, paths)
    if devs:
        print(f"detect: {len(devs)} device stubs in rootfs/dev: " + " ".join(devs[:12]) + (" ..." if len(devs) > 12 else ""))
    # folders that must exist in the container (qemu creates new files on the host side)
    host_dirs = sorted({os.path.dirname(p) for p in paths if p.startswith(("/tmp/", "/var/run/"))} - {"/tmp", "/var/run"})
    env["HOST_DIRS"] = " ".join(host_dirs)
    env.update(PROFILE="generic", MODULES=" ".join(mods), LABELS=" ".join(labels),
               HANDLER_STYLE="exports" if len(form) >= 20 else "table",
               URL_PREFIX="/goform/" if len(form) >= 20 else "/",
               PARAM_GETTERS=",".join(g for g in KNOWN_GETTERS if g in ti["imports"]),
               AUTH_HEADER="", HARNESS_NOPRIME="1")
    return write(out, env, 0)


_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{1,63}")


def string_tables(path, min_rows=50):
    """(key, value) string-pointer tables in .data/.data.rel.ro: rows of 8 or 12 bytes whose first
    word points to a key-like string and second word to a printable string. nvram-style
    router_defaults[] = {name, value, flags} is one. Returns {key: value} (first table row wins)."""
    out = {}
    try:
        f = open(path, "rb"); e = ELFFile(f)
    except Exception:
        return out
    segs = [(s["p_vaddr"], s.data()) for s in e.iter_segments() if s["p_type"] == "PT_LOAD"]

    def cstr(a):
        for base, d in segs:
            if base <= a < base + len(d):
                end = d.find(b"\0", a - base, a - base + 513)
                return d[a - base:end].decode("latin1") if end >= 0 else None
        return None
    for sec in e.iter_sections():
        if sec.name not in (".data", ".data.rel.ro") or sec["sh_type"] == "SHT_NOBITS":
            continue
        d = sec.data()
        for stride in (12, 8):
            i, run = 0, []
            while i + 8 <= len(d):
                ka, va = struct.unpack_from("<II", d, i)
                k = cstr(ka) if ka else None
                v = cstr(va) if va else None
                if k and _KEY.fullmatch(k) and v is not None and all(32 <= ord(c) < 127 for c in v):
                    run.append((k, v)); i += stride
                    continue
                if len(run) >= min_rows:
                    for kk, vv in run:
                        out.setdefault(kk, vv)
                run = []; i += 4
            if len(run) >= min_rows:
                for kk, vv in run:
                    out.setdefault(kk, vv)
    f.close()
    return out


_PATH = re.compile(rb"(/(?:tmp|var/run|dev)/[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*)\x00")
STD_DEV = ("null", "zero", "random", "urandom", "console", "tty", "ptmx", "pts", "mem", "kmem", "full", "shm",
           "kmsg", "mtd", "sd", "hd")   # flash/disk nodes: firmware handles their absence; an empty file breaks mmap


def named_paths(root, mods):
    """/tmp/..., /var/run/... and /dev/... paths written as strings in the server and its modules."""
    out = set()
    for m in mods:
        try:
            out.update(x.decode() for x in _PATH.findall(open(os.path.join(root, m), "rb").read()))
        except OSError:
            pass
    return out


def device_stubs(root, paths):
    """Empty regular files for the /dev nodes the server opens and the image lacks (a real router has
    them from kernel drivers). Without them some servers retry open() forever."""
    made = []
    for p in sorted(x for x in paths if x.startswith("/dev/")):
        name = p[5:]
        if "/" in name or name.startswith(STD_DEV) or "%" in name:
            continue
        f = os.path.join(root, "dev", name)
        if not os.path.lexists(f):
            os.makedirs(os.path.dirname(f), exist_ok=True)
            open(f, "w").close()
            made.append(p)
    return made


def launch_args(root, name):
    """Arguments the image's own boot code starts the server with, e.g. acos_service holds
    "httpd -S -E /usr/sbin/ca.pem /usr/sbin/httpsd.pem &". Only options (leading '-') and paths that
    exist in the image are accepted. Most common string wins."""
    pat = re.compile(rb"(?:^|[\x00\n;&|/ ])" + re.escape(name.encode()) + rb" (-[A-Za-z][^\x00\n&;|>]{0,120})")
    seen = {}
    for d in ("sbin", "usr/sbin", "bin", "usr/bin", "etc", "etc_ro", "usr/etc"):
        top = os.path.join(root, d)
        for dp, _, fs in os.walk(top):
            for f in fs:
                fp = os.path.join(dp, f)
                if os.path.islink(fp) or not os.path.isfile(fp) or os.path.getsize(fp) > 8 << 20:
                    continue
                try:
                    data = open(fp, "rb").read()
                except OSError:
                    continue
                if os.path.basename(fp) == name:
                    continue                      # the server's own usage text is not a boot command
                for m in pat.findall(data):
                    a = m.decode("latin1").strip()
                    if _plausible_args(root, a.split()):
                        seen[a] = seen.get(a, 0) + 1
    return max(seen, key=lambda k: (seen[k], len(k))) if seen else ""


def factory_defaults(root, out):
    """The image's own factory settings (webroot_ro/default.cfg "key=value", webroot_ro/nvram_default.cfg
    "0:key=value"), as in an earlier stand-alone harness, merged and sorted into 0_unpack/factory_defaults.txt for
    HARNESS_DEFAULTS_FILE. run.sh passes it to the harness only when FACTORY_DEFAULTS=1."""
    kv = {}
    for rel in ("webroot_ro/default.cfg", "webroot_ro/nvram_default.cfg"):
        p = os.path.join(root, rel)
        if not os.path.isfile(p):
            continue
        for line in open(p, encoding="latin1"):
            line = line.rstrip("\r\n")
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if len(k) > 2 and k[1] == ":":
                k = k[2:]
            kv.setdefault(k, v)
    if kv:
        dpath = os.path.join(os.path.dirname(os.path.abspath(out)), "factory_defaults.txt")
        with open(dpath, "w") as fh:
            for k in sorted(kv):
                fh.write(f"{k}={kv[k]}\n")


def _plausible_args(root, toks):
    """Options, paths that exist in the image, and one short value right after an option ("-p 80").
    Rejects prose such as a usage message ("-s to check the size, ...")."""
    prev_opt = False
    for t in toks:
        if t.startswith("-"):
            prev_opt = True
        elif t.startswith("/"):
            if not os.path.exists(os.path.join(root, t.lstrip("/"))):
                return False
            prev_opt = False
        elif prev_opt and len(t) <= 16 and re.fullmatch(r"[A-Za-z0-9_.:=,]+", t):
            prev_opt = False
        else:
            return False
    return True


def runtime_dirs(root):
    """Create the writable run-time folders a daemon expects (pid files, locks), following the
    image's own symlinks inside the rootfs (e.g. var -> tmp/var). Generic profile only."""
    made = []
    for d in ("tmp", "var/run", "var/lock", "var/log", "var/tmp"):
        cur = root
        for part in d.split("/"):
            nxt = os.path.join(cur, part)
            for _ in range(8):                      # follow symlinks, kept inside root
                if not os.path.islink(nxt):
                    break
                t = os.readlink(nxt)
                nxt = os.path.join(root, t.lstrip("/")) if t.startswith("/") else os.path.join(os.path.dirname(nxt), t)
            if not os.path.isdir(nxt):
                os.makedirs(nxt, exist_ok=True)
                made.append(os.path.relpath(nxt, root))
            cur = nxt
    return made


def write(out, env, rc):
    with open(out, "w") as f:
        f.write("# written by harness/web_harness/detect_target.py\n")
        for k, v in env.items():
            f.write(f"{k}={shlex.quote(str(v))}\n")
    msg = f"detect: {env['PROFILE'] or 'unsupported'} target={env['TARGET'] or '-'} kind={env['SERVER_KIND']}"
    if env["REASON"]:
        msg += f"\n  reason: {env['REASON']}"
    print(msg, file=sys.stderr if rc else sys.stdout)
    return rc


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
