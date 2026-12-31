#!/usr/bin/env python3
"""cgi adapter target.env (ADAPTER=cgi): the fuzz target is htdocs/cgibin, not the web server.

    python3 -I harness/adapters/cgi/detect.py <rootfs> <target.env>

Covers ARM images built on httpd + htdocs/cgibin. httpd starts cgibin once per request; cgibin picks its handler from argv[0]
(hedwig.cgi, service.cgi, ...). The harness runs cgibin as a CGI program (HARNESS_CGI=1, see
harness/adapters/cgi/cgi_mode.c), so the fuzz input is still one raw HTTP request. Exit 3 = not this kind of image
(for example lighttpd + prog.cgi images, or MIPS).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "web_harness"))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "engine", "static_analysis"))
import detect_target as dt  # noqa: E402
from envfile import write_env  # noqa: E402

root, out = sys.argv[1], sys.argv[2]


def fail(reason):
    print(f"cgi: UNSUPPORTED: {reason}", file=sys.stderr)
    env = {"PROFILE": "", "SERVER_KIND": "none", "ADAPTER": "cgi", "REASON": reason}
    write_env(out, env, "harness/adapters/cgi/detect.py")
    sys.exit(3)


target = "/htdocs/cgibin"
p = os.path.join(root, target.lstrip("/"))
if not os.path.isfile(p):
    fail("no htdocs/cgibin in the image (ADAPTER=cgi covers the httpd + cgibin design)")
ti = dt.elf_info(p)
if not ti:
    fail("htdocs/cgibin is not an ELF file")
if not (ti["machine"] == "EM_ARM" and ti["class"] == 32 and ti["le"]):
    fail(f"{target} is {ti['machine']}/{ti['class']}-bit, not ARM32 little-endian")
if ti["flags"] & 0x400:
    fail(f"{target} is hard-float (e_flags 0x{ti['flags']:x}); the shims are soft-float")
if "uClibc" not in ti["interp"]:
    fail(f"{target} uses loader {ti['interp'] or 'none'}; only uClibc is supported")
if not os.path.exists(os.path.join(root, "lib/libdl.so.0")):
    fail("lib/libdl.so.0 missing (the shims need dlsym from it)")
if "__uClibc_main" not in ti["imports"]:
    fail(f"{target} does not call __uClibc_main through the PLT (CGI front-end cannot hook it)")

mods, labels = [target.lstrip("/")], ["cgibin"]
for n in ti["needed"]:
    if n.startswith(dt.SYSTEM_LIBS):
        continue
    lp = dt.find_lib(root, n)
    if lp:
        mods.append(lp); labels.append(n)
made = dt.runtime_dirs(root)
# files the boot scripts write (etc/defnodes/S90sessions.php); cgibin reads them on every request and
# dereferences NULL when they are missing, which would make every request "crash"
boot_files = {"var/session/sesscfg": '"3600" "128" "16" "0"',   # timeout, max sessions, max authorized, captcha
              "var/passwd": '"admin" "x" "0"\n'}
for rel, text in boot_files.items():
    fp = os.path.join(root, rel)
    if not os.path.exists(fp):
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        with open(fp, "w") as fh:
            fh.write(text)
        made.append(rel)
paths = dt.named_paths(root, mods)
devs = dt.device_stubs(root, paths)
host_dirs = sorted({os.path.dirname(x) for x in paths if x.startswith(("/tmp/", "/var/run/"))} - {"/tmp", "/var/run"})
env = {"PROFILE": "generic", "ADAPTER": "cgi", "SERVER_KIND": "socket", "TARGET": target,
       "MODULES": " ".join(mods), "LABELS": " ".join(labels),
       "HANDLER_STYLE": "argv0", "HANDLER_PREFIXES": "", "URL_PREFIX": "/",
       "PARAM_GETTERS": ",".join(["getenv"] + [g for g in dt.KNOWN_GETTERS if g in ti["imports"]]),
       "GUEST_LIBDL": "/lib/libdl.so.0",
       "CODE_LO": "0x%x" % ti["exec_seg"][0] if ti["exec_seg"] else "",
       "CODE_HI": "0x%x" % ti["exec_seg"][1] if ti["exec_seg"] else "",
       "AUTH_HEADER": "", "HARNESS_NOPRIME": "1", "DEFAULTS_FILE": "", "HOST_DIRS": " ".join(host_dirs),
       "TARGET_ARGS": "", "REASON": ""}
write_env(out, env, "harness/adapters/cgi/detect.py")
if made:
    print("cgi: created in rootfs: " + " ".join(made))
if devs:
    print(f"cgi: {len(devs)} device stubs in rootfs/dev")
print(f"cgi: target={target} modules={env['MODULES']} code={env['CODE_LO']}-{env['CODE_HI']}")
