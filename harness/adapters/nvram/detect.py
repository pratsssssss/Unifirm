#!/usr/bin/env python3
"""nvram adapter fix-up of target.env, run after harness/web_harness/detect_target.py (ADAPTER=nvram).

    python3 -I harness/adapters/nvram/detect.py <rootfs> <target.env>

Covers ARM routers whose web server uses the nvram config library:
/usr/sbin/httpd linked with libacos_shared.so. detect_target.py already gives PROFILE=generic for them;
this adds ADAPTER=nvram, the web port and the factory login (from the image's nvram defaults), used for
"Authorization: Basic" on requests that carry auth intent. Exit 3 = not this kind of image.
"""
import base64
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "web_harness"))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "engine", "static_analysis"))
import detect_target as dt  # noqa: E402
from envfile import read_env, write_env  # noqa: E402

root, out = sys.argv[1], sys.argv[2]
env = read_env(out)
if env.get("PROFILE") != "generic":
    print(f"nvram: detect gave PROFILE={env.get('PROFILE') or '-'} ({env.get('REASON') or 'see detect.log'}); "
          "ADAPTER=nvram needs an ARM uClibc image with a socket web server", file=sys.stderr)
    sys.exit(3)
if "acos" not in env.get("MODULES", "") and not os.path.exists(os.path.join(root, "usr/lib/libacos_shared.so")):
    print(f"nvram: {env.get('TARGET')} is not an nvram-config web server (no libacos_shared.so)", file=sys.stderr)
    sys.exit(3)
defaults = {}
if env.get("DEFAULTS_FILE") and os.path.exists(env["DEFAULTS_FILE"]):
    for line in open(env["DEFAULTS_FILE"], errors="replace"):
        k, _, v = line.rstrip("\n").partition("=")
        defaults[k] = v
# newer images make the https key pair at boot, so the image has none and httpd
# dies at start. Make a throw-away self-signed pair where httpd looks for it (ca.pem = cert, httpsd.pem = key).
made = []
httpd_blob = open(os.path.join(root, env["TARGET"].lstrip("/")), "rb").read()
cert, key = os.path.join(root, "usr/sbin/ca.pem"), os.path.join(root, "usr/sbin/httpsd.pem")
if b"/usr/sbin/ca.pem" in httpd_blob and not (os.path.exists(cert) and os.path.exists(key)):
    # old OpenSSL in the image: traditional "RSA PRIVATE KEY" form, SHA-1, no v3 extensions
    q = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    r = subprocess.run(["openssl", "genrsa", "-traditional", "-out", key, "2048"], **q)
    if r.returncode:
        r = subprocess.run(["openssl", "genrsa", "-out", key, "2048"], **q)
    if r.returncode == 0:
        r = subprocess.run(["openssl", "req", "-new", "-x509", "-key", key, "-sha1", "-days", "3650",
                            "-subj", "/CN=www.routerlogin.net", "-out", cert], **q)
    if r.returncode == 0:
        made = ["/usr/sbin/ca.pem", "/usr/sbin/httpsd.pem"]
        print("nvram: image has no https key pair; made a self-signed one: " + " ".join(made))
# newer httpd also makes its key pair at start: unlink /tmp/h.c /tmp/h.k, system("openssl req ..."), read them.
# system() is stubbed under the harness, so put a pair in rootfs/tmp and keep it (HARNESS_KEEP_FILES).
if b"/tmp/h.c" in httpd_blob and b"/tmp/h.k" in httpd_blob and os.path.exists(cert) and os.path.exists(key):
    os.makedirs(os.path.join(root, "tmp"), exist_ok=True)
    for src, dst in ((cert, "tmp/h.c"), (key, "tmp/h.k")):
        open(os.path.join(root, dst), "wb").write(open(src, "rb").read())
    env["KEEP_FILES"] = "/tmp/h.c:/tmp/h.k"
    print("nvram: httpd makes its key pair at start; placed one in rootfs/tmp/h.c, h.k (kept)")
if made and not env.get("TARGET_ARGS"):
    env["TARGET_ARGS"] = dt.launch_args(root, os.path.basename(env["TARGET"]))
# AFL fork server start: httpd's accept() PLT stub. httpd's start-up (nvram, QoS, firewall tables) takes
# about 0.85 s under qemu; forking at accept() runs it once instead of once per exec.
def plt_stub(path, name):
    import struct
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as f:
        e = ELFFile(f)
        plt, rel = e.get_section_by_name(".plt"), e.get_section_by_name(".rel.plt")
        if not plt or not rel:
            return None
        syms, data, base = e.get_section(rel["sh_link"]), plt.data(), plt["sh_addr"]
        imm = lambda x: (((x & 0xff) >> ((x >> 8 & 0xf) * 2)) | ((x & 0xff) << (32 - (x >> 8 & 0xf) * 2))) & 0xffffffff
        for i, r in enumerate(rel.iter_relocations()):
            if syms.get_symbol(r["r_info_sym"]).name != name:
                continue
            stub = base + 20 + i * 12                      # standard ARM PLT: 20-byte head, 12-byte entries
            if stub + 12 > base + len(data):
                return None
            w = struct.unpack_from("<3I", data, stub - base)
            got = stub + 8 + imm(w[0]) + imm(w[1]) + (w[2] & 0xfff)
            return stub if got == r["r_offset"] else None   # check the stub really loads accept's GOT slot
    return None


stub = plt_stub(os.path.join(root, env["TARGET"].lstrip("/")), "accept")
env["ENTRYPOINT"] = "0x%x" % stub if stub else ""
print(f"nvram: AFL fork server starts at accept() PLT stub {env['ENTRYPOINT'] or '(not found: program start)'}")
user, pw = defaults.get("http_username") or "admin", defaults.get("http_passwd") or "password"
env["ADAPTER"] = "nvram"
env["HTTP_PORT"] = defaults.get("http_lanport") or "80"
env["BASIC_AUTH"] = base64.b64encode(f"{user}:{pw}".encode()).decode()
env["AUTH_HEADER"] = "Authorization: Basic " + env["BASIC_AUTH"]
write_env(out, env, "harness/adapters/nvram/detect.py")
print(f"nvram: target={env['TARGET']} args='{env.get('TARGET_ARGS', '')}' port={env['HTTP_PORT']} login={user}:{pw}")
