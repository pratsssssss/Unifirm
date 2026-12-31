"""Tests of the MIPS network-service targets (feature/mips-network-input): network-input shim (harness/netin),
firmware model (engine/netsvc/openwrt_model.py, protocols.py), registry entries (harness/architecture/targets.py),
PIE profiles, HTTP grammar mutator, static report, replay helpers and the result stage (finalize.py) for
8_netsvc campaigns.

None of these runs a fuzzing campaign. The shim tests execute a daemon of a real OpenWrt image once per seed under
plain QEMU (the same check as run_netsvc.sh's self-check); the finalize test uses a synthetic PIE UDP daemon linked
against the image's musl. Tests that need the cross compiler, QEMU or the extracted images are skipped without them.
Images: SAPTANG_TEST_ROOTFS_LE / SAPTANG_TEST_ROOTFS_BE, else the extraction folders of the development machine.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ARCH = Path(__file__).resolve().parents[1]
REPO = ARCH.parents[1]
sys.path.insert(0, str(ARCH))
sys.path.insert(0, str(REPO / "engine" / "netsvc"))
sys.path.insert(0, str(REPO / "triage" / "reporting"))
import protocols as P  # noqa: E402
import netsvc_replay  # noqa: E402
import targets  # noqa: E402
from dynsyms import read_dynsyms  # noqa: E402

GCC = shutil.which("mipsel-linux-gnu-gcc")
HOSTCC = shutil.which("cc") or shutil.which("gcc")
_E = Path.home() / "interiit/runners/e2e-extract"
ROOT_LE = Path(os.environ.get("SAPTANG_TEST_ROOTFS_LE",
                              _E / "openwrt-24.10.6-ramips-mt7621-adslr_g7-squashfs-sysupgrade/rootfs"))
ROOT_BE = Path(os.environ.get("SAPTANG_TEST_ROOTFS_BE",
                              _E / "openwrt-24.10.6-ath79-generic-8dev_carambola2-initramfs-kernel/rootfs"))
HAVE_IMAGES = (ROOT_LE / "usr/sbin/dnsmasq").is_file() and (ROOT_BE / "usr/sbin/dnsmasq").is_file()
CASES = (("le", "mips32le", ROOT_LE, "qemu-mipsel-static", "netin-mipsel.so"),
         ("be", "mips32be", ROOT_BE, "qemu-mips-static", "netin-mips.so"))


def build_shims(out: Path) -> None:
    subprocess.run(["bash", str(REPO / "harness/netin/build.sh"), str(out)], check=True, capture_output=True)


class ProtocolSeeds(unittest.TestCase):
    def test_seeds_are_deterministic_and_framed(self):
        for gen in (P.dhcpv6_seeds, P.dns_query_seeds, P.dns_upstream_seeds):
            a, b = gen(), gen()
            self.assertEqual({k: hashlib.sha256(v).hexdigest() for k, v in a.items()},
                             {k: hashlib.sha256(v).hexdigest() for k, v in b.items()})
            self.assertTrue(any(k.startswith("valid-") for k in a))
            self.assertTrue(any(k.startswith("malformed-") for k in a))
            for name, data in a.items():
                o, recs = 0, 0
                while o < len(data):           # the len16 framing parses exactly
                    n = struct.unpack_from(">H", data, o)[0]
                    o += 2 + n
                    recs += 1
                self.assertEqual(o, len(data), name)

    def test_dhcpv6_replies_carry_serverid_but_no_clientid(self):
        for name, data in P.dhcpv6_seeds().items():
            rec = data[2:2 + struct.unpack_from(">H", data, 0)[0]]
            self.assertIn(rec[0], (2, 7), name)
            self.assertEqual(rec[1:4], b"\0\0\0", name)          # transaction ID: set by the shim
            codes, o = [], 4
            while o + 4 <= len(rec):
                c, l = struct.unpack_from(">HH", rec, o)
                codes.append(c)
                o += 4 + l
            self.assertNotIn(1, codes, name)                      # CLIENTID: appended by the shim
            if not name.startswith("malformed-advertise-noserverid"):
                self.assertIn(2, codes, name)

    def test_dns_upstream_replies_have_no_question(self):
        for name, data in P.dns_upstream_seeds().items():
            n1 = struct.unpack_from(">H", data, 0)[0]
            reply = data[4 + n1:]
            if len(reply) >= 12:
                self.assertEqual(struct.unpack_from(">H", reply, 4)[0], 0, name)    # QDCOUNT 0: the shim adds it

    def test_dictionary_format(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "d.txt"
            P.write_dict(p, P.DNS_DICT)
            lines = p.read_text().splitlines()
            self.assertEqual(len(lines), len(P.DNS_DICT))
            self.assertTrue(all(re.fullmatch(r'tok\d{3}="(\\x[0-9a-f]{2})+"', l) for l in lines))


@unittest.skipUnless(HOSTCC, "needs a host C compiler")
class FixupNative(unittest.TestCase):
    def test_fixup_c(self):
        with tempfile.TemporaryDirectory() as t:
            exe = Path(t) / "t"
            subprocess.run([HOSTCC, "-Wall", "-O1", "-o", str(exe), str(REPO / "harness/netin/tests/test_fixup.c")],
                           check=True, capture_output=True)
            p = subprocess.run([str(exe)], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout)
            self.assertIn("fixup tests: ok", p.stdout)


@unittest.skipUnless(GCC, "needs mipsel-linux-gnu-gcc")
class ShimBuild(unittest.TestCase):
    def test_one_source_two_byte_orders(self):
        with tempfile.TemporaryDirectory() as t:
            build_shims(Path(t))
            for so, order in (("netin-mipsel.so", 1), ("netin-mips.so", 2)):
                data = (Path(t) / so).read_bytes()
                self.assertEqual(data[:4], b"\x7fELF")
                self.assertEqual((data[4], data[5]), (1, order))              # ELF32, LE / BE
                e = "<" if order == 1 else ">"
                self.assertEqual(struct.unpack_from(e + "HH", data, 16), (3, 8))   # ET_DYN, EM_MIPS
                d = read_dynsyms(Path(t) / so)
                for fn in ("bind", "recvmsg", "sendmsg", "poll", "epoll_wait", "accept", "connect", "close",
                           "__clock_gettime64", "__nanosleep_time64", "capget", "execv", "netin_build"):
                    self.assertIn(fn, d["exports"], (so, fn))
                self.assertIn("dlsym", d["imports"])
                self.assertEqual(d["needed"], [])                             # binds to the firmware's musl
                self.assertTrue((Path(t) / (so + ".sha256")).is_file())


@unittest.skipUnless(HAVE_IMAGES, "needs the extracted OpenWrt LE/BE images")
class FirmwareModel(unittest.TestCase):
    def model(self, target: str, root: Path, out: Path) -> tuple[list[str], dict[str, str], str]:
        subprocess.run([sys.executable, "-I", str(REPO / "engine/netsvc/openwrt_model.py"), target, str(root), str(out)],
                       check=True, capture_output=True)
        args = (out / "args.txt").read_text().splitlines()
        env = dict(l.split("=", 1) for l in (out / "env.txt").read_text().splitlines())
        return args, env, (out / "model.txt").read_text()

    def test_models_on_both_byte_orders(self):
        for _e, _fam, root, _q, _so in CASES:
            with tempfile.TemporaryDirectory() as t:
                args, env, note = self.model("odhcp6c", root, Path(t) / "o")
                self.assertEqual(args, ["-s", "/lib/netifd/dhcpv6.script", "-P0", "-t120", "lo"])
                self.assertIn("fixup=dhcpv6", env["NETIN_CH0"])
                self.assertIn("lib/netifd/proto/dhcpv6.sh", note)
                args, env, note = self.model("dnsmasq_upstream", root, Path(t) / "d")
                conf = (Path(t) / "d/dnsmasq.conf").read_text().splitlines()
                for opt in ("stop-dns-rebind", "local-service", "domain=lan", "cache-size=1000", "enable-ubus=dnsmasq",
                            "server=192.0.2.1", "no-resolv"):
                    self.assertIn(opt, conf)
                self.assertIn("fixup=dns-reply", env["NETIN_CH1"])
                self.assertEqual(args[0], "-C")
                acl = (Path(t) / "d/ubus.acl").read_text()
                self.assertIn("unauth session login", acl)
                args, env, note = self.model("uhttpd", root, Path(t) / "u")
                self.assertIn("-u", args)
                self.assertEqual(args[args.index("-u") + 1], "/ubus")                 # from etc/uci-defaults
                self.assertEqual(args[args.index("-p") + 1], "0.0.0.0:80")
                self.assertNotIn("-C", args)                                        # HTTPS left out
                self.assertEqual(args[args.index("-h") + 1], str(root / "www"))
                routes = json.loads((Path(t) / "u/routes.json").read_text())
                self.assertEqual(routes["ubus_prefix"], "/ubus")
                self.assertTrue(routes["static"] and routes["luci"] and routes["ubus_methods"])
                self.assertIn("ubus_prefix /ubus", (Path(t) / "u/grammar.txt").read_text())
                self.assertEqual(env["NETIN_FRAMING"], "none")

    def test_model_is_deterministic(self):
        with tempfile.TemporaryDirectory() as t:
            h = []
            for i in (1, 2):
                out = Path(t) / str(i)
                self.model("uhttpd", ROOT_LE, out)
                h.append(sorted((p.name, hashlib.sha256(p.read_bytes()).hexdigest()) for p in (out / "seeds").iterdir()))
            self.assertEqual(h[0], h[1])


@unittest.skipUnless(HAVE_IMAGES, "needs the extracted OpenWrt LE/BE images")
class Registry(unittest.TestCase):
    def test_network_targets_on_both_byte_orders(self):
        for _e, fam, root, _q, _so in CASES:
            chosen, skipped = targets.discover(root, {"family": fam}, "network")
            got = {c["adapter"]: c for c in chosen}
            self.assertEqual(set(got), {"odhcp6c", "dnsmasq_query", "dnsmasq_upstream", "uhttpd"}, skipped)
            self.assertTrue(got["odhcp6c"]["profile"].endswith("-mips16-soft-dynamic"))
            for a in ("dnsmasq_query", "dnsmasq_upstream", "uhttpd"):
                self.assertTrue(got[a]["profile"].endswith("-mips16-soft-pie"), got[a])
                self.assertEqual(got[a]["category"], "network-service")

    def test_local_discovery_output_is_unchanged(self):
        for _e, fam, root, _q, _so in CASES:
            chosen, _ = targets.discover(root, {"family": fam})
            self.assertEqual([c["adapter"] for c in chosen], ["jsonfilter", "fwtool", "busybox_tar"])

    def test_missing_configuration_and_wrong_family_are_skipped_with_reasons(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "usr/sbin").mkdir(parents=True)
            shutil.copy(ROOT_LE / "usr/sbin/odhcp6c", root / "usr/sbin/odhcp6c")
            chosen, skipped = targets.discover(root, {"family": "mips32le"}, "network")
            self.assertEqual(chosen, [])
            self.assertIn("lib/netifd/proto/dhcpv6.sh", skipped[0]["reason"])
            chosen, skipped = targets.discover(root, {"family": "arm32le"}, "network")
            self.assertEqual(chosen, [])
            self.assertIn("supports mips32le, mips32be", skipped[0]["reason"])

    def test_spec_of_a_network_target(self):
        spec = targets.spec("uhttpd", REPO)
        self.assertIn("CATEGORY=network-service", spec)
        self.assertIn("INST_RANGES=uhttpd_ubus.so,libjson-c.so,libblobmsg_json.so,libubox.so", spec)
        self.assertIn("MUTATOR=http", spec)


class PieProfiles(unittest.TestCase):
    def test_pie_profiles_mirror_the_et_exec_profiles(self):
        profs = {p["id"]: p for p in json.loads((ARCH / "profiles.json").read_text())["profiles"]}
        for fam in ("mips32le", "mips32be"):
            base, pie = profs[f"{fam}-r2-o32-mips16-soft-dynamic"], profs[f"{fam}-r2-o32-mips16-soft-pie"]
            self.assertEqual(base["elf"]["file_types"], [2])                  # the ET_EXEC profile is unchanged
            self.assertEqual(pie["elf"]["file_types"], [3])
            for k in ("runtime", "validated_mips_ases", "elf_variants", "qemu_cpu_target", "runner_family", "linking"):
                self.assertEqual(pie[k], base[k], k)
            self.assertEqual(pie["runner_manifest"]["elf_types"], [3])
            self.assertNotIn("runner_manifest_compatibility", pie)            # only a runner built with it may run it

    @unittest.skipUnless(HAVE_IMAGES, "needs the extracted OpenWrt LE/BE images")
    def test_real_binaries_resolve(self):
        from resolve import resolve_target
        for _e, fam, root, _q, _so in CASES:
            _i, p = resolve_target(root / "usr/sbin/dnsmasq", sysroot=root)
            self.assertEqual((p["id"], p["resolution_status"]), (f"{fam}-r2-o32-mips16-soft-pie", "execution-supported"))
            _i, p = resolve_target(root / "usr/sbin/odhcp6c", sysroot=root)
            self.assertEqual(p["id"], f"{fam}-r2-o32-mips16-soft-dynamic")
            _i, p = resolve_target(root / "usr/sbin/dropbear", sysroot=root)          # not MIPS16: still refused
            self.assertEqual(p["resolution_status"], "recognized-not-executable")


SEEDS = {   # adapter: (binary, valid seed, malformed seed)
    "odhcp6c": ("usr/sbin/odhcp6c", "valid-advertise-reply", "malformed-advertise-noserverid"),
    "dnsmasq_query": ("usr/sbin/dnsmasq", "valid-a-localhost", "malformed-short-header"),
    "dnsmasq_upstream": ("usr/sbin/dnsmasq", "valid-a", "malformed-rdlength-beyond-end"),
    "uhttpd": ("usr/sbin/uhttpd", "valid-ubus-session-login", "malformed-bad-version"),
}


@unittest.skipUnless(GCC and HAVE_IMAGES and shutil.which("qemu-mipsel-static") and shutil.which("qemu-mips-static"),
                     "needs mipsel-linux-gnu-gcc, the QEMU user binaries and the extracted OpenWrt LE/BE images")
class ShimOnRealDaemons(unittest.TestCase):
    """The self-check of run_netsvc.sh, one execution per seed: a valid seed reaches the adapter's marker in the shim
    log (the daemon accepted it), a malformed one does not. Both byte orders, all four network-service targets."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.shims = Path(cls.tmp.name) / "build"
        build_shims(cls.shims)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_seed(self, adapter, e, root, qemu, so, seed):
        binary, _v, _m = SEEDS[adapter]
        a = targets.BY_ID[adapter]
        out = Path(self.tmp.name) / f"{e}-{adapter}"
        if not out.is_dir():
            subprocess.run([sys.executable, "-I", str(REPO / "engine/netsvc/openwrt_model.py"), a["model"], str(root), str(out)],
                           check=True, capture_output=True)
        env = dict(os.environ)
        env.update(l.split("=", 1) for l in (out / "env.txt").read_text().splitlines())
        log = out / f"{seed}.log"
        log.unlink(missing_ok=True)
        env["NETIN_LOG"] = str(log)
        pre = ":".join([str(self.shims / so)] + ["/" + p for p in a.get("preload", ()) if (root / p).is_file()])
        args = (out / "args.txt").read_text().splitlines()
        with open(out / "seeds" / seed, "rb") as stdin:
            subprocess.run([qemu, "-L", str(root), "-E", "LD_PRELOAD=" + pre, str(root / binary)] + args, stdin=stdin,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, cwd=out, timeout=60)
        return log.read_text() if log.is_file() else ""

    def test_valid_accepted_malformed_rejected(self):
        for e, _fam, root, qemu, so in CASES:
            for adapter, (_b, valid, bad) in SEEDS.items():
                rx = targets.BY_ID[adapter]["selfcheck_log"]
                lv = self.run_seed(adapter, e, root, qemu, so, valid)
                self.assertRegex(lv, rx, f"{e} {adapter} {valid}:\n{lv}")
                self.assertIn("netin: exit(0)", lv)                               # the shim ended the run itself
                lb = self.run_seed(adapter, e, root, qemu, so, bad)
                self.assertNotRegex(lb, rx, f"{e} {adapter} {bad}:\n{lb}")


@unittest.skipUnless(HOSTCC, "needs a host C compiler")
class HttpMutator(unittest.TestCase):
    def test_generates_requests_from_the_grammar(self):
        with tempfile.TemporaryDirectory() as t:
            so = Path(t) / "m.so"
            subprocess.run([HOSTCC, "-O2", "-shared", "-fPIC", "-o", str(so), str(REPO / "engine/netsvc/http_mutator.c")],
                           check=True, capture_output=True)
            g = Path(t) / "grammar.txt"
            g.write_text("ubus_prefix /ubus\ncgi_prefix /cgi-bin\nstatic /index.html\ncgi /cgi-bin/cgi-upload\n"
                         "luci admin/status\nubus session login\nunauth session access\n")
            os.environ["HTTP_GRAMMAR"] = str(g)
            lib = ctypes.CDLL(str(so))
            lib.afl_custom_init.restype = ctypes.c_void_p
            lib.afl_custom_init.argtypes = [ctypes.c_void_p, ctypes.c_uint]
            lib.afl_custom_fuzz.restype = ctypes.c_size_t
            lib.afl_custom_fuzz.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
                                            ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)), ctypes.c_void_p,
                                            ctypes.c_size_t, ctypes.c_size_t]
            lib.afl_custom_deinit.argtypes = [ctypes.c_void_p]

            def run(seed):
                st = lib.afl_custom_init(None, seed)
                outs = []
                for i in range(400):
                    p = ctypes.POINTER(ctypes.c_ubyte)()
                    src = outs[-1] if outs and i % 3 else b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
                    n = lib.afl_custom_fuzz(st, src, len(src), ctypes.byref(p), None, 0, 1 << 16)
                    self.assertGreater(n, 0)
                    self.assertLessEqual(n, 1 << 16)
                    outs.append(bytes(p[:n]))
                lib.afl_custom_deinit(st)
                return outs
            a, b = run(7), run(7)
            self.assertEqual(a, b)                                                  # deterministic per seed
            joined = b"\n".join(a)
            for token in (b"/ubus", b"/cgi-bin/cgi-upload", b"/cgi-bin/luci/admin/status", b"/index.html", b'"login"'):
                self.assertIn(token, joined)


@unittest.skipUnless(HAVE_IMAGES, "needs the extracted OpenWrt LE/BE images")
class StaticReport(unittest.TestCase):
    def test_sink_inventory(self):
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "s.json"
            subprocess.run([sys.executable, "-I", str(REPO / "engine/netsvc/static_report.py"), str(ROOT_BE), str(out),
                            "usr/sbin/dnsmasq", "usr/lib/uhttpd_ubus.so", "usr/lib/missing.so"], check=True, capture_output=True)
            r = json.loads(out.read_text())
            m = {x["module"]: x for x in r["modules"]}
            self.assertEqual(m["/usr/sbin/dnsmasq"]["elf_type"], "ET_DYN")
            self.assertTrue(m["/usr/sbin/dnsmasq"]["mips16"])
            sinks = {s["import"]: s for s in m["/usr/sbin/dnsmasq"]["sinks"]}
            self.assertIn("memcpy", sinks)
            self.assertTrue(sinks["memcpy"]["got_slot"].startswith("0x"))
            self.assertIn("json_tokener_parse_ex", {s["import"] for s in m["/usr/lib/uhttpd_ubus.so"]["sinks"]})
            self.assertFalse(m["/usr/lib/missing.so"]["present"])
            self.assertIn("not resolved", m["/usr/sbin/dnsmasq"]["call_sites"])


class ReplayHelpers(unittest.TestCase):
    def test_maps_and_modules(self):
        maps = ("2aaa8000-2aaa9000 r-xp 00000000 08:01 1 /lib/libc.so\n"
                "40000000-40050000 r-xp 00000000 08:01 2 /usr/sbin/dnsmasq\n"
                "40060000-40062000 rw-p 00050000 08:01 2 /usr/sbin/dnsmasq\n"
                "7fff0000-80000000 rw-p 00000000 00:00 0 [stack]\n")
        m = netsvc_replay.parse_maps(maps)
        self.assertEqual(netsvc_replay.module_of(m, 0x40001234), ("/usr/sbin/dnsmasq", 0x1234))
        self.assertEqual(netsvc_replay.module_of(m, 0x40061000), ("/usr/sbin/dnsmasq", 0x61000))
        self.assertEqual(netsvc_replay.module_of(m, 0x2aaa8010), ("/lib/libc.so", 0x10))
        self.assertIsNone(netsvc_replay.module_of(m, 0x7fff1000))               # [stack]: not a file
        host = netsvc_replay.parse_maps("40000000-40050000 r-xp 00000000 08:01 2 /x/rootfs/usr/sbin/dnsmasq\n", "/x/rootfs/")
        self.assertEqual(host, [(0x40000000, 0x40050000, "/usr/sbin/dnsmasq")])      # QEMU -L: host path -> image path

    def test_command_and_shell_words(self):
        r = {"target": "usr/sbin/uhttpd", "args": ["-h", "{ROOTFS}/www", "-c", "{NETIN}/x.conf"],
             "env": {"NETIN_UBUS_ACL": "{NETIN}/ubus.acl"}, "preload": ["{SHIM}", "/usr/lib/uhttpd_ubus.so"],
             "shim": "netin-mips.so"}
        cmd, env = netsvc_replay.command(r, "qemu-mips-static", "/r", "/n", "/s/netin-mips.so", trace=True)
        self.assertEqual(cmd[:4], ["qemu-mips-static", "-d", "exec,nochain", "-D"])
        self.assertIn("LD_PRELOAD=/s/netin-mips.so:/usr/lib/uhttpd_ubus.so", cmd)
        self.assertEqual(cmd[-4:], ["-h", "/r/www", "-c", "/n/x.conf"])
        self.assertEqual(env, {"NETIN_UBUS_ACL": "/n/ubus.acl"})
        w = netsvc_replay.sh_word("{ROOTFS}/www dir's", {"{ROOTFS}": "$R"})
        self.assertEqual(subprocess.run(["bash", "-c", f'R=/x; printf %s {w}'], capture_output=True, text=True).stdout,
                         "/x/www dir's")


STUB = ("int socket(int a, int b, int c) { return -1; }\n"
        "int bind(int a, const void *b, unsigned c) { return -1; }\n"
        "long recvfrom(int a, void *b, unsigned long c, int d, void *e, void *f) { return -1; }\n"
        "void _exit(int s) { for (;;); }\n"
        "int __libc_start_main(void *m, int c, char **v, void *i, void *f, void *l) { return 0; }\n")
# A tiny daemon: entry code as musl's crt1 for MIPS (arch/mips/crt_arch.h), so that __libc_start_main initialises
# libc and runs the constructors of the preloaded shim, as for a real program.
DAEMON = r'''
__asm__(
".set push\n.set noreorder\n.text\n.global _start\n.type _start, @function\n_start:\n"
"	bal 1f\n	 move $fp, $0\n	.gpword .\n	.gpword start_c\n"
"1:	lw $gp, 0($ra)\n	subu $gp, $ra, $gp\n	move $4, $sp\n"
"	lw $25, 4($ra)\n	addu $25, $25, $gp\n	and $sp, $sp, -8\n	jalr $25\n	 subu $sp, $sp, 16\n.set pop\n");
extern int __libc_start_main(int (*)(void), int, char **, void *, void *, void *);
extern int socket(int, int, int);
extern int bind(int, const void *, unsigned);
extern long recvfrom(int, void *, unsigned long, int, void *, void *);
extern void _exit(int) __attribute__((noreturn));
__attribute__((noinline)) void parse_packet(const char *p) { volatile int *volatile q = 0; *q = p[5]; }
int daemon_main(void);
void start_c(long *p) { __libc_start_main(daemon_main, (int)p[0], (char **)(p + 1), 0, 0, 0); _exit(1); }
int daemon_main(void)
{
  unsigned char a[16] = {0};
  *(unsigned short *)a = 2;                   /* AF_INET */
  a[2] = 0x14; a[3] = 0xe9;                   /* port 5353 */
  int fd = socket(2, 1, 0);                   /* MIPS: SOCK_DGRAM = 1 */
  if (fd < 0 || bind(fd, a, 16) < 0) _exit(3);
  for (;;) {
    char b[256];
    long n = recvfrom(fd, b, sizeof b, 0, 0, 0);
    if (n < 0) _exit(0);
    if (n >= 6 && b[0] == 0x43 && b[1] == 0x52) parse_packet(b);    /* "CR" */
  }
}
'''


@unittest.skipUnless(GCC and HAVE_IMAGES and shutil.which("qemu-mipsel-static") and shutil.which("qemu-mips-static"),
                     "needs mipsel-linux-gnu-gcc, the QEMU user binaries and the extracted OpenWrt LE/BE images")
class FinalizeNetsvc(unittest.TestCase):
    """Result stage on an 8_netsvc campaign folder: a synthetic PIE UDP daemon (linked against the image's musl) placed
    as the dnsmasq_query adapter's binary crashes on a delivered packet; finalize.py must replay it through the shim,
    report it module-relative, label it network-service, and write a repro.sh that reproduces it."""

    def run_case(self, e: str, fam: str, root: Path, qemu: str, so: str) -> None:
        interp = "/lib/ld-musl-mipsel-sf.so.1" if e == "le" else "/lib/ld-musl-mips-sf.so.1"
        with tempfile.TemporaryDirectory() as t:
            out = Path(t) / "out"
            work = out / "work"
            rootfs = work / "0_unpack/rootfs"
            (rootfs / "lib").mkdir(parents=True)
            (rootfs / "usr/sbin").mkdir(parents=True)
            shutil.copy(root / "lib/libc.so", rootfs / "lib/libc.so")
            os.symlink("libc.so", rootfs / interp.lstrip("/"))
            src = Path(t) / "d.c"
            src.write_text(DAEMON)
            # The image's libc.so is sstripped (no section headers), so it cannot be linked against: link against a
            # stub with the same soname; at run time the dynamic loader binds to the image's real musl.
            stub = Path(t) / "stub"
            stub.mkdir()
            (stub / "s.c").write_text(STUB)
            endian = "-EL" if e == "le" else "-EB"
            subprocess.run([GCC, endian, "-march=mips32r2", "-mabi=32", "-msoft-float", "-shared", "-nostdlib", "-fPIC",
                            "-Wl,-soname,libc.so", "-o", str(stub / "libc.so"), str(stub / "s.c")],
                           check=True, capture_output=True)
            subprocess.run([GCC, endian, "-march=mips32r2", "-mabi=32", "-msoft-float", "-O1",
                            "-fPIE", "-pie", "-nostdlib", "-Wl,-e,_start", "-Wl,--export-dynamic",
                            f"-Wl,-dynamic-linker,{interp}", "-o", str(rootfs / "usr/sbin/dnsmasq"), str(src),
                            str(stub / "libc.so")], check=True, capture_output=True)
            (work / "0_unpack/arch.env").write_text(f"ARCH_FAMILY={fam}\nQEMU_USER=/usr/bin/{qemu}\n")
            camp = work / "8_netsvc/dnsmasq_query"
            for d in ("crashes", "seeds", "netin", "build"):
                (camp / d).mkdir(parents=True)
            build_shims(camp / "build")
            (camp / "netin/model.txt").write_text("synthetic\n")
            (camp / "seeds/valid-x").write_bytes(P.frame(b"hello!"))
            (camp / "crashes/id:000000,sig:11,src:000000,time:2500,execs:9").write_bytes(P.frame(b"CRASH-me"))
            (camp / "target.txt").write_text("usr/sbin/dnsmasq\n")
            (camp / "reach.txt").write_text("note\nfiles in the image that reference 'dnsmasq' (first 50):\n  /etc/init.d/dnsmasq\n")
            (camp / "replay.json").write_text(json.dumps({
                "target": "usr/sbin/dnsmasq", "args": [], "env": {"NETIN_CH0": "proto=udp4 match=bind port=5353 role=server",
                                                                  "NETIN_FRAMING": "len16"},
                "preload": ["{SHIM}"], "shim": so, "stdin": True}))
            (out / "metrics").mkdir()
            env = {**os.environ, "FINALIZE_SECS": "20"}
            p = subprocess.run([sys.executable, "-I", str(REPO / "triage/reporting/finalize.py"), "--out", str(out),
                                "--fw", "synthetic.bin", "--secs", "1", "--code", str(REPO)],
                               capture_output=True, text=True, env=env, timeout=600)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("1 network-service", p.stdout)
            fdirs = sorted((out / "findings").iterdir())
            self.assertEqual(len(fdirs), 1, p.stdout)
            txt = (fdirs[0] / "finding.txt").read_text()
            self.assertIn("CWE-119", txt)
            self.assertRegex(txt, r"affected: +dnsmasq, after export parse_packet\+0x[0-9a-f]+")
            self.assertIn("network input (DNS (UDP 53)", txt)
            self.assertIn("pre-auth", txt)
            self.assertIn("CWE from the crash signal only", txt)
            self.assertTrue((fdirs[0] / "extra/netin" / so).is_file())
            repro = (fdirs[0] / "repro.sh").read_text()
            self.assertIn("LD_PRELOAD=", repro)
            self.assertNotIn("qemu-arm", repro)
            r = subprocess.run(["bash", str(fdirs[0] / "repro.sh")], capture_output=True, text=True,
                               env={**os.environ, "IN_IMAGE": "1"}, timeout=120)
            self.assertIn("REPRODUCED (signal 11)", r.stdout, r.stdout + r.stderr)
            row = (out / "findings.csv").read_text().splitlines()[1]
            self.assertIn(",dnsmasq_query,CWE-119,", row)

    def test_mips32le(self):
        self.run_case(*CASES[0])

    def test_mips32be(self):
        self.run_case(*CASES[1])


if __name__ == "__main__":
    unittest.main()
