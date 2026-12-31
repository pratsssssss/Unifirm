#!/usr/bin/env python3
"""Registry of the local-input (non-network) target adapters and their discovery in a root file system.

    targets.py discover <rootfs> <arch.json> [local|network|all]
                                                 one line per usable target: <adapter>:<path relative to rootfs>
                                                 (stdout); skipped candidates with the reason on stderr. Default:
                                                 local (the local-input adapters, as before)
    targets.py spec <adapter>                    shell assignments for engine/non_network/run_local.sh

An adapter is used only when (1) a file with one of its paths exists, (2) the file's ELF resolves to a profile the
adapter was validated for (harness/architecture/resolve.py with the image as sysroot), and (3) for the
`afl-qemu-arch` backend, the profile is execution-supported. Finding an ELF alone is never target discovery.

  unmkpkg, ntfs   the submission's non-network adapters (engine/non_network/run_nonnet.sh, backend p4): ARM32 only,
                  because their jail write guard and replay are ARM builds. The candidate paths and their order
                  are the ones run.sh used before this registry existed (same output on ARM images).
  jsonfilter      OpenWrt's JSON path tool, JSON on stdin (backend afl-qemu-arch, engine/non_network/run_local.sh);
                  validated on the OpenWrt MIPS32 LE/BE MIPS16 soft-float musl profiles (multi-arch a9ad403).
  fwtool          OpenWrt's firmware image metadata/signature reader, image file as argument (`-q -i /dev/null @@`);
                  same backend and profiles as jsonfilter.
  busybox_tar     the tar applet of BusyBox listing a gzip-compressed archive from stdin (`tar -tz`, nothing is
                  extracted); same backend and profiles. The path is the busybox binary; whether its build has the tar
                  applet with gzip support is checked at run time (selfcheck below), never assumed.

Optional `selfcheck_rc`: before the campaign, engine/non_network/run_local.sh runs the corpus seeds named valid-* once
under plain QEMU (in the Landlock jail) and refuses to start, with the reason, unless at least one exits with one of
these codes. It catches a binary that is present but cannot parse the input (e.g. a BusyBox built without tar or
without gzip). Adapters without it (jsonfilter) behave as before.
Optional `reach_pattern` (grep -E): the caller search of run_local.sh's reach.txt; default is the binary's name, which
says nothing for a multi-call binary such as busybox.

Category network-service (backend afl-qemu-netin, engine/netsvc/run_netsvc.sh; results in 8_netsvc/, apart from the
local-input results in 8_nonnet/): network daemons fuzzed through the network-input shim harness/netin/netin.c, which
delivers each fuzz input as the daemon's incoming packets / TCP connection (docs/MIPS_NETWORK_TARGETS.md).
  odhcp6c           OpenWrt's DHCPv6 client (WAN side): server replies (ADVERTISE/REPLY) on its port-546 socket.
  dnsmasq_query     dnsmasq's DNS server: client queries on its port-53 socket (LAN side).
  dnsmasq_upstream  the same dnsmasq: one client query, then the replies of the upstream DNS server it forwards to.
  uhttpd            OpenWrt's web server: one HTTP connection per input, incl. the /ubus JSON-RPC plugin (ubus is
                    emulated by the shim from the firmware's rpcd ACL files).
Extra fields: `model` (engine/netsvc/openwrt_model.py target: the command line, shim channels, seeds and dictionary
are derived from the firmware's own configuration files at run time), `requires` (files of the image that model needs;
missing = the target is skipped with the reason), `selfcheck_log` (regex on the shim's event log that a valid-* seed
must match and a malformed-* seed must not), `preload` (image libraries loaded with the shim, so that the runner can
instrument them by name), `inst_ranges` (AFL_QEMU_INST_RANGES module names besides the main binary), `mutator`
(host-side AFL++ custom mutator), `auth` and `exposure` (for the report). PIE daemons use the *-soft-pie profiles.
`targets.py discover` lists the local-input adapters (unchanged output); `discover ... network` the network-service
ones, `discover ... all` both.
"""
from __future__ import annotations
import json
from pathlib import Path
import shlex
import sys
from typing import Any

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from elf import ElfError  # noqa: E402
from resolve import ProfileError, resolve_target  # noqa: E402

_STD = ("bin", "sbin", "usr/bin", "usr/sbin")
ADAPTERS: tuple[dict[str, Any], ...] = (
    {"id": "unmkpkg", "backend": "p4", "families": ("arm32le",),
     "paths": tuple(f"{d}/unmkpkg" for d in _STD),
     "label": "unmkpkg (firmware package unpacker)"},
    {"id": "ntfs", "backend": "p4", "families": ("arm32le",),
     "paths": tuple(f"{d}/chkntfs" for d in _STD),
     "label": "chkntfs (USB NTFS checker)"},
    {"id": "jsonfilter", "backend": "afl-qemu-arch", "families": ("mips32le", "mips32be"),
     "profile_ids": ("mips32le-r2-o32-mips16-soft-dynamic", "mips32be-r2-o32-mips16-soft-dynamic"),
     "paths": ("usr/bin/jsonfilter", "bin/jsonfilter", "usr/sbin/jsonfilter", "sbin/jsonfilter"),
     "label": "jsonfilter (OpenWrt JSON path tool)",
     "input_mode": "stdin", "target_args": ("-e", "@.x"),
     "corpus": "harness/architecture/corpora/jsonfilter", "dict": "harness/architecture/corpora/jsonfilter.dict",
     "timeout_ms": 1000,
     "reach": "jsonfilter is a local tool: it parses JSON given on stdin or with -i. It is reachable only through "
              "the programs that call it (listed below); whether attacker-controlled JSON reaches it depends on "
              "those callers and is not proven by this campaign."},
    {"id": "fwtool", "backend": "afl-qemu-arch", "families": ("mips32le", "mips32be"),
     "profile_ids": ("mips32le-r2-o32-mips16-soft-dynamic", "mips32be-r2-o32-mips16-soft-dynamic"),
     "paths": ("usr/bin/fwtool", "bin/fwtool", "usr/sbin/fwtool", "sbin/fwtool"),
     "label": "fwtool (OpenWrt firmware image metadata/signature reader)",
     "input_mode": "file", "target_args": ("-q", "-i", "/dev/null", "@@"),
     "corpus": "harness/architecture/corpora/fwtool", "dict": "harness/architecture/corpora/fwtool.dict",
     "timeout_ms": 1000, "selfcheck_rc": (0,),
     "reach": "fwtool reads the metadata/signature trailer at the end of a firmware image file; the campaign runs "
              "'fwtool -q -i /dev/null <file>'. OpenWrt runs the same reader as 'fwtool -q -i /tmp/sysupgrade.meta "
              "<image>' (lib/upgrade/fwtool.sh, fwtool_check_image) on every image it validates: the LuCI flash page "
              "uploads /tmp/firmware.bin and calls ubus system.validate_firmware_image "
              "(/usr/libexec/validate_firmware_image), and sysupgrade runs the same check. That path needs an "
              "authenticated session with the flash permission, i.e. a user who may already flash firmware; it is "
              "not reachable without credentials. It holds only where the callers listed below are present."},
    {"id": "busybox_tar", "backend": "afl-qemu-arch", "families": ("mips32le", "mips32be"),
     "profile_ids": ("mips32le-r2-o32-mips16-soft-dynamic", "mips32be-r2-o32-mips16-soft-dynamic"),
     "paths": ("bin/busybox", "usr/bin/busybox", "sbin/busybox", "usr/sbin/busybox"),
     "label": "busybox tar (gzip-compressed archive lister)",
     "input_mode": "stdin", "target_args": ("tar", "-tz"),
     "corpus": "harness/architecture/corpora/busybox_tar", "dict": "harness/architecture/corpora/busybox_tar.dict",
     "timeout_ms": 1000, "selfcheck_rc": (0,),
     "reach_pattern": r"(^|[^A-Za-z0-9_-])tar -|/bin/tar\b",
     "reach": "busybox tar lists a gzip-compressed tar archive; the campaign runs 'busybox tar -tz' with the archive "
              "on stdin, which only lists entries and writes no file. The device invocation differs: the LuCI "
              "restore page uploads /tmp/backup.tar.gz and runs 'tar -tzf /tmp/backup.tar.gz' (the same gzip and tar "
              "header parsing, from a file), and 'sysupgrade -r' then extracts it with 'tar -C / -xzf', whose "
              "extraction code is not exercised by this campaign. That path needs an authenticated session with the "
              "backup-restore permission; it is not reachable without credentials. It holds only where the callers "
              "listed below are present."},
    # ------------------------------------------------------------------ network-service targets (8_netsvc)
    {"id": "odhcp6c", "category": "network-service", "backend": "afl-qemu-netin", "families": ("mips32le", "mips32be"),
     "profile_ids": ("mips32le-r2-o32-mips16-soft-dynamic", "mips32be-r2-o32-mips16-soft-dynamic"),
     "paths": ("usr/sbin/odhcp6c", "sbin/odhcp6c"),
     "requires": ("lib/netifd/proto/dhcpv6.sh",),
     "label": "odhcp6c (OpenWrt DHCPv6 client)", "model": "odhcp6c", "protocol": "DHCPv6 (UDP 546)",
     "timeout_ms": 2000, "selfcheck_log": r"ch=0 head=03",
     "auth": "pre", "exposure": "WAN",
     "reach": "odhcp6c is started by netifd for the wan6 interface (protocol dhcpv6, the default of /bin/config_generate) "
              "and parses every DHCPv6 server message (ADVERTISE, REPLY, RECONFIGURE) that arrives on UDP port 546 of the "
              "WAN link, before and without any authentication; it runs as root without a jail. An attacker on the WAN "
              "link (the ISP side, or a host on the same layer-2 segment) can send these messages. The campaign runs "
              "the firmware's odhcp6c with the arguments of lib/netifd/proto/dhcpv6.sh on interface lo; the shim "
              "delivers each input as the server's replies to the client's own SOLICIT/REQUEST (transaction ID and "
              "client ID copied in)."},
    {"id": "dnsmasq_query", "category": "network-service", "backend": "afl-qemu-netin", "families": ("mips32le", "mips32be"),
     "profile_ids": ("mips32le-r2-o32-mips16-soft-pie", "mips32be-r2-o32-mips16-soft-pie"),
     "paths": ("usr/sbin/dnsmasq", "sbin/dnsmasq"),
     "requires": ("etc/init.d/dnsmasq", "etc/config/dhcp"),
     "label": "dnsmasq DNS server (client queries)", "model": "dnsmasq_query", "protocol": "DNS (UDP 53)",
     "timeout_ms": 2000, "selfcheck_log": r"ch=0 head=[0-9a-f]{4}8[0-9a-f]{2}0[0-9a-f]{4}000[1-9]",
     "auth": "pre", "exposure": "LAN",
     "reach": "dnsmasq answers DNS queries on UDP port 53 for the LAN (local-service: only clients on local subnets) "
              "without authentication; on the device it runs as user dnsmasq in a procd jail (etc/init.d/dnsmasq), "
              "which limits the impact of a memory-safety bug. The campaign runs the firmware's dnsmasq with the "
              "options etc/init.d/dnsmasq derives from etc/config/dhcp; each input is one or more client queries."},
    {"id": "dnsmasq_upstream", "category": "network-service", "backend": "afl-qemu-netin", "families": ("mips32le", "mips32be"),
     "profile_ids": ("mips32le-r2-o32-mips16-soft-pie", "mips32be-r2-o32-mips16-soft-pie"),
     "paths": ("usr/sbin/dnsmasq", "sbin/dnsmasq"),
     "requires": ("etc/init.d/dnsmasq", "etc/config/dhcp"),
     "label": "dnsmasq DNS forwarder (upstream replies)", "model": "dnsmasq_upstream", "protocol": "DNS (UDP 53, replies)",
     "timeout_ms": 2000, "selfcheck_log": r"ch=0 head=[0-9a-f]{4}8[0-9a-f]{2}0[0-9a-f]{4}000[1-9]",
     "auth": "pre", "exposure": "WAN",
     "reach": "dnsmasq forwards the LAN's queries to the upstream resolvers it gets from the WAN DHCP lease and parses "
              "their replies (answers, CNAME chains, EDNS, negative answers) before it caches them and answers the "
              "client. Whoever answers in the upstream's place (the upstream itself, or an off-path attacker who "
              "matches the query's ID, port and question) supplies this input, without authentication; dnsmasq runs "
              "as user dnsmasq in a procd jail. The campaign sends one client query, lets dnsmasq forward it to the "
              "stand-in server 192.0.2.1, and delivers the input as that server's reply (ID and question copied in)."},
    {"id": "uhttpd", "category": "network-service", "backend": "afl-qemu-netin", "families": ("mips32le", "mips32be"),
     "profile_ids": ("mips32le-r2-o32-mips16-soft-pie", "mips32be-r2-o32-mips16-soft-pie"),
     "paths": ("usr/sbin/uhttpd", "sbin/uhttpd"),
     "requires": ("etc/init.d/uhttpd", "etc/config/uhttpd"),
     "label": "uhttpd web server (HTTP + /ubus JSON-RPC)", "model": "uhttpd", "protocol": "HTTP (TCP 80)",
     "timeout_ms": 3000, "selfcheck_log": r"response: HTTP/1\.[01] 200",
     "preload": ("usr/lib/uhttpd_ubus.so",),
     "inst_ranges": ("uhttpd_ubus.so", "libjson-c.so", "libblobmsg_json.so", "libubox.so"),
     "mutator": "http",
     "auth": "pre", "exposure": "LAN",
     "reach": "uhttpd is the LuCI web server (etc/init.d/uhttpd, port 80 on the LAN; the default firewall rejects WAN "
              "input). Every request line, header and body is parsed before any login; /ubus parses the JSON-RPC body "
              "(libjson-c, blobmsg) before uhttpd asks rpcd's session.access whether the call is allowed. The "
              "campaign runs the firmware's uhttpd with the options etc/init.d/uhttpd derives from etc/config/uhttpd; "
              "ubus is emulated by the shim (objects and the unauthenticated ACL from usr/share/rpcd/acl.d), so the "
              "handlers behind ubus (rpcd) are not exercised. CGI programs (cgi-io, LuCI) are not run: the shim ends "
              "exec'ed children (the guest cannot start MIPS programs on the host)."},
)
BY_ID = {a["id"]: a for a in ADAPTERS}
CATEGORY_DEFAULT = "local-input"


def category(a: dict[str, Any]) -> str:
    return a.get("category", CATEGORY_DEFAULT)


def discover(rootfs: Path, arch: dict[str, Any], which: str = "local") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """which: local (default: the local-input adapters, as before), network (network-service), all."""
    family = arch.get("family")
    chosen, skipped = [], []
    for a in ADAPTERS:
        cat = category(a)
        if which == "local" and cat != CATEGORY_DEFAULT or which == "network" and cat != "network-service":
            continue
        found = next((p for p in a["paths"] if (rootfs / p).is_file()), None)
        if found is None:
            continue
        if family not in a["families"]:
            skipped.append({"adapter": a["id"], "path": found,
                            "reason": f"adapter {a['id']} supports {', '.join(a['families'])}; this image is {family}"})
            continue
        missing = [r for r in a.get("requires", ()) if not (rootfs / r).is_file()]
        if missing:
            skipped.append({"adapter": a["id"], "path": found,
                            "reason": f"the firmware configuration the model is derived from is missing: {', '.join(missing)}"})
            continue
        if a["backend"] in ("afl-qemu-arch", "afl-qemu-netin"):
            try:
                _info, prof = resolve_target(rootfs / found, sysroot=rootfs)
            except (ElfError, ProfileError, OSError) as exc:
                skipped.append({"adapter": a["id"], "path": found, "reason": f"ELF/profile: {exc}"})
                continue
            if prof.get("id") not in a["profile_ids"]:
                skipped.append({"adapter": a["id"], "path": found,
                                "reason": f"profile {prof.get('id')} is not one this adapter was validated for "
                                          f"({', '.join(a['profile_ids'])})"})
                continue
            if prof.get("resolution_status") != "execution-supported":
                skipped.append({"adapter": a["id"], "path": found,
                                "reason": prof.get("resolution_reason") or prof.get("resolution_status")})
                continue
            chosen.append({"adapter": a["id"], "path": found, "profile": prof["id"],
                           **({"category": cat} if cat != CATEGORY_DEFAULT else {})})
        else:
            chosen.append({"adapter": a["id"], "path": found, "profile": arch.get("profile")})
    return chosen, skipped


def spec(adapter: str, code: Path) -> str:
    a = BY_ID[adapter]
    if a["backend"] == "afl-qemu-netin":
        lines = {
            "ADAPTER_LABEL": a["label"], "CATEGORY": category(a), "MODEL": a["model"], "PROTOCOL": a["protocol"],
            "TIMEOUT_MS": str(a["timeout_ms"]), "PROFILE_IDS": " ".join(a["profile_ids"]),
            "SELFCHECK_LOG": a["selfcheck_log"], "PRELOAD": " ".join(a.get("preload", ())),
            "INST_RANGES": ",".join(a.get("inst_ranges", ())), "MUTATOR": a.get("mutator", ""),
            "REACH_NOTE": a.get("reach", ""), "AUTH": a.get("auth", ""), "EXPOSURE": a.get("exposure", ""),
        }
        return "".join(f"{k}={shlex.quote(v)}\n" for k, v in lines.items())
    if a["backend"] != "afl-qemu-arch":
        raise KeyError(f"{adapter} is a {a['backend']} adapter (engine/non_network/run_nonnet.sh)")
    lines = {
        "ADAPTER_LABEL": a["label"], "INPUT_MODE": a["input_mode"],
        "TARGET_ARGS": " ".join(shlex.quote(x) for x in a["target_args"]),
        "CORPUS": str(code / a["corpus"]), "DICT": str(code / a["dict"]) if a.get("dict") else "",
        "TIMEOUT_MS": str(a["timeout_ms"]), "PROFILE_IDS": " ".join(a["profile_ids"]),
        "REACH_NOTE": a.get("reach", ""),
        "SELFCHECK_RC": " ".join(str(rc) for rc in a.get("selfcheck_rc", ())),
        "REACH_PATTERN": a.get("reach_pattern", ""),
    }
    return "".join(f"{k}={shlex.quote(v)}\n" for k, v in lines.items())


def main(argv: list[str]) -> int:
    if len(argv) in (3, 4) and argv[0] == "discover" and (len(argv) == 3 or argv[3] in ("local", "network", "all")):
        rootfs = Path(argv[1])
        arch = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
        chosen, skipped = discover(rootfs, arch, argv[3] if len(argv) == 4 else "local")
        for s in skipped:
            print(f"targets: skipped {s['adapter']} /{s['path']}: {s['reason']}", file=sys.stderr)
        for c in chosen:
            print(f"{c['adapter']}:{c['path']}")
        return 0
    if len(argv) == 2 and argv[0] == "spec":
        try:
            sys.stdout.write(spec(argv[1], HERE.parents[1]))
        except KeyError as exc:
            print(f"targets: {exc}", file=sys.stderr)
            return 2
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
