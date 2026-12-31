#!/usr/bin/env python3
"""openwrt_model.py <target> <rootfs> <out dir>: the run-time model of one network-service target, derived from the
firmware's own configuration files (no per-image values in the code).

    target = odhcp6c | dnsmasq_query | dnsmasq_upstream | uhttpd

Writes into <out dir>:
    args.txt      the daemon's command line, one argument per line (the binary itself excluded)
    env.txt       NETIN_* settings of the network-input shim (harness/netin/netin.c), KEY=VALUE per line
    seeds/        the corpus (valid-* / malformed-* names: see engine/netsvc/protocols.py)
    dict.txt      AFL++ dictionary
    model.txt     where every argument and setting came from (file and option), for the report
    + dnsmasq.conf (dnsmasq_*), ubus.acl (dnsmasq_*, uhttpd), routes.json + grammar.txt (uhttpd; grammar.txt is
      what the HTTP grammar mutator engine/netsvc/http_mutator.c reads)

How each command line is made (the same as the firmware does at boot, minus what needs a running system):
  odhcp6c   /lib/netifd/proto/dhcpv6.sh, proto_dhcpv6_setup() with the default (empty) wan6 config: "-s <script>"
            from its proto_run_command line, "-P0" (reqprefix auto), "-t<soltimeout default>". Interface: lo (the
            container has no WAN interface; odhcp6c only needs its index and a link-local address).
  dnsmasq   /etc/config/dhcp section "dnsmasq" through the option -> switch tables of /etc/init.d/dnsmasq
            (append_bool / append_parm lines), rebind protection, --user and --enable-ubus as the init script adds
            them. Written as a conf file (dnsmasq -C <file> -k, as procd runs it). Added for the harness:
            server=192.0.2.1 (TEST-NET-1: stands for the WAN resolver that a DHCP lease would give) and no-resolv;
            pid-file disabled. DHCP ranges need netifd's interface state and are not configured (DNS only).
  uhttpd    /etc/config/uhttpd section "main" (+ /etc/uci-defaults "uci set uhttpd..." lines, e.g. ubus_prefix)
            through the append_arg / append_bool tables of /etc/init.d/uhttpd; -u/-U only if uhttpd_ubus.so exists,
            -l only if uhttpd_lua.so exists (as the init script). HTTPS listeners are left out (they need the
            certificate px5g makes at first boot). The document root becomes the host path of <rootfs>/www.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import protocols as P  # noqa: E402

UPSTREAM = "192.0.2.1"


# ------------------------------------------------------------------ UCI
def parse_uci(path: Path) -> list[dict]:
    """Sections of a UCI file: [{'type','name','options':{k:v},'lists':{k:[v]}}] (comments and quotes handled)."""
    out: list[dict] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip() if not re.search(r"""['"][^'"]*#""", raw) else raw.strip()
        if not line:
            continue
        try:
            words = shlex.split(line, comments=True)
        except ValueError:
            continue
        if not words:
            continue
        if words[0] == "config" and len(words) >= 2:
            out.append({"type": words[1], "name": words[2] if len(words) > 2 else None, "options": {}, "lists": {}})
        elif words[0] == "option" and len(words) >= 3 and out:
            out[-1]["options"][words[1]] = words[2]
        elif words[0] == "list" and len(words) >= 3 and out:
            out[-1]["lists"].setdefault(words[1], []).append(words[2])
    return out


def uci_defaults(rootfs: Path, package: str) -> dict[tuple[str, str], str]:
    """'uci set <package>.<section>.<option>=<value>' lines of /etc/uci-defaults (first-boot settings)."""
    sets: dict[tuple[str, str], str] = {}
    d = rootfs / "etc/uci-defaults"
    if not d.is_dir():
        return sets
    for f in sorted(d.iterdir()):
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in re.finditer(rf"uci (?:-q )?set {re.escape(package)}\.([\w@\[\]-]+)\.(\w+)=['\"]?([^'\"\s]+)", text):
            sets.setdefault((m.group(1), m.group(2)), m.group(3))
    return sets


def section(sections: list[dict], stype: str, name: str | None = None) -> dict:
    for s in sections:
        if s["type"] == stype and (name is None or s["name"] == name):
            return s
    return {"type": stype, "name": name, "options": {}, "lists": {}}


def truthy(v: str | None) -> bool:
    return str(v).lower() in ("1", "yes", "on", "true", "enabled")


# ------------------------------------------------------------------ odhcp6c
def model_odhcp6c(rootfs: Path, out: Path, note: list[str]) -> tuple[list[str], dict[str, str]]:
    proto = rootfs / "lib/netifd/proto/dhcpv6.sh"
    text = proto.read_text(encoding="utf-8", errors="replace") if proto.is_file() else ""
    if "odhcp6c" not in text:
        raise SystemExit(f"model: {proto} does not start odhcp6c: no firmware invocation to reproduce")
    m = re.search(r"proto_run_command\s+\"\$config\"\s+odhcp6c\s*\\\s*\n\s*-s\s+(\S+)", text)
    script = m.group(1) if m else "/lib/netifd/dhcpv6.script"
    args = ["-s", script]
    if re.search(r'reqprefix"\s*=\s*"auto"\s*\]\s*&&\s*reqprefix=0', text) and 'append opts "-P$reqprefix"' in text:
        args.append("-P0")
    t = re.search(r'append opts "-t\$\{soltimeout:-(\d+)\}"', text)
    if t:
        args.append(f"-t{t.group(1)}")
    args.append("lo")
    note.append(f"odhcp6c arguments from {proto.relative_to(rootfs)} (proto_dhcpv6_setup, default wan6 config): "
                f"{' '.join(args[:-1])}; interface lo (no WAN interface in the container)")
    env = {
        "NETIN_CH0": "proto=udp6 match=bind port=546 role=client fixup=dhcpv6 peer=fe80::1 peerport=547 dst=fe80::2 ifindex=1",
        "NETIN_FRAMING": "len16", "NETIN_TAIL": "2",
    }
    seeds = P.dhcpv6_seeds()
    _write_seeds(out, seeds)
    P.write_dict(out / "dict.txt", P.DHCPV6_DICT)
    return args, env


# ------------------------------------------------------------------ ubus ACL model (rpcd acl.d)
def ubus_acl(rootfs: Path, out: Path, note: list[str]) -> Path:
    objs: dict[str, set[str]] = {}
    unauth: set[tuple[str, str]] = set()
    d = rootfs / "usr/share/rpcd/acl.d"
    files = sorted(d.glob("*.json")) if d.is_dir() else []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        for group, g in data.items() if isinstance(data, dict) else []:
            for mode in ("read", "write"):
                u = (g.get(mode) or {}).get("ubus") if isinstance(g, dict) else None
                if not isinstance(u, dict):
                    continue
                for obj, methods in u.items():
                    ms = methods if isinstance(methods, list) else [methods]
                    objs.setdefault(obj, set()).update(str(x) for x in ms)
                    if group == "unauthenticated":
                        unauth.update((obj, str(x)) for x in ms)
    p = out / "ubus.acl"
    with p.open("w", encoding="utf-8") as fh:
        for o in sorted(objs):
            if "*" in o:
                continue
            fh.write("obj " + o + " " + " ".join(sorted(m for m in objs[o] if m != "*")) + "\n")
        for o, m in sorted(unauth):
            fh.write(f"unauth {o} {m}\n")
    note.append(f"ubus model: {len(objs)} objects from {len(files)} rpcd ACL files (usr/share/rpcd/acl.d), "
                f"unauthenticated calls: {', '.join(f'{o}.{m}' for o, m in sorted(unauth)) or 'none'}")
    return p


# ------------------------------------------------------------------ dnsmasq
def model_dnsmasq(rootfs: Path, out: Path, note: list[str], upstream: bool) -> tuple[list[str], dict[str, str]]:
    init = rootfs / "etc/init.d/dnsmasq"
    itext = init.read_text(encoding="utf-8", errors="replace") if init.is_file() else ""
    cfg = section(parse_uci(rootfs / "etc/config/dhcp"), "dnsmasq")
    opts, lists = cfg["options"], cfg["lists"]
    conf: list[str] = []
    origin: list[str] = []
    for m in re.finditer(r'append_bool "\$cfg" (\w+) "--([\w-]+)(?:=[^"]*)?"(?: (\d))?', itext):
        opt, switch, default = m.group(1), m.group(2), m.group(3) or "0"
        if switch in ("no-daemon",):
            continue
        if truthy(opts.get(opt, default)):
            conf.append(switch)
            origin.append(f"{switch} <- dhcp.dnsmasq.{opt}={opts.get(opt, default + ' (default)')}")
    for m in re.finditer(r'append_parm "\$cfg" "?(\w+)"? "--([\w-]+)"(?: "([^"]*)")?', itext):
        opt, switch, default = m.group(1), m.group(2), m.group(3)
        val = opts.get(opt, default)
        if not val or switch in ("dhcp-leasefile", "tftp-root", "dhcp-boot", "log-facility", "port"):
            continue
        conf.append(f"{switch}={val}")
        origin.append(f"{switch}={val} <- dhcp.dnsmasq.{opt}")
    for li, switch in (("server", "server"), ("address", "address"), ("bogusnxdomain", "bogus-nxdomain")):
        for v in lists.get(li, []):
            conf.append(f"{switch}={v}")
            origin.append(f"{switch}={v} <- dhcp.dnsmasq list {li}")
    if re.search(r'config_get_bool rebind "\$cfg" rebind_protection 1', itext) and truthy(opts.get("rebind_protection", "1")):
        conf.append("stop-dns-rebind")
        origin.append("stop-dns-rebind <- dhcp.dnsmasq.rebind_protection")
        if truthy(opts.get("rebind_localhost", "0")) and "rebind-localhost-ok" in itext:
            conf.append("rebind-localhost-ok")
            origin.append("rebind-localhost-ok <- dhcp.dnsmasq.rebind_localhost")
    if re.search(r'config_get_bool ubus "\$cfg" "ubus" 1', itext) and truthy(opts.get("ubus", "1")):
        conf.append("enable-ubus=dnsmasq")
        origin.append("enable-ubus=dnsmasq <- dhcp.dnsmasq.ubus (default 1), init.d/dnsmasq")
    # harness additions (documented in model.txt)
    conf += [f"server={UPSTREAM}", "no-resolv", "pid-file="]
    origin.append(f"server={UPSTREAM} no-resolv pid-file= <- harness: stand-in WAN resolver (TEST-NET-1), no pid file")
    (out / "dnsmasq.conf").write_text("".join(c + "\n" for c in conf), encoding="utf-8")
    note.append(f"dnsmasq options from etc/config/dhcp (section dnsmasq) via etc/init.d/dnsmasq: " + "; ".join(origin))
    acl = ubus_acl(rootfs, out, note)
    env = {"NETIN_FRAMING": "len16", "NETIN_TAIL": "1", "NETIN_UBUS": "ubus.sock", "NETIN_UBUS_ACL": str(acl)}
    if upstream:
        env["NETIN_CH0"] = "proto=udp4 match=bind port=53 role=server quota=1"
        env["NETIN_CH1"] = "proto=udp4 match=dest port=53 role=client fixup=dns-reply"
        seeds, toks = P.dns_upstream_seeds(), P.DNS_DICT
    else:
        env["NETIN_CH0"] = "proto=udp4 match=bind port=53 role=server"
        seeds, toks = P.dns_query_seeds(), P.DNS_DICT
    _write_seeds(out, seeds)
    P.write_dict(out / "dict.txt", toks)
    return ["-C", "{OUT}/dnsmasq.conf", "-k"], env


# ------------------------------------------------------------------ uhttpd
def model_uhttpd(rootfs: Path, out: Path, note: list[str]) -> tuple[list[str], dict[str, str]]:
    init = rootfs / "etc/init.d/uhttpd"
    itext = init.read_text(encoding="utf-8", errors="replace") if init.is_file() else ""
    main = section(parse_uci(rootfs / "etc/config/uhttpd"), "uhttpd", "main")
    opts, lists = dict(main["options"]), main["lists"]
    for (sec, opt), val in uci_defaults(rootfs, "uhttpd").items():
        if sec == "main" and opt not in opts:
            opts[opt] = val
            note.append(f"uhttpd.main.{opt}={val} <- etc/uci-defaults (first boot)")
    args: list[str] = ["-f"]
    origin: list[str] = []
    plugin_ubus = (rootfs / "usr/lib/uhttpd_ubus.so").is_file()
    plugin_lua = (rootfs / "usr/lib/uhttpd_lua.so").is_file()
    in_block = None
    for line in itext.splitlines():
        if "[ -f /usr/lib/uhttpd_ubus.so ]" in line:
            in_block = "ubus"
        elif "[ -f /usr/lib/uhttpd_lua.so ]" in line or "[ -f /usr/lib/uhttpd_ucode.so ]" in line:
            in_block = "other"
        elif re.match(r"\s*}\s*$", line):
            in_block = None
        m = re.search(r'append_arg "\$cfg" (\w+) "(-\w)"(?: "?([^"\s]+)"?)?', line)
        b = re.search(r'append_bool "\$cfg" (\w+) "(-\w)" (\d)', line)
        if in_block == "ubus" and not plugin_ubus or in_block == "other":
            continue
        if m:
            opt, flag, default = m.group(1), m.group(2), m.group(3)
            if default and default.startswith("${"):
                default = "OpenWrt" if opt == "realm" else None
            val = opts.get(opt, default)
            if val is None or opt in ("config", "cert", "key"):      # cert/key: HTTPS only (left out)
                continue
            if opt == "home":
                val = str(rootfs / val.lstrip("/"))
            args += [flag, val]
            origin.append(f"{flag} {val} <- uhttpd.main.{opt}")
        elif b:
            opt, flag, default = b.group(1), b.group(2), b.group(3)
            if truthy(opts.get(opt, default)):
                args.append(flag)
                origin.append(f"{flag} <- uhttpd.main.{opt}")
    http = [l for l in lists.get("listen_http", []) if not l.startswith("[")] or ["0.0.0.0:80"]
    port = int(http[0].rsplit(":", 1)[1])
    args += ["-p", http[0]]
    origin.append(f"-p {http[0]} <- uhttpd.main.listen_http (IPv4 entry; HTTPS listeners left out)")
    if plugin_lua:
        origin.append("lua_prefix: uhttpd_lua.so present but not used by the harness")
    note.append("uhttpd arguments from etc/config/uhttpd via etc/init.d/uhttpd: " + "; ".join(origin))
    acl = ubus_acl(rootfs, out, note)
    ubus_prefix = opts.get("ubus_prefix") if plugin_ubus else None
    cgi_prefix = opts.get("cgi_prefix", "/cgi-bin")
    routes = http_routes(rootfs, opts.get("home", "/www"), cgi_prefix, ubus_prefix, acl)
    (out / "routes.json").write_text(json.dumps(routes, indent=1) + "\n", encoding="utf-8")
    write_grammar(out / "grammar.txt", routes)
    note.append(f"routes: {len(routes['static'])} static files, {len(routes['cgi'])} CGI programs, "
                f"{len(routes['luci'])} LuCI menu paths, {len(routes['ubus_methods'])} ubus methods "
                f"(prefix {ubus_prefix or 'none'})")
    seeds = http_seeds(routes)
    _write_seeds(out, seeds)
    write_http_dict(out / "dict.txt", routes)
    env = {"NETIN_CH0": f"proto=tcp4 match=bind port={port} role=server quota=1", "NETIN_FRAMING": "none",
           "NETIN_TAIL": "2", "NETIN_UBUS": "ubus.sock", "NETIN_UBUS_ACL": str(acl)}
    return args, env


def http_routes(rootfs: Path, home: str, cgi_prefix: str, ubus_prefix: str | None, acl: Path) -> dict:
    www = rootfs / home.lstrip("/")
    static, cgi = [], []
    if www.is_dir():
        for p in sorted(www.rglob("*")):
            rel = "/" + str(p.relative_to(www)).replace(os.sep, "/")
            if rel.startswith(cgi_prefix + "/"):
                cgi.append(rel)
            elif p.is_file() and len(static) < 400:
                static.append(rel)
    luci = []
    md = rootfs / "usr/share/luci/menu.d"
    for f in sorted(md.glob("*.json")) if md.is_dir() else []:
        try:
            data = json.loads(f.read_text(encoding="utf-8", errors="replace"))
            luci += sorted(k for k in data if isinstance(k, str))
        except (OSError, ValueError):
            continue
    methods, unauth = [], []
    for line in acl.read_text(encoding="utf-8").splitlines():
        w = line.split()
        if w and w[0] == "obj":
            methods += [[w[1], m] for m in w[2:]]
        elif w and w[0] == "unauth":
            unauth.append([w[1], w[2]])
    return {"home": home, "cgi_prefix": cgi_prefix, "ubus_prefix": ubus_prefix, "static": static, "cgi": cgi,
            "luci": sorted(set(luci)), "ubus_methods": methods, "ubus_unauth": unauth}


def _req(method: str, path: str, headers: list[str] = (), body: bytes = b"", version: str = "HTTP/1.1") -> bytes:
    h = [f"{method} {path} {version}", "Host: 192.168.1.1"] + list(headers)
    if body or method == "POST":
        h.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(h) + "\r\n\r\n").encode() + body


def _rpc(method: str, params, ident: int = 1) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": ident, "method": method, "params": params}, separators=(",", ":")).encode()


ZERO_SID = "0" * 32


def http_seeds(r: dict) -> dict[str, bytes]:
    s: dict[str, bytes] = {}
    idx = next((p for p in r["static"] if p.endswith(("index.html", "index.htm"))), r["static"][0] if r["static"] else "/")
    s["valid-get-index"] = _req("GET", idx)
    s["get-root-conditional"] = _req("GET", "/", ["If-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT",
                                                   "If-None-Match: \"abc\"", "Connection: keep-alive"])
    s["head-range"] = _req("HEAD", idx, ["Range: bytes=0-10,20-"])
    for i, p in enumerate(x for x in r["static"] if x.endswith((".js", ".css", ".png", ".svg"))):
        if i >= 3:
            break
        s[f"valid-get-static-{i}"] = _req("GET", p, ["Accept-Encoding: gzip"])
    s["get-dotdot-encoded"] = _req("GET", "/%2e%2e/%2e%2e/etc/passwd")
    s["get-dirlist"] = _req("GET", "/luci-static/")
    s["http10-close"] = _req("GET", "/", version="HTTP/1.0")
    s["chunked-post"] = (b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
                         b"5\r\nhello\r\n0\r\n\r\n")
    s["basic-auth"] = _req("GET", "/", ["Authorization: Basic cm9vdDpwYXNzd29yZA=="])
    for p in r["cgi"][:6]:
        s["cgi-" + p.rsplit("/", 1)[-1]] = _req("GET", p + "?x=1")
    for i, p in enumerate(r["luci"][:5]):
        s[f"luci-{i}"] = _req("GET", r["cgi_prefix"] + "/luci/" + p, ["Cookie: sysauth_http=" + "a" * 32])
    up = r["ubus_prefix"]
    if up:
        hj = ["Content-Type: application/json"]
        s["valid-ubus-list"] = _req("POST", up, hj, _rpc("list", ["*"]))
        s["valid-ubus-session-login"] = _req("POST", up, hj, _rpc("call", [ZERO_SID, "session", "login",
                                                                         {"username": "root", "password": "x"}]))
        s["ubus-session-access"] = _req("POST", up, hj, _rpc("call", [ZERO_SID, "session", "access",
                                                                    {"scope": "ubus", "object": "uci", "function": "get"}]))
        s["ubus-batch"] = _req("POST", up, hj, b"[" + _rpc("list", ["session"], 1) + b"," +
                               _rpc("call", [ZERO_SID, "session", "login", {"username": "a", "password": "b"}], 2) + b"]")
        for i, (o, m) in enumerate(r["ubus_methods"][:12]):
            s[f"ubus-call-{i}"] = _req("POST", up, hj, _rpc("call", [ZERO_SID, o, m, {}]))
        s["ubus-rest-call"] = _req("POST", up + "/call/session", hj + ["Authorization: Bearer " + ZERO_SID],
                                   _rpc("login", {"username": "root", "password": "x"}))
        s["ubus-get-list"] = _req("GET", up + "/list/session")
        s["ubus-options-cors"] = _req("OPTIONS", up, ["Origin: http://evil.example", "Access-Control-Request-Method: POST"])
        s["ubus-truncated-json"] = _req("POST", up, hj, b'{"jsonrpc":"2.0","method":')
    s["malformed-request-line"] = b"GARBAGE\r\n\r\n"
    s["malformed-bad-version"] = b"GET / HTTP/9.9\r\nHost: x\r\n\r\n"
    return s


def write_http_dict(path: Path, r: dict) -> None:
    toks = ["GET ", "POST ", "HEAD ", "OPTIONS ", " HTTP/1.1\r\n", " HTTP/1.0\r\n", "\r\n\r\n", "Host: ",
            "Content-Length: ", "Content-Type: application/json\r\n", "Transfer-Encoding: chunked\r\n",
            "Authorization: Basic ", "Authorization: Bearer ", "Cookie: sysauth_http=", "Range: bytes=",
            "If-Modified-Since: ", "Connection: keep-alive\r\n", "Expect: 100-continue\r\n", "%2e%2e/", "%00", "?",
            '"jsonrpc":"2.0"', '"method":"call"', '"method":"list"', '"params":[', '"id":', ZERO_SID, "{}", "[]"]
    if r.get("ubus_prefix"):
        toks += [r["ubus_prefix"], r["ubus_prefix"] + "/call/", r["ubus_prefix"] + "/list", r["ubus_prefix"] + "/subscribe/"]
    toks += [f'"{o}","{m}"' for o, m in r["ubus_methods"][:60]]
    toks += [r["cgi_prefix"] + "/luci/" + p for p in r["luci"][:40]]
    toks += r["cgi"][:10] + r["static"][:20]
    with path.open("w", encoding="ascii", errors="replace") as fh:
        for i, t in enumerate(dict.fromkeys(toks)):
            b = t.encode("latin-1", "replace")
            if 0 < len(b) <= 128:
                fh.write(f'tok{i:03d}="' + "".join(f"\\x{c:02x}" for c in b) + '"\n')


def write_grammar(path: Path, r: dict) -> None:
    """Line format read by the HTTP grammar mutator (engine/netsvc/http_mutator.c): '<kind> <value...>'."""
    lines = [f"ubus_prefix {r['ubus_prefix']}"] if r.get("ubus_prefix") else []
    lines.append(f"cgi_prefix {r['cgi_prefix']}")
    lines += [f"static {p}" for p in r["static"] if " " not in p]
    lines += [f"cgi {p}" for p in r["cgi"] if " " not in p]
    lines += [f"luci {p}" for p in r["luci"] if " " not in p]
    lines += [f"ubus {o} {m}" for o, m in r["ubus_methods"]]
    lines += [f"unauth {o} {m}" for o, m in r["ubus_unauth"]]
    path.write_text("".join(l + "\n" for l in lines), encoding="utf-8")


def _write_seeds(out: Path, seeds: dict[str, bytes]) -> None:
    d = out / "seeds"
    d.mkdir(parents=True, exist_ok=True)
    for name, data in sorted(seeds.items()):
        (d / name).write_bytes(data)


TARGETS = {"odhcp6c": lambda r, o, n: model_odhcp6c(r, o, n),
           "dnsmasq_query": lambda r, o, n: model_dnsmasq(r, o, n, upstream=False),
           "dnsmasq_upstream": lambda r, o, n: model_dnsmasq(r, o, n, upstream=True),
           "uhttpd": lambda r, o, n: model_uhttpd(r, o, n)}


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[0] not in TARGETS:
        print(__doc__, file=sys.stderr)
        return 2
    rootfs, out = Path(argv[1]).resolve(), Path(argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    note: list[str] = []
    args, env = TARGETS[argv[0]](rootfs, out, note)
    args = [a.replace("{OUT}", str(out)) for a in args]
    (out / "args.txt").write_text("".join(a + "\n" for a in args), encoding="utf-8")
    (out / "env.txt").write_text("".join(f"{k}={v}\n" for k, v in sorted(env.items())), encoding="utf-8")
    (out / "model.txt").write_text("".join(n + "\n" for n in note), encoding="utf-8")
    print(f"model: {argv[0]}: {len(args)} argument(s), {len(list((out / 'seeds').iterdir()))} seed(s); {out}/model.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
