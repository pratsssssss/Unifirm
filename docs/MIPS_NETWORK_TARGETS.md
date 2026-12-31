# MIPS32 network-service targets: odhcp6c, dnsmasq, uhttpd + /ubus (branch `feature/mips-network-input`)

MIPS images (little and big endian) now fuzz three of their network daemons, next to the local-input targets of
`docs/MIPS_LOCAL_TARGETS.md`. They form their own category, **network-service** (`harness/architecture/targets.py`), run
in the `netsvc` stage of `run.sh` and write to `work/8_netsvc/<target>/` (the local-input targets stay in `8_nonnet/`).

| target | binary | input | exposure on the device | profile |
|---|---|---|---|---|
| `odhcp6c` | `/usr/sbin/odhcp6c` (ET_EXEC) | DHCPv6 server messages (ADVERTISE, REPLY, ...) on UDP 546 | WAN link (netifd `wan6`, protocol `dhcpv6`), root, no jail | `mips32{le,be}-r2-o32-mips16-soft-dynamic` |
| `dnsmasq_query` | `/usr/sbin/dnsmasq` (PIE) | DNS queries on UDP 53 | LAN (local-service), user `dnsmasq` in a procd jail | `mips32{le,be}-r2-o32-mips16-soft-pie` |
| `dnsmasq_upstream` | same dnsmasq | one client query, then the upstream server's replies | answers from the WAN resolver (or whoever spoofs it), jailed | same |
| `uhttpd` | `/usr/sbin/uhttpd` (PIE) + `uhttpd_ubus.so` | one HTTP connection (request line, headers, body; `/ubus` JSON-RPC) | LAN port 80, root | same |

These are the targets of the network-target study (`~/interiit/MIPS_NETWORK_TARGET_DISCOVERY.md`, not in the repository).
No campaign was run on this branch before the final evaluation; the validation is listed at the end.

## 1. Network-input shim (`harness/netin/`)

`netin.c` (one source; `build.sh` builds `netin-mipsel.so` with `-EL` and `netin-mips.so` with `-EB`, MIPS32R2 o32
soft-float, PIC, no libc and no libgcc at link time) is preloaded into the daemon: `AFL_PRELOAD` under `afl-fuzz -Q`
(qemuafl turns it into the guest's `LD_PRELOAD`), `-E LD_PRELOAD=` under plain QEMU (self-check, crash replay,
repro.sh). The real versions of the functions it interposes come from the firmware's musl through `dlsym(RTLD_NEXT)`.

**Packet delivery.** The fuzz input is read from stdin once, in the shim's constructor (musl runs it inside
`__libc_start_main`, i.e. after the AFL++ fork server forked: every execution reads its own input; checked with
`afl-showmap -i` on three inputs, three processes, three input sizes). A *channel* (env `NETIN_CH0..3`) names the
daemon socket that receives the input:

- `match=bind port=N`: the socket the daemon binds to port N (servers: dnsmasq 53, uhttpd 80; the client odhcp6c 546);
- `match=dest port=N`: the socket the daemon sends to / connects to destination port N (dnsmasq's per-query upstream
  socket).

When the daemon binds/uses that socket, the shim `dup2`s one end of a fresh `AF_UNIX` socketpair onto the same fd
number (flags kept), keeps the other end, and writes the packets there. From then on the daemon's own `poll`,
`epoll_wait`, `recvmsg`, `recvfrom`, `read` run on a real kernel socket; no network interface or privilege is needed.
For a TCP channel (uhttpd) the listening fd becomes readable when a connection is queued; `accept` returns a new
`AF_UNIX` stream pair whose peer end carries the request bytes (then `SHUT_WR`); the response is drained and its status
line logged.

**Input format.** `NETIN_FRAMING=len16` (UDP targets): the input is a sequence of records, each a 2-byte big-endian
length and that many bytes (a short last record is delivered as it is). `none` (uhttpd): the whole input is the byte
stream of one connection. Server channels get a record when they are taken over; client channels get one after each
message the daemon sends on them; on an idle wait a pending record is delivered too (server: at once, client: after 3
idle waits without a send, e.g. odhcp6c waiting for a RECONFIGURE).

**Socket behaviour visible to the daemon.** `recvmsg`/`recvfrom` fill the source address (the channel's `peer=`, else
the address the daemon sent to, else 127.0.0.1 / ::1 port 40000) and, if the daemon asked for it (`IP_PKTINFO`,
`IPV6_RECVPKTINFO`, also when set before the take-over), a PKTINFO control message (`dst=`, `ifindex=`).
`getsockname`/`getpeername` answer for the channel; `setsockopt` on a channel is recorded (PKTINFO, `SO_RCVTIMEO`, also
musl's 64-bit `SO_RCVTIMEO_NEW`) and reported as done; `getsockopt(SO_ERROR/SO_TYPE)` answers for the original type.

**Correlation fields** (so that a mutated reply is not dropped before parsing as "not our transaction"; module
`netin_fixup.c`, unit-tested natively, `harness/netin/tests/test_fixup.c`):

- `fixup=dhcpv6`: transaction ID (bytes 1-3) := the daemon's last message's; the daemon's own CLIENTID option is
  appended (odhcp6c `dhcpv6_response_is_valid()` keeps the last CLIENTID it sees). SERVERID stays in the input (seeds
  carry one), so it is fuzzed.
- `fixup=dns-reply`: delivered reply = record[0:12] with ID := the query's ID and QDCOUNT := the query's, + the
  query's question section + record[12:]. dnsmasq matches replies by ID, source address/port and question hash, so the
  question is not fuzzed in this channel (the answer, authority and additional sections are).
- DHCPv4 `xid` and NTP origin timestamps (named in the task) are **not implemented**: no selected target needs them
  (udhcpc and ntpd were not selected).

**Virtual time.** A wait that would block with nothing ready (`poll`, `__ppoll_time64`, `epoll_wait`, `epoll_pwait`,
a blocking `recv*` on a channel with its `SO_RCVTIMEO`) does not sleep: the shim adds the timeout to a clock offset and
returns as timed out; `__clock_gettime64`, `__time64`, `__gettimeofday_time64` add the offset, `__nanosleep_time64` and
`sleep` only advance it. Retransmission and lease timers fire at once. The process ends with `_exit(0)` after the last
record was consumed and `NETIN_TAIL` more idle waits passed (an infinite wait ends it at once), or after
`NETIN_MAX_IDLE` (64) idle waits.

**Unprivileged run.** `bind` to a port < 1024 that fails with EACCES is redone on port 0 (only for sockets that are not
channels); `socket` of a raw/packet socket that fails with EPERM/EACCES returns an inert placeholder (odhcp6c's ICMPv6
RA socket); `setsockopt` failing with EPERM (`SO_BINDTODEVICE`) reports success; `capget` reports the capabilities a
daemon started as root has (dnsmasq checks NET_RAW / NET_BIND_SERVICE before it starts), `capset` succeeds; a privilege
drop (`setgid`, `setgroups`, `setuid`, `setres*id`) failing with EPERM/EINVAL (uid 0 of a user namespace) is reported
as done. These only keep the daemon on its device path; nothing privileged happens. `exec*` ends the calling process
with `_exit(127)`: the guest cannot start MIPS programs on the host (odhcp6c's `dhcpv6.script`, uhttpd CGI children).
A daemon's "close every descriptor" loop cannot close the shim's own ends.

**ubus emulation** (`NETIN_UBUS=ubus.sock`): `connect()` to a path ending in `ubus.sock` is answered by an in-process
emulator of the ubusd wire protocol (libubus framing: header + blob attributes; HELLO, LOOKUP, INVOKE, ADD_OBJECT,
STATUS/DATA replies, request sequence and peer echoed). Objects and methods come from the firmware's rpcd ACL files
(`usr/share/rpcd/acl.d/*.json`, written to `ubus.acl` by the model). `session.access` is allowed only for the
all-zero session and the `unauthenticated` ACL group (here `session.access`, `session.login`, `luci.getFeatures`);
other calls of known methods return an empty result, unknown methods METHOD_NOT_FOUND. So uhttpd's own code (HTTP,
`/ubus` JSON-RPC parsing in libjson-c / blobmsg, the access check, the reply path) runs as on the device; **rpcd's
handlers do not run** (not in scope of this target). dnsmasq (`--enable-ubus`) registers its object with the same
emulator.

**Logging.** `NETIN_LOG=<file>`: one line per event (take-over, deliveries with sizes, daemon messages with the first 8
bytes in hex, ubus calls, HTTP status line, exit reason). Used by the self-check; off during campaigns.
`NETIN_MAPS=<file>`: copy of the guest `/proc/self/maps` at the first delivery (crash replay: module-relative PCs).

## 2. Model of each daemon from the firmware (`engine/netsvc/openwrt_model.py`)

The command line, the shim channels, the seeds and the dictionary are derived at run time from the image's own files;
`model.txt` in the campaign folder lists each argument and where it came from.

- **odhcp6c**: `lib/netifd/proto/dhcpv6.sh` (`proto_dhcpv6_setup` with the default wan6 config) gives
  `-s /lib/netifd/dhcpv6.script -P0 -t120`; interface `lo` (the container has no WAN interface; odhcp6c needs only an
  index and its link-local handling).
- **dnsmasq**: `etc/config/dhcp` (section `dnsmasq`) through the option -> switch tables in `etc/init.d/dnsmasq`
  (`append_bool`/`append_parm` lines, rebind protection, `--enable-ubus`), written to a conf file (`dnsmasq -C <file>
  -k`, as procd runs it). Harness additions: `server=192.0.2.1` (stand-in for the WAN resolver a DHCP lease gives),
  `no-resolv`, no pid file. DHCP ranges need netifd's interface state and are not configured: **DNS only**.
- **uhttpd**: `etc/config/uhttpd` section `main` (+ `uci set uhttpd...` lines of `etc/uci-defaults`, which add
  `ubus_prefix=/ubus`) through the `append_arg`/`append_bool` tables of `etc/init.d/uhttpd`; `-u`/`-U` only because
  `uhttpd_ubus.so` exists (as the init script decides); HTTPS listeners and their certificate options are left out;
  the document root is the host path of `<rootfs>/www`. Route model (`routes.json`, `grammar.txt`): static files of
  `/www`, CGI programs, LuCI menu paths (`usr/share/luci/menu.d`), ubus objects/methods and the unauthenticated set.

**Seeds** (`engine/netsvc/protocols.py`, fixed bytes; `valid-*` must be accepted, `malformed-*` must not):
odhcp6c 9 (ADVERTISE+REPLY with IA_NA, IA_PD, DNS, search list, NTP, SIP, AFTR, SOL_MAX_RT, MAP-E S46 options, rapid
commit, NoAddrsAvail, PD-exclude, zero lifetimes; malformed: no SERVERID, top-level IA_ADDR); dnsmasq_query 13
(localhost from the image's `/etc/hosts`, PTR, EDNS with ECS+cookie, AAAA, `.lan` names, MX/TXT/SRV, DS/DNSKEY,
CHAOS; malformed: short header, QDCOUNT without question, compression loop); dnsmasq_upstream 16 (A, AAAA, two A,
CNAME chain, MX, TXT, SRV, EDNS, NXDOMAIN/NODATA with SOA, SERVFAIL, TC, rebind-blocked private answer, referral with
glue; malformed: RDLENGTH past the end, pointer loop). Answers use public addresses: dnsmasq's rebind protection drops
RFC 1918 and TEST-NET answers (`rfc1035.c private_net()`). uhttpd about 45 (static files, conditional and range GETs,
dot-dot paths, chunked POST, Basic auth, CGI paths, LuCI paths, `/ubus` list / call / batch / REST call / GET list,
CORS OPTIONS; malformed: bad request line, bad version). **Dictionaries**: DHCPv6 option codes, DNS types/classes/
pointers/EDNS options, HTTP methods/headers/JSON-RPC keys + the image's ubus methods, LuCI and static paths.

**HTTP grammar mutator** (`engine/netsvc/http_mutator.c`, AFL++ custom mutator, host side, mode `ours` only): per call
it generates a whole request from `grammar.txt` (static file, CGI, LuCI, ubus JSON-RPC call/list/batch/REST), or
replaces one header value, one JSON value, or the body framing (Content-Length / chunked) of the current input; AFL++
havoc still runs (`AFL_CUSTOM_MUTATOR_ONLY` is not set).

## 3. PIE support

dnsmasq and uhttpd are position-independent executables (ET_DYN with `PT_INTERP`). `profiles.json` gets two new
profiles, `mips32le-r2-o32-mips16-soft-pie` and `mips32be-r2-o32-mips16-soft-pie`: copies of the validated ET_EXEC
MIPS16 soft-float profiles (same musl runtime validation, ABI, ISA, FP ABI, exact ASE flags, runner family, CPU
target) whose only difference is `file_types: [3]`. The ET_EXEC profiles are unchanged, and a local-input adapter still
accepts only the profile ids it lists. No compatibility shortcut is declared: only a runner whose manifest was built
with these profiles may run them (`build-afl-qemu.sh` writes every profile of the family into the manifest, so the
Dockerfile's runners have them; runners built before this branch do not and are refused by `fuzz.py`).

Validated on this branch: the runners rebuilt with the unchanged `build-afl-qemu.sh` list the PIE profiles;
`fuzz.py --dry-run` accepts dnsmasq and uhttpd on both byte orders; `afl-showmap` records edges in the PIE main binary
(dnsmasq valid query 2050 edges, malformed 1729). Crash PCs: qemuafl and plain QEMU may load a PIE at different bases,
so 8_netsvc findings are reported **module-relative** (`dnsmasq+0x...`, `libubox.so...+0x...`) from the guest maps the
shim records during the replay (QEMU shows host paths in those maps; they are turned back into image paths).

## 4. Shared-library instrumentation

uhttpd's `/ubus` parsing is in libraries: `uhttpd_ubus.so` (loaded by `dlopen`), `libjson-c`, `libblobmsg_json`,
`libubox`. The adapter preloads `uhttpd_ubus.so` (so it is mapped at start and the runner can find it by name; uhttpd's
later `dlopen` returns the same object) and sets `AFL_QEMU_INST_RANGES=uhttpd_ubus.so,libjson-c.so,libblobmsg_json.so,
libubox.so` (qemuafl instruments the main binary in any case; module names are matched in the mappings). Measured with
`afl-showmap` (one execution each, LE): `GET /index.html` 570 edges main-only -> 1094 with the libraries;
`POST /ubus session.login` 426 -> 1694. odhcp6c and dnsmasq have their parsers in the main binary (DT_NEEDED: libubox
only for odhcp6c; dnsmasq's DNS code is its own) and run with the default instrumentation. `coverage.txt` of an
8_netsvc campaign gives both numbers (`replayed_edges` with the libraries, `main_binary_edges` without), so the
libraries' share is measured, not assumed. The local-input targets are unchanged (still main binary only).

## 5. Pipeline integration

- `harness/architecture/targets.py`: 4 adapters, `category: network-service`, backend `afl-qemu-netin`; `requires`
  (firmware files the model reads; missing = skipped with the reason); `discover ... network`. The default
  `discover` output (local-input) is unchanged.
- `harness/architecture/detect_arch.py`: MIPS images list their network-service targets (`arch.json`
  `network_targets`, `arch.env` `ARCH_NET_TARGETS`); ARM output is byte-identical to before.
- `run.sh`: stages `netsvc` and `netsvc_wait` after `nonnet_wait` (the two kinds do not compete for CPUs); at most
  `CORES` campaigns at a time, one core each; budget `NETSVC_SECS` (default: the run's secs); tag `network` = only these,
  `nonnet` = only the local-input ones. On ARM images both stages are skipped before any bookkeeping.
- `engine/netsvc/run_netsvc.sh`: per target: jail, shim and mutator build; model; static report; `replay.json`;
  `fuzz.py --dry-run` (profile, sysroot, runner manifest); self-check (every valid-/malformed- seed once under plain
  QEMU in the Landlock jail; the shim log must match the adapter's `selfcheck_log` for a valid seed and not for a
  malformed one); campaign in the jail; crash replay (2x); coverage; reach.txt; `stage_status.tsv`; `netsvc.txt`.
  `NETSVC_CHECK_ONLY=1` stops before the campaign.
- `triage/reporting/finalize.py` (+ `netsvc_replay.py`): 8_netsvc crashes are replayed through the shim, grouped by
  signal + module + offset, minimized against the seeds, and written as findings (`<id>_<adapter>_...`) with the
  protocol, exposure, `pre-auth`, the note that the CWE is pipeline-assigned from the signal, and a `repro.sh` that
  carries the shim and the model (`extra/netin/`). `metrics/engine.csv` has a row per campaign.
- `harness/architecture/stages.py`: the ARM web stages stay **UNSUPPORTED on mips32le/be**; their reason now says
  that the network daemons are fuzzed by the netsvc stage instead and where `stage_status.tsv` lists what replaces each.

## 6. What each ARM web stage is for these targets (`8_netsvc/<target>/stage_status.tsv`)

| ARM stage | status for the MIPS network targets |
|---|---|
| detect / bootcheck | replaced: registry discovery (binary, profile, config files) + self-check |
| static | partial: `static.json` = imports, sink imports and their GOT slots per module, MIPS16 flag; **call sites are not resolved** (MIPS16 code is not decoded by the vendored capstone) |
| interfaces | replaced: model from the image's configuration (`model.txt`, uhttpd `routes.json`) |
| mutator | uhttpd: HTTP grammar mutator + dictionary + havoc; others: protocol dictionary + havoc |
| sequences | partial: multi-record inputs per exchange; no sequence inference |
| gradient | **unsupported** (no MIPS gradient shim) |
| dispatch | replaced: AFL++ QEMU campaign through the shim |
| coverage | afl-showmap queue replay, with and without the instrumented libraries |
| triage | crash replay + finalize.py (signal, module-relative PC, CWE from the signal) |
| rootcause, patchdiff | **unsupported** (ARM-only) |

So MIPS has a network-service fuzzing path with its own triage; it does **not** have the ARM DISPATCH layers 1-4
(gradient, state gate, sequence inference, root-cause analysis), and the pipeline does not say it does.

## 7. Limitations

1. ubus is emulated: rpcd's handlers (file, uci, luci, session login checks) do not run; uhttpd sees canned replies.
2. CGI programs started by uhttpd (cgi-io, LuCI) are not run (exec is refused); they need their own targets.
3. dnsmasq: DNS only (no DHCP ranges without netifd); the reply channel does not fuzz the question section; one
   upstream server.
4. odhcp6c runs on `lo`; RA processing (ICMPv6 raw socket) is not fed; RECONFIGURE needs a valid HMAC key and is
   rejected before its options are parsed.
5. Fork mode only (no persistent mode); each execution starts the daemon (startup is in every execution's cost).
6. CWE of these findings comes from the crash signal only (no MIPS root-cause analysis); no CVSS is computed.
7. Only two builds of one OpenWrt release (24.10.6, musl, MIPS16) were used; other vendors/libcs are untested.
8. The Docker image was not rebuilt here (no Docker daemon); the Dockerfile and install_native.sh now install
   `gcc-mipsel-linux-gnu` (the shim is built from source at run time).

## 8. Validation done on this branch (no fuzzing campaign was run)

- `python3 -m unittest discover -s harness/architecture/tests -p 'test_*.py'` with the real-image tests enabled:
  140 tests pass (119 before + 21 in `test_netsvc.py`).
- `test_netsvc.py`: deterministic seeds and framing; native fixup tests; shim builds (LE/BE, exports, no libc/libgcc
  link dependency); models from both images; registry discovery (both byte orders, missing config, wrong family);
  PIE profiles; one execution per valid/malformed seed of all four targets on both byte orders under plain QEMU
  (valid accepted, malformed rejected); mutator determinism; static report; replay helpers; finalize.py end to end on
  a synthetic PIE UDP daemon linked against each image's musl (crash -> module-relative finding -> repro.sh reproduces).
- `run.sh unpack arch netsvc netsvc_wait summary result` with `NETSVC_CHECK_ONLY=1` on the LE and BE images: all
  four targets pass launch validation (rebuilt runners, PIE profiles) and the self-check in the jail.
- ARM: `run.sh` on AC15 with the netsvc stages requested skips them; the arch stage output is byte-identical to the
  previous code; the result stage re-run on an existing AC15 run is compared with the previous code (see the report).
