<div align="center">

# UniFirm

**Automated vulnerability discovery in router firmware: web servers, file parsers and network daemons, on ARM and MIPS**

🥈 **Silver medal, Inter IIT Tech Meet 15.0** (Saptang Labs problem statement: firmware fuzzing)

One command, one container, no network, no root. Give UniFirm a raw firmware image. It unpacks it, works out the CPU,
finds the programs an attacker can reach, fuzzes them under emulation, triages every crash down to its root cause,
and writes one evidence folder per finding plus a combined `REPORT.md`.

[![network](https://img.shields.io/badge/network-none-2ea44f)](#run-with-the-image-only)
[![privileges](https://img.shields.io/badge/privileges-none-2ea44f)](#sandbox-for-file-parsers-no-root)
[![arch](https://img.shields.io/badge/arch-ARM32%20·%20MIPS32%20LE%2FBE-8250df)](#multi-architecture)
[![engine](https://img.shields.io/badge/engine-AFL%2B%2B%20·%20qemu--user-6e7781)](#versions)
[![output](https://img.shields.io/badge/output-CWE%20·%20CVSS%203.1%20·%20CSAF%202.0-cf5c00)](#output)

</div>

<div align="center">
  <img src="docs/images/architecture.png" alt="UniFirm pipeline: unpack, detect, boot-check, map and generation, overflow gradient, campaign, triage and root cause, reporting, with a parallel non-network track" width="100%" />
</div>

---

## Why

Router firmware ships as a closed binary blob: no source code, a CPU your laptop doesn't have, and services that expect
real hardware. Stock fuzzers struggle on all three counts. Most inputs are rejected by the first parser check, crashes
pile up in the thousands, and nobody can tell which ones are real, reachable bugs.

UniFirm turns that into one repeatable pipeline that runs offline, without root, and ends with evidence a human can
check: a minimal input, a one-line `repro.sh`, the CWE, the reachability, and whether a login is needed.

## Highlights

| | What it does |
|---|---|
| 🧭 **Firmware → targets, automatically** | Multi-format unpacker (uImage, TRX, CPIO, SquashFS, nested LZMA). Reads the ELF headers to decide the CPU, ABI and float ABI, then picks the matching emulator and AFL++ build. |
| 🎯 **DISPATCH web engine** (ARM) | Static analysis recovers request handlers, dangerous sinks, routes and form fields from the stripped server. A structure-aware mutator and composite scheduler build valid requests, and request sequences come from an inferred state machine. |
| 📈 **Overflow-gradient feedback** | A preloaded shim turns *how close* a copy came to overflowing its buffer into synthetic coverage edges. The fuzzer is rewarded for inputs that approach an overflow, not only for new paths. |
| 📦 **File-parser fuzzing** | The firmware-upgrade unpacker and the USB NTFS checker get format-aware mutators: package checksums are recomputed, and NTFS fixups, `$MFTMirr` and runlists are kept consistent. A valid / malformed / mixed mode tests both deep logic and error handling. |
| 🔒 **Sandbox without root** | Linux Landlock plus a preloaded libc write guard: a fuzzed `../../x` can't write outside its scratch folder. 8 of 17 path-traversal packages escaped without it, 0 of 17 with it. |
| 🌐 **MIPS network daemons** | A 1,300-line network-input shim takes over sockets, emulates the ubus bus and virtualises time, so OpenWrt's `dnsmasq`, `uhttpd` (+ `/ubus`) and `odhcp6c` run standalone under QEMU. |
| 🔬 **Triage that separates real bugs from noise** | Every crash is replayed twice, grouped by root cause and minimised. Root-cause triage (shadow stack, config-store model, heap guard) drops crashes that are only possible in the emulated setup. Each finding is replayed without the login cookie to label it pre- or post-auth. |
| 📑 **Reports people can act on** | Per finding: `poc.raw`, `repro.sh`, CWE, CVSS 3.1, CSAF 2.0, a disclosure draft and a prior-art check. Run-wide: `REPORT.md`, `findings.csv`, coverage and efficiency metrics. Patch-diff mode labels each old finding FIXED / STILL VULNERABLE / REGRESSION on a newer firmware. |
| 🖥️ **Dashboard** | An offline web UI to start runs, watch edges and execs/s live, browse findings with root cause, and compare against stock AFL++. |

**Some measured results** (from the competition runs):
- **Package parser:** our mixed mutator beat stock AFL++ on edge coverage in 5 of 5 one-hour batches, and kept **102 valid packages against 4**.
- **File parsers:** found a stack buffer overflow (CWE-121) in the package unpacker and an out-of-bounds read (CWE-125) in the NTFS checker. Both reproduce on the unmodified binaries.
- **Web server:** crashes are confirmed by replay and filtered by a model of the real device's config limits, so only bugs that can happen on hardware are reported.

> **Responsible disclosure.** This repository contains the tool, not the findings. No firmware, crash inputs or
> unpublished vulnerability details are included. Supply your own firmware image, and only test devices and images you
> are authorised to test.

---

## How it works

```mermaid
flowchart TD
    FW([firmware.bin]) --> U["unpack: multi-format extractor"]
    U --> A["arch: CPU family, ABI, emulator + AFL++ build"]
    A --> D["detect: web server, profile, adapters"]
    D --> B["boot-check: one GET /"]

    B --> S
    A --> NP
    A --> NS

    subgraph WEB["Web-server track (ARM): DISPATCH"]
      direction TB
      S["static: handlers, sinks, grammar, dictionary"] --> I["interfaces: real routes and fields"]
      I --> M["mutator: structure-aware + scheduler"]
      M --> Q["sequences: request state machine"]
      Q --> G["gradient: overflow-distance feedback"]
      G --> DP["dispatch: fuzzing campaign"]
      DP --> CV[coverage]
    end

    subgraph NON["File parsers (jailed, no root)"]
      direction TB
      NP["unmkpkg, chkntfs (ARM) / fwtool, busybox tar, jsonfilter (MIPS)"]
    end

    subgraph NET["Network daemons (MIPS)"]
      direction TB
      NS["dnsmasq, uhttpd + /ubus, odhcp6c through the netin shim"]
    end

    CV --> T["triage: replay and group crashes"]
    NP --> T
    NS --> T
    T --> RCZ["root cause: shadow stack, config model, pre-auth replay, heap guard"]
    RCZ --> R(["result: findings/, findings.csv, metrics/, REPORT.md"])
```

1. **Unpack.** Open the firmware's container layers and extract the root filesystem, whatever the CPU.
2. **Detect the architecture.** Read the ELF headers (machine, class, byte order, ABI flags, MIPS16) and match them
   against `harness/architecture/profiles.json`. Pick the QEMU binary and AFL++ runner from one table. Stages the CPU
   can't run are reported as *unsupported, with the reason*, never as passed.
3. **Choose targets.** On ARM: the web server, plus the upgrade-package parser and USB NTFS checker. On MIPS: local
   file parsers and network daemons, from a target registry (`harness/architecture/targets.py`).
4. **Fuzz.** AFL++ in QEMU mode, with each track's own mutators, seeds, dictionaries and feedback. The file and
   network campaigns run next to the web campaign, one core each.
5. **Triage.** Replay every crash, group by crash site, minimise, then run root-cause checks to drop crashes that are
   artefacts of the emulated setup.
6. **Report.** One evidence folder per finding, `findings.csv`, `REPORT.md`, and metrics. The dashboard reads the same
   files.

---

## Quick start

> **Firmware is not included.** Supply your own router firmware image. UniFirm was developed against the Tenda AC15
> build listed under [Versions](#versions), and against OpenWrt 24.10 images for MIPS.

**You need:** Linux x86_64 (Ubuntu 24.04 tested; WSL2 works), Docker, Git, and about 10 GB of free disk.

**1. Get the code**

```bash
git clone https://github.com/pratsssssss/UniFirm.git
cd UniFirm
```

**2. Build the tool image** (once, the only step that needs the network)

```bash
docker build -t unifirm:1.0 .
```

**3. Fuzz a firmware image**

```bash
./run.sh /path/to/your-firmware.bin 600      # 600 s per target, all cores
```

**4. Read the results.** The last lines print the output folder, `Output/<run>/<firmware>-<N>core/`.
Open `REPORT.md` in it first, then one folder per finding under `findings/`.

**5. (Optional) Open the dashboard**

```bash
./start.sh                                   # then browse to http://127.0.0.1:8000
```

> Tested on Ubuntu 24.04 (x86_64), Docker 27, 16 logical CPUs, 23 GB RAM, no GPU.
> If Docker says `permission denied`, run `sudo usermod -aG docker $USER` and log in again.

---

## More ways to run

Every command runs from this folder on the host. `run.sh` launches the container for you (code mounted read-only at
`/work`). Nothing needs the network after the image is built.

**Pick a scope and engine**

```bash
./run.sh fw.bin 300                    # 5 min/target: every target the image has (default)
./run.sh fw.bin 600 network            # web server only (on MIPS: the network daemons only)
./run.sh fw.bin 600 network persist    # web server, persistent mode (~1.8x execs/s on AC15)
./run.sh fw.bin 600 nonnet             # file parsers only (package parser, USB NTFS checker, MIPS local tools)
CORES=4 ./run.sh fw.bin 600            # cap the core count
```

**Compare against stock AFL++**

```bash
./run.sh fw.bin 600 baseline           # stock AFL++ (qemu) on the same targets
./compare.sh fw.bin 600                # ours vs stock, split across the CPUs, one table
```

**Look at the results**

```bash
./start.sh                             # dashboard at http://127.0.0.1:8000 (Python 3.10+, wheels shipped)
dashboard/start_docker.sh              # same, in a container (needs only Docker)
bash Output/<run>/<fw>-<N>core/findings/<id>_*/repro.sh   # reproduce a single finding
```

**Run without Docker** (Ubuntu 24.04 host)

```bash
sudo ./install_native.sh               # once
./run_native.sh fw.bin 600 [tags]
```

> The local-LLM seeds (tag `llm`) need a one-time, ~400 MB download **before** building the image:
> `bash engine/llm_seeds/setup.sh`.

## Run with the image only

No repository checkout needed, just the built image and a firmware file:

```bash
docker run --rm --network none --user $(id -u):$(id -g) \
  -v /path/to/firmware-folder:/fw:ro -v $PWD/out:/out \
  unifirm:1.0 /fw/<image>.bin [secs] [tags]
```

`--network none` proves the run is offline. Results land in `$PWD/out/<run>/<firmware>-<N>core/`. This is exactly the
container `./run.sh` starts on a host.

---

## Stages

Any stage name can be passed as a tag to re-run only those stages on the latest run of a firmware, for example
`./run.sh fw.bin 600 triage rootcause result`. The stage list lives in one place: `stages/manifest.sh`, with one file per
stage in `stages/`.

<details>
<summary><b>Stage reference</b>: work folder, code, and output of each stage</summary>

<br>

| stage | work folder | code | produces |
|---|---|---|---|
| `unpack` | `0_unpack/rootfs` | `extraction/formats.py`, `extraction/extract.py` | the extracted root file system |
| `arch` | `0_unpack/arch.*` | `harness/architecture/detect_arch.py` | CPU family, ABI, emulator, AFL++ runner, unsupported stages |
| `detect` | `0_unpack/target.env` | `harness/web_harness/detect_target.py` | web server, modules, profile, adapter |
| `bootcheck` | `0_unpack/bootcheck.*` | `harness/web_harness/` | stops with a reason if the server never answers |
| `static` | `1_static/` | `engine/static_analysis/` | handlers, sinks, request grammar, dictionary |
| `interfaces` | `1_static/l2b/` | `engine/interface_recovery/recover.py` | real routes and form fields (by call pattern, no symbols) |
| `mutator` | `2_mutator/` | `engine/mutator/` | structure-aware mutator + composite scheduler, seeds |
| `sequences` | `2_mutator/stateful/` | `engine/stateful/` | multi-request seeds from the request state machine |
| `llm` *(tag)* | `2_mutator/llm/` | `engine/llm_seeds/` | seeds from a small local LLM, checked through the harness |
| `gradient` | `3_gradient/` | `engine/gradient_feedback/` | the gradient shim (overflow-distance feedback) |
| `nonnet` | `8_nonnet/<target>/` | `engine/non_network/` | file-parser campaigns (jailed, no root) |
| `dispatch` | `5_dispatch/` | `harness/web_harness/run_dispatch.sh`, `harness/persistent_mode/` *(persist)* | the web fuzzing campaign |
| `multinode` *(tag)* | `5_dispatch_bsp/` | `engine/distributed/` | deterministic multi-node campaign instead of `dispatch` |
| `baseline` *(tag)* | `4_baseline/` | `harness/web_harness/run_raw_baseline.sh` | stock AFL++ instead of our engine |
| `coverage` | `5c_coverage/` | `engine/coverage/` | real coverage: % of server code run, handlers, sinks |
| `netsvc` | `8_netsvc/<target>/` | `engine/netsvc/`, `harness/netin/` | MIPS network-daemon campaigns |
| `triage` | `6_triage/` | `harness/web_harness/triage_crashes.py` | every crash replayed and grouped |
| `rootcause` | `7_rootcause/` | `triage/root_cause/rctriage.py` | root cause per crash |
| `result` | `findings/`, `metrics/` | `triage/reporting/` | the evidence bundles and `REPORT.md` |
| `patchdiff` *(tag)* | `10_patchdiff/`, `patchdiff/` | `triage/patch_diff/patchdiff.py` | old vs new firmware ([Patch diff](#patch-diff-old-vs-new-firmware)) |

</details>

## Tags and settings

**Tags** select *what* runs. Pass any combination after the time budget.

| group | tags | effect |
|---|---|---|
| Scope | `network`, `nonnet` | network-facing targets only / file parsers only |
| Engine | `persist` | persistent mode with full state restore (memory, files, sockets, signals, timers) |
| | `multinode` | deterministic multi-node engine instead of single-node |
| | `baseline` | stock AFL++ (qemu) instead of our engine: same targets, budget, cores |
| | `llm` | add seeds from the local LLM (Qwen2.5-0.5B, CPU; run `engine/llm_seeds/setup.sh` once first) |
| Adapter | `cgi`, `nvram`, `flash` | force a target adapter (normally auto-detected) |
| Patch diff | `patchdiff`, `diffonly` | compare against an earlier run of the older firmware |

**Settings** tune *how* it runs, as environment variables.

| group | variables |
|---|---|
| Resources | `CORES` (default: all), `CPUSET` (docker `--cpuset-cpus`), `RUN` (run folder), `OUTPUT` (output base) |
| Engine | `SCHED=1` (composite scheduler, FOX frontier), `BASELINE=raw\|raw_cmplog\|fair`, `TIMEOUT_MS`, `CMPLOG` *(persist)* |
| Oracles | `HARNESS_OVERFLOW_ORACLE=<n>` (flag a copy longer than *n* bytes into a stack buffer), `HEAP_ORACLE=0` |
| Stage toggles | `L2B=0` (no interface recovery), `COV=0` (no coverage), `COV_SECS`, `COV_MAX`, `RCTRIAGE=0`, `STATE_GATE=1` |
| Time caps | `STATEFUL_SECS` (sequences, default 600), `NONNET_SECS`, `NETSVC_SECS` |
| File parsers | `NONNET_LANDLOCK=auto\|require\|off`, `FACTORY_DEFAULTS=1` |

Full list with explanations: the comment block at the top of `run.sh`.

---

## Output

Each run writes one self-contained folder. **Open `REPORT.md` first**: it links to everything else.

```
Output/<RUN>/<firmware>-<N>core/
├── REPORT.md         counts, CWE classes, root causes, pre-auth, every finding, fuzzing numbers
├── findings.csv      one row per finding: id, target, CWE, request, auth, prior art, PoC size, reproduced
├── findings/
│   └── <id>_<target>_<where>/
│       ├── poc.raw          minimal reproducing input (raw bytes)
│       ├── repro.sh         replays poc.raw against the firmware's own binary, prints REPRODUCED
│       ├── finding.txt      CWE + crash type, affected function, reachability, prior-art check, how found
│       ├── crash_input.raw  the input the fuzzer saved (before minimisation)
│       └── extra/           disclosure draft, CVSS, reachability certificate, CSAF 2.0, root-cause report
├── rootcause/        root-cause triage summary
├── metrics/          run_info.txt, engine.csv, real_coverage.json, stage_times.csv, arch.json, unsupported_stages.csv
└── work/             working files of every stage (repro scripts read work/0_unpack/rootfs)
```

Web findings are replayed without the login cookie to label them pre- or post-auth. Keep `work/0_unpack` when you copy
a run folder, because `repro.sh` reads the extracted rootfs from there.

## Dashboard

An optional local web page that drives the whole pipeline and reads the same run folders `run.sh` writes, all offline.

```bash
./start.sh                  # Python 3.10+: first start builds dashboard/.venv from shipped wheels (no network)
dashboard/start_docker.sh   # or the same in a container (needs only Docker)
```

Open `http://127.0.0.1:8000` (`PORT=9000 ./start.sh` to change the port). Details: `dashboard/README.md`.

<table>
  <tr>
    <td width="50%"><b>New run</b><br/><sub>Drop a firmware image; pick time, scope, engine and cores.</sub><br/><img src="docs/images/dashboard-newrun.png" alt="New run form" /></td>
    <td width="50%"><b>Live &amp; metrics</b><br/><sub>Stages, edges and execs/s as they happen.</sub><br/><img src="docs/images/dashboard-metrics.png" alt="Live edges and execs per second" /></td>
  </tr>
  <tr>
    <td width="50%"><b>Results &amp; findings</b><br/><sub>Every finding with CWE, CVSS, access, repro, report and root cause.</sub><br/><img src="docs/images/dashboard-findings.png" alt="Findings table and detail panel" /></td>
    <td width="50%"><b>Compare</b><br/><sub>Our engine vs stock AFL++, side by side on the same target.</sub><br/><img src="docs/images/dashboard-compare.png" alt="A/B compare against stock AFL++" /></td>
  </tr>
</table>

---

## Sandbox for file parsers (no root)

A malformed package can name `../../x` as a file to write. The judged environment had no root and no namespaces, so a
container-style sandbox wasn't possible. Instead, two small unprivileged layers (`engine/non_network/jail`):

- **Landlock** (`llrun.c`): a launcher that asks the kernel to allow writes only beneath given folders, then starts
  the program. The lock is inherited by every child process and can't be undone. AFL++ and the mutator are limited to
  the campaign folder. The target, started through a wrapper AFL++ finds on `AFL_PATH`, is limited to its own scratch
  folder (wiped after every execution) and its input file. `NONNET_LANDLOCK=require` refuses to run without Landlock.
- **Write guard** (`guard.c`): preloaded into dynamically linked ARM targets. It intercepts libc's file-creating calls,
  resolves `..` and symlinks, and refuses anything outside the same places with `EACCES`.

Reads and execution stay allowed everywhere; network isolation comes from the container (`--network none`).
`containment.txt` in each campaign records which layers were actually active.

## Multi-architecture

| | ARM32 LE (uClibc) | MIPS32 LE / BE (OpenWrt: o32, soft-float, MIPS16, musl) |
|---|---|---|
| Unpack, arch detection, triage, reporting | ✅ | ✅ |
| Web server (DISPATCH, overflow gradient) | ✅ | reported unsupported, with the reason |
| File parsers | `unmkpkg`, `chkntfs` | `fwtool`, `busybox tar`, `jsonfilter` |
| Network daemons | the web server | `dnsmasq`, `uhttpd` + `/ubus`, `odhcp6c` (through `harness/netin`) |

Adding a CPU family means adding a profile to `harness/architecture/profiles.json`, a row to the family table in
`harness/architecture/stages.py`, and an AFL++ QEMU runner built with `harness/architecture/build-afl-qemu.sh`. File
targets then come from entries in `harness/architecture/targets.py`. Other CPUs stop at the `arch` stage with a reason.
Details: `docs/MULTI_ARCH_INTEGRATION.md`, `docs/MIPS_LOCAL_TARGETS.md`, `docs/MIPS_NETWORK_TARGETS.md`.

## Patch diff (old vs new firmware)

```bash
PREV=Output/<old run>/<old fw>-<N>core ./run.sh <new.bin> diffonly       # no fuzzing, a few minutes
PREV=Output/<old run>/<old fw>-<N>core ./run.sh <new.bin> 600 patchdiff   # full run, then the diff
```

Every finding of the old run is replayed on both versions and labelled **FIXED**, **FIXED (route removed)**,
**STILL VULNERABLE**, **REGRESSION**, **OLD RUN MISSED IT** or **INCONCLUSIVE**. Changed files, functions and routes are
listed and ranked. Output in `<run>/patchdiff/`.

---

## Code layout

```
run.sh  compare.sh  run_native.sh  install_native.sh  start.sh  Dockerfile
stages/                one file per pipeline stage; manifest.sh holds the order and work folders

extraction/            multi-format unpacker (uImage, TRX, CPIO, SquashFS), hardware record
harness/
  architecture/        CPU detection, ELF profiles, target registry, AFL++ runner build, tests
  web_harness/         web-server harness (libharness.so), target detection, campaign launchers, crash replay
  persistent_mode/     persistent mode: state snapshot and restore per input
  netin/               network-input shim for MIPS daemons (socket take-over, ubus emulation, virtual time)
  adapters/            cgi, nvram, flash target adapters
engine/
  static_analysis/     handlers, sinks, grammar, dictionary (capstone + pyelftools vendored in _pylibs/)
  interface_recovery/  real routes and form fields by call pattern
  mutator/             structure-aware mutator, composite scheduler (FOX frontier), default seeds
  stateful/            request state machine, multi-request seeds
  llm_seeds/           optional local-LLM seed generation (model fetched by setup.sh)
  gradient_feedback/   gradient shim, state gate (overflow-distance feedback)
  coverage/            real-coverage replay plugin (cov.so) and measurement
  distributed/         deterministic multi-node engine
  non_network/         file-parser campaigns (unmkpkg, NTFS, MIPS local tools), mutators, jail
  netsvc/              MIPS network-daemon campaigns: firmware model, protocol seeds, HTTP mutator
triage/
  root_cause/          root-cause triage (shadow stack, config model, heap guard)
  reporting/           findings, CWE, CVSS 3.1, reachability, CSAF 2.0, prior art, REPORT.md
  patch_diff/          old vs new firmware
dashboard/             optional local web page (backend, built frontend, wheels)
docs/                  design notes for the multi-architecture work
```

**Tests:** `for t in harness/architecture/tests/test_*.py; do python3 "$t"; done` (140 tests: architecture
detection, extraction, target registry, MIPS file and network targets, finalisation, pipeline integration).

## Troubleshooting

| message | fix |
|---|---|
| `missing image unifirm:1.0` | build or load the image ([Quick start](#quick-start)) |
| `permission denied ... docker.sock` | `sudo usermod -aG docker $USER`, then log in again |
| `BOOT CHECK FAILED` / `UNSUPPORTED FIRMWARE` | no supported web server (ARM32 LE uClibc, one program on a socket); `nonnet` still fuzzes the file parsers |
| `llm: model or llama-cli missing` | `bash engine/llm_seeds/setup.sh` once (network), then rebuild the image |
| `landlock=unsupported` in `metrics/summary.txt` | kernel without Landlock (< 5.13): the run continues, unmkpkg stays write-guarded |
| dashboard: `Python 3.10 or newer needed` | use `dashboard/start_docker.sh` |
| dashboard: `address already in use` | `PORT=8001 ./start.sh` |

## Versions

| item | version |
|---|---|
| base image | `ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391` |
| packages | Ubuntu snapshot archive of 2026-12-01 (`SNAPSHOT=20261201T000000Z`) |
| AFL++ | v4.32c, commit `c340a022e2546488c15f85593d0f37e30eeaab3a` (checked at build), qemu mode; `/afl4m` = same with a 4 MiB test-case limit for NTFS images |
| AFL++ MIPS runners | same commit, qemu mode for `mipsel` (`/afl-mipsel`) and `mips` (`/afl-mips`), each with a manifest (family, commits, runner sha256) |
| qemu-user | qemu-arm 8.2.2 (replay); qemu-mipsel / qemu-mips from the same package |
| Python | 3.12.3; capstone 5.0.9 and pyelftools 0.33 vendored in `engine/static_analysis/_pylibs` |
| local LLM *(tag `llm`)* | Qwen2.5-0.5B-Instruct Q4_K_M GGUF, sha256 `74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db` |
| ARM test target *(not shipped)* | `US_AC15V1.0BR_V15.03.05.18_multi_TD01.bin`, sha256 `8727e3470dd2280cd2bc0a75c5f9fccc93082df855a60c551d2e06cd234c7025` |
| MIPS test targets *(not shipped)* | OpenWrt 24.10 images: ramips mt7621 (LE) and ath79 (BE) |

## Limits

- Targets run under QEMU user-mode emulation with a harness, so a crash is a crash of the emulated program. Root-cause
  triage exists to filter out crashes the real device couldn't produce.
- The web engine (DISPATCH, overflow gradient) is ARM-only: its harness libraries are ARM uClibc builds, and the bundled
  capstone can't decode MIPS16.
- Interface recovery works on GoAhead-style servers (routes registered by a call, fields read by a getter call).
  Table-based servers and CGI programs use adapters. Field names built at run time (`wl%d_ssid`) aren't recovered.
- The prior-art check uses a frozen offline list of documented bugs of this firmware family (`triage/reporting/prior_art.tsv`).
- The MIPS network-daemon support is the newest part. Its crashes need manual root-cause analysis before being treated
  as vulnerabilities.

---

## Team

Built at **Inter IIT Tech Meet 15.0** for the Saptang Labs problem statement, where it won a **silver medal**.

<table>
  <tr>
    <td align="center"><a href="https://github.com/pratsssssss"><img src="https://github.com/pratsssssss.png" width="90" alt="pratsssssss" /><br /><sub><b>@pratsssssss</b></sub></a></td>
    <td align="center"><a href="https://github.com/anu-610"><img src="https://github.com/anu-610.png" width="90" alt="anu-610" /><br /><sub><b>@anu-610</b></sub></a></td>
    <td align="center"><a href="https://github.com/dotcomVishal"><img src="https://github.com/dotcomVishal.png" width="90" alt="dotcomVishal" /><br /><sub><b>@dotcomVishal</b></sub></a></td>
    <td align="center"><a href="https://github.com/MANANMANANMANAN"><img src="https://github.com/MANANMANANMANAN.png" width="90" alt="MANANMANANMANAN" /><br /><sub><b>@MANANMANANMANAN</b></sub></a></td>
  </tr>
</table>

Thanks to Saptang Labs for the problem statement, and to the AFL++, QEMU, capstone and pyelftools projects that
UniFirm is built on.

## License

[License to be chosen by the team.] Vendored third-party code keeps its own licence: capstone (BSD-3-Clause, in
`engine/static_analysis/_pylibs/capstone`), pyelftools (public domain), and the Python wheels in `dashboard/wheels/`.
