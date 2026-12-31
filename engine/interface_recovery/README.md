# Layer 2b: interface recovery (real routes + real form fields)

An add-on layer between layer2 and layer3. It reads layer2's output and the server binary and writes a new grammar,
dictionary and seed set. **No existing file is changed**; the engine (layer1 harness, layer3 mutator, layer4 gradient,
persistent mode) runs unchanged with the new files.

## Why

Layer2 builds the attack surface from symbol names. Three things go wrong on the AC15 httpd:

| layer2 today | what the server really does | effect |
|---|---|---|
| URL = handler symbol minus `form` (`formSetRebootTimer` → `/goform/SetRebootTimer`) | the URL is the string registered at start-up: `websFormDefine("SetSysAutoRebbotCfg", formSetRebootTimer)` | 74 of 128 grammar URLs answer "Document Error"; the handler never runs |
| handlers = exports named `form*`/`asp*` | GoAhead also registers `from*`, `save*`, `get*`, unexported functions | 56 handlers missing from the grammar |
| params = config keys read by `GetValue` | form fields are read by `websGetVar(wp, "name", "default")`, which has no symbol in the stripped binary | the mutator sends `sys.schedulereboot.enable=` instead of `autoRebootEn=` |

Plus: the seeds `run.sh` writes today carry no login cookie, so they stop at the login redirect.

## What it does (`recover.py`)

1. **Routes.** Finds the registration function by its call pattern: the call target that receives a string plus a
   pointer to a function at the most call sites (here 0x1721c, 181 sites). Each (string, function) pair is a route.
   Handler pointers are resolved through the GOT (relocated slots), and functions that are only referenced by pointer
   become functions too. No address or name of this image is written in the code.
2. **Fields.** Finds the form-field getter by its call pattern: the non-libc function that the most route handlers call
   with an identifier string in r1 and a string (the default) in r2 (here 0x2babc = `websGetVar`, 98 handlers). Field
   names and defaults are taken from the handler and its callees (2 levels).
3. **Enums.** Constant operands of `strcmp`-like calls in the same code.
4. **Sink distance** of every route handler (BFS over layer2's call graph across all modules), so layer3's scheduler
   ranks the new endpoints the same way.
5. **Outputs** in `<out>/`: `routes.tsv`, `fields.json`, `grammar.json` (layer3 format, plus `defaults`), `dict.txt`
   (layer2's tokens + routes, field names, defaults, enums), `seeds/` (one request per route with real fields and the
   login header from `target.env`, an enum variant, GET for `.asp` and entry pages), `report.txt`.

```bash
# inside unifirm, core mounted at /work; F = an existing run folder (unpack + layer2 done)
python3 -I engine/interface_recovery/recover.py $F/0_unpack/rootfs/bin/httpd $F/1_static $F/0_unpack/target.env \
    $F/0_unpack/rootfs/webroot_ro <out dir>
```

Validation on AC15 V15.03.05.18: 181 routes recovered; all 180 resolvable ones match the handler in
`triage/routes.tsv` (built with the registration address written in); the one left out (`?@43cac`) is unresolved
there too.

## Measuring real coverage (`cov/`)

`edges_found` is a hashed count with no denominator and differs between fork and persistent mode, so coverage is
measured by replay: `cov.so` (QEMU TCG plugin) records every block that runs; `measure.py` reports per module the
share of layer2's function bytes that ran, route handlers entered, sink call sites reached.

```bash
engine/coverage/build.sh                                   # in unifirm: builds cov.so
engine/coverage/cover.sh <out dir> name=<folder of inputs> ...   # host: replay + measure
```

## Comparing (`ab.sh`)

`ab.sh <run folder> A|B <tag> <secs> <cpuset> [cores]` runs `persist/run_persistent.sh` with the env run.sh's persist
stage builds. Arm A = the run folder's grammar/dict/seeds; arm B = layer2b grammar/dict, seeds = layer3 seeds +
layer2b seeds. Everything else identical (mutator, gradient shim, harness, timeout 200 ms, CmpLog off, cores).

## Limits

- GoAhead-style servers (register by call, read fields by a getter call). Table-based servers and CGI programs
  already have `layer2/handler_table.py` / `add_routes.py`.
- Field names come from literal strings; names built at run time (`wl%d_ssid`) are not recovered.
- 10 handlers stay unreached: the 9 GoAhead user-management forms (AddUser, DeleteGroup, ...) and WifiWpsStart answer
  but their body does not run in this build.
