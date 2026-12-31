"""Fast parallel provenance triage bridge for core/ UNIFIRM crashes."""

import collections
import json
from multiprocessing import Pool
import os
import shlex
import shutil
import subprocess
import urllib.parse
from typing import Any

from ..adapter.pipeline_adapter import resolve_paths
from ..common.cas import ContentAddressedStore
from ..common.schemas import CampaignConfig
from ..coordinator.ledger import SQLiteLedger


def _parse_http_req(raw: bytes) -> tuple[str, str, str | None]:
    txt = raw.replace(b"\x00", b"").decode("latin-1", errors="replace")
    head, _, body = txt.partition("\r\n\r\n")
    line1 = head.split("\r\n", 1)[0].split()
    method = line1[0] if line1 else "?"
    target = line1[1] if len(line1) > 1 else "?"
    ep, _, query = target.partition("?")
    scan = "&".join(x for x in (query, body) if x)
    best_score, best_param = -1, None
    for kv in scan.split("&"):
        k, _, v = kv.partition("=")
        if not k:
            continue
        dv = urllib.parse.unquote(v)
        score = 10000 + len(dv) if any(c in "`;|&$\n" for c in dv) else len(dv)
        if score > best_score:
            best_score, best_param = score, k
    return method, ep, best_param


# core/run.sh glue: set from the campaign config before the worker pool forks (vendor harness switches,
# launch arguments of the server)
_GUEST_ENV: list[str] = []
_TARGET_ARGS: list[str] = []


def _run_replay(
    target_bin: str,
    rootfs: str,
    preload: str,
    data: bytes,
    extra_env: list[str] | None = None,
    qemu: str = "/usr/bin/qemu-arm-static",
    timeout_s: int = 5,
) -> tuple[int, str]:
    cmd = [qemu, "-L", rootfs, "-E", f"LD_PRELOAD={preload}"]
    for e in _GUEST_ENV + list(extra_env or []):
        cmd += ["-E", e]
    cmd.append(target_bin)
    cmd += _TARGET_ARGS
    try:
        p = subprocess.run(cmd, input=data, capture_output=True, timeout=timeout_s, cwd="/tmp")
        rc = p.returncode
        if rc < 0:
            rc = 128 - rc
        return rc, p.stderr.decode("latin-1", errors="replace")
    except subprocess.TimeoutExpired:
        return 124, ""


def _parse_segloc(err: str) -> tuple[str, str]:
    pc = caller = ""
    for line in err.replace("\x00", "").splitlines():
        if line.startswith("[SEGLOC] pc="):
            pc = line.split("=", 1)[1].strip()
        elif line.startswith("[SEGLOC] httpd_pc="):
            caller = line.split("=", 1)[1].strip()
    return pc, caller


def _triage_group(task: tuple) -> dict[str, Any] | None:
    (
        ep,
        param,
        members_meta,
        cas_dir,
        target_bin,
        rootfs,
        plain_pre,
        seg_pre,
    ) = task
    cas = ContentAddressedStore(cas_dir)
    # Try up to 3 smallest members, breaking ties by earliest canonical discovery
    ordered = sorted(
        members_meta,
        key=lambda c: (c["byte_len"], c["epoch_id"], c["task_idx"], c["local_exec_offset"], c["input_sha256"]),
    )
    earliest = min(
        members_meta,
        key=lambda c: (c["epoch_id"], c["task_idx"], c["local_exec_offset"], c["input_sha256"]),
    )

    rep_c = None
    rep_bytes = b""
    rc1 = rc2 = 0
    det_env = ["DET_SEED=0123456789abcdef"]
    for cand in ordered[:3]:
        raw = cas.get_bytes(cand["input_sha256"])
        rc1, _ = _run_replay(target_bin, rootfs, plain_pre, raw, extra_env=det_env, timeout_s=8)
        if rc1 == 139:
            rc2, _ = _run_replay(target_bin, rootfs, plain_pre, raw, extra_env=det_env, timeout_s=8)
            rep_c, rep_bytes = cand, raw
            break
    if rep_c is None:
        return None

    repro = "yes" if (rc1 == 139 and rc2 == 139) else "flaky"
    rc_noor, _ = _run_replay(
        target_bin, rootfs, plain_pre, rep_bytes, extra_env=det_env + ["HARNESS_NO_CMD_ORACLE=1"], timeout_s=8
    )
    if rc_noor == 139:
        cwe, cls = "CWE-121", "STACK_MEM_CORRUPTION"
        _, err_seg = _run_replay(target_bin, rootfs, seg_pre, rep_bytes, extra_env=det_env, timeout_s=8)
        pc, caller = _parse_segloc(err_seg)
    else:
        cwe, cls = "CWE-78", "CMD_INJECTION"
        pc, caller = "", ""

    return {
        "bucket_key": f"{cls}|{ep}|{param or '-'}",
        "cwe": cwe,
        "class": cls,
        "endpoint": ep,
        "param": param or "-",
        "repro": repro,
        "faulting_pc": pc or "n/a",
        "caller_pc": caller or "n/a",
        "members_count": len(members_meta),
        "first_discovery": {
            "epoch_id": earliest["epoch_id"],
            "task_idx": earliest["task_idx"],
            "task_id": earliest["task_id"],
            "local_exec_offset": earliest["local_exec_offset"],
            "parent_seed_sha256": earliest["parent_seed_sha256"],
            "task_prng_seed": earliest["task_prng_seed"],
            "input_sha256": earliest["input_sha256"],
        },
        "rep_sha256": rep_c["input_sha256"],
        "rep_bytes": len(rep_bytes),
        "_raw": rep_bytes,
    }


def run_pact_provenance_triage(
    state_dir: str,
    core_dir: str,
    rootfs: str,
    out_dir: str | None = None,
) -> dict[str, Any]:
    """Pre-group crashes by (endpoint, param) and run parallel live replay + provenance."""
    ledger = SQLiteLedger(os.path.join(state_dir, "ledger.db"))
    cas_dir = os.path.join(state_dir, "cas")
    cas = ContentAddressedStore(cas_dir)
    config = CampaignConfig.from_dict(json.loads(ledger.get_meta("config_json", "{}") or "{}"))
    paths = resolve_paths(core_dir, rootfs_dir=rootfs)
    crashes = [c for c in ledger.get_crashes() if not c["is_hang"]]

    out = os.path.abspath(out_dir or os.path.join(state_dir, "findings_pact"))
    fdir = os.path.join(out, "findings")
    shutil.rmtree(fdir, ignore_errors=True)
    os.makedirs(fdir, exist_ok=True)

    target_bin = os.path.join(rootfs, config.target_relpath.lstrip("/"))
    _GUEST_ENV[:] = list(config.guest_env)
    _TARGET_ARGS[:] = list(config.target_args)
    plain_pre = ":".join([paths["libdl"], paths["det_guest"], paths["dispatch_harness"], paths["dispatch_grad"]])
    seg_pre = ":".join([paths["libdl"], paths["det_guest"], paths["segloc"], paths["dispatch_harness"], paths["dispatch_grad"]])

    # Phase 1: static pre-grouping (keeps triage under ~5s even with hundreds of crashes)
    groups: dict[tuple[str, str | None], list[dict[str, Any]]] = collections.defaultdict(list)
    for c in crashes:
        raw = cas.get_bytes(c["input_sha256"])
        _, ep, param = _parse_http_req(raw)
        groups[(ep, param)].append(c)

    tasks = [
        (ep, param, members, cas_dir, target_bin, rootfs, plain_pre, seg_pre)
        for (ep, param), members in groups.items()
    ]
    n_workers = min(4, max(1, os.cpu_count() or 1), max(1, len(tasks)))
    if tasks:
        with Pool(n_workers) as pool:
            res_list = [r for r in pool.map(_triage_group, tasks) if r is not None]
    else:
        res_list = []

    res_list.sort(
        key=lambda r: (
            r["first_discovery"]["epoch_id"],
            r["first_discovery"]["task_idx"],
            r["first_discovery"]["local_exec_offset"],
            r["rep_sha256"],
        )
    )

    summary_rows = []
    for idx, r in enumerate(res_list, 1):
        fid = f"FINDING-{idx:03d}"
        fd = os.path.join(fdir, fid)
        os.makedirs(fd, exist_ok=True)
        raw_data = r.pop("_raw")
        with open(os.path.join(fd, "poc.bin"), "wb") as fh:
            fh.write(raw_data)
        meta = {"id": fid, **r}
        with open(os.path.join(fd, "triage.json"), "w", encoding="utf-8") as fh:
            json.dump(meta, fh, indent=2, sort_keys=True)
        repro_sh = (
            f"#!/bin/sh\n"
            f"# {fid}: deterministic replay ({r['cwe']} on {r['endpoint']})\n"
            f"D=$(cd \"$(dirname \"$0\")\" && pwd)\n"
            f"qemu-arm-static -L {rootfs} -E LD_PRELOAD={plain_pre} -E DET_SEED=0123456789abcdef"
            f"{''.join(' -E ' + shlex.quote(e) for e in _GUEST_ENV)} {target_bin}"
            f"{''.join(' ' + shlex.quote(a) for a in _TARGET_ARGS)} < \"$D/poc.bin\"\n"
        )
        rp = os.path.join(fd, "repro.sh")
        with open(rp, "w", encoding="utf-8") as fh:
            fh.write(repro_sh)
        os.chmod(rp, 0o755)
        summary_rows.append(meta)

    sc_lines = [
        "# Distributed BSP Provenance Scorecard",
        "",
        f"Campaign ID: `{ledger.get_meta('campaign_id', '')}`  ",
        f"Final `state_hash`: `{ledger.get_meta('state_hash', '')}`  ",
        f"Raw crashes: {len(crashes)}; Pre-groups: {len(groups)}; Confirmed findings: {len(summary_rows)}",
        "",
        "| ID | CWE | Endpoint | Param | Repro | Fault/Caller PC | Members | First Discovery (epoch, task_idx, offset) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for m in summary_rows:
        fd_i = m["first_discovery"]
        pc_str = m["caller_pc"] if m["caller_pc"] != "n/a" else m["faulting_pc"]
        sc_lines.append(
            f"| {m['id']} | {m['cwe']} | `{m['endpoint']}` | `{m['param']}` | {m['repro']} | "
            f"`{pc_str}` | {m['members_count']} | "
            f"({fd_i['epoch_id']}, {fd_i['task_idx']}, {fd_i['local_exec_offset']}) |"
        )
    sc_path = os.path.join(out, "scorecard.md")
    with open(sc_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(sc_lines) + "\n")

    ledger.close()
    return {
        "raw_crashes": len(crashes),
        "pre_groups": len(groups),
        "buckets": len(summary_rows),
        "scorecard_path": sc_path,
        "findings": summary_rows,
    }
