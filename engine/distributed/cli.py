"""Unified CLI for BSP Coordinator, Worker Agent, Local Cluster, Triage, and Verification."""

import argparse
import json
import os
import socket
import subprocess
import sys
import time

from .adapter.pipeline_adapter import (
    build_attestation,
    capture_guest_maps,
    compute_dispatch_inst_ranges,
    resolve_paths,
)
from .common.hashing import sha256_file
from .common.schemas import CampaignConfig
from .coordinator.server import CoordinatorState, start_coordinator_server
from .verify.pact_bridge import run_pact_provenance_triage
from .verify.replay_verifier import verify_finding_repros, verify_manifest_chain, verify_task_replays
from .worker.agent import run_worker_agent


def _pick_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _collect_seeds(seeds_dir: str) -> list[str]:
    files = []
    for fn in sorted(os.listdir(seeds_dir)):
        p = os.path.join(seeds_dir, fn)
        if os.path.isfile(p) and not fn.startswith("."):
            files.append(p)
    if not files:
        raise RuntimeError(f"no seed files found in {seeds_dir}")
    return files


def _build_config_and_coord(args: argparse.Namespace) -> tuple[CoordinatorState, dict[str, str]]:
    paths = resolve_paths(args.core_dir, rootfs_dir=args.rootfs)
    if getattr(args, "mutator", None):
        paths["dispatch_mutator"] = os.path.abspath(args.mutator)
    if getattr(args, "grammar", None):
        paths["dispatch_grammar"] = os.path.abspath(args.grammar)
    if getattr(args, "sinks", None):
        paths["dispatch_sinks"] = os.path.abspath(args.sinks)
    if getattr(args, "dict", None):
        paths["dispatch_dict"] = os.path.abspath(args.dict)

    seeds_dir = os.path.abspath(args.seeds_dir or os.path.join(args.core_dir, "engine", "mutator", "seeds"))
    seed_paths = _collect_seeds(seeds_dir)

    extra_blobs: dict[str, bytes] = {}
    dict_sha = grammar_sha = sinks_sha = ""
    for key, pkey in (("grammar", "dispatch_grammar"), ("sinks", "dispatch_sinks"), ("dict", "dispatch_dict")):
        p = paths[pkey]
        if p and os.path.isfile(p):
            with open(p, "rb") as fh:
                extra_blobs[key] = fh.read()
            h = sha256_file(p)
            if key == "grammar":
                grammar_sha = h
            elif key == "sinks":
                sinks_sha = h
            else:
                dict_sha = h

    seed_hashes = tuple(sha256_file(p) for p in seed_paths)
    prelim_cfg = CampaignConfig(
        target_mode="dispatch",
        master_seed=args.master_seed,
        virtual_shards=args.virtual_shards,
        epochs=args.epochs,
        base_budget=args.exec_budget,
        min_budget=max(10, args.exec_budget // 2),
        max_budget=args.exec_budget * 2,
        compact_every=args.compact_every,
        timeout_ms=args.timeout_ms,
        lease_ttl_s=args.lease_ttl,
        map_size=args.map_size,
        target_relpath=args.target_relpath,
        target_args=tuple(args.target_arg or ()),
        guest_env=tuple(args.guest_env or ()),
        entrypoint=args.entrypoint or "",
        use_compcov=(not args.no_compcov),
        inst_ranges=args.inst_ranges or "",
        guest_base=args.guest_base or "",
        dict_sha256=dict_sha,
        grammar_sha256=grammar_sha,
        sinks_sha256=sinks_sha,
        dispatch_sched=args.dispatch_sched,
        overflow_oracle=args.overflow_oracle,
        initial_seed_sha256s=seed_hashes,
    )

    inst_ranges = args.inst_ranges or ""
    if not inst_ranges:
        mlines = capture_guest_maps(paths, prelim_cfg, seed_paths[0])
        inst_ranges = compute_dispatch_inst_ranges(mlines)

    cfg = CampaignConfig(
        **{**prelim_cfg.to_dict(), "initial_seed_sha256s": seed_hashes, "inst_ranges": inst_ranges}
    )
    att = build_attestation(paths, cfg)
    coord = CoordinatorState(
        state_dir=args.state_dir,
        config=cfg,
        attestation=att,
        seed_paths=seed_paths,
        grammar_path=paths["dispatch_grammar"],
        extra_blobs=extra_blobs,
        afl_export_dir=args.afl_export_dir,
    )
    return coord, paths


def cmd_coord(args: argparse.Namespace) -> int:
    coord, paths = _build_config_and_coord(args)
    host, port_s = args.bind.rsplit(":", 1)
    srv = start_coordinator_server(coord, host, int(port_s))
    print(
        f"[coord] listening on http://{host}:{srv.server_address[1]} "
        f"campaign={coord.campaign_id} shards={args.virtual_shards} epochs={args.epochs}",
        flush=True,
    )
    try:
        last_log = 0.0
        while not coord.done_event.wait(timeout=0.4):
            if coord.determinism_fault:
                print(f"[coord] FATAL: {coord.determinism_fault}", file=sys.stderr)
                return 2
            now = time.time()
            if now - last_log >= 5.0:
                st = coord.ledger.get_status_summary()
                print(
                    f"[coord] ep={st['current_epoch']}/{args.epochs} execs={st['total_execs']} "
                    f"edges={st['edges_covered']} corpus={st['corpus_total']} crashes={st['crashes_total']}",
                    flush=True,
                )
                last_log = now
        # Grace window so all polling workers observe CAMPAIGN_DONE and exit rc=0
        if args.triage:
            res = run_pact_provenance_triage(args.state_dir, args.core_dir, paths["rootfs"])
            print(
                f"[pact] reproduced_groups={res['buckets']}/{res['pre_groups']} "
                f"scorecard={res['scorecard_path']}",
                flush=True,
            )
        time.sleep(1.5)
    finally:
        srv.shutdown()
        srv.server_close()

    st = coord.ledger.get_status_summary()
    coord.ledger.close()
    print(
        f"[coord] DONE state_hash={st['state_hash']} execs={st['total_execs']} "
        f"edges={st['edges_covered']} crashes={st['crashes_total']}",
        flush=True,
    )
    return 0


def cmd_worker(args: argparse.Namespace) -> int:
    overrides = {}
    if getattr(args, "mutator", None):
        overrides["dispatch_mutator"] = os.path.abspath(args.mutator)
    return run_worker_agent(
        coordinator_url=args.coordinator,
        worker_id=args.worker_id,
        core_dir=args.core_dir,
        rootfs_dir=args.rootfs,
        cache_dir=args.cache_dir,
        sandbox_root=args.sandbox_root,
        override_paths=overrides or None,
    )


def cmd_local(args: argparse.Namespace) -> int:
    coord, paths = _build_config_and_coord(args)
    port = args.port or _pick_free_port("127.0.0.1")
    srv = start_coordinator_server(coord, "127.0.0.1", port)
    url = f"http://127.0.0.1:{port}"
    print(
        f"[local] BSP campaign={coord.campaign_id} nodes={args.nodes} "
        f"shards={args.virtual_shards} epochs={args.epochs} budget={args.exec_budget}",
        flush=True,
    )

    procs: list[subprocess.Popen] = []
    t0 = time.time()
    try:
        for i in range(args.nodes):
            wid = f"local-node-{i:02d}"
            wcache = os.path.join(args.sandbox_base, f"cache_{wid}")
            wsbox = os.path.join(args.sandbox_base, f"work_{wid}")
            cmd = [
                sys.executable, "-m", "distributed.cli", "worker",
                "--coordinator", url,
                "--worker-id", wid,
                "--core-dir", args.core_dir,
                "--rootfs", paths["rootfs"],
                "--cache-dir", wcache,
                "--sandbox-root", wsbox,
            ]
            if getattr(args, "mutator", None):
                cmd += ["--mutator", os.path.abspath(args.mutator)]
            if args.pin_cores:
                cmd = ["taskset", "-c", str(i)] + cmd
            procs.append(subprocess.Popen(cmd))

        while not coord.done_event.wait(timeout=0.25):
            if coord.determinism_fault:
                raise RuntimeError(coord.determinism_fault)
            for p in procs:
                rc = p.poll()
                if rc is not None and rc != 0:
                    raise RuntimeError(f"worker exited early with rc={rc}")

        for p in procs:
            p.wait(timeout=15)
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
                p.wait()
        srv.shutdown()
        srv.server_close()

    wall = time.time() - t0
    st = coord.ledger.get_status_summary()
    coord.ledger.close()
    eps = st["total_execs"] / max(0.01, wall)
    print(
        f"[local] DONE in {wall:.2f}s ({eps:.1f} exec/s) state_hash={st['state_hash']} "
        f"edges={st['edges_covered']} corpus={st['corpus_total']} crashes={st['crashes_total']}",
        flush=True,
    )

    if args.triage:
        tres = run_pact_provenance_triage(args.state_dir, args.core_dir, paths["rootfs"])
        print(f"[pact] confirmed={tres['buckets']}/{tres['pre_groups']} raw={tres['raw_crashes']}", flush=True)

    if args.verify:
        ov = {"dispatch_mutator": paths["dispatch_mutator"]}
        ok, cinfo = verify_manifest_chain(args.state_dir)
        rep = verify_task_replays(
            args.state_dir, args.core_dir, paths["rootfs"], sample_n=2, override_paths=ov
        )
        print(f"[verify] chain={ok} epochs={cinfo['epochs_verified']} task_replays={len(rep)}/{len(rep)}", flush=True)
        fdir = os.path.join(args.state_dir, "findings_pact", "findings")
        if os.path.isdir(fdir):
            frep = verify_finding_repros(fdir)
            print(f"[verify] finding_repros={len(frep)}/{len(frep)}", flush=True)
    return 0


def _add_campaign_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--core-dir", default=os.getcwd())
    p.add_argument("--rootfs", default=None)
    p.add_argument("--seeds-dir", default=None)
    p.add_argument("--mutator", default=None)
    p.add_argument("--grammar", default=None)
    p.add_argument("--sinks", default=None)
    p.add_argument("--dict", default=None)
    p.add_argument("--state-dir", required=True)
    p.add_argument("--afl-export-dir", default=None)
    p.add_argument("--master-seed", default="UNIFIRM-BSP-2026")
    p.add_argument("--virtual-shards", type=int, default=16)
    p.add_argument("--epochs", type=int, default=5)
    p.add_argument("--exec-budget", type=int, default=100)
    p.add_argument("--compact-every", type=int, default=10)
    p.add_argument("--timeout-ms", type=int, default=5000)
    p.add_argument("--lease-ttl", type=int, default=60)
    p.add_argument("--map-size", type=int, default=65536)
    p.add_argument("--no-compcov", action="store_true")
    p.add_argument("--dispatch-sched", action="store_true")
    p.add_argument("--overflow-oracle", type=int, default=0)
    p.add_argument("--inst-ranges", default="")
    p.add_argument("--target-relpath", default="bin/httpd", help="server binary inside the rootfs")
    p.add_argument("--target-arg", action="append", default=[], help="launch argument of the server (repeat)")
    p.add_argument("--guest-env", action="append", default=[], help="K=V for the guest (harness switches; repeat)")
    p.add_argument("--entrypoint", default="", help="AFL_ENTRYPOINT for the fork server (e.g. accept() PLT stub)")
    p.add_argument("--guest-base", default="")
    p.add_argument("--triage", action="store_true")


def main() -> int:
    ap = argparse.ArgumentParser(prog="python3 -m distributed.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pc = sub.add_parser("coord")
    _add_campaign_args(pc)
    pc.add_argument("--bind", default="0.0.0.0:8080")

    pw = sub.add_parser("worker")
    pw.add_argument("--coordinator", required=True)
    pw.add_argument("--worker-id", required=True)
    pw.add_argument("--core-dir", default=os.getcwd())
    pw.add_argument("--rootfs", default=None)
    pw.add_argument("--mutator", default=None)
    pw.add_argument("--cache-dir", default="/tmp/dispatch_cache")
    pw.add_argument("--sandbox-root", default="/tmp/dispatch_workers")

    pl = sub.add_parser("local")
    _add_campaign_args(pl)
    pl.add_argument("--nodes", type=int, default=2)
    pl.add_argument("--port", type=int, default=0)
    pl.add_argument("--sandbox-base", default="/tmp/dispatch_local")
    pl.add_argument("--pin-cores", action="store_true")
    pl.add_argument("--verify", action="store_true")

    pt = sub.add_parser("triage")
    pt.add_argument("--state-dir", required=True)
    pt.add_argument("--core-dir", default=os.getcwd())
    pt.add_argument("--rootfs", default=None)

    pv = sub.add_parser("verify")
    pv.add_argument("--state-dir", required=True)
    pv.add_argument("--core-dir", default=os.getcwd())
    pv.add_argument("--rootfs", default=None)
    pv.add_argument("--mutator", default=None)
    pv.add_argument("--sample-tasks", type=int, default=2)

    args = ap.parse_args()
    if args.cmd == "coord":
        return cmd_coord(args)
    if args.cmd == "worker":
        return cmd_worker(args)
    if args.cmd == "local":
        return cmd_local(args)
    if args.cmd == "triage":
        paths = resolve_paths(args.core_dir, rootfs_dir=args.rootfs)
        res = run_pact_provenance_triage(args.state_dir, args.core_dir, paths["rootfs"])
        print(json.dumps(res, indent=2))
        return 0
    if args.cmd == "verify":
        paths = resolve_paths(args.core_dir, rootfs_dir=args.rootfs)
        ov = {"dispatch_mutator": os.path.abspath(args.mutator)} if args.mutator else None
        ok, cinfo = verify_manifest_chain(args.state_dir)
        rep = verify_task_replays(
            args.state_dir, args.core_dir, paths["rootfs"], sample_n=args.sample_tasks, override_paths=ov
        )
        print(json.dumps({"chain_ok": ok, **cinfo, "replays": rep}, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
