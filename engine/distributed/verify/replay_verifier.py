"""Offline cross-node manifest chain audit, task replay, and finding verification."""

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

from ..adapter.pipeline_adapter import build_attestation, execute_task, resolve_paths
from ..common.cas import ContentAddressedStore
from ..common.hashing import canonical_json_bytes, compute_state_hash, sha256_bytes
from ..common.schemas import CampaignConfig, TaskSpec
from ..coordinator.ledger import SQLiteLedger


def verify_manifest_chain(state_dir: str) -> tuple[bool, dict]:
    cas = ContentAddressedStore(os.path.join(state_dir, "cas"))
    cmanifest = json.load(open(os.path.join(state_dir, "campaign_manifest.json"), "r", encoding="utf-8"))
    state_hash = cmanifest["init_state_hash"]
    manifests_dir = os.path.join(state_dir, "manifests")
    files = sorted(glob.glob(os.path.join(manifests_dir, "epoch_*.json")))
    if not files:
        raise RuntimeError(f"no epoch manifests found in {manifests_dir}")

    for expected_ep, path in enumerate(files):
        m = json.load(open(path, "r", encoding="utf-8"))
        if m["epoch_id"] != expected_ep:
            raise AssertionError(f"epoch gap: expected {expected_ep}, got {m['epoch_id']}")
        if m["prev_state_hash"] != state_hash:
            raise AssertionError(f"state_hash chain broken at epoch {expected_ep}")
        recorded_sha = m["manifest_sha256"]
        recorded_state = m["state_hash"]
        body = {k: v for k, v in m.items() if k not in ("manifest_sha256", "state_hash")}
        calc_sha = sha256_bytes(canonical_json_bytes(body))
        if calc_sha != recorded_sha:
            raise AssertionError(f"manifest hash mismatch at epoch {expected_ep}")
        _ = cas.get_bytes(m["new_virgin_sha256"])
        calc_state = compute_state_hash(state_hash, calc_sha, m["new_virgin_sha256"])
        if calc_state != recorded_state:
            raise AssertionError(f"chained state_hash mismatch at epoch {expected_ep}")
        state_hash = recorded_state

    return True, {
        "epochs_verified": len(files),
        "final_state_hash": state_hash,
        "final_edges": json.load(open(files[-1], "r", encoding="utf-8"))["global_edges_covered"],
    }


def verify_task_replays(
    state_dir: str,
    core_dir: str,
    rootfs: str | None = None,
    task_ids: list[str] | None = None,
    sample_n: int = 2,
    override_paths: dict[str, str] | None = None,
) -> list[dict]:
    cas = ContentAddressedStore(os.path.join(state_dir, "cas"))
    ledger = SQLiteLedger(os.path.join(state_dir, "ledger.db"), read_only=True)
    config = CampaignConfig.from_dict(json.loads(ledger.get_meta("config_json", "{}") or "{}"))
    paths = resolve_paths(core_dir, rootfs_dir=rootfs)
    if override_paths:
        paths.update(override_paths)
    att = build_attestation(paths, config, override_paths=override_paths)

    cmanifest = json.load(open(os.path.join(state_dir, "campaign_manifest.json"), "r", encoding="utf-8"))
    if att.digest() != cmanifest["attestation_digest"]:
        ledger.close()
        raise AssertionError(
            f"environment attestation mismatch: local={att.digest()} campaign={cmanifest['attestation_digest']}"
        )

    grammar_path = cas.blob_path(config.grammar_sha256) if config.grammar_sha256 else paths["dispatch_grammar"]
    sinks_path = cas.blob_path(config.sinks_sha256) if config.sinks_sha256 else paths["dispatch_sinks"]
    dict_path = cas.blob_path(config.dict_sha256) if config.dict_sha256 else paths["dispatch_dict"]

    all_tasks = []
    cur_ep = int(ledger.get_meta("current_epoch", "0") or "0")
    for ep in range(cur_ep + 1):
        for r in ledger.get_epoch_tasks_and_results(ep):
            if r["status"] == "COMPLETED":
                all_tasks.append(r)

    if task_ids:
        chosen = [t for t in all_tasks if t["task_id"] in set(task_ids)]
    elif len(all_tasks) <= sample_n:
        chosen = all_tasks
    else:
        step = max(1, len(all_tasks) // sample_n)
        chosen = all_tasks[::step][:sample_n]

    verified = []
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="dispatch_replay_") as tmp_dir:
        for trow in chosen:
            spec = TaskSpec(
                campaign_id=cmanifest["campaign_id"],
                epoch_id=trow["epoch_id"],
                task_idx=trow["task_idx"],
                task_id=trow["task_id"],
                parent_seed_sha256=trow["parent_seed_sha256"],
                task_prng_seed=trow["task_prng_seed"],
                exec_budget=trow["exec_budget"],
                virgin_map_sha256=trow["virgin_map_sha256"],
                splice_seed_sha256s=tuple(json.loads(trow["splice_json"])),
            )
            sp_dir = os.path.join(tmp_dir, f"sp_{spec.epoch_id}_{spec.task_idx}")
            os.makedirs(sp_dir, exist_ok=True)
            for sh in spec.splice_seed_sha256s:
                dst = os.path.join(sp_dir, sh)
                if not os.path.exists(dst):
                    src = cas.blob_path(sh)
                    try:
                        os.link(src, dst)
                    except OSError:
                        shutil.copyfile(src, dst)

            replayed, _ = execute_task(
                spec=spec,
                config=config,
                attestation=att,
                paths=paths,
                seed_file=cas.blob_path(spec.parent_seed_sha256),
                virgin_file=cas.blob_path(spec.virgin_map_sha256),
                splice_dir=sp_dir,
                sandbox_root=tmp_dir,
                mutator_path=paths["dispatch_mutator"],
                grammar_path=grammar_path,
                sinks_path=sinks_path,
                dict_path=dict_path,
            )
            if replayed.result_digest != trow["result_digest"]:
                ledger.close()
                raise AssertionError(
                    f"task replay mismatch for {spec.task_id} (ep={spec.epoch_id}, idx={spec.task_idx}): "
                    f"expected {trow['result_digest']}, got {replayed.result_digest}"
                )
            verified.append(
                {
                    "task_id": spec.task_id,
                    "epoch_id": spec.epoch_id,
                    "task_idx": spec.task_idx,
                    "result_digest": replayed.result_digest,
                    "match": True,
                }
            )
    ledger.close()
    return verified


def verify_finding_repros(findings_dir: str) -> list[dict]:
    results = []
    for fd in sorted(glob.glob(os.path.join(findings_dir, "FINDING-*"))):
        rsh = os.path.join(fd, "repro.sh")
        if not os.path.isfile(rsh):
            continue
        p = subprocess.run(["sh", rsh], capture_output=True, text=True, timeout=10)
        crashed = p.returncode < 0 or p.returncode >= 128
        results.append({"finding": os.path.basename(fd), "rc": p.returncode, "reproduced": crashed})
        if not crashed:
            raise AssertionError(f"finding {fd} did not reproduce (rc={p.returncode})")
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify offline BSP manifests, tasks, and findings")
    ap.add_argument("--state-dir", required=True)
    ap.add_argument("--core-dir", default=os.getcwd())
    ap.add_argument("--rootfs", default=None)
    ap.add_argument("--mutator", default=None)
    ap.add_argument("--sample-tasks", type=int, default=2)
    ap.add_argument("--task-id", action="append", default=[])
    ap.add_argument("--findings-dir", default=None)
    args = ap.parse_args()

    ov = {"dispatch_mutator": os.path.abspath(args.mutator)} if args.mutator else None
    ok, chain_info = verify_manifest_chain(args.state_dir)
    print(f"[verify] manifest chain OK: {json.dumps(chain_info)}")

    if args.sample_tasks > 0 or args.task_id:
        rep = verify_task_replays(
            state_dir=args.state_dir,
            core_dir=args.core_dir,
            rootfs=args.rootfs,
            task_ids=args.task_id or None,
            sample_n=args.sample_tasks,
            override_paths=ov,
        )
        print(f"[verify] cross-node task replays OK ({len(rep)}/{len(rep)} bit-identical)")

    fdir = args.findings_dir or os.path.join(args.state_dir, "findings_pact", "findings")
    if os.path.isdir(fdir):
        frep = verify_finding_repros(fdir)
        print(f"[verify] finding repros OK ({len(frep)}/{len(frep)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
