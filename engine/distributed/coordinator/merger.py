"""Canonical epoch-barrier merger, macro-epoch compaction, and AFL-layout exporter."""

import json
import os
import shutil
import tempfile
from typing import Any

from ..common.cas import ContentAddressedStore
from ..common.hashing import canonical_json_bytes, compute_state_hash, sha256_bytes
from ..common.schemas import CampaignConfig, TaskResult
from .ledger import SQLiteLedger
from .planner import infer_seed_sink_dist


def compact_corpus_set_cover(
    active_corpus: list[dict[str, Any]],
    keep_min: int = 16,
) -> list[str]:
    """Deterministic greedy set-cover over discovered edge sets."""
    if len(active_corpus) <= keep_min:
        return []

    universe: set[int] = set()
    seed_sets: dict[str, tuple[int, set[int]]] = {}
    for s in active_corpus:
        eset = set(int(e) for e in (s.get("edges") or []))
        universe.update(eset)
        seed_sets[s["input_sha256"]] = (int(s["byte_len"]), eset)

    if not universe:
        return []

    uncovered = set(universe)
    selected: set[str] = set()

    for s in active_corpus:
        if s.get("origin_task_id") == "INIT":
            h = s["input_sha256"]
            selected.add(h)
            uncovered -= seed_sets[h][1]

    candidates = [h for h in seed_sets if h not in selected]
    while uncovered and candidates:
        best_h = None
        best_key = None
        for h in candidates:
            blen, eset = seed_sets[h]
            gain = len(eset & uncovered)
            if gain <= 0:
                continue
            cand_key = (-gain, blen, h)
            if best_key is None or cand_key < best_key:
                best_key = cand_key
                best_h = h
        if best_h is None:
            break
        selected.add(best_h)
        uncovered -= seed_sets[best_h][1]
        candidates.remove(best_h)

    if len(selected) < keep_min:
        rem = sorted(
            (h for h in seed_sets if h not in selected),
            key=lambda h: (seed_sets[h][0], h),
        )
        for h in rem[: keep_min - len(selected)]:
            selected.add(h)

    return sorted(h for h in seed_sets if h not in selected)


class CanonicalEpochMerger:
    """Atomically merges completed epoch results in strict canonical order."""

    def __init__(
        self,
        state_dir: str,
        config: CampaignConfig,
        ledger: SQLiteLedger,
        cas: ContentAddressedStore,
        url_dists: dict[str, int] | None = None,
    ):
        self.state_dir = os.path.abspath(state_dir)
        self.manifests_dir = os.path.join(self.state_dir, "manifests")
        os.makedirs(self.manifests_dir, exist_ok=True)
        self.config = config
        self.ledger = ledger
        self.cas = cas
        self.url_dists = url_dists or {}

    def _write_manifest_atomic(self, epoch_id: int, manifest: dict[str, Any]) -> str:
        path = os.path.join(self.manifests_dir, f"epoch_{epoch_id:04d}.json")
        data = canonical_json_bytes(manifest)
        fd, tmp = tempfile.mkstemp(dir=self.manifests_dir, prefix=f".ep{epoch_id:04d}_")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return sha256_bytes(data)

    def merge_epoch(self, epoch_id: int) -> tuple[dict[str, Any], bytes, bool]:
        prev_state_hash = self.ledger.get_meta("state_hash", "") or ""
        cur_virgin_sha = self.ledger.get_meta("virgin_sha256", "") or ""
        virgin = bytearray(self.cas.get_bytes(cur_virgin_sha))

        task_rows = self.ledger.get_epoch_tasks_and_results(epoch_id)
        existing_hashes = {s["input_sha256"] for s in self.ledger.get_all_corpus()}
        seen_crash_hashes = {c["input_sha256"] for c in self.ledger.get_crashes()}

        new_seeds: list[dict[str, Any]] = []
        edge_freq_deltas: dict[int, int] = {}
        new_crashes: list[dict[str, Any]] = []
        accepted_seed_records: list[dict[str, Any]] = []
        accepted_crash_records: list[dict[str, Any]] = []
        task_summaries: list[dict[str, Any]] = []
        epoch_execs = 0

        for trow in task_rows:
            res = TaskResult.from_dict(json.loads(trow["result_json"]))
            epoch_execs += res.execs_completed
            task_summaries.append(
                {
                    "task_idx": trow["task_idx"],
                    "task_id": trow["task_id"],
                    "parent_seed_sha256": trow["parent_seed_sha256"],
                    "task_prng_seed": trow["task_prng_seed"],
                    "exec_budget": trow["exec_budget"],
                    "execs_completed": res.execs_completed,
                    "bitmap_delta_sha256": res.bitmap_delta_sha256,
                    "result_digest": res.result_digest,
                }
            )

            ordered_disc = sorted(
                res.discoveries,
                key=lambda d: (d.local_exec_offset, d.input_sha256),
            )
            for item in ordered_disc:
                novel_indices: list[int] = []
                for idx, cls_bits in item.new_edge_buckets:
                    if 0 <= idx < len(virgin):
                        if virgin[idx] & cls_bits:
                            novel_indices.append(idx)
                        virgin[idx] &= (~cls_bits) & 0xFF
                        edge_freq_deltas[idx] = edge_freq_deltas.get(idx, 0) + 1

                if novel_indices and item.input_sha256 not in existing_hashes:
                    existing_hashes.add(item.input_sha256)
                    seed_bytes = self.cas.get_bytes(item.input_sha256)
                    sdist = infer_seed_sink_dist(seed_bytes, self.url_dists)
                    new_seeds.append(
                        {
                            "input_sha256": item.input_sha256,
                            "byte_len": item.byte_len,
                            "edge_count": len(novel_indices),
                            "edges": sorted(set(novel_indices)),
                            "origin_task_id": trow["task_id"],
                            "origin_exec_offset": item.local_exec_offset,
                            "min_sink_dist": sdist,
                        }
                    )
                    accepted_seed_records.append(
                        {
                            "input_sha256": item.input_sha256,
                            "byte_len": item.byte_len,
                            "origin_task_idx": trow["task_idx"],
                            "origin_task_id": trow["task_id"],
                            "origin_exec_offset": item.local_exec_offset,
                            "new_edge_count": len(novel_indices),
                        }
                    )

                if (item.is_crash or item.is_hang) and item.input_sha256 not in seen_crash_hashes:
                    seen_crash_hashes.add(item.input_sha256)
                    crec = {
                        "epoch_id": epoch_id,
                        "task_idx": trow["task_idx"],
                        "task_id": trow["task_id"],
                        "local_exec_offset": item.local_exec_offset,
                        "parent_seed_sha256": trow["parent_seed_sha256"],
                        "task_prng_seed": trow["task_prng_seed"],
                        "input_sha256": item.input_sha256,
                        "byte_len": item.byte_len,
                        "crash_signal": item.crash_signal,
                        "is_hang": item.is_hang,
                    }
                    new_crashes.append(crec)
                    accepted_crash_records.append(crec)

        new_virgin_bytes = bytes(virgin)
        new_virgin_sha = self.cas.put_bytes(new_virgin_bytes)

        deactivated: list[str] = []
        if self.config.compact_every > 0 and (epoch_id + 1) % self.config.compact_every == 0:
            active_now = self.ledger.get_active_corpus() + [
                {
                    "input_sha256": s["input_sha256"],
                    "byte_len": s["byte_len"],
                    "edges": s["edges"],
                    "origin_task_id": s["origin_task_id"],
                }
                for s in new_seeds
            ]
            deactivated = compact_corpus_set_cover(active_now)

        total_edges = sum(1 for b in new_virgin_bytes if b != 0xFF)
        campaign_done = (epoch_id + 1) >= self.config.epochs

        manifest_body = {
            "campaign_id": self.ledger.get_meta("campaign_id", ""),
            "epoch_id": epoch_id,
            "prev_state_hash": prev_state_hash,
            "prev_virgin_sha256": cur_virgin_sha,
            "new_virgin_sha256": new_virgin_sha,
            "epoch_execs": epoch_execs,
            "global_edges_covered": total_edges,
            "tasks": task_summaries,
            "accepted_seeds": accepted_seed_records,
            "accepted_crashes": accepted_crash_records,
            "compacted_deactivated": deactivated,
        }
        manifest_sha = sha256_bytes(canonical_json_bytes(manifest_body))
        new_state_hash = compute_state_hash(prev_state_hash, manifest_sha, new_virgin_sha)
        manifest_body["manifest_sha256"] = manifest_sha
        manifest_body["state_hash"] = new_state_hash

        self._write_manifest_atomic(epoch_id, manifest_body)
        self.ledger.close_epoch_and_apply_merge(
            epoch_id=epoch_id,
            manifest_sha256=manifest_sha,
            new_state_hash=new_state_hash,
            new_virgin_sha256=new_virgin_sha,
            new_seeds=new_seeds,
            edge_freq_deltas=edge_freq_deltas,
            new_crashes=new_crashes,
            deactivated_hashes=deactivated,
            mark_done=campaign_done,
        )
        return manifest_body, new_virgin_bytes, campaign_done

    def export_afl_dir(self, out_dir: str, wall_secs: float) -> str:
        """Materialize AFL-compatible directory for core/harness/web_harness/triage_crashes.py & core/run.sh."""
        inst_dir = os.path.join(out_dir, "default")
        q_dir = os.path.join(inst_dir, "queue")
        c_dir = os.path.join(inst_dir, "crashes")
        if os.path.exists(inst_dir):
            shutil.rmtree(inst_dir)
        os.makedirs(q_dir, exist_ok=True)
        os.makedirs(c_dir, exist_ok=True)

        corpus = self.ledger.get_all_corpus()
        for idx, s in enumerate(corpus):
            name = f"id:{idx:06d},ep:{s['epoch_added']},sha:{s['input_sha256'][:12]}"
            self.cas.export_to(s["input_sha256"], os.path.join(q_dir, name))

        crashes = self.ledger.get_crashes()
        saved_crashes = 0
        for c in crashes:
            if c["is_hang"]:
                continue
            name = (
                f"id:{saved_crashes:06d},sig:{c['crash_signal']:02d},"
                f"ep:{c['epoch_id']},tidx:{c['task_idx']},off:{c['local_exec_offset']},"
                f"sha:{c['input_sha256'][:12]}"
            )
            self.cas.export_to(c["input_sha256"], os.path.join(c_dir, name))
            saved_crashes += 1

        status = self.ledger.get_status_summary()
        total_execs = status["total_execs"]
        eps = total_execs / max(0.01, wall_secs)
        stats_txt = (
            f"run_time          : {int(round(wall_secs))}\n"
            f"execs_done        : {total_execs}\n"
            f"execs_per_sec     : {eps:.2f}\n"
            f"edges_found       : {status['edges_covered']}\n"
            f"corpus_count      : {status['corpus_total']}\n"
            f"saved_crashes     : {saved_crashes}\n"
            f"state_hash        : {status['state_hash']}\n"
        )
        with open(os.path.join(inst_dir, "fuzzer_stats"), "w", encoding="utf-8") as fh:
            fh.write(stats_txt)
        return inst_dir
