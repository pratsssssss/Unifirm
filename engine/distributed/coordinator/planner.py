"""Execution-budgeted deterministic power scheduling and virtual sharding."""

import json
import os
from typing import Any

from ..common.hashing import compute_task_id, derive_task_seed
from ..common.schemas import CampaignConfig, TaskSpec


def load_grammar_sink_distances(grammar_path: str | None) -> dict[str, int]:
    out: dict[str, int] = {}
    if not grammar_path or not os.path.isfile(grammar_path):
        return out
    try:
        data = json.load(open(grammar_path, "r", encoding="utf-8"))
        for ep in data.values():
            if not isinstance(ep, dict):
                continue
            url = ep.get("url")
            dist = ep.get("min_sink_dist", -1)
            if url and isinstance(dist, (int, float)) and dist >= 0:
                out[url] = int(dist)
    except Exception:
        pass
    return out


def infer_seed_sink_dist(seed_bytes: bytes, url_dists: dict[str, int]) -> int:
    if not url_dists or not seed_bytes:
        return -1
    try:
        line1 = seed_bytes.split(b"\n", 1)[0].decode("latin-1", errors="ignore")
        parts = line1.split()
        if len(parts) >= 2:
            ep = parts[1].split("?", 1)[0]
            return url_dists.get(ep, -1)
    except Exception:
        pass
    return -1


def score_seed(
    seed: dict[str, Any],
    edge_freq: dict[int, int],
    avg_len: float,
    avg_edges: float,
) -> float:
    """Compute purely deterministic seed priority score (zero wall-clock terms)."""
    edges: list[int] = seed.get("edges") or []
    if edges:
        rarity = sum(1.0 / (1.0 + edge_freq.get(int(e), 0)) for e in edges) / len(edges)
    else:
        rarity = 0.5
    edge_factor = max(0.25, min(3.0, (seed["edge_count"] or 1) / max(1.0, avg_edges)))
    len_factor = max(0.3, min(2.0, avg_len / max(16.0, float(seed["byte_len"]))))
    decay = 1.0 / (1.0 + 0.35 * float(seed.get("fuzz_level", 0)))
    sink_dist = int(seed.get("min_sink_dist", -1))
    sink_boost = (1.0 + 1.5 / (1.0 + float(sink_dist))) if sink_dist >= 0 else 1.0
    return (0.4 + 2.0 * rarity) * edge_factor * len_factor * decay * sink_boost


class DeterministicPlanner:
    """Plans fixed V virtual shards per epoch from immutable corpus + frequency state."""

    def __init__(self, campaign_id: str, config: CampaignConfig):
        self.campaign_id = campaign_id
        self.config = config

    def plan_epoch(
        self,
        epoch_id: int,
        active_corpus: list[dict[str, Any]],
        edge_freq: dict[int, int],
        virgin_sha256: str,
    ) -> tuple[list[TaskSpec], list[str]]:
        if not active_corpus:
            raise RuntimeError("cannot plan epoch with empty active corpus")

        avg_len = sum(s["byte_len"] for s in active_corpus) / len(active_corpus)
        avg_edges = sum(max(1, s["edge_count"]) for s in active_corpus) / len(active_corpus)

        scored = [(score_seed(s, edge_freq, avg_len, avg_edges), s) for s in active_corpus]
        scored.sort(key=lambda item: (-round(item[0], 9), item[1]["byte_len"], item[1]["input_sha256"]))
        mean_score = sum(x[0] for x in scored) / len(scored)
        splice_pool = tuple(sorted(s["input_sha256"] for _, s in scored[:32]))

        v_shards = self.config.virtual_shards
        tasks: list[TaskSpec] = []
        bumped_parents: list[str] = []

        for task_idx in range(v_shards):
            sc, parent = scored[task_idx % len(scored)]
            ratio = sc / max(1e-6, mean_score)
            budget = int(round(self.config.base_budget * max(0.5, min(2.0, ratio))))
            budget = max(self.config.min_budget, min(self.config.max_budget, budget))

            prng_seed = derive_task_seed(self.config.master_seed, epoch_id, task_idx)
            tid = compute_task_id(
                self.campaign_id,
                epoch_id,
                task_idx,
                parent["input_sha256"],
                prng_seed,
            )
            tasks.append(
                TaskSpec(
                    campaign_id=self.campaign_id,
                    epoch_id=epoch_id,
                    task_idx=task_idx,
                    task_id=tid,
                    parent_seed_sha256=parent["input_sha256"],
                    task_prng_seed=prng_seed,
                    exec_budget=budget,
                    virgin_map_sha256=virgin_sha256,
                    splice_seed_sha256s=splice_pool,
                )
            )
            bumped_parents.append(parent["input_sha256"])

        return tasks, bumped_parents
