"""Canonical JSON serialization, HMAC task-seed derivation, and hash chains."""

import hashlib
import hmac
import json
from typing import Any


def canonical_json(obj: Any) -> str:
    """Serialize obj into deterministic canonical JSON without whitespace variance."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def canonical_json_bytes(obj: Any) -> bytes:
    """UTF-8 encode canonical JSON representation."""
    return canonical_json(obj).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    """Compute lowercase SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_json(obj: Any) -> str:
    """Compute SHA-256 hex digest of an object's canonical JSON serialization."""
    return sha256_bytes(canonical_json_bytes(obj))


def sha256_file(path: str) -> str:
    """Stream-hash a file with SHA-256 without loading huge files into RAM."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def normalize_master_seed(master_seed: str | bytes) -> bytes:
    """Normalize string or hex master seed into canonical bytes."""
    if isinstance(master_seed, bytes):
        return master_seed
    return master_seed.encode("utf-8")


def derive_task_seed(master_seed: str | bytes, epoch_id: int, task_idx: int) -> str:
    """Derive a 128-bit (32 hex char) deterministic PRNG seed for (epoch, task_idx)."""
    key = normalize_master_seed(master_seed)
    msg = f"epoch:{epoch_id}:task:{task_idx}".encode("utf-8")
    return hmac.new(key, msg, hashlib.sha256).hexdigest()[:32]


def derive_sub_seeds(task_prng_seed: str) -> tuple[int, int]:
    """Return deterministic (mutator_u32, qemu_rand_u64) from a 128-bit hex task seed."""
    raw = bytes.fromhex(task_prng_seed.ljust(32, "0")[:32])
    mut_u32 = int.from_bytes(raw[0:4], "little") or 0xDEADBEEF
    qemu_u64 = int.from_bytes(raw[8:16], "little") or 0x9E3779B97F4A7C15
    return mut_u32, qemu_u64


def compute_task_id(
    campaign_id: str,
    epoch_id: int,
    task_idx: int,
    parent_seed_sha256: str,
    task_prng_seed: str,
) -> str:
    """Compute unique deterministic task identifier binding lineage and seed."""
    payload = (
        f"{campaign_id}|{epoch_id}|{task_idx}|{parent_seed_sha256}|{task_prng_seed}"
    ).encode("utf-8")
    return sha256_bytes(payload)


def compute_campaign_id(config_obj: dict[str, Any]) -> str:
    """Derive deterministic campaign ID from pinned campaign configuration."""
    return sha256_json(config_obj)[:24]


def compute_state_hash(
    prev_state_hash: str,
    manifest_sha256: str,
    global_bitmap_sha256: str,
) -> str:
    """Advance monotonic chained state hash at epoch barrier."""
    payload = f"{prev_state_hash}|{manifest_sha256}|{global_bitmap_sha256}".encode("utf-8")
    return sha256_bytes(payload)
