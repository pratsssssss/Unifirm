"""Frozen data schemas for deterministic BSP coordination and replay."""

from dataclasses import asdict, dataclass, field
from typing import Any

from .hashing import sha256_json


@dataclass(frozen=True)
class EnvironmentAttestation:
    """Cryptographic attestation of worker binary/rootfs/emulator identity."""

    worker_hostname: str
    host_arch: str
    target_mode: str
    emulator_sha256: str
    target_binary_sha256: str
    harness_sha256: str
    shim_guest_sha256: str
    shim_host_sha256: str
    det_worker_sha256: str
    mutator_sha256: str = ""
    grad_sha256: str = ""
    inst_ranges_sha256: str = ""
    rootfs_digest: str = ""

    def compatibility_key(self) -> dict[str, str]:
        """Fields that must match byte-for-byte across all compliant workers."""
        return {
            "host_arch": self.host_arch,
            "target_mode": self.target_mode,
            "emulator_sha256": self.emulator_sha256,
            "target_binary_sha256": self.target_binary_sha256,
            "harness_sha256": self.harness_sha256,
            "shim_guest_sha256": self.shim_guest_sha256,
            "shim_host_sha256": self.shim_host_sha256,
            "det_worker_sha256": self.det_worker_sha256,
            "mutator_sha256": self.mutator_sha256,
            "grad_sha256": self.grad_sha256,
            "inst_ranges_sha256": self.inst_ranges_sha256,
            "rootfs_digest": self.rootfs_digest,
        }

    def digest(self) -> str:
        """SHA-256 digest of compatibility fields (excludes worker_hostname)."""
        return sha256_json(self.compatibility_key())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "EnvironmentAttestation":
        return cls(**d)


@dataclass(frozen=True)
class CampaignConfig:
    """Immutable pinned configuration for an offline fuzzing campaign."""

    target_mode: str  # "dispatch" (core/ default)
    master_seed: str
    virtual_shards: int
    epochs: int
    base_budget: int
    min_budget: int
    max_budget: int
    compact_every: int
    timeout_ms: int
    lease_ttl_s: int
    map_size: int
    target_relpath: str
    use_compcov: bool = True
    inst_ranges: str = ""
    guest_base: str = ""
    dict_sha256: str = ""
    grammar_sha256: str = ""
    sinks_sha256: str = ""
    dispatch_sched: bool = False
    overflow_oracle: int = 0
    initial_seed_sha256s: tuple[str, ...] = ()
    # core/run.sh glue: the target's own launch arguments, the harness environment of the pipeline
    # (vendor switches, "K=V" each, added to QEMU_SET_ENV) and the AFL fork-server entry point.
    target_args: tuple[str, ...] = ()
    guest_env: tuple[str, ...] = ()
    entrypoint: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["initial_seed_sha256s"] = list(self.initial_seed_sha256s)
        d["target_args"] = list(self.target_args)
        d["guest_env"] = list(self.guest_env)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "CampaignConfig":
        c = dict(d)
        c["initial_seed_sha256s"] = tuple(c.get("initial_seed_sha256s", ()))
        c["target_args"] = tuple(c.get("target_args", ()))
        c["guest_env"] = tuple(c.get("guest_env", ()))
        return cls(**c)


@dataclass(frozen=True)
class TaskSpec:
    """Deterministic unit of work leased to any worker node."""

    campaign_id: str
    epoch_id: int
    task_idx: int
    task_id: str
    parent_seed_sha256: str
    task_prng_seed: str
    exec_budget: int
    virgin_map_sha256: str
    splice_seed_sha256s: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["splice_seed_sha256s"] = list(self.splice_seed_sha256s)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TaskSpec":
        c = dict(d)
        c["splice_seed_sha256s"] = tuple(c.get("splice_seed_sha256s", ()))
        return cls(**c)


@dataclass(frozen=True)
class CandidateDiscovery:
    """Novel seed or crash discovered at an exact local execution offset."""

    local_exec_offset: int
    input_sha256: str
    byte_len: int
    new_edge_buckets: list[tuple[int, int]] = field(default_factory=list)
    is_crash: bool = False
    is_hang: bool = False
    crash_signal: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "local_exec_offset": self.local_exec_offset,
            "input_sha256": self.input_sha256,
            "byte_len": self.byte_len,
            "new_edge_buckets": [list(x) for x in self.new_edge_buckets],
            "is_crash": self.is_crash,
            "is_hang": self.is_hang,
            "crash_signal": self.crash_signal,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "CandidateDiscovery":
        return cls(
            local_exec_offset=int(d["local_exec_offset"]),
            input_sha256=str(d["input_sha256"]),
            byte_len=int(d["byte_len"]),
            new_edge_buckets=[(int(a), int(b)) for a, b in d.get("new_edge_buckets", [])],
            is_crash=bool(d.get("is_crash", False)),
            is_hang=bool(d.get("is_hang", False)),
            crash_signal=int(d.get("crash_signal", 0)),
        )


@dataclass(frozen=True)
class TaskResult:
    """Idempotent task completion payload submitted by a worker."""

    task_id: str
    epoch_id: int
    task_idx: int
    worker_attestation_sha256: str
    execs_completed: int
    bitmap_delta_sha256: str
    discoveries: list[CandidateDiscovery] = field(default_factory=list)
    result_digest: str = ""

    def payload_for_digest(self) -> dict[str, Any]:
        ordered = sorted(
            self.discoveries,
            key=lambda d: (d.local_exec_offset, d.input_sha256),
        )
        return {
            "task_id": self.task_id,
            "epoch_id": self.epoch_id,
            "task_idx": self.task_idx,
            "worker_attestation_sha256": self.worker_attestation_sha256,
            "execs_completed": self.execs_completed,
            "bitmap_delta_sha256": self.bitmap_delta_sha256,
            "discoveries": [d.to_dict() for d in ordered],
        }

    def with_digest(self) -> "TaskResult":
        dig = sha256_json(self.payload_for_digest())
        return TaskResult(
            task_id=self.task_id,
            epoch_id=self.epoch_id,
            task_idx=self.task_idx,
            worker_attestation_sha256=self.worker_attestation_sha256,
            execs_completed=self.execs_completed,
            bitmap_delta_sha256=self.bitmap_delta_sha256,
            discoveries=list(self.discoveries),
            result_digest=dig,
        )

    def verify_digest(self) -> bool:
        return bool(self.result_digest) and self.result_digest == sha256_json(
            self.payload_for_digest()
        )

    def to_dict(self) -> dict[str, Any]:
        d = self.payload_for_digest()
        d["result_digest"] = self.result_digest
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TaskResult":
        return cls(
            task_id=str(d["task_id"]),
            epoch_id=int(d["epoch_id"]),
            task_idx=int(d["task_idx"]),
            worker_attestation_sha256=str(d["worker_attestation_sha256"]),
            execs_completed=int(d["execs_completed"]),
            bitmap_delta_sha256=str(d["bitmap_delta_sha256"]),
            discoveries=[CandidateDiscovery.from_dict(x) for x in d.get("discoveries", [])],
            result_digest=str(d.get("result_digest", "")),
        )
