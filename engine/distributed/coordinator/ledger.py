"""ACID SQLite WAL ledger for deterministic BSP task leases and crash recovery."""

import json
import os
import sqlite3
import threading
import time
from typing import Any, Optional

from ..common.schemas import TaskResult, TaskSpec


class DeterminismFaultError(RuntimeError):
    """Raised when an idempotent task recommit returns a mismatched digest."""


class SQLiteLedger:
    """Thread-safe SQLite WAL state store for campaigns, epochs, tasks, and corpus."""

    def __init__(self, db_path: str, read_only: bool = False):
        self.db_path = os.path.abspath(db_path)
        self.read_only = read_only
        self._lock = threading.RLock()
        if read_only:
            self._conn = sqlite3.connect(
                f"file:{self.db_path}?immutable=1", uri=True, check_same_thread=False, timeout=30.0
            )
            self._conn.row_factory = sqlite3.Row
        else:
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            self._conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=30.0)
            self._conn.row_factory = sqlite3.Row
            with self._lock:
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=FULL;")
                self._conn.execute("PRAGMA busy_timeout=10000;")
                self._create_schema()

    def _create_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS campaign_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS epochs (
                epoch_id INTEGER PRIMARY KEY,
                status TEXT NOT NULL,
                total_tasks INTEGER NOT NULL,
                virgin_sha256 TEXT NOT NULL,
                manifest_sha256 TEXT DEFAULT '',
                state_hash TEXT DEFAULT '',
                created_at REAL NOT NULL,
                closed_at REAL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                epoch_id INTEGER NOT NULL,
                task_idx INTEGER NOT NULL,
                parent_seed_sha256 TEXT NOT NULL,
                task_prng_seed TEXT NOT NULL,
                exec_budget INTEGER NOT NULL,
                virgin_map_sha256 TEXT NOT NULL,
                splice_json TEXT NOT NULL,
                status TEXT NOT NULL,
                worker_id TEXT DEFAULT '',
                leased_at REAL DEFAULT 0,
                result_digest TEXT DEFAULT '',
                result_json TEXT DEFAULT '',
                UNIQUE(epoch_id, task_idx)
            );
            CREATE TABLE IF NOT EXISTS corpus (
                input_sha256 TEXT PRIMARY KEY,
                byte_len INTEGER NOT NULL,
                edge_count INTEGER NOT NULL,
                edges_json TEXT NOT NULL,
                epoch_added INTEGER NOT NULL,
                origin_task_id TEXT NOT NULL,
                origin_exec_offset INTEGER NOT NULL,
                fuzz_level INTEGER NOT NULL DEFAULT 0,
                min_sink_dist INTEGER NOT NULL DEFAULT -1,
                active INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS edge_freq (
                edge_idx INTEGER PRIMARY KEY,
                hit_count INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS crashes (
                crash_id INTEGER PRIMARY KEY AUTOINCREMENT,
                epoch_id INTEGER NOT NULL,
                task_idx INTEGER NOT NULL,
                task_id TEXT NOT NULL,
                local_exec_offset INTEGER NOT NULL,
                parent_seed_sha256 TEXT NOT NULL,
                task_prng_seed TEXT NOT NULL,
                input_sha256 TEXT NOT NULL,
                byte_len INTEGER NOT NULL,
                crash_signal INTEGER NOT NULL,
                is_hang INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS workers (
                worker_id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                attestation_digest TEXT NOT NULL,
                registered_at REAL NOT NULL,
                last_seen REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_tasks_epoch_status ON tasks(epoch_id, status, task_idx);
            """
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            if not self.read_only:
                try:
                    self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                except sqlite3.Error:
                    pass
            self._conn.close()

    def get_meta(self, key: str, default: Optional[str] = None) -> Optional[str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM campaign_meta WHERE key=?", (key,)
            ).fetchone()
            return row["value"] if row else default

    def has_campaign(self) -> bool:
        return self.get_meta("campaign_id") is not None

    def init_campaign(
        self,
        campaign_id: str,
        config_json: str,
        attestation_digest: str,
        init_state_hash: str,
        init_virgin_sha256: str,
        seed_rows: list[dict[str, Any]],
        init_edge_freq: dict[int, int],
    ) -> None:
        with self._lock:
            with self._conn:
                for k, v in (
                    ("campaign_id", campaign_id),
                    ("config_json", config_json),
                    ("attestation_digest", attestation_digest),
                    ("state_hash", init_state_hash),
                    ("virgin_sha256", init_virgin_sha256),
                    ("current_epoch", "0"),
                    ("campaign_done", "0"),
                    ("total_execs", "0"),
                ):
                    self._conn.execute(
                        "INSERT INTO campaign_meta(key, value) VALUES(?, ?)", (k, v)
                    )
                for r in seed_rows:
                    self._conn.execute(
                        "INSERT OR IGNORE INTO corpus"
                        "(input_sha256, byte_len, edge_count, edges_json, epoch_added, "
                        "origin_task_id, origin_exec_offset, fuzz_level, min_sink_dist, active) "
                        "VALUES(?, ?, ?, ?, 0, 'INIT', 0, 0, ?, 1)",
                        (
                            r["input_sha256"],
                            r["byte_len"],
                            r["edge_count"],
                            json.dumps(r["edges"], separators=(",", ":")),
                            r.get("min_sink_dist", -1),
                        ),
                    )
                for idx, cnt in init_edge_freq.items():
                    self._conn.execute(
                        "INSERT INTO edge_freq(edge_idx, hit_count) VALUES(?, ?) "
                        "ON CONFLICT(edge_idx) DO UPDATE SET hit_count=hit_count+excluded.hit_count",
                        (int(idx), int(cnt)),
                    )

    def recover_on_startup(self) -> tuple[int, bool]:
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "UPDATE tasks SET status='PENDING', worker_id='', leased_at=0 "
                    "WHERE status='LEASED' AND epoch_id IN "
                    "(SELECT epoch_id FROM epochs WHERE status='OPEN')"
                )
            ep = int(self.get_meta("current_epoch", "0") or "0")
            done = self.get_meta("campaign_done", "0") == "1"
            return ep, done

    def register_worker(self, worker_id: str, hostname: str, att_digest: str) -> None:
        now = time.time()
        with self._lock:
            pinned = self.get_meta("attestation_digest", "")
            if pinned and att_digest != pinned:
                raise ValueError(
                    f"EnvironmentAttestation mismatch from {hostname}: "
                    f"expected {pinned}, got {att_digest}"
                )
            with self._conn:
                self._conn.execute(
                    "INSERT INTO workers(worker_id, hostname, attestation_digest, registered_at, last_seen) "
                    "VALUES(?, ?, ?, ?, ?) "
                    "ON CONFLICT(worker_id) DO UPDATE SET "
                    "hostname=excluded.hostname, attestation_digest=excluded.attestation_digest, "
                    "last_seen=excluded.last_seen",
                    (worker_id, hostname, att_digest, now, now),
                )

    def has_open_epoch(self, epoch_id: int) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT status FROM epochs WHERE epoch_id=?", (epoch_id,)
            ).fetchone()
            return bool(row and row["status"] == "OPEN")

    def write_planned_epoch(
        self,
        epoch_id: int,
        virgin_sha256: str,
        tasks: list[TaskSpec],
        bumped_parents: list[str],
    ) -> None:
        now = time.time()
        with self._lock:
            with self._conn:
                existing = self._conn.execute(
                    "SELECT status FROM epochs WHERE epoch_id=?", (epoch_id,)
                ).fetchone()
                if existing:
                    return
                self._conn.execute(
                    "INSERT INTO epochs(epoch_id, status, total_tasks, virgin_sha256, created_at) "
                    "VALUES(?, 'OPEN', ?, ?, ?)",
                    (epoch_id, len(tasks), virgin_sha256, now),
                )
                for t in tasks:
                    self._conn.execute(
                        "INSERT INTO tasks"
                        "(task_id, epoch_id, task_idx, parent_seed_sha256, task_prng_seed, "
                        "exec_budget, virgin_map_sha256, splice_json, status) "
                        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'PENDING')",
                        (
                            t.task_id,
                            t.epoch_id,
                            t.task_idx,
                            t.parent_seed_sha256,
                            t.task_prng_seed,
                            t.exec_budget,
                            t.virgin_map_sha256,
                            json.dumps(list(t.splice_seed_sha256s), separators=(",", ":")),
                        ),
                    )
                for p in bumped_parents:
                    self._conn.execute(
                        "UPDATE corpus SET fuzz_level = fuzz_level + 1 WHERE input_sha256=?",
                        (p,),
                    )
                self._conn.execute(
                    "UPDATE campaign_meta SET value=? WHERE key='current_epoch'",
                    (str(epoch_id),),
                )

    def lease_next_task(
        self, worker_id: str, lease_ttl_s: int
    ) -> tuple[str, Optional[TaskSpec]]:
        now = time.time()
        with self._lock:
            if self.get_meta("campaign_done", "0") == "1":
                return "CAMPAIGN_DONE", None
            cur_ep = int(self.get_meta("current_epoch", "0") or "0")
            with self._conn:
                self._conn.execute(
                    "UPDATE workers SET last_seen=? WHERE worker_id=?", (now, worker_id)
                )
                self._conn.execute(
                    "UPDATE tasks SET status='PENDING', worker_id='', leased_at=0 "
                    "WHERE epoch_id=? AND status='LEASED' AND (? - leased_at) > ?",
                    (cur_ep, now, float(lease_ttl_s)),
                )
                row = self._conn.execute(
                    "SELECT * FROM tasks WHERE epoch_id=? AND status='PENDING' "
                    "ORDER BY task_idx ASC LIMIT 1",
                    (cur_ep,),
                ).fetchone()
                if not row:
                    return "WAIT_BARRIER", None
                self._conn.execute(
                    "UPDATE tasks SET status='LEASED', worker_id=?, leased_at=? WHERE task_id=?",
                    (worker_id, now, row["task_id"]),
                )
                spec = TaskSpec(
                    campaign_id=self.get_meta("campaign_id", "") or "",
                    epoch_id=row["epoch_id"],
                    task_idx=row["task_idx"],
                    task_id=row["task_id"],
                    parent_seed_sha256=row["parent_seed_sha256"],
                    task_prng_seed=row["task_prng_seed"],
                    exec_budget=row["exec_budget"],
                    virgin_map_sha256=row["virgin_map_sha256"],
                    splice_seed_sha256s=tuple(json.loads(row["splice_json"])),
                )
                return "OK", spec

    def renew_heartbeat(self, worker_id: str, task_id: str) -> bool:
        now = time.time()
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "UPDATE workers SET last_seen=? WHERE worker_id=?", (now, worker_id)
                )
                if task_id:
                    cur = self._conn.execute(
                        "UPDATE tasks SET leased_at=? WHERE task_id=? AND worker_id=? AND status='LEASED'",
                        (now, task_id, worker_id),
                    )
                    return cur.rowcount > 0
                return True

    def commit_task(self, result: TaskResult) -> tuple[str, bool]:
        if not result.verify_digest():
            raise ValueError("TaskResult digest verification failed")
        with self._lock:
            row = self._conn.execute(
                "SELECT epoch_id, status, result_digest FROM tasks WHERE task_id=?",
                (result.task_id,),
            ).fetchone()
            if not row:
                raise KeyError(f"unknown task_id {result.task_id}")
            if row["status"] == "COMPLETED":
                if row["result_digest"] == result.result_digest:
                    ready = self._is_epoch_ready(row["epoch_id"])
                    return "ALREADY_COMMITTED", ready
                raise DeterminismFaultError(
                    f"DETERMINISM_FAULT on task {result.task_id}: "
                    f"expected {row['result_digest']}, got {result.result_digest}"
                )
            with self._conn:
                self._conn.execute(
                    "UPDATE tasks SET status='COMPLETED', result_digest=?, result_json=? "
                    "WHERE task_id=?",
                    (
                        result.result_digest,
                        json.dumps(result.to_dict(), separators=(",", ":")),
                        result.task_id,
                    ),
                )
                self._conn.execute(
                    "UPDATE campaign_meta SET value=CAST(CAST(value AS INTEGER)+? AS TEXT) "
                    "WHERE key='total_execs'",
                    (result.execs_completed,),
                )
            ready = self._is_epoch_ready(row["epoch_id"])
            return "COMMITTED", ready

    def _is_epoch_ready(self, epoch_id: int) -> bool:
        ep = self._conn.execute(
            "SELECT status FROM epochs WHERE epoch_id=?", (epoch_id,)
        ).fetchone()
        if not ep or ep["status"] != "OPEN":
            return False
        rem = self._conn.execute(
            "SELECT COUNT(*) AS c FROM tasks WHERE epoch_id=? AND status!='COMPLETED'",
            (epoch_id,),
        ).fetchone()
        return rem["c"] == 0

    def get_epoch_tasks_and_results(self, epoch_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM tasks WHERE epoch_id=? ORDER BY task_idx ASC",
                (epoch_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_active_corpus(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM corpus WHERE active=1 ORDER BY input_sha256 ASC"
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["edges"] = json.loads(d["edges_json"])
                out.append(d)
            return out

    def get_all_corpus(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM corpus ORDER BY epoch_added ASC, origin_task_id ASC, origin_exec_offset ASC, input_sha256 ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_edge_freq(self) -> dict[int, int]:
        with self._lock:
            rows = self._conn.execute("SELECT edge_idx, hit_count FROM edge_freq").fetchall()
            return {int(r["edge_idx"]): int(r["hit_count"]) for r in rows}

    def close_epoch_and_apply_merge(
        self,
        epoch_id: int,
        manifest_sha256: str,
        new_state_hash: str,
        new_virgin_sha256: str,
        new_seeds: list[dict[str, Any]],
        edge_freq_deltas: dict[int, int],
        new_crashes: list[dict[str, Any]],
        deactivated_hashes: list[str],
        mark_done: bool,
    ) -> None:
        now = time.time()
        with self._lock:
            with self._conn:
                for s in new_seeds:
                    self._conn.execute(
                        "INSERT OR IGNORE INTO corpus"
                        "(input_sha256, byte_len, edge_count, edges_json, epoch_added, "
                        "origin_task_id, origin_exec_offset, fuzz_level, min_sink_dist, active) "
                        "VALUES(?, ?, ?, ?, ?, ?, ?, 0, ?, 1)",
                        (
                            s["input_sha256"],
                            s["byte_len"],
                            s["edge_count"],
                            json.dumps(s["edges"], separators=(",", ":")),
                            epoch_id,
                            s["origin_task_id"],
                            s["origin_exec_offset"],
                            s.get("min_sink_dist", -1),
                        ),
                    )
                for idx, delta in edge_freq_deltas.items():
                    self._conn.execute(
                        "INSERT INTO edge_freq(edge_idx, hit_count) VALUES(?, ?) "
                        "ON CONFLICT(edge_idx) DO UPDATE SET hit_count=hit_count+excluded.hit_count",
                        (int(idx), int(delta)),
                    )
                for c in new_crashes:
                    self._conn.execute(
                        "INSERT INTO crashes"
                        "(epoch_id, task_idx, task_id, local_exec_offset, parent_seed_sha256, "
                        "task_prng_seed, input_sha256, byte_len, crash_signal, is_hang) "
                        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            c["epoch_id"],
                            c["task_idx"],
                            c["task_id"],
                            c["local_exec_offset"],
                            c["parent_seed_sha256"],
                            c["task_prng_seed"],
                            c["input_sha256"],
                            c["byte_len"],
                            c["crash_signal"],
                            1 if c.get("is_hang") else 0,
                        ),
                    )
                for h in deactivated_hashes:
                    self._conn.execute(
                        "UPDATE corpus SET active=0 WHERE input_sha256=?", (h,)
                    )
                self._conn.execute(
                    "UPDATE epochs SET status='CLOSED', manifest_sha256=?, state_hash=?, "
                    "virgin_sha256=?, closed_at=? WHERE epoch_id=?",
                    (manifest_sha256, new_state_hash, new_virgin_sha256, now, epoch_id),
                )
                self._conn.execute(
                    "UPDATE campaign_meta SET value=? WHERE key='state_hash'",
                    (new_state_hash,),
                )
                self._conn.execute(
                    "UPDATE campaign_meta SET value=? WHERE key='virgin_sha256'",
                    (new_virgin_sha256,),
                )
                if mark_done:
                    self._conn.execute(
                        "UPDATE campaign_meta SET value='1' WHERE key='campaign_done'"
                    )

    def get_crashes(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM crashes ORDER BY epoch_id ASC, task_idx ASC, local_exec_offset ASC, input_sha256 ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_status_summary(self) -> dict[str, Any]:
        with self._lock:
            cur_ep = int(self.get_meta("current_epoch", "0") or "0")
            done = self.get_meta("campaign_done", "0") == "1"
            total_execs = int(self.get_meta("total_execs", "0") or "0")
            state_hash = self.get_meta("state_hash", "")
            ep_counts = self._conn.execute(
                "SELECT status, COUNT(*) AS c FROM tasks WHERE epoch_id=? GROUP BY status",
                (cur_ep,),
            ).fetchall()
            corpus_cnt = self._conn.execute(
                "SELECT COUNT(*) AS total, COALESCE(SUM(active), 0) AS active FROM corpus"
            ).fetchone()
            edges_cnt = self._conn.execute("SELECT COUNT(*) AS c FROM edge_freq").fetchone()
            crashes_cnt = self._conn.execute("SELECT COUNT(*) AS c FROM crashes").fetchone()
            workers_rows = self._conn.execute(
                "SELECT worker_id, hostname, last_seen FROM workers ORDER BY worker_id ASC"
            ).fetchall()
            return {
                "campaign_id": self.get_meta("campaign_id", ""),
                "current_epoch": cur_ep,
                "campaign_done": done,
                "state_hash": state_hash,
                "total_execs": total_execs,
                "epoch_task_counts": {r["status"]: r["c"] for r in ep_counts},
                "corpus_total": corpus_cnt["total"],
                "corpus_active": corpus_cnt["active"],
                "edges_covered": edges_cnt["c"],
                "crashes_total": crashes_cnt["c"],
                "workers": [dict(w) for w in workers_rows],
            }
