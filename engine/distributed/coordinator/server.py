"""Offline HTTP/1.1 JSON + binary CAS server for the BSP Coordinator."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import time
from typing import Any

from ..common.cas import ContentAddressedStore
from ..common.hashing import canonical_json_bytes, compute_campaign_id, sha256_bytes
from ..common.schemas import CampaignConfig, EnvironmentAttestation, TaskResult
from .ledger import DeterminismFaultError, SQLiteLedger
from .merger import CanonicalEpochMerger
from .planner import DeterministicPlanner, infer_seed_sink_dist, load_grammar_sink_distances


class CoordinatorState:
    """Owns SQLite WAL ledger, CAS, planner, and epoch-barrier lock."""

    def __init__(
        self,
        state_dir: str,
        config: CampaignConfig,
        attestation: EnvironmentAttestation,
        seed_paths: list[str],
        grammar_path: str | None = None,
        extra_blobs: dict[str, bytes] | None = None,
        afl_export_dir: str | None = None,
    ):
        self.state_dir = os.path.abspath(state_dir)
        os.makedirs(self.state_dir, exist_ok=True)
        self.config = config
        self.attestation = attestation
        self.afl_export_dir = afl_export_dir
        self.start_time = time.time()
        self.cas = ContentAddressedStore(os.path.join(self.state_dir, "cas"))
        self.ledger = SQLiteLedger(os.path.join(self.state_dir, "ledger.db"))
        self.barrier_lock = threading.Lock()
        self.done_event = threading.Event()
        self.determinism_fault: str | None = None

        self.url_dists = load_grammar_sink_distances(grammar_path)
        self.campaign_id = compute_campaign_id(config.to_dict())
        self.planner = DeterministicPlanner(self.campaign_id, config)
        self.merger = CanonicalEpochMerger(
            self.state_dir, config, self.ledger, self.cas, self.url_dists
        )

        for _, blob_bytes in (extra_blobs or {}).items():
            self.cas.put_bytes(blob_bytes)

        if not self.ledger.has_campaign():
            self._bootstrap_new_campaign(seed_paths)
        else:
            cur_ep, is_done = self.ledger.recover_on_startup()
            if is_done:
                self.done_event.set()
            elif not self.ledger.has_open_epoch(cur_ep):
                self._plan_epoch_locked(cur_ep)

    def _bootstrap_new_campaign(self, seed_paths: list[str]) -> None:
        init_virgin = bytes([0xFF] * self.config.map_size)
        init_virgin_sha = self.cas.put_bytes(init_virgin)
        seed_rows = []
        seen: set[str] = set()
        for sp in sorted(seed_paths):
            with open(sp, "rb") as fh:
                data = fh.read()
            h = self.cas.put_bytes(data)
            if h in seen:
                continue
            seen.add(h)
            seed_rows.append(
                {
                    "input_sha256": h,
                    "byte_len": len(data),
                    "edge_count": 1,
                    "edges": [],
                    "min_sink_dist": infer_seed_sink_dist(data, self.url_dists),
                }
            )
        if not seed_rows:
            raise ValueError("at least one initial seed is required")

        init_state_hash = sha256_bytes(
            canonical_json_bytes(
                {
                    "campaign_id": self.campaign_id,
                    "config": self.config.to_dict(),
                    "attestation_digest": self.attestation.digest(),
                    "init_virgin": init_virgin_sha,
                }
            )
        )
        self.ledger.init_campaign(
            campaign_id=self.campaign_id,
            config_json=canonical_json_bytes(self.config.to_dict()).decode("utf-8"),
            attestation_digest=self.attestation.digest(),
            init_state_hash=init_state_hash,
            init_virgin_sha256=init_virgin_sha,
            seed_rows=seed_rows,
            init_edge_freq={},
        )
        with open(os.path.join(self.state_dir, "campaign_manifest.json"), "wb") as fh:
            fh.write(
                canonical_json_bytes(
                    {
                        "campaign_id": self.campaign_id,
                        "config": self.config.to_dict(),
                        "attestation": self.attestation.compatibility_key(),
                        "attestation_digest": self.attestation.digest(),
                        "init_state_hash": init_state_hash,
                    }
                )
            )
        self._plan_epoch_locked(0)

    def _plan_epoch_locked(self, epoch_id: int) -> None:
        virgin_sha = self.ledger.get_meta("virgin_sha256", "") or ""
        active_corpus = self.ledger.get_active_corpus()
        edge_freq = self.ledger.get_edge_freq()
        tasks, bumped = self.planner.plan_epoch(epoch_id, active_corpus, edge_freq, virgin_sha)
        self.ledger.write_planned_epoch(epoch_id, virgin_sha, tasks, bumped)

    def handle_register(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        worker_id = str(body["worker_id"])
        att = EnvironmentAttestation.from_dict(body["attestation"])
        try:
            self.ledger.register_worker(worker_id, att.worker_hostname, att.digest())
        except ValueError as exc:
            return 409, {"error": str(exc)}
        return 200, {
            "campaign_id": self.campaign_id,
            "config": self.config.to_dict(),
            "attestation_digest": self.attestation.digest(),
        }

    def handle_lease(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if self.determinism_fault:
            return 500, {"status": "FAULT", "error": self.determinism_fault}
        worker_id = str(body["worker_id"])
        status, spec = self.ledger.lease_next_task(worker_id, self.config.lease_ttl_s)
        if status == "OK" and spec is not None:
            return 200, {"status": "OK", "task": spec.to_dict()}
        return 200, {"status": status}

    def handle_heartbeat(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        ok = self.ledger.renew_heartbeat(str(body["worker_id"]), str(body.get("task_id", "")))
        return 200, {"ok": ok}

    def handle_commit(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        res = TaskResult.from_dict(body["result"])
        for d in res.discoveries:
            if not self.cas.has_blob(d.input_sha256):
                return 400, {"error": f"missing CAS blob {d.input_sha256}"}
        try:
            tag, ready = self.ledger.commit_task(res)
        except DeterminismFaultError as exc:
            self.determinism_fault = str(exc)
            return 409, {"error": str(exc)}
        except (KeyError, ValueError) as exc:
            return 400, {"error": str(exc)}

        if ready:
            with self.barrier_lock:
                if self.ledger.has_open_epoch(res.epoch_id):
                    _, _, done = self.merger.merge_epoch(res.epoch_id)
                    if done:
                        if self.afl_export_dir:
                            self.merger.export_afl_dir(
                                self.afl_export_dir, time.time() - self.start_time
                            )
                        self.done_event.set()
                    else:
                        self._plan_epoch_locked(res.epoch_id + 1)

        return 200, {"status": tag, "epoch_closed": ready}


def make_handler_class(coord: CoordinatorState):
    class CoordinatorHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _read_body(self) -> bytes:
            n = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(n) if n > 0 else b""

        def _send_json(self, code: int, obj: Any) -> None:
            raw = canonical_json_bytes(obj)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, code: int, data: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/v1/status":
                self._send_json(200, coord.ledger.get_status_summary())
                return
            if self.path == "/v1/config":
                self._send_json(200, coord.config.to_dict())
                return
            if self.path.startswith("/v1/blob/"):
                digest = self.path[len("/v1/blob/") :].strip("/")
                try:
                    data = coord.cas.get_bytes(digest)
                    self._send_bytes(200, data)
                except FileNotFoundError:
                    self._send_json(404, {"error": "blob not found"})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            self._send_json(404, {"error": "not found"})

        def do_PUT(self) -> None:  # noqa: N802
            if self.path.startswith("/v1/blob/"):
                digest = self.path[len("/v1/blob/") :].strip("/")
                raw = self._read_body()
                try:
                    stored = coord.cas.put_bytes(raw, expected_sha256=digest)
                    self._send_json(200, {"sha256": stored})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            raw = self._read_body()
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception as exc:
                self._send_json(400, {"error": f"invalid json: {exc}"})
                return
            if self.path == "/v1/register":
                code, resp = coord.handle_register(body)
                self._send_json(code, resp)
            elif self.path == "/v1/lease":
                code, resp = coord.handle_lease(body)
                self._send_json(code, resp)
            elif self.path == "/v1/heartbeat":
                code, resp = coord.handle_heartbeat(body)
                self._send_json(code, resp)
            elif self.path == "/v1/commit":
                code, resp = coord.handle_commit(body)
                self._send_json(code, resp)
            else:
                self._send_json(404, {"error": "not found"})

    return CoordinatorHandler


class CoordinatorHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def start_coordinator_server(
    coord: CoordinatorState, host: str, port: int
) -> CoordinatorHTTPServer:
    srv = CoordinatorHTTPServer((host, port), make_handler_class(coord))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv
