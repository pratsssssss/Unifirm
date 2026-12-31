"""Stateless BSP Worker Agent pulling leases over offline HTTP/JSON + CAS."""

import http.client
import json
import os
import shutil
import threading
import time
import urllib.parse
from typing import Any

from ..adapter.pipeline_adapter import build_attestation, execute_task, resolve_paths
from ..common.cas import ContentAddressedStore
from ..common.schemas import CampaignConfig, TaskSpec


class CoordinatorClient:
    """Stdlib HTTP/1.1 client with exponential backoff retry for offline LAN."""

    def __init__(self, base_url: str, timeout_s: float = 30.0):
        u = urllib.parse.urlparse(base_url)
        self.host = u.hostname or "127.0.0.1"
        self.port = u.port or 8080
        self.timeout_s = timeout_s

    def _req(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        retries: int = 5,
    ) -> tuple[int, bytes]:
        delay = 0.25
        last_exc: Exception | None = None
        for attempt in range(retries):
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_s)
            try:
                conn.request(method, path, body=body, headers=headers or {})
                resp = conn.getresponse()
                data = resp.read()
                return resp.status, data
            except (OSError, http.client.HTTPException) as exc:
                last_exc = exc
                if attempt + 1 < retries:
                    time.sleep(delay)
                    delay = min(4.0, delay * 2.0)
            finally:
                conn.close()
        raise ConnectionError(f"HTTP {method} {path} failed after {retries} retries: {last_exc}")

    def post_json(self, path: str, obj: Any, retries: int = 5) -> tuple[int, dict[str, Any]]:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        code, data = self._req(
            "POST", path, body=raw, headers={"Content-Type": "application/json"}, retries=retries
        )
        return code, json.loads(data.decode("utf-8"))

    def get_blob(self, digest: str) -> bytes:
        code, data = self._req("GET", f"/v1/blob/{digest}")
        if code != 200:
            raise RuntimeError(f"GET /v1/blob/{digest} -> HTTP {code}")
        return data

    def put_blob(self, digest: str, data: bytes) -> None:
        code, _ = self._req(
            "PUT",
            f"/v1/blob/{digest}",
            body=data,
            headers={"Content-Type": "application/octet-stream"},
        )
        if code != 200:
            raise RuntimeError(f"PUT /v1/blob/{digest} -> HTTP {code}")


class HeartbeatLoop:
    """Periodic background lease heartbeat while a task runs."""

    def __init__(self, client: CoordinatorClient, worker_id: str, task_id: str, interval_s: float):
        self.client = client
        self.worker_id = worker_id
        self.task_id = task_id
        self.interval_s = max(1.0, interval_s)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._stop.wait(self.interval_s):
            try:
                self.client.post_json(
                    "/v1/heartbeat",
                    {"worker_id": self.worker_id, "task_id": self.task_id},
                    retries=2,
                )
            except Exception:
                pass

    def __enter__(self) -> "HeartbeatLoop":
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)


def run_worker_agent(
    coordinator_url: str,
    worker_id: str,
    core_dir: str,
    rootfs_dir: str | None = None,
    cache_dir: str = "/tmp/dispatch_cache",
    sandbox_root: str = "/tmp/dispatch_workers",
    override_paths: dict[str, str] | None = None,
) -> int:
    """Register with Coordinator, execute leased BSP tasks, and exit cleanly on completion."""
    client = CoordinatorClient(coordinator_url)
    cas = ContentAddressedStore(cache_dir)
    os.makedirs(sandbox_root, exist_ok=True)
    paths = resolve_paths(core_dir, rootfs_dir=rootfs_dir)
    if override_paths:
        paths.update(override_paths)

    for _ in range(30):
        try:
            code, _ = client._req("GET", "/v1/status", retries=1)
            if code == 200:
                break
        except Exception:
            pass
        time.sleep(0.25)

    code, cfg_bytes = client._req("GET", "/v1/config")
    if code != 200:
        raise RuntimeError(f"failed to fetch /v1/config: HTTP {code}")
    config = CampaignConfig.from_dict(json.loads(cfg_bytes.decode("utf-8")))

    grammar_path = paths["dispatch_grammar"]
    sinks_path = paths["dispatch_sinks"]
    dict_path = paths["dispatch_dict"]
    if config.grammar_sha256:
        if not cas.has_blob(config.grammar_sha256):
            cas.put_bytes(client.get_blob(config.grammar_sha256), config.grammar_sha256)
        grammar_path = cas.blob_path(config.grammar_sha256)
    if config.sinks_sha256:
        if not cas.has_blob(config.sinks_sha256):
            cas.put_bytes(client.get_blob(config.sinks_sha256), config.sinks_sha256)
        sinks_path = cas.blob_path(config.sinks_sha256)
    if config.dict_sha256:
        if not cas.has_blob(config.dict_sha256):
            cas.put_bytes(client.get_blob(config.dict_sha256), config.dict_sha256)
        dict_path = cas.blob_path(config.dict_sha256)

    att = build_attestation(paths, config, override_paths=override_paths)
    reg_code, reg_resp = client.post_json(
        "/v1/register",
        {"worker_id": worker_id, "attestation": att.to_dict()},
    )
    if reg_code != 200:
        raise RuntimeError(f"worker registration rejected ({reg_code}): {reg_resp}")

    saw_work_or_wait = False
    while True:
        try:
            l_code, l_resp = client.post_json("/v1/lease", {"worker_id": worker_id})
        except ConnectionError:
            if saw_work_or_wait:
                # Coordinator shut down cleanly right after barrier completion
                return 0
            raise
        if l_code != 200:
            raise RuntimeError(f"lease error ({l_code}): {l_resp}")
        status = l_resp.get("status")
        if status == "CAMPAIGN_DONE":
            return 0
        if status == "WAIT_BARRIER":
            saw_work_or_wait = True
            time.sleep(0.15)
            continue
        if status != "OK":
            raise RuntimeError(f"unexpected lease status: {l_resp}")

        saw_work_or_wait = True
        spec = TaskSpec.from_dict(l_resp["task"])
        for digest in (spec.parent_seed_sha256, spec.virgin_map_sha256, *spec.splice_seed_sha256s):
            if digest and not cas.has_blob(digest):
                cas.put_bytes(client.get_blob(digest), digest)

        splice_dir = os.path.join(sandbox_root, f"splice_{worker_id}_{spec.epoch_id}")
        os.makedirs(splice_dir, exist_ok=True)
        try:
            for sh in spec.splice_seed_sha256s:
                dst = os.path.join(splice_dir, sh)
                if not os.path.exists(dst):
                    src = cas.blob_path(sh)
                    try:
                        os.link(src, dst)
                    except OSError:
                        shutil.copyfile(src, dst)

            hb_interval = max(1.5, config.lease_ttl_s / 4.0)
            with HeartbeatLoop(client, worker_id, spec.task_id, hb_interval):
                result, blobs = execute_task(
                    spec=spec,
                    config=config,
                    attestation=att,
                    paths=paths,
                    seed_file=cas.blob_path(spec.parent_seed_sha256),
                    virgin_file=cas.blob_path(spec.virgin_map_sha256),
                    splice_dir=splice_dir,
                    sandbox_root=sandbox_root,
                    mutator_path=paths["dispatch_mutator"],
                    grammar_path=grammar_path,
                    sinks_path=sinks_path,
                    dict_path=dict_path,
                )

            for bhash, bdata in blobs.items():
                cas.put_bytes(bdata, bhash)
                client.put_blob(bhash, bdata)

            c_code, c_resp = client.post_json(
                "/v1/commit", {"result": result.to_dict()}, retries=8
            )
            if c_code != 200:
                raise RuntimeError(f"commit rejected ({c_code}): {c_resp}")
        finally:
            for fn in os.listdir(splice_dir):
                try:
                    os.unlink(os.path.join(splice_dir, fn))
                except OSError:
                    pass
            try:
                os.rmdir(splice_dir)
            except OSError:
                pass
