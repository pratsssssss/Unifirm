"""SHA-256 Content-Addressed Store (CAS) with atomic verify-on-write."""

import os
import tempfile
from typing import Optional

from .hashing import sha256_bytes


class ContentAddressedStore:
    """Immutable content-addressed blob store keyed by lowercase SHA-256."""

    def __init__(self, root_dir: str):
        self.root_dir = os.path.abspath(root_dir)
        self.base = os.path.join(self.root_dir, "sha256")
        os.makedirs(self.base, exist_ok=True)

    def blob_path(self, digest: str) -> str:
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"invalid sha256 digest: {digest!r}")
        return os.path.join(self.base, digest[:2], digest)

    def has_blob(self, digest: str) -> bool:
        return os.path.isfile(self.blob_path(digest))

    def put_bytes(self, data: bytes, expected_sha256: Optional[str] = None) -> str:
        digest = sha256_bytes(data)
        if expected_sha256 and digest != expected_sha256:
            raise ValueError(
                f"CAS hash mismatch: expected {expected_sha256}, got {digest}"
            )
        dst = self.blob_path(digest)
        if os.path.isfile(dst):
            return digest
        parent = os.path.dirname(dst)
        os.makedirs(parent, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=parent, prefix=".tmp_")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, dst)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return digest

    def put_file(self, path: str) -> str:
        with open(path, "rb") as fh:
            return self.put_bytes(fh.read())

    def get_bytes(self, digest: str) -> bytes:
        path = self.blob_path(digest)
        with open(path, "rb") as fh:
            data = fh.read()
        actual = sha256_bytes(data)
        if actual != digest:
            raise IOError(f"corrupt CAS blob {digest}: actual {actual}")
        return data

    def export_to(self, digest: str, dst_path: str) -> str:
        data = self.get_bytes(digest)
        os.makedirs(os.path.dirname(os.path.abspath(dst_path)), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(dst_path)), prefix=".exp_")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
            os.replace(tmp, dst_path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return dst_path
