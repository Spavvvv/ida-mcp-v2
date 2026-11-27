"""Worker-independent, bounded retrieval of durable analysis artifacts."""

import base64
import os
from typing import Any

from .tools_export import (
    MAX_LIST_LIMIT,
    _open_member,
    _require_directory,
    _sha256_stream,
    _validate_name,
    _validate_page,
    artifact_store,
)


MAX_READ_BYTES = 16_384


def safe_artifact_name(name: str) -> str:
    """Require a portable basename, excluding traversal, device names and streams.

    Artifact IDs are names within the configured artifact store, never host paths.
    Publishers can use this helper before calling ArtifactStore.publish().
    """
    return _validate_name(name)


def _file_identity(stat):
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def _verified_digest(path, identity, expected):
    """Rehash on every read.

    A cache keyed on stat identity is not safe on Windows: `st_ctime_ns` is the creation time, so a payload
    rewritten in place at the same size and with its modification time restored keeps the identity and would be
    served under the old digest. Reading costs one pass; trusting a stale digest costs the evidence.
    """
    with _open_member(path) as payload:
        if _file_identity(os.fstat(payload.fileno())) != identity:
            raise ValueError("Artifact changed before verification.")
        digest = _sha256_stream(payload)
        if _file_identity(os.fstat(payload.fileno())) != identity or digest != expected:
            raise ValueError("Artifact digest mismatch or concurrent modification.")
    return digest


def v2_artifact_list() -> dict[str, Any]:
    """List all committed artifacts, including IDs, byte lengths and hashes.

    The persistent store is independent of IDA workers. Store pages are combined
    into one complete listing, with no caller pagination parameters.
    """
    store = artifact_store()
    artifacts = {}
    errors = {}
    offset = 0
    while True:
        page = store.list(offset=offset, limit=MAX_LIST_LIMIT)
        for item in page["artifacts"]:
            artifacts[item["name"]] = {"artifact_id": item["name"], **item}
        for error in page["errors"]:
            errors[error["name"]] = error
        if page["next_offset"] is None:
            break
        offset = page["next_offset"]
    return {
        "artifacts": [artifacts[name] for name in sorted(artifacts)],
        "errors": [errors[name] for name in sorted(errors)],
        "count": len(artifacts),
        "total": len(artifacts),
        "next_offset": None,
    }


def v2_artifact_read(
    artifact_id: str, offset: int = 0, max_bytes: int = MAX_READ_BYTES
) -> dict[str, Any]:
    """Read at most 16 KiB of an artifact as base64, verifying its full SHA-256.

    Follow next_offset until null. SHA-256 always describes the complete file,
    including the final page. An offset equal to the size returns an empty final
    page; offsets beyond the end and zero-length page requests are rejected.
    """
    artifact_id = safe_artifact_name(artifact_id)
    _validate_page(offset, max_bytes, MAX_READ_BYTES)
    store = artifact_store()
    store._prepare_root()
    destination = store.root / artifact_id
    _require_directory(destination)
    metadata = store._metadata(artifact_id)
    total = metadata["artifact_bytes"]
    if offset > total:
        raise ValueError("Offset exceeds the artifact length.")

    with _open_member(destination / "payload") as payload:
        info = os.fstat(payload.fileno())
        if info.st_size != total:
            raise ValueError("Artifact length differs from its manifest.")
        identity = _file_identity(info)
        _verified_digest(destination / "payload", identity, metadata["sha256"])
        payload.seek(offset)
        length = min(total - offset, max_bytes)
        chunk = payload.read(length)
        if len(chunk) != length or _file_identity(os.fstat(payload.fileno())) != identity:
            raise ValueError("Artifact changed during the read.")

    end_offset = offset + len(chunk)
    return {
        **metadata,
        "artifact_id": artifact_id,
        "offset": offset,
        "chunk_bytes": len(chunk),
        "total_bytes": total,
        "next_offset": end_offset if end_offset < total else None,
        "encoding": "base64",
        "content_base64": base64.b64encode(chunk).decode("ascii"),
    }


def artifact_list() -> dict[str, Any]:
    """Alias for v2_artifact_list with the same complete, unpaginated result."""
    return v2_artifact_list()


def artifact_get(
    artifact_id: str, offset: int = 0, max_bytes: int = MAX_READ_BYTES
) -> dict[str, Any]:
    """Alias for v2_artifact_read with the same bounded, verified base64 result."""
    return v2_artifact_read(artifact_id=artifact_id, offset=offset, max_bytes=max_bytes)
