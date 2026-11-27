"""Publish analysis results as immutable artifacts and retrieve bounded pages."""

import base64
import errno
import hashlib
import json
import logging
import math
import os
import re
import shutil
import stat
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, BinaryIO


ARTIFACT_ROOT_ENV = "IDA_MCP_V2_ARTIFACT_ROOT"
DEFAULT_CHUNK_BYTES = 8192
MAX_CHUNK_BYTES = 12288
DEFAULT_LIST_LIMIT = 25
MAX_LIST_LIMIT = 50
MAX_MANIFEST_BYTES = 8192
MANIFEST_SCHEMA_VERSION = 1
STALE_STAGE_MAX_AGE_SECONDS = 24 * 60 * 60
_STAGE_PREFIX = ".stage-"
_STAGE_LOCK = ".lease"
_STORE_LOCK = ".store-lock"
_FILE_OPEN_FLAGS = getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
_LOGGER = logging.getLogger(__name__)
_configured_artifact_root: Path | None = None
_artifact_inventory: Callable[[], str] | None = None
_ARTIFACT_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,94}[A-Za-z0-9_-])?\Z")
_DEVICE_NAME = re.compile(r"(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])\Z", re.IGNORECASE)
_SHA256 = re.compile(r"[a-f0-9]{64}\Z")
_RESERVED_FIELDS = {
    "name",
    "sha256",
    "artifact_bytes",
    "provenance",
    "schema_version",
    "tool_inventory_sha256",
    "status",
    "offset",
    "next_offset",
    "content_base64",
}


def _validate_name(name: str) -> str:
    if not isinstance(name, str) or not _ARTIFACT_NAME.fullmatch(name):
        raise ValueError("Use a single artifact basename of up to 96 ASCII characters.")
    if _DEVICE_NAME.fullmatch(name.split(".", 1)[0]):
        raise ValueError("Windows device names are reserved.")
    return name


def _validate_page(offset: int, limit: int, max_limit: int, *, min_limit: int = 1) -> None:
    if type(offset) is not int or offset < 0:
        raise ValueError("Offset must be a non-negative integer.")
    if type(limit) is not int or not min_limit <= limit <= max_limit:
        raise ValueError(f"Limit must be an integer between {min_limit} and {max_limit}.")


def _is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _require_directory(path: Path, expected: os.stat_result | None = None) -> os.stat_result:
    info = path.lstat()
    if _is_link(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"Expected an ordinary directory at {path}.")
    if expected is not None and not os.path.samestat(expected, info):
        raise ValueError(f"Directory changed at {path}.")
    return info


def _require_file(info: os.stat_result) -> None:
    if _is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Artifact members must be ordinary files with a single link.")


def _open_member(path: Path, *, writable: bool = False) -> BinaryIO:
    directory = _require_directory(path.parent)
    expected = path.lstat()
    _require_file(expected)
    access = os.O_RDWR if writable else os.O_RDONLY
    descriptor = os.open(path, access | _FILE_OPEN_FLAGS | getattr(os, "O_NONBLOCK", 0))
    try:
        actual = os.fstat(descriptor)
        _require_file(actual)
        if not os.path.samestat(expected, actual):
            raise ValueError("An artifact member changed while opening it.")
        _require_directory(path.parent, directory)
        return os.fdopen(descriptor, "r+b" if writable else "rb")
    except BaseException:
        os.close(descriptor)
        raise


def _sha256_stream(stream: BinaryIO) -> str:
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(256 * 1024), b""):
        digest.update(block)
    return digest.hexdigest()


def _open_lock(path: Path) -> BinaryIO:
    try:
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | _FILE_OPEN_FLAGS, 0o600)
    except FileExistsError:
        return _open_member(path, writable=True)
    return os.fdopen(descriptor, "r+b")


def _try_lock(handle: BinaryIO) -> bool:
    try:
        if os.name == "nt":
            import msvcrt

            os.lseek(handle.fileno(), 0, os.SEEK_SET)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        if error.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
            return False
        raise
    return True


def _stage_size(path: Path) -> int:
    total = 0
    directories = [path]
    while directories:
        directory = directories.pop()
        _require_directory(directory)
        for member in directory.iterdir():
            info = member.lstat()
            if stat.S_ISDIR(info.st_mode) and not _is_link(info):
                directories.append(member)
            else:
                _require_file(info)
                total += info.st_size
    return total


def _sync_directory(path: Path) -> None:
    if os.name != "nt":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


class ArtifactStore:
    """An artifact root whose public entries contain a payload and its manifest."""

    def __init__(self, root: Path, *, tool_inventory: Callable[[], str] | None = None):
        root = Path(root)
        if (
            not root.is_absolute()
            or root == Path(root.anchor)
            or root.drive.startswith("\\\\")
            or ".." in root.parts
        ):
            raise ValueError("The artifact root must be an absolute local directory below a volume root.")
        parent = root.parent.resolve()
        if parent.drive.startswith("\\\\"):
            raise ValueError("The artifact root must resolve to a local directory.")
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.root = parent / root.name
        try:
            self.root.mkdir(mode=0o700)
        except FileExistsError:
            pass
        self._root_info = _require_directory(self.root)
        self._tool_inventory = tool_inventory
        self._prepare_root()

    def _check_root(self) -> None:
        _require_directory(self.root, self._root_info)

    def _prepare_root(self) -> None:
        self.cleanup_stale_stages(max_age_seconds=STALE_STAGE_MAX_AGE_SECONDS)

    @contextmanager
    def _locked_root(self) -> Iterator[None]:
        self._check_root()
        with _open_lock(self.root / _STORE_LOCK) as lock:
            while not _try_lock(lock):
                time.sleep(0.02)
            self._check_root()
            yield

    def cleanup_stale_stages(self, *, max_age_seconds: float = STALE_STAGE_MAX_AGE_SECONDS) -> dict[str, Any]:
        """Remove expired, unlocked staging directories and report the reclaimed bytes."""
        if type(max_age_seconds) not in (int, float) or not math.isfinite(max_age_seconds) or max_age_seconds < 0:
            raise ValueError("Maximum stage age must be non-negative and finite.")
        self._check_root()
        cutoff = time.time() - max_age_seconds
        paths = [path for path in self.root.iterdir() if path.name.startswith(_STAGE_PREFIX)]
        removed = []
        errors = []
        if paths:
            with self._locked_root():
                for path in sorted(paths):
                    try:
                        info = path.lstat()
                        if info.st_mtime > cutoff:
                            continue
                        _require_directory(path, info)
                        if self._active_stage(path):
                            continue
                        size = _stage_size(path)
                        self._check_root()
                        _require_directory(path, info)
                        shutil.rmtree(path)
                    except FileNotFoundError:
                        continue
                    except (OSError, ValueError, RecursionError) as error:
                        errors.append({"name": path.name, "error": str(error)})
                    else:
                        removed.append({"name": path.name, "bytes": size})
                        _LOGGER.info("Reclaimed %d bytes from stale artifact stage %s.", size, path.name)
        removed_bytes = sum(item["bytes"] for item in removed)
        return {"removed": removed, "removed_bytes": removed_bytes, "errors": errors}

    def _active_stage(self, path: Path) -> bool:
        _require_directory(path)
        try:
            with _open_member(path / _STAGE_LOCK, writable=True) as lease:
                return not _try_lock(lease)
        except FileNotFoundError:
            return False

    def _check_case_collision(self, name: str) -> None:
        folded = name.casefold()
        for path in self.root.iterdir():
            existing = path.name
            if existing != name and existing.casefold() == folded:
                raise FileExistsError(f"An artifact named {existing!r} differs from {name!r} only in case.")
            if not existing.startswith(_STAGE_PREFIX):
                continue
            reserved, separator, _ = existing[len(_STAGE_PREFIX) :].rpartition(".")
            if separator and reserved != name and reserved.casefold() == folded:
                if self._active_stage(path):
                    raise FileExistsError(f"An active publication named {reserved!r} differs from {name!r} only in case.")

    @contextmanager
    def _staging_directory(self, name: str) -> Iterator[Path]:
        temporary = None
        info = None
        lease = None
        try:
            with self._locked_root():
                self._check_case_collision(name)
                destination = self.root / name
                try:
                    _require_directory(destination)
                except FileNotFoundError:
                    pass
                else:
                    _require_file((destination / "manifest.json").lstat())
                    _require_file((destination / "payload").lstat())
                temporary = Path(tempfile.mkdtemp(dir=self.root, prefix=f"{_STAGE_PREFIX}{name}."))
                info = _require_directory(temporary)
                lease = _open_lock(temporary / _STAGE_LOCK)
                if not _try_lock(lease):
                    raise OSError("Could not reserve the artifact staging directory.")
            yield temporary
        finally:
            if lease is not None:
                lease.close()
            if temporary is not None:
                with self._locked_root():
                    try:
                        _require_directory(temporary, info)
                    except FileNotFoundError:
                        pass
                    else:
                        shutil.rmtree(temporary)

    def _existing_publication(self, name: str, digest: str, size: int) -> dict[str, Any]:
        existing = self._metadata(name)
        version = existing.get("schema_version", 1)
        if version == MANIFEST_SCHEMA_VERSION and existing["sha256"] == digest and existing["artifact_bytes"] == size:
            with _open_member(self.root / name / "payload") as payload:
                if _sha256_stream(payload) == digest:
                    return {**existing, "status": "skipped"}
        raise FileExistsError(f"An artifact with different content or schema version already uses {name!r}.")

    def _commit_stage(self, stage: Path, stage_info: os.stat_result, metadata: dict[str, Any]) -> dict[str, Any]:
        name = metadata["name"]
        destination = self.root / name
        with self._locked_root():
            self._check_case_collision(name)
            _require_directory(stage.parent)
            _require_directory(stage, stage_info)
            _require_file((stage / "payload").lstat())
            _require_file((stage / "manifest.json").lstat())
            try:
                destination.lstat()
            except FileNotFoundError:
                try:
                    stage.rename(destination)
                except OSError:
                    # A publisher that predates directory locking may have committed this name.
                    if not os.path.lexists(destination):
                        raise
                else:
                    _sync_directory(self.root)
                    return {**metadata, "status": "applied"}
            return self._existing_publication(name, metadata["sha256"], metadata["artifact_bytes"])

    def publish(
        self,
        name: str,
        producer: Callable[[BinaryIO], dict[str, int]],
        *,
        provenance: dict[str, Any],
    ) -> dict[str, Any]:
        """Publish completed output and reuse an identical previously published artifact."""
        name = _validate_name(name)
        if not isinstance(provenance, dict):
            raise ValueError("Provenance must be a JSON object.")
        inventory_sha256 = self._tool_inventory() if self._tool_inventory is not None else None
        if self._tool_inventory is not None and (
            not isinstance(inventory_sha256, str) or not _SHA256.fullmatch(inventory_sha256)
        ):
            raise ValueError("Tool inventory must be a lowercase SHA-256 digest.")
        self._prepare_root()
        with self._staging_directory(name) as temporary:
            stage = temporary / "complete"
            stage.mkdir(mode=0o700)
            stage_info = _require_directory(stage)
            with (stage / "payload").open("x+b") as output:
                counts = producer(output)
                if not isinstance(counts, dict) or any(
                    not isinstance(key, str) or key in _RESERVED_FIELDS or type(count) is not int or count < 0
                    for key, count in counts.items()
                ):
                    raise ValueError("The producer must return non-negative integer counts with distinct field names.")
                output.flush()
                os.fsync(output.fileno())
                artifact_bytes = os.fstat(output.fileno()).st_size
                output.seek(0)
                digest = _sha256_stream(output)

            metadata = {
                "bytes": artifact_bytes,
                **counts,
                "name": name,
                "artifact_bytes": artifact_bytes,
                "sha256": digest,
                "provenance": provenance,
                "schema_version": MANIFEST_SCHEMA_VERSION,
            }
            if inventory_sha256 is not None:
                metadata["tool_inventory_sha256"] = inventory_sha256
            encoded = json.dumps(metadata, sort_keys=True, allow_nan=False, separators=(",", ":")).encode("ascii")
            if len(encoded) > MAX_MANIFEST_BYTES:
                raise ValueError("The artifact manifest exceeds the size limit.")
            metadata = json.loads(encoded)
            self._check_root()
            _require_directory(temporary)
            _require_directory(stage, stage_info)
            with (stage / "manifest.json").open("xb") as manifest:
                manifest.write(encoded)
                manifest.flush()
                os.fsync(manifest.fileno())
            _sync_directory(stage)
            return self._commit_stage(stage, stage_info, metadata)

    def _metadata(self, name: str) -> dict[str, Any]:
        directory = self.root / name
        _require_directory(directory)
        with _open_member(directory / "manifest.json") as manifest:
            encoded = manifest.read(MAX_MANIFEST_BYTES + 1)
        if len(encoded) > MAX_MANIFEST_BYTES:
            raise ValueError("The artifact manifest exceeds the size limit.")
        data = json.loads(encoded)
        version = data.get("schema_version", 1) if isinstance(data, dict) else None
        if (
            not isinstance(data, dict)
            or data.get("name") != name
            or type(version) is not int
            or version < 1
            or type(data.get("artifact_bytes")) is not int
            or data["artifact_bytes"] < 0
            or not isinstance(data.get("sha256"), str)
            or not _SHA256.fullmatch(data["sha256"])
            or not isinstance(data.get("provenance"), dict)
            or ("tool_inventory_sha256" in data and (
                not isinstance(data["tool_inventory_sha256"], str)
                or not _SHA256.fullmatch(data["tool_inventory_sha256"])
            ))
        ):
            raise ValueError("The artifact manifest is invalid.")
        return data

    def get(self, name: str, *, offset: int = 0, limit: int = DEFAULT_CHUNK_BYTES) -> dict[str, Any]:
        """Read a bounded chunk of artifact content and return its manifest."""
        name = _validate_name(name)
        _validate_page(offset, limit, MAX_CHUNK_BYTES, min_limit=0)
        self._prepare_root()
        metadata = self._metadata(name)
        total = metadata["artifact_bytes"]
        if offset > total:
            raise ValueError("Offset exceeds the artifact length.")
        with _open_member(self.root / name / "payload") as payload:
            if os.fstat(payload.fileno()).st_size != total:
                raise ValueError("Artifact length differs from its manifest.")
            payload.seek(offset)
            chunk = payload.read(limit)
        end = offset + len(chunk)
        return {
            **metadata,
            "offset": offset,
            "next_offset": end if limit and end < total else None,
            "content_base64": base64.b64encode(chunk).decode("ascii"),
        }

    @contextmanager
    def open_verified(self, name: str) -> Iterator[tuple[dict[str, Any], BinaryIO]]:
        """Read a committed payload from the same descriptor used to verify it."""
        name = _validate_name(name)
        self._check_root()
        metadata = self._metadata(name)
        with _open_member(self.root / name / "payload") as payload:
            before = os.fstat(payload.fileno())
            if before.st_size != metadata["artifact_bytes"]:
                raise ValueError("Artifact length differs from its manifest.")
            if _sha256_stream(payload) != metadata["sha256"]:
                raise ValueError("Artifact digest mismatch.")
            payload.seek(0)
            yield metadata, payload
            after = os.fstat(payload.fileno())
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise ValueError("Artifact payload changed while reading.")

    def read_json(self, name: str) -> Any:
        """Read the JSON document in a verified artifact."""
        with self.open_verified(name) as (_, payload):
            return json.load(payload)

    def list(self, *, offset: int = 0, limit: int = DEFAULT_LIST_LIMIT) -> dict[str, Any]:
        """List a page of artifact entries and report invalid entries on that page."""
        _validate_page(offset, limit, MAX_LIST_LIMIT)
        self._prepare_root()
        names = sorted(
            path.name for path in self.root.iterdir()
            if path.name != _STORE_LOCK and not path.name.startswith(_STAGE_PREFIX)
        )
        page = []
        errors = []
        for name in names[offset : offset + limit]:
            try:
                _validate_name(name)
                metadata = self._metadata(name)
                with _open_member(self.root / name / "payload") as payload:
                    if os.fstat(payload.fileno()).st_size != metadata["artifact_bytes"]:
                        raise ValueError("Artifact length differs from its manifest.")
            except (OSError, ValueError, RecursionError) as error:
                errors.append({"name": name, "error": str(error)})
                continue
            page.append({key: metadata[key] for key in ("name", "artifact_bytes", "sha256")})
        next_offset = offset + len(page) + len(errors)
        return {
            "artifacts": page,
            "errors": errors,
            "total": len(names),
            "next_offset": next_offset if next_offset < len(names) else None,
        }


def configure_artifact_root(root: Path) -> None:
    """Use the root captured by the launcher for subsequent calls in this process."""
    global _configured_artifact_root
    _configured_artifact_root = Path(root)


def configure_artifact_inventory(tool_inventory: Callable[[], str]) -> None:
    """Supply the digest of the public tool inventory for new manifests."""
    global _artifact_inventory
    _artifact_inventory = tool_inventory


def artifact_store() -> ArtifactStore:
    """Use the artifact root configured by the server launcher."""
    if _configured_artifact_root is not None:
        return ArtifactStore(_configured_artifact_root, tool_inventory=_artifact_inventory)
    root = os.environ.get(ARTIFACT_ROOT_ENV)
    if not root:
        raise ValueError(f"Set {ARTIFACT_ROOT_ENV} to an absolute local directory.")
    return ArtifactStore(Path(root), tool_inventory=_artifact_inventory)
