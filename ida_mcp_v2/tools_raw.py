"""Load and verify private raw-image snapshots through the IDALib manager."""

import hashlib
import os
from pathlib import Path
from unittest.mock import patch

from .tools_sweep import _address


RAW_OPEN_METHOD = "ida_mcp_v2/open_raw"
DEFAULT_MAX_RAW_BYTES = 1 << 20
RAW_ADDRESS_LIMIT = 1 << 36
RAW_PROCESSOR = "metapc"


def validate_raw_limit(max_raw_bytes: int) -> int:
    if type(max_raw_bytes) is not int or max_raw_bytes <= 0:
        raise ValueError("max_raw_bytes must be a positive integer")
    return max_raw_bytes


def _validate_raw_size(size: int, max_raw_bytes: int) -> None:
    if size > max_raw_bytes:
        raise ValueError(
            f"raw input exceeds max_raw_bytes={max_raw_bytes} bytes; input is not truncated"
        )


def read_raw_bytes(path: str | Path, max_raw_bytes: int = DEFAULT_MAX_RAW_BYTES) -> bytes:
    """Read the complete input within the cap, rejecting observed concurrent changes."""
    validate_raw_limit(max_raw_bytes)
    with Path(path).open("rb") as source:
        before = os.fstat(source.fileno())
        _validate_raw_size(before.st_size, max_raw_bytes)
        data = bytearray()
        # A small fixed read size also supports caps larger than a platform read() count.
        while len(data) <= max_raw_bytes:
            block = source.read(min(65536, max_raw_bytes + 1 - len(data)))
            if not block:
                break
            data.extend(block)
        after = os.fstat(source.fileno())
    _validate_raw_size(max(len(data), after.st_size), max_raw_bytes)
    if (before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns or
            len(data) != after.st_size):
        raise ValueError("raw input changed while being read")
    return bytes(data)


def raw_request(path: str, arch: str, bits: int, base: str, entry: str | None) -> tuple[Path, int, int | None]:
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        raise ValueError("path must be a nonempty file path")
    if arch != "x86_64" or type(bits) is not int or bits != 64:
        raise ValueError("raw open requires arch='x86_64' and bits=64")
    base_ea = _address(base, "base")
    if base_ea % 16 or base_ea >= RAW_ADDRESS_LIMIT:
        raise ValueError("base must be 16-byte aligned and below 2^36")
    entry_ea = None if entry is None else _address(entry, "entry")
    if entry_ea is not None and not base_ea <= entry_ea < RAW_ADDRESS_LIMIT:
        raise ValueError("entry must be an absolute address within the raw mapping")
    return Path(path).resolve(strict=True), base_ea, entry_ea


def validate_raw_extent(data: bytes, base: int, entry: int | None,
                        max_raw_bytes: int = DEFAULT_MAX_RAW_BYTES) -> None:
    validate_raw_limit(max_raw_bytes)
    _validate_raw_size(len(data), max_raw_bytes)
    if not data:
        raise ValueError("raw input must contain at least 1 byte")
    if base + len(data) > RAW_ADDRESS_LIMIT:
        raise ValueError("raw mapping must end at or below 2^36")
    if entry is not None and not base <= entry < base + len(data):
        raise ValueError("entry must be an absolute address within the raw mapping")


def raw_mapping(size: int, base: int, entry: int | None) -> dict:
    return {"start": hex(base), "end": hex(base + size), "base": hex(base), "size": size,
            "arch": "x86_64", "processor": RAW_PROCESSOR, "bits": 64, "segment_count": 1,
            "entry": None if entry is None else hex(entry)}


def _verify_mapping(data: bytes, base: int, entry: int | None) -> dict:
    import ida_bytes
    import ida_ida
    import ida_segment

    end = base + len(data)
    if ida_segment.get_segm_qty() != 1 or ida_ida.inf_get_procname() != RAW_PROCESSOR:
        raise RuntimeError("raw open must have one segment and the metapc processor")
    segment = ida_segment.getnseg(0)
    if segment is None or (segment.start_ea, segment.end_ea) != (base, end):
        raise RuntimeError("raw segment does not match the requested address and byte extent")
    if not ida_ida.inf_is_64bit():
        ida_ida.inf_set_app_bitness(64)
    ida_segment.set_segm_addressing(segment, 2)
    segment = ida_segment.getnseg(0)
    if (ida_segment.get_segm_qty() != 1 or segment is None or
            (segment.start_ea, segment.end_ea, segment.bitness) != (base, end, 2) or
            not ida_ida.inf_is_64bit()):
        raise RuntimeError("raw segment or database addressing failed 64-bit readback")

    for offset in range(0, len(data), 65536):
        expected = data[offset:offset + 65536]
        result = ida_bytes.get_bytes_and_mask(base + offset, len(expected))
        required = (1 << len(expected)) - 1
        if (not result or result[0] != expected or
                int.from_bytes(result[1], "little") & required != required):
            raise RuntimeError(f"loaded bytes differ from the staged input at block {base + offset:#x}")

    if entry is not None:
        ida_ida.inf_set_start_ea(entry)
        if ida_ida.inf_get_start_ea() != entry:
            raise RuntimeError("IDA did not record the requested entry address")
    return raw_mapping(len(data), base, entry)


def install_raw_open(worker, max_raw_bytes: int = DEFAULT_MAX_RAW_BYTES) -> None:
    """Install a worker RPC that is separate from public MCP tools."""
    validate_raw_limit(max_raw_bytes)
    from ida_pro_mcp import idalib_session_manager

    def open_raw(input_path: str, session_id: str, base: int, entry: int | None, sha256: str) -> dict:
        if worker._PUMP.active and not worker._PUMP.on_main_thread():
            return worker._PUMP.submit(
                lambda: open_raw(input_path, session_id, base, entry, sha256), label=RAW_OPEN_METHOD
            )

        staged = Path(input_path)
        data = read_raw_bytes(staged, max_raw_bytes)
        validate_raw_extent(data, base, entry, max_raw_bytes)
        if hashlib.sha256(data).hexdigest() != sha256:
            raise RuntimeError("raw staging SHA-256 changed before open")

        idapro = idalib_session_manager.idapro
        if not callable(getattr(idapro, "open_database", None)):
            raise RuntimeError("installed IDALib does not provide open_database")
        original = idapro.open_database
        loader_args = f"-Tbinary -p{RAW_PROCESSOR} -b{base // 16:x}"

        invoked = []

        def open_database(path, run_auto_analysis):
            if Path(path) != staged or run_auto_analysis:
                raise RuntimeError("raw loader received a different input or analysis mode")
            invoked.append(Path(path))
            try:
                return original(path, run_auto_analysis, loader_args)
            except TypeError as exc:
                raise RuntimeError("installed IDALib does not accept raw loader arguments") from exc

        # The pinned manager invokes idapro.open_database with no CLI argument slot.
        # Adapt only its one open, keeping activation and worker lifecycle upstream.
        with patch.object(idapro, "open_database", open_database):
            opened = worker.idb_open(input_path, False, False, False, 600, session_id)
        # The patch cannot prove the loader ran if the manager calls a copy bound at import time.
        # Require the wrapper to have been invoked; a raw session opened without it is not a raw session.
        if not invoked:
            raise RuntimeError("raw loader was not invoked: the manager called a different open_database")
        if not opened.get("success") or opened.get("session", {}).get("session_id") != session_id:
            raise RuntimeError(opened.get("error", "IDALib did not open the staged session"))
        try:
            mapping = _verify_mapping(data, base, entry)
        except BaseException:
            # Never leave a half-verified session published to the supervisor.
            close = getattr(worker, "idb_close", None)
            if callable(close):
                try:
                    close(session_id, False)
                except Exception:
                    pass
            raise
        return {"session": opened["session"], "mapping": mapping, "loader_invoked": True}

    worker.MCP_SERVER.registry.methods[RAW_OPEN_METHOD] = open_raw
