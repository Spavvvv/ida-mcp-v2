"""Read-only byte inventory for an active IDA database."""

import json
import re
import time
from typing import TypedDict


_MAX_EA = (1 << 64) - 1
_MAX_JSON_INTEGER = 1 << 53
MAX_SWEEP_BYTES = 1 << 20
MAX_PAGE_BYTES = 4096
_MAX_PAGE_JSON_CHARS = 42_000
_ADDRESS = re.compile(r"(?:0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})")
_ROW_COUNTS = {"INSN": "insn_rows", "RAW": "raw_rows", "DATA": "data_rows"}


class DataSpan(TypedDict):
    start: str | int
    end: str | int


def _address(value: int | str, label: str) -> int:
    if type(value) is int and value > _MAX_JSON_INTEGER:
        raise ValueError(f"{label} exceeds 2^53 as an integer; pass a hex string")
    if isinstance(value, str) and _ADDRESS.fullmatch(value):
        value = int(value, 16 if value.lower().startswith("0x") else 10)
    if type(value) is not int or not 0 <= value <= _MAX_EA:
        raise ValueError(f"{label} must be an unsigned 64-bit address in decimal or 0x notation")
    return value


def parse_range(start: int | str, end: int | str) -> tuple[int, int]:
    """Validate the bounds of a nonempty, half-open byte range."""
    start_ea = _address(start, "start")
    end_ea = _address(end, "end")
    if start_ea >= end_ea:
        raise ValueError("start must be less than end")
    return start_ea, end_ea


def _data_spans(
    data: list[DataSpan] | None, start: int, end: int
) -> list[tuple[int, int]]:
    if data is None:
        return []
    if not isinstance(data, list):
        raise ValueError("data must be an array of spans with start and end")

    spans = []
    for index, span in enumerate(data):
        if not isinstance(span, dict) or span.keys() != {"start", "end"}:
            raise ValueError(f"data[{index}] must contain start and end")
        left = _address(span["start"], f"data[{index}].start")
        right = _address(span["end"], f"data[{index}].end")
        if not start <= left < right <= end:
            raise ValueError(f"data[{index}] must be nonempty and within [start, end)")
        spans.append((left, right))

    spans.sort()
    if any(right > next_left for (_, right), (next_left, _) in zip(spans, spans[1:])):
        raise ValueError("data spans must not overlap")
    return spans


def _iter_rows(start, end, read_bytes, decode, render, data=(), max_data_bytes=None):
    spans = iter(data)
    data_start, data_end = next(spans, (end, end))
    ea = start
    while ea < end:
        if ea == data_start:
            size = data_end - data_start
            row = {"address": hex(ea), "size": size, "kind": "DATA", "bytes": None}
            if max_data_bytes is not None and size > max_data_bytes:
                row["bytes_omitted"] = True
            else:
                raw = read_bytes(ea, size)
                if raw is not None and len(raw) == size:
                    row["bytes"] = raw.hex()
                else:
                    row["reason"] = "unreadable_data"
            yield row
            ea = data_end
            data_start, data_end = next(spans, (end, end))
            continue

        remaining = data_start - ea
        first = read_bytes(ea, 1)
        decoded = decode(ea) if first is not None and len(first) == 1 else None
        size = decoded[0] if decoded else 0
        raw = first if size == 1 else None
        if 1 < size <= remaining:
            raw = read_bytes(ea, size)

        if raw is not None and len(raw) == size:
            yield {
                "address": hex(ea),
                "size": size,
                "kind": "INSN",
                "bytes": raw.hex(),
                "text": render(ea) or decoded[1],
            }
            ea += size
            continue

        if first is None or len(first) != 1:
            reason = "no_byte"
            first = None
        elif not size:
            reason = "undecodable"
        elif size > remaining:
            reason = "crosses_data" if data_start < end else "crosses_end"
        else:
            reason = "unreadable_instruction"
        yield {
            "address": hex(ea),
            "size": 1,
            "kind": "RAW",
            "bytes": first.hex() if first is not None else None,
            "reason": reason,
        }
        ea += 1


def _ida_rows(start: int, end: int, data=(), max_data_bytes=None):
    import ida_bytes
    import ida_lines
    import ida_ua

    def decode(ea):
        insn = ida_ua.insn_t()
        size = ida_ua.decode_insn(insn, ea)
        if size <= 0:
            return None
        try:
            mnemonic = insn.get_canon_mnem() or ""
        except Exception:
            mnemonic = ""
        return size, mnemonic

    def render(ea):
        line = ida_lines.generate_disasm_line(ea, ida_lines.GENDSM_FORCE_CODE)
        return ida_lines.tag_remove(line).strip() if line else ""

    def read_bytes(ea, size):
        result = ida_bytes.get_bytes_and_mask(ea, size)
        if result is None:
            return None
        chunk, mask = result
        # The SDK bitmap uses bit n as bitmap[n / 8] & (1 << (n & 7)).
        # IDAPython forwards that bitmap from get_bytes with (size + 7) / 8 bytes.
        required = (1 << size) - 1
        if (int.from_bytes(mask, "little") & required) != required:
            return None
        return chunk

    return _iter_rows(start, end, read_bytes, decode, render, data, max_data_bytes)


def sweep_range(
    database: str, start: str | int, end: str | int, out_path: str, format: str = "jsonl",
    data: list[DataSpan] | None = None, *, session: dict | None = None,
) -> dict:
    """Export a read-only linear inventory of instructions, RAW bytes, and DATA.

    The range and DATA spans are half-open. End is exclusive, so the highest
    uint64 address cannot be covered. Pass addresses above 2^53 as hex strings.
    Use a simple artifact filename for out_path. JSONL has one row for each
    instruction, RAW byte (including unreadable addresses), or declared DATA span.
    Each call covers at most 1 MiB.
    """
    started = time.monotonic()
    if format != "jsonl":
        raise ValueError("format must be jsonl")
    start_ea, end_ea = parse_range(start, end)
    size = end_ea - start_ea
    if size > MAX_SWEEP_BYTES:
        raise ValueError(f"sweep range exceeds {MAX_SWEEP_BYTES} bytes; split the range")
    spans = _data_spans(data, start_ea, end_ea)

    from ida_pro_mcp.ida_mcp.sync import _get_tool_timeout_seconds
    from .server import session_provenance
    from .tools_export import artifact_store

    # Use the configured upstream budget and start it at tool entry. The
    # upstream deadline is thread-local to its synchronization wrapper.
    timeout = _get_tool_timeout_seconds()
    deadline = started + timeout if timeout > 0 else None
    provenance = session_provenance(database, start_ea, end_ea, session=session)

    def check_deadline(address):
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError(f"Sweep exceeded its tool deadline at {address}.")

    def produce(stream):
        counts = dict.fromkeys(_ROW_COUNTS.values(), 0)
        check_deadline(hex(start_ea))
        for row in _ida_rows(start_ea, end_ea, spans):
            check_deadline(row["address"])
            stream.write((json.dumps(row, separators=(",", ":")) + "\n").encode("ascii"))
            counts[_ROW_COUNTS[row["kind"]]] += 1
        check_deadline(hex(end_ea))
        return {"bytes": size, "rows": sum(counts.values()), **counts}

    return artifact_store().publish(out_path, produce, provenance=provenance)


def disasm_range(
    database: str, start: str | int, end: str | int, page_bytes: int = 128,
    data: list[DataSpan] | None = None, *, session: dict | None = None,
) -> dict:
    """Read one page of linear disassembly of [start, end) without changing the IDB.

    End is exclusive, so the highest uint64 address cannot be covered. Pass
    addresses above 2^53 as hex strings. Set page_bytes to 1–4096. A first
    instruction or DATA span may exceed that target so the row stays whole.
    Large DATA rows omit byte contents to fit the inline limit. Use sweep_range
    to export their complete bytes. To continue, pass next_start as start, reuse
    end, and drop DATA spans ending at or before next_start. A null cursor marks
    the final page.
    """
    if type(page_bytes) is not int or not 1 <= page_bytes <= MAX_PAGE_BYTES:
        raise ValueError(f"page_bytes must be an integer from 1 to {MAX_PAGE_BYTES}")
    start_ea, end_ea = parse_range(start, end)
    spans = _data_spans(data, start_ea, end_ea)

    from .server import session_provenance

    result = {
        "bytes": 0,
        "rows": [],
        **dict.fromkeys(_ROW_COUNTS.values(), 0),
        "next_start": hex(start_ea),
        "provenance": session_provenance(database, start_ea, end_ea, session=session),
    }
    cursor = start_ea
    json_chars = len(json.dumps(result)) + 64
    # Each byte is two hex characters. Reserve space for the DATA row metadata.
    max_data_bytes = max(0, (_MAX_PAGE_JSON_CHARS - json_chars - 128) // 2)
    byte_target = min(start_ea + page_bytes, end_ea)
    for row in _ida_rows(start_ea, end_ea, spans, max_data_bytes):
        size = row["size"]
        row_chars = len(json.dumps(row)) + 2
        if json_chars + row_chars > _MAX_PAGE_JSON_CHARS:
            if not result["rows"]:
                raise ValueError("the first row exceeds the inline response limit; use sweep_range")
            break
        if result["rows"] and cursor + size > byte_target:
            break
        result["rows"].append(row)
        result[_ROW_COUNTS[row["kind"]]] += 1
        cursor += size
        json_chars += row_chars
        if cursor >= byte_target:
            break

    result["bytes"] = cursor - start_ea
    result["next_start"] = hex(cursor) if cursor < end_ea else None
    return result
