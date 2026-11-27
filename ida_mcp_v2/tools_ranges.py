"""Bounded static IDB edits with a shared, mutation-free decoder preflight."""

import json
import re
import uuid

from .tools_export import artifact_store
from .tools_sweep import parse_range


MAX_RANGE_BYTES = 65536
INLINE_RESULT_BYTES = 32768


def _validated_range(start, end):
    start, end = parse_range(start, end)
    if end - start > MAX_RANGE_BYTES:
        raise ValueError(f"range exceeds {MAX_RANGE_BYTES} bytes; split the range")
    return start, end


def plan_code_range(start, end, read_bytes, decode, item_at, require_existing=False):
    """Plan whole instructions without IDA imports or writes.

    Callbacks return exact bytes (or None), a decoded length (or zero), and
    (kind, item_end), where kind is unknown, code, tail or data. Existing code
    must consist of a matching head followed by tails. The result is suitable
    for synthetic tests; a failed plan never authorizes any writes.
    """
    start, end = _validated_range(start, end)
    items = []
    ea = start
    while ea < end:
        reason = None
        try:
            size = decode(ea)
            if type(size) is not int or size <= 0:
                reason = "undecodable"
            elif size > end - ea:
                reason = "crosses_end"
            else:
                raw = read_bytes(ea, size)
                if raw is None or len(raw) != size:
                    reason = "unreadable_instruction"
                else:
                    kind, item_end = item_at(ea)
                    existing = kind == "code" and item_end == ea + size
                    if existing:
                        if any(item_at(pos)[0] != "tail" for pos in range(ea + 1, ea + size)):
                            reason = "inconsistent_existing_instruction"
                    elif require_existing:
                        reason = "existing_code_required"
                    elif any(item_at(pos)[0] != "unknown" for pos in range(ea, ea + size)):
                        reason = "overlap"
                    if reason is None:
                        items.append({"address": hex(ea), "size": size,
                                      "bytes": raw.hex(), "existing": existing})
        except Exception as exc:
            reason = f"preflight_error: {exc}"
        if reason is not None:
            return {"ok": False, "items": items, "first_failed_address": hex(ea),
                    "error": reason}
        ea += size
    return {"ok": True, "items": items, "first_failed_address": None}


def _backend():
    import ida_bytes
    import ida_ua

    def read_bytes(ea, size):
        pair = ida_bytes.get_bytes_and_mask(ea, size)
        if pair is None:
            return None
        data, mask = pair
        if int.from_bytes(mask, "little") & ((1 << size) - 1) != (1 << size) - 1:
            return None
        return data

    def decode(ea):
        return ida_ua.decode_insn(ida_ua.insn_t(), ea)

    def item_at(ea):
        flags = ida_bytes.get_full_flags(ea)
        if ida_bytes.is_tail(flags):
            kind = "tail"
        elif ida_bytes.is_code(flags):
            kind = "code"
        elif ida_bytes.is_unknown(flags):
            kind = "unknown"
        else:
            kind = "data"
        return kind, ida_bytes.get_item_end(ea)

    return read_bytes, decode, item_at


def _result(database, start, end, plan):
    return {"database": database, "start": hex(start), "end": hex(end), "preflight_ok": plan["ok"],
            "items": [], "applied": 0, "already": 0, "failed": 0,
            "new_code_bytes": 0, "applied_bytes": 0,
            "first_failed_address": plan["first_failed_address"]}


def publish_large_code_result(result):
    """Keep the full per-item report available when it exceeds the inline budget."""
    payload = json.dumps(result, separators=(",", ":")).encode("utf-8")
    if len(payload) <= INLINE_RESULT_BYTES:
        return result
    name = f"code-range-{uuid.uuid4().hex}.json"
    summary = {key: value for key, value in result.items() if key != "items"}

    def write(output):
        output.write(payload)
        return {"rows": len(result["items"])}

    try:
        receipt = artifact_store().publish(name, write, provenance={"database": result["database"]})
    except (ValueError, OSError, RuntimeError) as exc:
        return {**result, "artifact_error": str(exc)}
    return {**summary, "artifact_id": name, "artifact": receipt}


def v2_define_code_range(database: str, start: str, end: str, dry_run: bool = False) -> dict:
    """Define whole instructions in [start, end), at most 64 KiB.

    Preflight rejects unreadable bytes, undecodable instructions and overlaps
    before any write. Dry run uses the same decoder and reports planned heads.
    A native failure stops application and reports its exact verified prefix.
    Bytes are never patched and existing matching heads are left unchanged.
    """
    if type(dry_run) is not bool:
        raise ValueError("dry_run must be a boolean")
    start_ea, end_ea = _validated_range(start, end)
    read_bytes, decode, item_at = _backend()
    plan = plan_code_range(start_ea, end_ea, read_bytes, decode, item_at)
    result = _result(database, start_ea, end_ea, plan)
    result.update(dry_run=dry_run, planned_new_code_bytes=sum(
        item["size"] for item in plan["items"] if not item["existing"]),
        planned_new_heads=sum(not item["existing"] for item in plan["items"]),
        verified_coverage_bytes=0, underlying_changed_bytes=0)
    if not plan["ok"]:
        result.update(error=plan["error"], failed=1)
        result["items"] = [{"address": plan["first_failed_address"], "status": "failed",
                            "error": plan["error"]}]
        return result
    import ida_ua

    for item in plan["items"]:
        ea, size = int(item["address"], 16), item["size"]
        row = {"address": item["address"], "size": size}
        try:
            if dry_run:
                row["status"] = "already" if item["existing"] else "planned"
            else:
                current = plan_code_range(ea, ea + size, read_bytes, decode, item_at)
                if not current["ok"] or current["items"][0]["bytes"] != item["bytes"]:
                    raise RuntimeError("instruction state changed after preflight")
                if current["items"][0]["existing"]:
                    row["status"] = "already"
                else:
                    native_size = ida_ua.create_insn(ea)
                    verified = plan_code_range(ea, ea + size, read_bytes, decode, item_at, True)
                    if not verified["ok"] or verified["items"][0]["bytes"] != item["bytes"]:
                        raise RuntimeError(f"create_insn returned {native_size}; instruction verification failed")
                    row["status"] = "applied"
                    if native_size != size:
                        row["native_return"] = native_size
                result["verified_coverage_bytes"] += size
            if row["status"] in ("applied", "already"):
                result[row["status"]] += 1
        except Exception as exc:
            row.update(status="failed", error=str(exc))
            result.update(failed=1, first_failed_address=hex(ea), error=str(exc))
        result["items"].append(row)
        if row["status"] == "failed":
            break
    result["unprocessed"] = len(plan["items"]) - len(result["items"])
    if not dry_run:
        changed = 0
        new_code = 0
        for item in plan["items"]:
            ea, size = int(item["address"], 16), item["size"]
            try:
                current_bytes = read_bytes(ea, size)
                if current_bytes is None or len(current_bytes) != size:
                    raise RuntimeError("post-apply bytes unreadable")
                changed += sum(a != b for a, b in zip(bytes.fromhex(item["bytes"]), current_bytes))
                if not item["existing"]:
                    for pos in range(ea, ea + size):
                        kind, _ = item_at(pos)
                        if kind == "code" or (kind == "tail" and
                                               item_at(_item_head(pos))[0] == "code"):
                            new_code += 1
            except Exception as exc:
                result["postcheck_error"] = str(exc)
                result["underlying_changed_bytes"] = None
                result["new_code_bytes"] = None
                break
        else:
            result["underlying_changed_bytes"] = changed
            result["new_code_bytes"] = new_code
        # `new_code_bytes` counts bytes recognised as code after the apply over the whole plan, which
        # includes planned items that failed or were never reached. `applied_bytes` must count only the
        # items we actually created, or a partial run over-reports what changed.
        applied = 0
        for row_item, plan_item in zip(result["items"], plan["items"]):
            if row_item.get("status") == "applied":
                applied += int(plan_item["size"])
        result["applied_bytes"] = applied
        result["applied_bytes_source"] = "sum of items with status=applied"
    return result


def _item_head(ea):
    import ida_bytes

    return ida_bytes.get_item_head(ea)


def v2_define_func_range(database: str, start: str, end: str, prefix: str | None = None) -> dict:
    """Create one function with explicit [start, end) bounds on existing code.

    Require contiguous code heads and no overlapping function chunks. Identical
    bounds are idempotent. An optional identifier prefix names the function
    prefix + lowercase hexadecimal start, without silently resolving collisions.
    """
    if prefix is not None and (not isinstance(prefix, str) or
                               re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", prefix) is None):
        raise ValueError("prefix must be an identifier of 1 to 128 ASCII characters")
    start_ea, end_ea = _validated_range(start, end)
    read_bytes, decode, item_at = _backend()
    plan = plan_code_range(start_ea, end_ea, read_bytes, decode, item_at, True)
    result = _result(database, start_ea, end_ea, plan)
    result["functions_created"] = 0
    row = {"address": hex(start_ea), "start": hex(start_ea), "end": hex(end_ea)}
    result["items"] = [row]
    import ida_funcs
    import ida_idaapi
    import ida_name

    try:
        if not plan["ok"]:
            raise ValueError(plan["error"])
        existing = ida_funcs.get_func(start_ea)
        identical = existing is not None and existing.start_ea == start_ea and existing.end_ea == end_ea
        for ea in range(start_ea, end_ea):
            chunk = ida_funcs.get_fchunk(ea)
            if chunk is not None and not (identical and chunk.start_ea == start_ea and chunk.end_ea == end_ea):
                result.update(preflight_ok=False, first_failed_address=hex(ea))
                raise ValueError("overlapping function chunk or different existing bounds")
        target_name = f"{prefix}{start_ea:x}" if prefix is not None else None
        if target_name is not None:
            owner = ida_name.get_name_ea(ida_idaapi.BADADDR, target_name)
            if owner not in (ida_idaapi.BADADDR, start_ea):
                result["preflight_ok"] = False
                raise ValueError("requested function name is already in use")
        if not identical:
            success = ida_funcs.add_func(start_ea, end_ea)
            actual = ida_funcs.get_func(start_ea)
            if actual is not None:
                row.update(actual_start=hex(actual.start_ea), actual_end=hex(actual.end_ea))
            if not success or actual is None or actual.start_ea != start_ea or actual.end_ea != end_ea:
                raise RuntimeError("add_func refused or returned different bounds")
            result["functions_created"] = 1
        row["status"] = "already" if identical else "applied"
        result[row["status"]] = 1
        if target_name is not None:
            if ida_name.get_name(start_ea) == target_name:
                row["name_status"] = "already"
            elif ida_name.set_name(start_ea, target_name, ida_name.SN_CHECK):
                if ida_name.get_name(start_ea) != target_name:
                    raise RuntimeError("function name verification failed")
                row["name_status"] = "applied"
            else:
                raise RuntimeError("set_name refused; function creation remains applied")
            row["name"] = target_name
    except Exception as exc:
        if "status" in row:
            row["function_status"] = row["status"]
        row.update(status="failed", error=str(exc))
        result.update(failed=1, error=str(exc))
        if result["first_failed_address"] is None:
            result["first_failed_address"] = hex(start_ea)
    return result
