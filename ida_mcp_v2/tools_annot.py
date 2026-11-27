"""Portable address annotations; xrefs are exported as observations only."""

import json
import time


def _write_annotations(stream, provenance, rows) -> dict:
    stream.write(b'{"schema":"ida-mcp-v2.annotations/2","provenance":')
    stream.write(json.dumps(provenance, separators=(",", ":")).encode("ascii"))
    stream.write(b',"annotations":[\n')
    counts = {key: 0 for key in ("rows", "names", "comments", "types", "xrefs", "functions", "data_items", "stack_variables")}
    for row in rows:
        if counts["rows"]:
            stream.write(b",\n")
        stream.write(json.dumps(row, separators=(",", ":")).encode("ascii"))
        counts["rows"] += 1
        counts["names"] += int("name" in row)
        counts["comments"] += len(row.get("comments", ()))
        counts["types"] += int("type" in row)
        counts["xrefs"] += len(row.get("xrefs", ()))
        counts["functions"] += int("function" in row)
        counts["data_items"] += int("data_item" in row)
        counts["stack_variables"] += len(row.get("stack_variables", ()))
    stream.write(b"\n]}\n")
    return counts


def export_annotations(database: str, out_path: str, *, session: dict | None = None) -> dict:
    """Export names, comments, types, xrefs, function extents, data and stack names.

    Visit defined item heads and named addresses across the active database.
    Return artifact metadata and counts. Pass a basename for out_path.
    """
    from collections.abc import Iterator
    from heapq import merge
    from itertools import groupby
    import ida_bytes
    import ida_funcs
    import ida_ida
    import idaapi
    import idautils
    import idc
    from ida_pro_mcp.ida_mcp.sync import get_tool_deadline
    from .server import session_provenance
    from .tools_export import artifact_store

    start, end = ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea()
    provenance = session_provenance(database, start, end, session=session)
    deadline = get_tool_deadline()
    names = dict(idautils.Names())
    unavailable = set()
    get_func = getattr(ida_funcs, "get_func", None)
    data_apis = ("get_full_flags", "is_data", "get_item_size")
    can_read_data = all(callable(getattr(ida_bytes, name, None)) for name in data_apis) and hasattr(ida_bytes, "DT_TYPE")
    if not callable(get_func):
        unavailable.add("ida_funcs.get_func is unavailable; function and stack records omitted")
    if not can_read_data:
        unavailable.add("IDA data-item kind or size APIs are unavailable; data-item records omitted")

    def segment_heads() -> Iterator[int]:
        for address in sorted(idautils.Segments()):
            segment = idaapi.getseg(address)
            if segment:
                yield from idautils.Heads(segment.start_ea, segment.end_ea)

    def rows() -> Iterator[dict]:
        for index, (address, _) in enumerate(groupby(merge(segment_heads(), sorted(names)))):
            if index % 256 == 0 and deadline is not None and time.monotonic() > deadline:
                raise TimeoutError("Annotation export exceeded its tool deadline.")
            row = {"address": hex(address)}
            function = get_func(address) if callable(get_func) else None
            if function and function.start_ea == address:
                row["function"] = {"end": hex(function.end_ea)}
                try:
                    _, members = _frame_members(function)
                    stack_variables = [
                        {"offset_bits": member.offset, "name": member.name}
                        for member in members if member.name and not member.is_gap()
                    ]
                    if stack_variables:
                        row["stack_variables"] = stack_variables
                except (ImportError, AttributeError, RuntimeError):
                    unavailable.add("IDA typed frame APIs or frame details unavailable for one or more functions")
            if can_read_data:
                flags = ida_bytes.get_full_flags(address)
                if ida_bytes.is_data(flags):
                    row["data_item"] = {"flags": flags & ida_bytes.DT_TYPE, "size": ida_bytes.get_item_size(address)}
            if address in names:
                row["name"] = names[address]
            comments = {}
            for key, repeatable in (("regular", False), ("repeatable", True)):
                comment = ida_bytes.get_cmt(address, repeatable)
                if comment:
                    comments[key] = comment
            if comments:
                row["comments"] = comments
            declaration = idc.get_type(address)
            if declaration:
                row["type"] = declaration
            xrefs = [{"to": hex(ref.to), "type": ref.type} for ref in idautils.XrefsFrom(address, 0)]
            if xrefs:
                row["xrefs"] = sorted(xrefs, key=lambda ref: (int(ref["to"], 16), ref["type"]))
            if len(row) > 1:
                yield row

    def produce(stream):
        return _write_annotations(stream, provenance, rows())

    receipt = artifact_store().publish(out_path, produce, provenance=provenance)
    return {**receipt, "unavailable": sorted(unavailable)}


def _frame_members(function):
    """Return the IDA 9 typed frame and members (offsets are measured in bits)."""
    import ida_typeinf

    frame = _api(function, "get_frame_object")()
    if frame is None:
        return None, ()
    members = ida_typeinf.udt_type_data_t()
    if not _api(frame, "get_udt_details")(members):
        raise RuntimeError("IDA did not return details for the typed stack frame.")
    return frame, members


def _api(module, name):
    function = getattr(module, name, None)
    if not callable(function):
        raise RuntimeError(f"This IDA installation does not expose {getattr(module, '__name__', type(module).__name__)}.{name}.")
    return function


def import_annotations(database: str, artifact_id: str | None = None, path: str | None = None,
                       conflict: str = "error", dry_run: bool = False, *, session: dict | None = None) -> dict:
    """Import a /1 or /2 annotation bundle for the active IDB's recorded SHA-256.

    Exactly one of artifact_id (published basename) and path (worker-local JSON)
    is required. Addresses are absolute; rebasing is not performed. error preflights
    all records and blocks every write if any conflict or malformed record exists.
    skip preserves conflicting existing values; overwrite attempts supported setters
    without deleting functions, frames or items. Failures are isolated per field,
    not rolled back. dry_run reports would-apply as applied with dry_run=true and
    performs no setters. Existing equal values are unchanged. Xrefs are informational
    and never recreated. Data flags describe IDA item kinds; structure/custom/string
    auxiliary metadata and frame layout creation are not transported.
    """
    from pathlib import Path
    import ida_bytes
    import ida_funcs
    import ida_ida
    import idaapi
    import idc
    from .server import session_provenance
    from .tools_export import artifact_store

    if (artifact_id is None) == (path is None):
        raise ValueError("Specify exactly one of artifact_id and path.")
    if conflict not in ("error", "skip", "overwrite"):
        raise ValueError("conflict must be error, skip or overwrite.")
    if type(dry_run) is not bool:
        raise ValueError("dry_run must be a boolean.")
    if artifact_id is not None:
        bundle = artifact_store().read_json(artifact_id)
    else:
        with Path(path).open("r", encoding="utf-8") as source:
            bundle = json.load(source)
    if not isinstance(bundle, dict) or bundle.get("schema") not in (
        "ida-mcp-v2.annotations/1", "ida-mcp-v2.annotations/2",
    ) or not isinstance(bundle.get("annotations"), list):
        raise ValueError("Unsupported annotation bundle schema.")
    start, end = ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea()
    provenance = session_provenance(database, start, end, session=session)
    supplied = bundle.get("provenance")
    if not isinstance(supplied, dict) or supplied.get("input_sha256") != provenance["input_sha256"]:
        raise ValueError("Annotation input SHA-256 does not match the active database.")

    records = []
    pending = []
    seen = set()

    def plan(index, address, kind, desired, getter, setter, *, key=None):
        record = {"row": index, "address": hex(address), "kind": kind}
        if key is not None:
            record["key"] = key
        records.append(record)
        identity = (address, kind, key)
        try:
            if identity in seen:
                raise ValueError("Duplicate target field in bundle.")
            seen.add(identity)
            current = getter()
            if current == desired:
                record["status"] = "unchanged"
            elif current is not None and current != "" and conflict != "overwrite":
                record.update(status="conflict", reason="Existing value differs.")
            else:
                record["status"] = "applied"
                pending.append((record, setter, getter, desired))
        except Exception as error:
            record.update(status="failed", reason=str(error))

    def address_value(value):
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise ValueError("Addresses must be integers or hexadecimal strings.")
        return int(value, 0) if isinstance(value, str) else value

    def text(value):
        if not isinstance(value, str) or "\x00" in value:
            raise ValueError("Annotation values must be strings without NUL characters.")
        return value

    ignored_xrefs = 0
    for index, row in enumerate(bundle["annotations"]):
        try:
            if not isinstance(row, dict):
                raise ValueError("An annotation row must be an object.")
            address = address_value(row["address"])
            segment = _api(idaapi, "getseg")(address)
            if not start <= address < end or not segment:
                raise ValueError("Annotation address is outside a mapped segment.")
            ignored_xrefs += len(row.get("xrefs", ()))
            if "function" in row:
                target_end = address_value(row["function"]["end"])
                if not address < target_end <= min(end, segment.end_ea):
                    raise ValueError("Function boundaries must stay in the mapped segment.")
                def get_boundary(a=address):
                    function = _api(ida_funcs, "get_func")(a)
                    return (function.start_ea, function.end_ea) if function else None
                def set_boundary(a=address, e=target_end):
                    function = _api(ida_funcs, "get_func")(a)
                    if function and function.start_ea != a:
                        raise ValueError("Cannot replace a containing function.")
                    return (_api(ida_funcs, "set_func_end")(a, e) if function
                            else _api(ida_funcs, "add_func")(a, e))
                plan(index, address, "function", (address, target_end), get_boundary, set_boundary)
            if "data_item" in row:
                item = row["data_item"]
                flags, size = item["flags"], item["size"]
                if type(flags) is not int or type(size) is not int or size <= 0 or flags < 0:
                    raise ValueError("Data item flags and positive size must be integers.")
                if address + size > segment.end_ea or flags & ~ida_bytes.DT_TYPE:
                    raise ValueError("Invalid data item kind or extent.")
                def get_data(a=address):
                    f = _api(ida_bytes, "get_full_flags")(a)
                    if _api(ida_bytes, "is_data")(f):
                        return (f & ida_bytes.DT_TYPE, _api(ida_bytes, "get_item_size")(a))
                    if not _api(ida_bytes, "is_unknown")(f):
                        return "existing non-data item"
                    return None
                plan(index, address, "data_item", (flags, size), get_data,
                     lambda a=address, f=flags, s=size: _api(ida_bytes, "create_data")(
                         a, f | ida_bytes.FF_DATA, s, idaapi.BADADDR))
            if "name" in row:
                name = text(row["name"])
                plan(index, address, "name", name,
                     lambda a=address: _api(idc, "get_name")(a) or None,
                     lambda a=address, n=name: _api(idc, "set_name")(a, n))
            for kind, value in row.get("comments", {}).items():
                if kind not in ("regular", "repeatable"):
                    raise ValueError("Unknown comment kind.")
                value = text(value)
                repeatable = kind == "repeatable"
                plan(index, address, "comment", value,
                     lambda a=address, r=repeatable: _api(ida_bytes, "get_cmt")(a, r) or None,
                     lambda a=address, r=repeatable, v=value: _api(ida_bytes, "set_cmt")(a, v, r), key=kind)
            if "type" in row:
                declaration = text(row["type"])
                plan(index, address, "type", declaration,
                     lambda a=address: _api(idc, "get_type")(a) or None,
                     lambda a=address, v=declaration: _api(idc, "SetType")(a, v))
            for variable in row.get("stack_variables", ()):
                offset, name = variable["offset_bits"], text(variable["name"])
                if type(offset) is not int or offset < 0:
                    raise ValueError("Stack member offsets must be non-negative bit offsets.")
                def member(a=address, o=offset):
                    function = _api(ida_funcs, "get_func")(a)
                    if not function or function.start_ea != a:
                        raise ValueError("Stack naming requires an existing function and frame.")
                    frame, members = _frame_members(function)
                    for member_index, entry in enumerate(members):
                        if entry.offset == o and not entry.is_gap():
                            return frame, member_index, entry.name
                    raise ValueError("The target stack member does not exist.")
                def rename(m=member, n=name):
                    frame, member_index, _ = m()
                    return _api(frame, "rename_udm")(member_index, n) == 0
                plan(index, address, "stack_variable", name, lambda m=member: m()[2], rename, key=offset)
        except Exception as error:
            records.append({"row": index, "kind": "row", "status": "failed", "reason": str(error)})

    blocked = conflict == "error" and any(r["status"] in ("conflict", "failed") for r in records)
    if blocked:
        for record, _, _, _ in pending:
            record.update(status="conflict", reason="Bundle blocked by error conflict policy; no writes performed.")
    elif not dry_run:
        for record, setter, getter, desired in pending:
            try:
                if not setter():
                    raise RuntimeError("IDA rejected the annotation setter.")
                if getter() != desired:
                    raise RuntimeError("IDA annotation readback differs from the requested value.")
            except Exception as error:
                record.update(status="failed", reason=str(error))
    totals = {status: sum(record["status"] == status for record in records)
              for status in ("applied", "unchanged", "conflict", "failed")}
    return {"database": database, "dry_run": dry_run, "conflict": conflict, "blocked": blocked,
            "input_sha256": provenance["input_sha256"], "records": records,
            "totals": {**totals, "records": len(records)}, "ignored_xrefs": ignored_xrefs}
