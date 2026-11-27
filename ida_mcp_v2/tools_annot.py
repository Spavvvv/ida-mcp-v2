"""Export address annotations from an active IDA database to JSON."""

import json
import time


def _write_annotations(stream, provenance, rows) -> dict:
    stream.write(b'{"schema":"ida-mcp-v2.annotations/1","provenance":')
    stream.write(json.dumps(provenance, separators=(",", ":")).encode("ascii"))
    stream.write(b',"annotations":[\n')
    counts = {"rows": 0, "names": 0, "comments": 0, "types": 0, "xrefs": 0}
    for row in rows:
        if counts["rows"]:
            stream.write(b",\n")
        stream.write(json.dumps(row, separators=(",", ":")).encode("ascii"))
        counts["rows"] += 1
        counts["names"] += int("name" in row)
        counts["comments"] += len(row.get("comments", ()))
        counts["types"] += int("type" in row)
        counts["xrefs"] += len(row.get("xrefs", ()))
    stream.write(b"\n]}\n")
    return counts


def export_annotations(database: str, out_path: str, *, session: dict | None = None) -> dict:
    """Export names, address comments, declared types and outgoing xrefs to JSON.

    Visit defined item heads and named addresses across the active database.
    Return artifact metadata and counts. Pass a basename for out_path.
    """
    from collections.abc import Iterator
    from heapq import merge
    from itertools import groupby
    import ida_bytes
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

    return artifact_store().publish(out_path, produce, provenance=provenance)
