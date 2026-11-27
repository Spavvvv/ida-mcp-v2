"""Read-only function fingerprints and artifact-only, heuristic matching.

Frozen API evidence (relative to ida_pro_95/ida-sdk/src/):
plugins/idapython/python/idautils.py: Functions, Chunks, Heads, CodeRefsFrom,
DataRefsFrom; plugins/idapython/python/idc.py: get_str_type;
plugins/idapython/swig/ua.i: insn_t.get_canon_mnem(); include/ua.hpp:
insn_t, decode_insn, op_t.type/offb/offo and o_* constants;
plugins/idapython/pywraps/py_gdl.py: FlowChart;
plugins/idapython/api-examples/func/list_func_callees.py: get_func,
get_func_name, decode_insn; plugins/idapython/apidoc/ida_bytes.py:
get_bytes_and_mask, get_strlit_contents; tools_annot.py/server.py in this
package: inf_get_min_ea, inf_get_max_ea, inf_get_procname and provenance.

offb is an offset, NOT an encoded width. Never derive a width from dtype.
Only the explicitly recognized x86 scalar encodings below have complete
variable masking. A checked ModRM/SIB parser supports the integer
instruction families listed in _x86_numeric_spans. Everything else fails closed.
"""

import hashlib
import json
import time


SCHEMA = "ida-mcp-v2.fingerprints/1"
MATCH_SCHEMA = "ida-mcp-v2.fingerprint-matches/1"
MASK_POLICY = "x86-checked-integer-encoding-v1"
API_SOURCES = [
    "ida_pro_95/ida-sdk/src/plugins/idapython/python/idautils.py",
    "ida_pro_95/ida-sdk/src/plugins/idapython/python/idc.py",
    "ida_pro_95/ida-sdk/src/plugins/idapython/swig/ua.i",
    "ida_pro_95/ida-sdk/src/include/ua.hpp",
    "ida_pro_95/ida-sdk/src/include/idp.hpp:147",
    "ida_pro_95/ida-sdk/src/plugins/idapython/api_contents.brief:9602",
    "ida_pro_95/ida-sdk/src/plugins/idapython/pywraps/py_gdl.py",
    "ida_pro_95/ida-sdk/src/plugins/idapython/api_contents.brief:6745",
    "ida_pro_95/ida-sdk/src/plugins/idapython/api-examples/func/list_func_callees.py",
    "ida_pro_95/ida-sdk/src/plugins/idapython/apidoc/ida_bytes.py",
]


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _hash(value):
    return hashlib.sha256(value).hexdigest()


def _x86_numeric_spans(raw, bitness):
    """Parse numeric byte spans for the supported x86 instruction encodings.

    This is our byte-layout parser, not a claim that IDA offb carries a width.
    Its output is accepted only when every numeric IDA operand agrees with its
    offset and category. Every byte outside the listed spans is preserved.
    16-bit addressing, VEX/EVEX, moffs, far pointers and unknown opcodes reject.
    """
    n, p, operand16, address_override, rex = len(raw), 0, False, False, 0
    while p < n and raw[p] in (0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65):
        operand16 |= raw[p] == 0x66
        address_override |= raw[p] == 0x67
        p += 1
    if bitness == 32 and address_override:
        return None
    if bitness == 64 and p < n and 0x40 <= raw[p] <= 0x4F:
        rex = raw[p]
        p += 1
    if p >= n:
        return None
    opcode, p = raw[p], p + 1
    # REX.W takes precedence over operand-size override, except that the
    # encoded immediate is still 32 bits in most integer instruction forms.
    scalar = 2 if operand16 and not rex & 8 else 4
    spans, modrm, immediate = [], False, 0
    if opcode in (0xE8, 0xE9):
        immediate = 4 if bitness == 64 else scalar
        category = "address"
    elif opcode == 0xEB or 0x70 <= opcode <= 0x7F or 0xE0 <= opcode <= 0xE3:
        immediate, category = 1, "address"
    elif 0xB0 <= opcode <= 0xB7:
        immediate, category = 1, "immediate"
    elif 0xB8 <= opcode <= 0xBF:
        immediate, category = (8 if rex & 8 else scalar), "immediate"
    elif opcode in (0x68, 0x6A, 0xC2, 0xCA, 0xCD, 0xA8, 0xA9):
        immediate = {0x68: scalar, 0x6A: 1, 0xC2: 2, 0xCA: 2, 0xCD: 1, 0xA8: 1, 0xA9: scalar}[opcode]
        category = "immediate"
    elif opcode <= 0x3D and opcode & 7 in (4, 5):
        immediate, category = (1 if opcode & 7 == 4 else scalar), "immediate"
    elif opcode <= 0x3B and opcode & 7 <= 3:
        modrm = True
    elif opcode in (0x63, 0x69, 0x6B, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x87,
                    0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F,
                    0xC0, 0xC1, 0xC6, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF):
        modrm = True
        immediate = {0x69: scalar, 0x6B: 1, 0x80: 1, 0x81: scalar, 0x83: 1,
                     0xC0: 1, 0xC1: 1, 0xC6: 1, 0xC7: scalar}.get(opcode, 0)
    elif opcode == 0x0F and p < n:
        second, p = raw[p], p + 1
        if 0x80 <= second <= 0x8F:
            immediate, category = (4 if bitness == 64 else scalar), "address"
        elif second in (0x1F, 0xAF, 0xB6, 0xB7, 0xBE, 0xBF, 0xA3, 0xAB, 0xB3, 0xBB,
                         0xB0, 0xB1, 0xC0, 0xC1, 0xBA) or 0x40 <= second <= 0x4F or 0x90 <= second <= 0x9F:
            modrm, immediate = True, (1 if second == 0xBA else 0)
        else:
            return None
    else:
        return None
    if modrm:
        if p >= n:
            return None
        byte, p = raw[p], p + 1
        mod, reg, rm = byte >> 6, (byte >> 3) & 7, byte & 7
        if opcode in (0xF6, 0xF7):
            if reg == 1:
                return None
            immediate = (1 if opcode == 0xF6 else scalar) if reg == 0 else 0
        disp = 1 if mod == 1 else 4 if mod == 2 else 0
        if mod != 3 and rm == 4:
            if p >= n:
                return None
            base, p = raw[p] & 7, p + 1
            if mod == 0 and base == 5:
                disp = 4
        elif mod == 0 and rm == 5:
            disp = 4
        if disp:
            spans.append((p, disp, "address"))
            p += disp
        category = "immediate"
    if immediate:
        spans.append((p, immediate, category))
        p += immediate
    return spans if p == n else None


def _mask_instruction(raw, operands, architecture, bitness):
    """Return bytes, completeness and reason; operands are (type, offb, offo).

    Numeric operand type values are frozen in ua.hpp (0..7). These narrow
    encodings require both byte shape and matching IDA operand metadata.
    Legacy/REX prefixes and integer ModRM/SIB are parsed explicitly. Far
    pointers, 16-bit addressing, VEX/EVEX and embedded bitfields are unsupported.
    Unmasked bytes always retain their original value.
    """
    if architecture != "metapc" or bitness not in (32, 64):
        return raw, False, "unsupported_architecture_or_bitness"
    active = [op for op in operands if op[0] != 0]
    numeric = [op for op in active if op[0] in (2, 4, 5, 6, 7)]
    if any(op[0] > 7 or op[2] != 0 for op in active):
        return raw, False, "processor_specific_or_outer_operand"
    spans = _x86_numeric_spans(raw, bitness)
    if not numeric:
        if spans:
            return raw, False, "operand_metadata_does_not_expose_encoded_span"
        return raw, True, None
    if spans is not None and len(numeric) == len(spans):
        remaining = list(numeric)
        for offset, width, category in spans:
            found = next((op for op in remaining if op[1] == offset and
                          (op[0] == 5 if category == "immediate" else op[0] in (2, 4, 7))), None)
            if found is None:
                break
            remaining.remove(found)
        else:
            masked = bytearray(raw)
            for offset, width, _ in spans:
                masked[offset:offset + width] = b"\0" * width
            return bytes(masked), True, None
    return raw, False, "unverified_numeric_operand_width"


def _deadline_check(deadline):
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("Fingerprint export exceeded its tool deadline.")


def _require(module, names):
    missing = [name for name in names if not callable(getattr(module, name, None))]
    if missing:
        label = getattr(module, "__name__", type(module).__name__)
        raise RuntimeError(f"Required IDA capability unavailable: {label}.{','.join(missing)}")


def _ida_rows(start, end, provenance, deadline):
    import ida_bytes
    import ida_funcs
    import ida_gdl
    import ida_idp
    import ida_ua
    import idautils
    import idc

    for module, names in (
        (ida_bytes, ["get_bytes_and_mask", "get_strlit_contents", "get_full_flags", "is_code"]),
        (ida_funcs, ["get_func", "get_func_name"]),
        (ida_gdl, ["FlowChart"]), (ida_ua, ["insn_t", "decode_insn"]),
        (ida_idp, ["is_call_insn"]),
        (idautils, ["Functions", "Chunks", "Heads", "CodeRefsFrom", "DataRefsFrom"]),
        (idc, ["get_str_type"]),
    ):
        _require(module, names)
    flowchart_flags = getattr(ida_gdl, "FC_NOEXT", None)
    if type(flowchart_flags) is not int:
        raise RuntimeError("Required IDA capability unavailable: ida_gdl.FC_NOEXT")

    def read(ea, size):
        value = ida_bytes.get_bytes_and_mask(ea, size)
        if value is None:
            return None
        raw, mask = value
        if len(raw) != size or int.from_bytes(mask, "little") & ((1 << size) - 1) != (1 << size) - 1:
            return None
        return raw

    # Functions() can repeat entries for scattered chunks. Selection is by
    # entrypoint in [start,end); selected functions include all their chunks.
    for ea in sorted(set(idautils.Functions(start, end))):
        _deadline_check(deadline)
        if not start <= ea < end:
            continue
        func = ida_funcs.get_func(ea)
        if func is None:
            raise RuntimeError(f"Function disappeared at {hex(ea)}")
        raw_hash, masked_hash = hashlib.sha256(), hashlib.sha256()
        mnemonics, reasons, callees, strings = [], set(), set(), {}
        raw_complete, mnemonic_complete = True, True
        chunks = sorted(set(idautils.Chunks(ea)))
        byte_count, covered_bytes = 0, 0
        for left, right in chunks:
            for block_start in range(left, right, 65536):
                _deadline_check(deadline)
                size = min(65536, right - block_start)
                block = read(block_start, size)
                byte_count += size
                if block is None:
                    raw_complete = False
                    reasons.add("unreadable_function_bytes")
                else:
                    raw_hash.update(block)
            cursor = left
            # A full coverage walk prevents data or gaps inside a function
            # from silently disappearing from its raw fingerprint.
            for address in idautils.Heads(left, right):
                _deadline_check(deadline)
                if address < cursor:
                    continue
                if address != cursor:
                    mnemonic_complete = False
                    reasons.add("uncovered_function_bytes")
                if not ida_bytes.is_code(ida_bytes.get_full_flags(address)):
                    mnemonic_complete = False
                    reasons.add("non_instruction_function_item")
                    cursor = address
                    continue
                insn = ida_ua.insn_t()
                size = ida_ua.decode_insn(insn, address)
                if size <= 0 or address + size > right:
                    mnemonic_complete = False
                    reasons.add("undecodable_or_cross_chunk_instruction")
                    cursor = address
                    continue
                raw = read(address, size)
                if raw is None:
                    raw_complete = False
                    reasons.add("unreadable_instruction_bytes")
                else:
                    operands = [(int(op.type), int(op.offb), int(op.offo)) for op in insn.ops]
                    masked, complete, reason = _mask_instruction(
                        raw, operands, provenance["architecture"], provenance["bitness"])
                    masked_hash.update(masked)
                    covered_bytes += size
                    if not complete:
                        reasons.add(reason)
                _require(insn, ["get_canon_mnem"])
                mnemonic = insn.get_canon_mnem()
                if not mnemonic:
                    mnemonic_complete = False
                mnemonics.append(mnemonic or "")
                if ida_idp.is_call_insn(insn):
                    callees.update(idautils.CodeRefsFrom(address, False))
                for target in idautils.DataRefsFrom(address):
                    kind = idc.get_str_type(target)
                    if kind is not None and kind >= 0:
                        text = ida_bytes.get_strlit_contents(target, -1, kind)
                        if text is not None:
                            strings[target] = text.decode("utf-8", "replace")
                cursor = address + size
            if cursor != right:
                mnemonic_complete = False
                reasons.add("uncovered_function_bytes")
        complete = raw_complete and not reasons and bool(chunks)
        yield {
            "schema": SCHEMA, "start_ea": hex(ea), "end_ea": hex(func.end_ea),
            "name": ida_funcs.get_func_name(ea) or "", "chunks": [[hex(a), hex(b)] for a, b in chunks],
            "architecture": provenance["architecture"], "bitness": provenance["bitness"],
            "raw_sha256": raw_hash.hexdigest() if raw_complete and chunks else None,
            "raw_complete": raw_complete and bool(chunks), "bytes": byte_count,
            "masked_raw_sha256": masked_hash.hexdigest() if raw_complete and chunks and covered_bytes == byte_count else None,
            "mask_complete": complete, "mask_policy": MASK_POLICY, "mask_limitations": sorted(reasons),
            "mnemonic_sha256": _hash(_json(mnemonics)) if mnemonic_complete and mnemonics else None,
            "instruction_count": len(mnemonics), "block_count": ida_gdl.FlowChart(func, flags=flowchart_flags).size,
            "callees": [{"ea": hex(target), "name": ida_funcs.get_func_name(target) or ""} for target in sorted(callees)],
            "callee_coverage": "ida_idp.is_call_insn; indirect targets may be unresolved",
            "referenced_strings": [{"ea": hex(target), "text": strings[target]} for target in sorted(strings)],
        }


def export_fingerprints(database: str, out_path: str, start: str | int | None = None,
                        end: str | int | None = None, *, session: dict | None = None) -> dict:
    """Export one JSONL row per function entrypoint in the half-open range.

    All chunks of a selected function are included. Masking is conservative;
    mask_complete=false explicitly forbids matching its masked digest.
    out_path is an immutable artifact basename. No database changes are made.
    """
    import ida_ida
    from ida_pro_mcp.ida_mcp.sync import get_tool_deadline
    from .server import session_provenance
    from .tools_export import artifact_store
    from .tools_sweep import parse_range

    _require(ida_ida, ["inf_get_min_ea", "inf_get_max_ea"])
    left, right = parse_range(hex(ida_ida.inf_get_min_ea()) if start is None else start,
                              hex(ida_ida.inf_get_max_ea()) if end is None else end)
    provenance = session_provenance(database, left, right, session=session)
    provenance = {**provenance, "fingerprint_schema": SCHEMA, "mask_policy": MASK_POLICY,
                  "selection": "function_entrypoint_in_half_open_range; all_chunks",
                  "api_sources": API_SOURCES}
    deadline = get_tool_deadline()

    def produce(stream):
        counts = {"functions": 0, "mask_complete_functions": 0, "raw_incomplete_functions": 0}
        for row in _ida_rows(left, right, provenance, deadline):
            stream.write(_json(row) + b"\n")
            counts["functions"] += 1
            counts["mask_complete_functions"] += int(row["mask_complete"])
            counts["raw_incomplete_functions"] += int(not row["raw_complete"])
        return counts

    return artifact_store().publish(out_path, produce, provenance=provenance)


def _load_rows(store, name):
    with store.open_verified(name) as (manifest, stream):
        if manifest["provenance"].get("fingerprint_schema") != SCHEMA:
            raise ValueError("Expected a fingerprint export artifact.")
        rows, seen = [], set()
        for line in stream:
            row = json.loads(line)
            if not isinstance(row, dict) or row.get("schema") != SCHEMA:
                raise ValueError("Invalid fingerprint row schema.")
            address = row.get("start_ea")
            if not isinstance(address, str) or not address.startswith("0x"):
                raise ValueError("Invalid fingerprint function address.")
            value = int(address, 16)
            if value < 0 or value >= 1 << 64 or value in seen:
                raise ValueError("Invalid or duplicate fingerprint function address.")
            seen.add(value)
            for field in ("masked_raw_sha256", "mnemonic_sha256", "raw_sha256"):
                digest = row.get(field)
                if digest is not None and (not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest)):
                    raise ValueError("Invalid fingerprint digest.")
            if not isinstance(row.get("name"), str) or type(row.get("mask_complete")) is not bool:
                raise ValueError("Invalid fingerprint fields.")
            rows.append(row)
        return manifest, sorted(rows, key=lambda row: int(row["start_ea"], 16))


def _key(row, method):
    if method == "name":
        return row[method] or None
    arch = (row.get("architecture"), row.get("bitness"))
    if not isinstance(arch[0], str) or type(arch[1]) is not int:
        return None
    if method == "masked_raw_sha256":
        if row.get("mask_complete") is not True or row.get("mask_policy") != MASK_POLICY:
            return None
        value = row.get(method)
        return (*arch, MASK_POLICY, value) if value else None
    value = row.get(method)
    return (*arch, value) if value else None


def _match_rows(rows_a, rows_b):
    """Mutual uniqueness at each tier prevents arbitrary one-to-many matches."""
    remaining_a, remaining_b = set(range(len(rows_a))), set(range(len(rows_b)))
    matched, ambiguous_a, ambiguous_b = [], {}, {}
    for method in ("masked_raw_sha256", "mnemonic_sha256", "name"):
        groups_a, groups_b = {}, {}
        for indexes, rows, groups in ((remaining_a, rows_a, groups_a), (remaining_b, rows_b, groups_b)):
            for index in sorted(indexes):
                key = _key(rows[index], method)
                if key is not None:
                    groups.setdefault(key, []).append(index)
        for key, aa in groups_a.items():
            bb = groups_b.get(key, [])
            if len(aa) == len(bb) == 1:
                a, b = aa[0], bb[0]
                # A weaker unique key may resolve a stronger collision only
                # when it points to one of that collision's candidates.
                stronger_a = ambiguous_a.get(a, ())
                stronger_b = ambiguous_b.get(b, ())
                if (any(b not in candidates for _, candidates in stronger_a)
                        or any(a not in candidates for _, candidates in stronger_b)):
                    continue
                matched.append({"status": "matched", "method": method, "a": rows_a[a]["start_ea"],
                                "b": rows_b[b]["start_ea"], "confidence": "heuristic; review required",
                                "resolved_collision_tiers": sorted({tier for tier, _ in (*stronger_a, *stronger_b)})})
                remaining_a.remove(a)
                remaining_b.remove(b)
            elif bb:
                group_a, group_b = frozenset(aa), frozenset(bb)
                for a in aa:
                    ambiguous_a.setdefault(a, []).append((method, group_b))
                for b in bb:
                    ambiguous_b.setdefault(b, []).append((method, group_a))
    ledger = list(matched)
    counts = {"functions_a": len(rows_a), "functions_b": len(rows_b), "matched": len(matched)}
    for side, other, rows, opposite, remaining, available, ambiguities in (
        ("a", "b", rows_a, rows_b, remaining_a, remaining_b, ambiguous_a),
        ("b", "a", rows_b, rows_a, remaining_b, remaining_a, ambiguous_b),
    ):
        ambiguous_count = 0
        for index in sorted(remaining):
            candidates = []
            for method, indices in ambiguities.get(index, ()):
                addresses = [opposite[i]["start_ea"] for i in sorted(indices & available)]
                if addresses:
                    candidates.append({"method": method, other: addresses})
            status = "ambiguous" if candidates else "unmatched"
            ambiguous_count += bool(candidates)
            ledger.append({"status": status, "side": side, side: rows[index]["start_ea"],
                           "candidates": candidates})
        suffix = "" if side == "a" else "_b"
        counts[f"ambiguous{suffix}"] = ambiguous_count
        counts[f"unmatched{suffix}"] = len(remaining) - ambiguous_count
    ledger.sort(key=lambda row: (row.get("a") is None, int(row.get("a", row.get("b")), 16)))
    return ledger, counts


def match_fingerprints(artifact_a: str, artifact_b: str, out_path: str) -> dict:
    """Match two verified fingerprint artifacts without IDA or an active session.

    Order: complete masked hash, mnemonic sequence hash, current name. Each
    match must be unique on both sides and consistent with stronger collisions.
    The ledger and receipt cover matched pairs, ambiguous and unmatched entries
    on both sides. Results are heuristic.
    """
    from .tools_export import artifact_store

    store = artifact_store()
    ma, rows_a = _load_rows(store, artifact_a)
    mb, rows_b = _load_rows(store, artifact_b)
    ledger, counts = _match_rows(rows_a, rows_b)
    provenance = {"match_schema": MATCH_SCHEMA, "order": ["masked_raw_sha256", "mnemonic_sha256", "name"],
                  "inputs": [{"name": m["name"], "sha256": m["sha256"],
                              "input_sha256": m["provenance"].get("input_sha256")}
                             for m in (ma, mb)],
                  "interpretation": "heuristic similarity"}

    def produce(stream):
        for row in ledger:
            stream.write(_json({"schema": MATCH_SCHEMA, **row}) + b"\n")
        return counts

    return store.publish(out_path, produce, provenance=provenance)
