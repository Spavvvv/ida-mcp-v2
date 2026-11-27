"""Explicit, cooperatively bounded analysis on the active IDA thread.

API contract: frozen ida-sdk/src/include/auto.hpp (auto_mark_range,
auto_make_step, peek_auto_queue, enable_auto), include/ida.hpp (inf accessors),
plugins/idapython/python/idautils.py (Functions, Heads, XrefsFrom, Segments),
and plugins/idapython/api_contents.brief:14909 (ida_segment.getseg).
The registry must dispatch this function on the IDA thread.
"""

import math
import time

from .tools_sweep import parse_range


_QUEUES = ("AU_UNK", "AU_CODE", "AU_WEAK", "AU_PROC", "AU_TAIL", "AU_FCHUNK",
           "AU_USED", "AU_USD2", "AU_TYPE", "AU_LIBF", "AU_LBF2", "AU_LBF3",
           "AU_CHLB", "AU_FINAL")


def _require(module, names):
    missing = [name for name in names if not callable(getattr(module, name, None))]
    if missing:
        raise RuntimeError(f"Installed {module.__name__} lacks required APIs: {', '.join(missing)}")


def _counts(utils, start, end, deadline):
    result = {"functions": 0, "xrefs": 0, "complete": False}
    seen = set()
    for ea in utils.Functions(start, end):
        if time.monotonic() >= deadline:
            return result
        if start <= ea < end and ea not in seen:
            result["functions"] += 1
            seen.add(ea)
    for ea in utils.Heads(start, end):
        if time.monotonic() >= deadline:
            return result
        for _ in utils.XrefsFrom(ea, 0):
            if time.monotonic() >= deadline:
                return result
            result["xrefs"] += 1
    result["complete"] = time.monotonic() < deadline
    return result


def run_analysis(database: str, start: str | int | None = None,
                 end: str | int | None = None, wait: bool = True,
                 timeout_s: int = 120, *, session: dict | None = None) -> dict:
    """Queue analysis of [start,end), or the whole image if both bounds are omitted.

    Uses existing AF/AF2 settings, queues AU_CODE only for currently unknown
    intervals and AU_USED for the requested range, and never undefines items or
    forces a function at every address. Existing data and user decisions remain
    under IDA's analysis policy; the public SDK does not guarantee every indirect
    effect of reanalysis. No function discovery
    is guaranteed, particularly for raw bytes without entry points or references.
    Dependencies can cause changes outside the requested range.

    wait=True pumps one bounded-range autoanalysis step at a time. timeout_s is
    cooperative: one native step or snapshot iterator can exceed it. wait=False
    only queues work; no worker or background pump is started. Pending queues
    stay in the active session; original enable flags are restored, and progress
    in headless mode requires an explicit waiting call. This call never saves
    the IDB and does not guarantee pending work survives close/reopen.
    """
    entered = time.monotonic()
    if type(wait) is not bool:
        raise ValueError("wait must be a boolean")
    if type(timeout_s) not in (int, float) or not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("timeout_s must be a finite number greater than 0")
    if (start is None) != (end is None):
        raise ValueError("start and end must both be supplied or both omitted")

    import ida_auto
    import ida_bytes
    import ida_ida
    import ida_segment
    import idautils
    from .server import session_provenance

    _require(ida_auto, ("auto_mark_range", "auto_make_step", "peek_auto_queue",
                        "is_auto_enabled", "enable_auto", "auto_is_ok"))
    _require(ida_ida, ("inf_get_min_ea", "inf_get_max_ea", "inf_get_af", "inf_get_af2",
                       "inf_is_auto_enabled", "inf_set_auto_enabled"))
    _require(ida_segment, ("getseg",))
    _require(idautils, ("Functions", "Heads", "XrefsFrom", "Segments"))
    _require(ida_bytes, ("get_full_flags", "is_unknown", "next_unknown", "next_head"))
    missing = [name for name in _QUEUES if not isinstance(getattr(ida_auto, name, None), int)]
    if missing:
        raise RuntimeError(f"Installed ida_auto lacks required queue constants: {', '.join(missing)}")
    low, high = ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea()
    left, right = parse_range(hex(low), hex(high)) if start is None else parse_range(start, end)
    if not low <= left < right <= high:
        raise ValueError("analysis range must be inside the database address extent")
    provenance = session_provenance(database, left, right, session=session)
    deadline = entered + timeout_s
    # Respect an upstream wrapper's earlier deadline where available. Older
    # upstream revisions do not expose this helper; the local budget still works.
    try:
        from ida_pro_mcp.ida_mcp.sync import get_tool_deadline
    except (ImportError, AttributeError):
        pass
    else:
        upstream_deadline = get_tool_deadline()
        if upstream_deadline is not None:
            deadline = min(deadline, upstream_deadline)

    before = _counts(idautils, left, right, deadline)
    runtime_enabled = bool(ida_auto.is_auto_enabled())
    idb_enabled = bool(ida_ida.inf_is_auto_enabled())
    options = {"af": hex(ida_ida.inf_get_af()), "af2": hex(ida_ida.inf_get_af2()),
               "queues": ["AU_CODE", "AU_USED"], "range_policy": "mapped_segments_only",
               "wait": wait, "timeout_s": timeout_s,
               "runtime_auto_before": runtime_enabled, "idb_auto_before": idb_enabled,
               "temporary_auto_enabled": False, "restore_auto_flags": True,
               "pump_api": "ida_auto.auto_make_step", "final_pass_forced": False}
    steps = 0
    queued = False
    drained = False
    scheduling_complete = False
    code_ranges = code_bytes = 0
    try:
        if time.monotonic() < deadline:
            ida_ida.inf_set_auto_enabled(True)
            ida_auto.enable_auto(True)
            if not ida_ida.inf_is_auto_enabled() or not ida_auto.is_auto_enabled():
                raise RuntimeError("IDA did not enable analysis; no work was queued")
            options["temporary_auto_enabled"] = True
            scheduling_complete = True
            for segment_start in sorted(idautils.Segments()):
                if segment_start >= right:
                    break
                if time.monotonic() >= deadline:
                    scheduling_complete = False
                    break
                segment = ida_segment.getseg(segment_start)
                if segment is None:
                    continue
                cursor = max(segment.start_ea, left)
                limit = min(segment.end_ea, right)
                if cursor >= limit:
                    continue
                ida_auto.auto_mark_range(cursor, limit, ida_auto.AU_USED)
                queued = True
                while cursor < limit and time.monotonic() < deadline:
                    if not ida_bytes.is_unknown(ida_bytes.get_full_flags(cursor)):
                        cursor = ida_bytes.next_unknown(cursor, limit)
                    if cursor >= limit:
                        break
                    stop = min(ida_bytes.next_head(cursor, limit), limit)
                    if stop <= cursor:
                        raise RuntimeError("IDA next_head did not advance during code-discovery planning")
                    ida_auto.auto_mark_range(cursor, stop, ida_auto.AU_CODE)
                    code_ranges += 1
                    code_bytes += stop - cursor
                    cursor = stop
                if cursor < limit:
                    scheduling_complete = False
                    break
            if wait and scheduling_complete:
                while time.monotonic() < deadline:
                    if not ida_auto.auto_make_step(left, right):
                        drained = True
                        break
                    steps += 1
    finally:
        # Restore runtime even if restoring the persistent setting raises.
        try:
            ida_ida.inf_set_auto_enabled(idb_enabled)
        finally:
            ida_auto.enable_auto(runtime_enabled)
    restored = (bool(ida_auto.is_auto_enabled()) == runtime_enabled and
                bool(ida_ida.inf_is_auto_enabled()) == idb_enabled)
    if not restored:
        raise RuntimeError("IDA autoanalysis enable flags failed restoration readback")
    pending = [name for name in _QUEUES
               if left <= ida_auto.peek_auto_queue(left, getattr(ida_auto, name)) < right]
    after = _counts(idautils, left, right, deadline)
    hit = time.monotonic() >= deadline
    completed = scheduling_complete and wait and drained and not pending
    return {"provenance": provenance, "scope": "whole_image" if start is None else "range",
            "range": {"start": hex(left), "end": hex(right)}, "options": options,
            "queued": queued, "completed": completed, "deadline_hit": hit,
            "scheduling_complete": scheduling_complete,
            "code_discovery": {"policy": "currently_unknown_intervals_only",
                               "queued_ranges": code_ranges, "queued_bytes": code_bytes},
            "status": "deadline_hit" if hit else "completed" if completed else "queued" if queued else "not_queued",
            "steps": steps, "before": before, "after": after,
            "count_scope": "function entrypoints and outgoing xrefs from defined heads in [start,end); includes flow xrefs",
            "pending_queues_in_range": pending, "all_queues_empty": bool(ida_auto.auto_is_ok()),
            "auto_flags_restored": restored, "elapsed_s": time.monotonic() - entered,
            "deadline_kind": "cooperative_between_native_calls",
            "effective_budget_s": max(0.0, deadline - entered),
            "persistence": {"saved_by_tool": False, "background_pump_started": False,
                            "pending_survives_close_guaranteed": False,
                            "headless_progress": "explicit_waiting_call_required"}}
