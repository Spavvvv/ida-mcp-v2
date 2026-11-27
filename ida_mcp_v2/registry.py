"""Register extension tools on the upstream worker's tool registry."""

from . import tools_annot, tools_ranges, tools_script, tools_sweep
from .server import DATABASE_TOOLS, _check_upstream
from .tools_sweep import DataSpan


_check_upstream()


def register(worker):
    """Add v2 tools to the existing worker registry."""
    from ida_pro_mcp.ida_mcp import MCP_SERVER, idasync, tool

    synchronized_disasm = idasync(tools_sweep.disasm_range)
    synchronized_sweep = idasync(tools_sweep.sweep_range)
    synchronized_annotations = idasync(tools_annot.export_annotations)
    synchronized_code = idasync(tools_ranges.v2_define_code_range)
    synchronized_func = idasync(tools_ranges.v2_define_func_range)

    def disasm_range(database: str, start: str | int, end: str | int, page_bytes: int = 128,
                     data: list[DataSpan] | None = None) -> dict:
        """Decode a half-open range with exclusive end. The top address is unavailable.

        Use hex strings for addresses above 2^53. Declare data spans to keep them
        as whole DATA rows. Continue with next_start, the original end, and the
        remaining data spans. A null cursor means completion.
        """
        session = _require_database(worker, database)
        return synchronized_disasm(database, start, end, page_bytes, data, session=session)

    def sweep_range(
        database: str, start: str | int, end: str | int, out_path: str, format: str = "jsonl",
        data: list[DataSpan] | None = None,
    ) -> dict:
        """Export up to 1 MiB in a half-open range with exclusive end. The top address is unavailable.

        Use hex strings for addresses above 2^53 and an artifact basename for
        out_path. Each declared data span produces one DATA row in the JSONL.
        """
        session = _require_database(worker, database)
        return synchronized_sweep(database, start, end, out_path, format, data, session=session)

    def export_annotations(database: str, out_path: str) -> dict:
        """Export IDB names, address comments, declared types and xrefs to JSON.

        Pass a plain artifact basename. The result includes counts and SHA-256.
        """
        session = _require_database(worker, database)
        return synchronized_annotations(database, out_path, session=session)

    def v2_define_code_range(database: str, start: str, end: str, dry_run: bool = False) -> dict:
        """Preflight [start, end), then define its instruction heads or return a dry run."""
        _require_database(worker, database)
        result = synchronized_code(database, start, end, dry_run)
        return tools_ranges.publish_large_code_result(result)

    def v2_define_func_range(database: str, start: str, end: str, prefix: str | None = None) -> dict:
        """Define one function over existing code in [start, end)."""
        _require_database(worker, database)
        return synchronized_func(database, start, end, prefix)

    def run_on_ida(function, database, *args):
        _require_database(worker, database)

        def run():
            from ida_pro_mcp.ida_mcp.api_core import invalidate_strings_cache

            try:
                return function(database, *args)
            finally:
                invalidate_strings_cache()

        if worker._PUMP.active and not worker._PUMP.on_main_thread():
            return worker._PUMP.submit(run, label=function.__name__)
        return run()

    def v2_run_script(database: str, script_path: str, args: list[str] | None = None,
                      timeout_s: int = 120, out_path: str | None = None) -> dict:
        """Run a VM-local Python script on the IDA thread and publish its captured log."""
        return run_on_ida(tools_script.v2_run_script, database, script_path, args, timeout_s, out_path)

    def v2_py_eval(database: str, code: str, timeout_s: int = 60, out_path: str | None = None) -> dict:
        """Evaluate Python on the IDA thread and publish its captured log."""
        return run_on_ida(tools_script.v2_py_eval, database, code, timeout_s, out_path)

    functions = (disasm_range, sweep_range, export_annotations, v2_define_code_range,
                 v2_define_func_range, v2_run_script, v2_py_eval)
    if {function.__name__ for function in functions} != DATABASE_TOOLS:
        raise RuntimeError("Supervisor and worker disagree on the database tool names.")
    for function in functions:
        if function.__name__ in MCP_SERVER.tools.methods:
            raise RuntimeError(f"Extension tool name collides with a stock tool: {function.__name__}")
        tool(function)


def worker_database(worker) -> dict:
    """Return the database identity from a one-database upstream worker."""
    result = worker.idb_list()
    if "error" in result:
        raise RuntimeError(result["error"])
    sessions = result.get("sessions", ())
    if len(sessions) != 1 or not sessions[0].get("session_id"):
        raise RuntimeError("Open a database through this supervisor before requesting analysis.")
    return sessions[0]


def _require_database(worker, database: str) -> dict:
    session = worker_database(worker)
    if database != session["session_id"]:
        raise ValueError("The requested database does not match the active worker session.")
    return session
