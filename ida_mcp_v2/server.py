"""IDAlib 2.0.0 supervisor and worker entry points for the extension."""

import argparse
import hashlib
from importlib import metadata
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

from .tools_artifacts import v2_artifact_list, v2_artifact_read
from .tools_export import (
    ARTIFACT_ROOT_ENV, ArtifactStore, artifact_get, artifact_list, configure_artifact_root,
)
from .tools_raw import RAW_OPEN_METHOD, raw_mapping, raw_request, validate_raw_extent
from .tools_sweep import MAX_SWEEP_BYTES
from .worker_gate import SCRIPT_TOOLS, WorkerBusyError, require_script_slot_available, worker_slot


ARTIFACT_TOOLS = (artifact_get, artifact_list, v2_artifact_list, v2_artifact_read)
DATABASE_TOOLS = frozenset({
    "disasm_range", "sweep_range", "export_annotations", "import_annotations",
    "export_fingerprints", "run_analysis", "v2_define_code_range", "v2_define_func_range",
    *SCRIPT_TOOLS,
})


def _check_upstream() -> None:
    try:
        installed = metadata.version("ida-pro-mcp")
    except metadata.PackageNotFoundError:
        raise SystemExit("Install ida-pro-mcp 2.0.0 in the IDALib Python environment.") from None
    if installed != "2.0.0":
        raise SystemExit(f"ida-mcp-v2 requires ida-pro-mcp 2.0.0. Found {installed}.")


def _supervisor_class(upstream, artifact_root=None):
    class ExtensionSupervisor(upstream.IdalibSupervisor):
        """Launch the extension worker while retaining upstream lifecycle and routing."""

        _opening_raw = 0

        def _find_instance_for_path(self, resolved_path, *, backend=None):
            # An existing stock worker has a different tool and session registry.
            return None

        def _launch_gui_and_adopt(self, resolved_path, session_id):
            raise ValueError("Open the database in headless mode with this extension.")

        def list_sessions(self):
            with self._lock:
                return [self._session_list_entry(session) for session in self.sessions.values()]

        def _worker_rpc(self, worker, payload, *, timeout=None):
            params = payload.get("params") or {}
            if payload.get("method") == "tools/call" and params.get("name") in DATABASE_TOOLS:
                # Upstream strips the routing field before forwarding stock calls.
                arguments = dict(params.get("arguments") or {})
                arguments.setdefault("database", worker.session_id)
                payload = {**payload, "params": {**params, "arguments": arguments}}
            return super()._worker_rpc(worker, payload, timeout=timeout)

        def _allocate_worker_locked(self):
            if self._opening_raw and self.max_workers > 0:
                active = sum(session.owned and session.backend == "worker" and session.is_alive()
                             for session in self.sessions.values())
                if active + self._opening_raw >= self.max_workers:
                    raise RuntimeError(f"Maximum idalib worker count reached ({self.max_workers})")
            return super()._allocate_worker_locked()

        def open_raw(self, path, arch, bits, base, entry):
            source, base_ea, entry_ea = raw_request(path, arch, bits, base, entry)
            if not source.is_file():
                raise ValueError("path must name a regular raw input file")
            with source.open("rb") as input_file:
                data = input_file.read(MAX_SWEEP_BYTES + 1)
            validate_raw_extent(data, base_ea, entry_ea)
            digest = hashlib.sha256(data).hexdigest()
            stage = Path(tempfile.mkdtemp(prefix="ida-mcp-v2-raw-")).resolve()
            staged = stage / "input.bin"
            session_id = f"raw-{uuid.uuid4().hex}"
            worker = None
            try:
                staged.write_bytes(data)
                with self._lock:
                    worker = self._allocate_worker_locked()
                    self._opening_raw += 1
                response = self._worker_rpc(worker, {
                    "jsonrpc": "2.0", "id": 1, "method": RAW_OPEN_METHOD,
                    "params": {"input_path": str(staged), "session_id": session_id,
                               "base": base_ea, "entry": entry_ea, "sha256": digest},
                }, timeout=upstream.WORKER_OPEN_TIMEOUT_SEC or None)
                if "error" in response:
                    raise RuntimeError(f"Raw open rejected by IDALib: {response['error']['message']}")
                opened = response["result"]
                mapping = opened["mapping"]
                # The worker proves the binary loader was invoked; without that proof the mapping checks
                # could be grading a default load that merely happens to sit at the requested base.
                if opened.get("loader_invoked") is not True:
                    raise RuntimeError("Worker did not confirm the raw loader was invoked")
                if (opened["session"]["session_id"] != session_id or
                        mapping != raw_mapping(len(data), base_ea, entry_ea)):
                    raise RuntimeError("Worker did not return the requested verified raw mapping")
                with self._lock:
                    worker.session_id = session_id
                    worker.input_path = str(staged)
                    worker.filename = source.name
                    worker.metadata = {"raw_mapping": mapping, "raw_stage": str(stage),
                                       "origin_path": str(source), "sha256": digest}
                    self._register_session_locked(worker, str(staged))
            except BaseException:
                if worker is not None:
                    with self._lock:
                        if self.sessions.get(session_id) is worker:
                            self._unregister_session_locked(session_id)
                    self._terminate_worker(worker)
                shutil.rmtree(stage)
                raise
            finally:
                if worker is not None:
                    with self._lock:
                        self._opening_raw -= 1

            return {"database": session_id, "mapping": mapping, "mode": "headless",
                    "sha256": digest, "input_path": str(source), "staged_path": str(staged),
                    "run_auto_analysis": False, "loader_invoked": True}

        def _spawn_worker(self):
            port = self._pick_port()
            root = artifact_root if artifact_root is not None else _artifact_root()
            process = subprocess.Popen(
                [sys.executable, "-m", "ida_mcp_v2.server", "_worker", "--port", str(port),
                 "--artifact-root", str(root), *self.worker_args],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0,
                start_new_session=sys.platform != "win32",
            )
            worker = upstream.WorkerSession(
                session_id=f"__worker_schema_{uuid.uuid4().hex[:8]}",
                input_path="",
                filename="",
                port=port,
                process=process,
                pid=process.pid,
            )
            try:
                self._wait_worker_ready(worker)
            except BaseException:
                self._terminate_worker(worker)
                raise
            return worker

    return ExtensionSupervisor


def _register_supervisor_tools(upstream) -> None:
    from .tools_fingerprints import match_fingerprints

    def v2_open_raw(path: str, arch: str = "x86_64", bits: int = 64,
                    base: str = "0x0", entry: str | None = None) -> dict:
        """Open a fresh raw x86-64 snapshot and return its verified byte mapping."""
        return upstream._require_supervisor().open_raw(path, arch, bits, base, entry)

    functions = (*ARTIFACT_TOOLS, match_fingerprints, v2_open_raw)
    for function in functions:
        upstream.mcp.tool(function)
    management_names = {function.__name__ for function in functions}
    if missing := management_names - upstream.mcp.tools.methods.keys():
        raise RuntimeError(f"Missing supervisor management tools: {sorted(missing)}")
    upstream.IDB_MANAGEMENT_TOOLS.update(management_names)

    @upstream.mcp.resource("ida://artifacts")
    def artifacts_resource() -> dict:
        """Show the first page of saved analysis artifacts."""
        return artifact_list()

    original = upstream._handle_resources_read

    def resources_read(request):
        if (request.get("params") or {}).get("uri") == "ida://artifacts":
            return upstream._original_dispatch(request)
        return original(request)

    upstream._handle_resources_read = resources_read


def _enable_worker_extensions(worker_mcp) -> None:
    """Keep all stock extension groups accessible over stdio and loopback."""
    dispatch = worker_mcp.registry.dispatch

    def full_dispatch(*args, **kwargs):
        extensions = worker_mcp._enabled_extensions
        previous = getattr(extensions, "data", set())
        extensions.data = previous | worker_mcp._extensions_registry.keys()
        try:
            return dispatch(*args, **kwargs)
        finally:
            extensions.data = previous

    worker_mcp.registry.dispatch = full_dispatch


def _coordinate_worker_tools(worker_mcp) -> None:
    """Gate worker tool requests before upstream dispatch, including stock tools."""
    dispatch = worker_mcp.registry.dispatch

    def coordinated_dispatch(request):
        if not isinstance(request, dict):
            try:
                request = json.loads(request)
            except (TypeError, ValueError):
                return dispatch(request)
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return dispatch(request)
        method = request.get("method")
        if method not in ("tools/call", "resources/read", RAW_OPEN_METHOD):
            return dispatch(request)

        params = request.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        if isinstance(params, list) and params:
            name = params[0]
        # Scripts reserve the exclusive slot on the IDA thread itself, so it
        # remains held until FD restoration even if the caller disconnects.
        try:
            if method == "tools/call" and isinstance(name, str) and name in SCRIPT_TOOLS:
                require_script_slot_available()
                return dispatch(request)
            with worker_slot():
                return dispatch(request)
        except WorkerBusyError as exc:
            if "id" not in request:
                return None
            response = {"jsonrpc": "2.0", "id": request["id"]}
            if method == "tools/call":
                return {**response, "result": {
                    "content": [{"type": "text", "text": str(exc)}], "isError": True,
                }}
            return {**response, "error": {"code": -32000, "message": str(exc)}}

    worker_mcp.registry.dispatch = coordinated_dispatch


def _artifact_root(path: Path | None = None) -> Path:
    if path is None:
        configured = os.getenv(ARTIFACT_ROOT_ENV)
        local_app_data = os.getenv("LOCALAPPDATA")
        if configured:
            path = Path(configured)
        elif local_app_data:
            path = Path(local_app_data) / "ida_mcp_v2" / "artifacts"
        else:
            path = Path(__file__).resolve().parent.parent / "artifacts"
    return ArtifactStore(path).root


def _guard_worker_stdout() -> int:
    """Reserve the original stdout descriptor for transport and route IDA output to stderr."""
    sys.stdout.flush()
    transport = os.dup(1)
    try:
        os.dup2(2, 1)
    except BaseException:
        os.close(transport)
        raise
    sys.stdout = sys.__stdout__ = sys.stderr
    return transport


def _worker_main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(description="Internal IDAlib extension worker")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--artifact-root", type=Path)
    parser.add_argument("--unsafe", action="store_true", help="Keep the full stock tool surface (the v2 default)")
    args = parser.parse_args(argv)
    _check_upstream()
    # This worker uses loopback HTTP. It never writes to the reserved descriptor.
    transport = _guard_worker_stdout()
    try:
        logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
        configure_artifact_root(_artifact_root(args.artifact_root))
        # idalib_server imports idapro first to initialize IDALib before IDA modules.
        from ida_pro_mcp import idalib_server
        from .registry import register
        from .tools_raw import install_raw_open

        register(idalib_server)
        install_raw_open(idalib_server)
        _enable_worker_extensions(idalib_server.MCP_SERVER)
        _coordinate_worker_tools(idalib_server.MCP_SERVER)
        # Keep this supervisor's private workers out of the stock discovery pool.
        idalib_server._register_in_discovery = lambda host, port, input_path: None
        sys.argv = [sys.argv[0], "--host", "127.0.0.1", "--port", str(args.port), "--unsafe"]
        if args.verbose:
            sys.argv.append("--verbose")
        idalib_server.main()
    finally:
        os.close(transport)


def main() -> None:
    """Run the supervisor using stdio or loopback HTTP."""
    argv = sys.argv[1:]
    if argv and argv[0] == "_worker":
        _worker_main(argv[1:])
        return

    parser = argparse.ArgumentParser(description="IDALib MCP v2 for binary analysis")
    parser.add_argument("--stdio", action="store_true", help="Use MCP stdio transport")
    parser.add_argument("--host", choices=("127.0.0.1",), default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8746, help="HTTP port (default 8746)")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--unsafe", action="store_true", help="Keep the full stock tool surface (the v2 default)")
    parser.add_argument("--artifact-root", type=Path, help="Absolute local directory for durable artifacts")
    parser.add_argument("--max-workers", type=int, default=4)
    parser.add_argument("input_path", nargs="?", help="Optional database to open on startup")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.max_workers < 0:
        parser.error("--max-workers must be non-negative")
    _check_upstream()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
    try:
        root = _artifact_root(args.artifact_root)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    from ida_pro_mcp import idalib_supervisor

    configure_artifact_root(root)
    _register_supervisor_tools(idalib_supervisor)
    idalib_supervisor.IdalibSupervisor = _supervisor_class(idalib_supervisor, root)

    sys.argv = [
        sys.argv[0], "--host", args.host, "--port", str(args.port),
        "--max-workers", str(args.max_workers),
    ]
    if args.stdio:
        sys.argv.append("--stdio")
    if args.verbose:
        sys.argv.append("--verbose")
    if args.unsafe:
        sys.argv.append("--unsafe")
    if args.input_path is not None:
        sys.argv.extend(["--", args.input_path])
    idalib_supervisor.main()


def session_provenance(database: str, start: int, end: int, *, session: dict | None = None) -> dict:
    """Collect the active IDB's stored input identity and analysis settings."""
    import ida_ida
    import ida_nalt
    import idaapi

    if session is None:
        from ida_pro_mcp import idalib_server
        from .registry import worker_database

        session = worker_database(idalib_server)
    if session["session_id"] != database:
        raise ValueError("The requested database does not match the active worker session.")
    digest = ida_nalt.retrieve_input_file_sha256()
    if not isinstance(digest, bytes) or len(digest) != 32 or not any(digest):
        raise RuntimeError("The IDB does not have a recorded SHA-256 for its input.")
    bits = 16
    if ida_ida.inf_is_64bit():
        bits = 64
    elif ida_ida.inf_is_32bit_exactly():
        bits = 32
    # A binary-loader session reports imagebase 0 while the segment really starts at the requested
    # base (measured 2026-11-27); the provenance must carry the verified mapping, not 0.
    base = idaapi.get_imagebase()
    if not base:
        import ida_segment as _ida_segment
        first = _ida_segment.get_first_seg()
        base = int(first.start_ea) if first else 0
    return {
        "session_id": database,
        "input_path": ida_nalt.get_input_file_path() or session["input_path"],
        "input_sha256": digest.hex(),
        "input_sha256_source": "idb",
        "ida_build": idaapi.get_kernel_version(),
        "architecture": ida_ida.inf_get_procname(),
        "bitness": bits,
        "base": hex(base),
        "range": {"start": hex(start), "end": hex(end)},
    }


if __name__ == "__main__":
    main()
