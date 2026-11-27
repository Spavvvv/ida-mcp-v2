"""Host-only checks for registration, argument validation and artifact storage."""

import base64
from concurrent.futures import ThreadPoolExecutor
from importlib.abc import MetaPathFinder
import importlib
import importlib.metadata
from io import BytesIO, StringIO
import hashlib
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Event, RLock, local
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
TEMP_PARENT = Path(__file__).resolve().parents[2] / "_tmp"
if not TEMP_PARENT.is_dir():
    TEMP_PARENT = Path(__file__).resolve().parent


class RejectIdaImports(MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        root = fullname.split(".")[0]
        ida_prefix = root.startswith(("ida_", "idalib")) and root != "ida_mcp_v2"
        if ida_prefix or root in {"idaapi", "idautils", "idc", "idapro"}:
            raise AssertionError(f"IDA import during host-only check: {fullname}")
        return None


guard = RejectIdaImports()
sys.meta_path.insert(0, guard)
try:
    from ida_mcp_v2 import server, tools_annot, tools_artifacts, tools_export
    from ida_mcp_v2 import tools_ranges, tools_raw, tools_script, tools_sweep
    with patch.object(importlib.metadata, "version", return_value="2.0.0"):
        from ida_mcp_v2 import registry
finally:
    sys.meta_path.remove(guard)


class StaticAnalysisTests(unittest.TestCase):
    def test_import_guards_and_help(self):
        package = Path(__file__).resolve().parent / "ida_mcp_v2"
        guard = RejectIdaImports()
        sys.meta_path.insert(0, guard)
        try:
            for path in sorted(package.glob("*.py")):
                name = "ida_mcp_v2" if path.stem == "__init__" else f"ida_mcp_v2.{path.stem}"
                with patch.object(importlib.metadata, "version", return_value="2.0.0"):
                    if name in sys.modules:
                        importlib.reload(sys.modules[name])
                    else:
                        importlib.import_module(name)
            with patch.object(sys, "argv", ["idalib-mcp-v2", "--help"]):
                with patch("sys.stdout", new_callable=StringIO) as output:
                    with self.assertRaises(SystemExit) as exit_code:
                        server.main()
                    self.assertEqual(exit_code.exception.code, 0)
                    self.assertIn("8746", output.getvalue())
                    self.assertIn("--artifact-root", output.getvalue())
                    self.assertIn("--raw-max-bytes", output.getvalue())
                    self.assertIn("1048576", output.getvalue())
                    self.assertIn("--unsafe", output.getvalue())
        finally:
            sys.meta_path.remove(guard)

    def test_worker_signatures_without_ida(self):
        stock = {"idb_open": object(), "py_eval": object(), "patch": object(),
                 "idb_save": lambda: {"ok": True}}
        methods = stock.copy()
        events = []
        session = {"session_id": "session-a"}

        def idb_list():
            events.append("session")
            return {"sessions": [session]}

        def idasync(function):
            def call(*args, **kwargs):
                events.append("sync")
                return function(*args, **kwargs)
            return call

        worker = SimpleNamespace(
            idb_list=idb_list,
            IDB_MANAGEMENT_TOOLS={"idb_list", "idb_open"},
        )

        def tool(function):
            methods[function.__name__] = function
            return function

        fake_mcp = SimpleNamespace(
            MCP_SERVER=SimpleNamespace(tools=SimpleNamespace(methods=methods)),
            idasync=idasync,
            tool=tool,
        )
        with patch.dict(sys.modules, {
            "ida_pro_mcp": SimpleNamespace(ida_mcp=fake_mcp),
            "ida_pro_mcp.ida_mcp": fake_mcp,
        }), patch.object(tools_sweep, "disasm_range") as disasm:
            registry.register(worker)
            methods["disasm_range"]("session-a", "0x10", "0x20")
            disasm.assert_called_once_with("session-a", "0x10", "0x20", 128, None, session=session)
            self.assertEqual(events, ["session", "sync"])
        self.assertEqual(set(methods) - stock.keys(), {
            "disasm_range", "sweep_range", "export_annotations", "v2_define_code_range",
            "v2_define_func_range", "v2_run_script", "v2_py_eval", "export_fingerprints",
            "import_annotations", "run_analysis",
        })
        self.assertTrue(all(methods[name] is function for name, function in stock.items()))
        self.assertEqual(tuple(inspect.signature(methods["sweep_range"]).parameters),
                         ("database", "start", "end", "out_path", "format", "data"))
        self.assertTrue(methods["disasm_range"].__doc__)
        self.assertEqual(methods["idb_save"](), {"ok": True})
        for name in server.DATABASE_TOOLS:
            function = methods[name]
            self.assertEqual(function.__qualname__.rsplit(".", 1)[-1], name)
            params = inspect.signature(function).parameters
            arguments = {key: "unused" for key, value in params.items()
                         if value.default is inspect.Parameter.empty}
            self.assertIn("database", arguments)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "match"):
                function(**arguments)
        self.assertEqual(events.count("sync"), 1)

    def test_registry_rejects_incompatible_package_version(self):
        with patch.object(importlib.metadata, "version", return_value="2.0.1"):
            with self.assertRaisesRegex(SystemExit, "Found 2.0.1"):
                importlib.reload(registry)

    def test_stdio_handoff_without_ida(self):
        local_tools = {}
        local_resources = {}
        handoff = []

        def resource(uri):
            def decorate(function):
                local_resources[uri] = function
                return function
            return decorate

        upstream = SimpleNamespace(
            mcp=SimpleNamespace(
                tool=lambda function: local_tools.update({function.__name__: function}),
                tools=SimpleNamespace(methods=local_tools),
                resource=resource,
            ),
            IDB_MANAGEMENT_TOOLS={"idb_open", "idb_list", "idb_close"},
            IdalibSupervisor=object,
            main=lambda: handoff.extend(sys.argv[1:]),
            _handle_resources_read=lambda request: "stock",
            _original_dispatch=lambda request: "local",
        )
        with tempfile.TemporaryDirectory(dir=TEMP_PARENT) as temporary:
            expected_root = Path(temporary) / "artifacts"
            upstream_package = SimpleNamespace(idalib_supervisor=upstream)
            with (patch.dict(sys.modules, {"ida_pro_mcp": upstream_package}),
                  patch.object(server, "_check_upstream", return_value="2.0.0"),
                  patch.object(server, "configure_artifact_inventory"),
                  patch.object(server, "configure_artifact_root") as configure,
                  patch.object(sys, "argv", ["idalib-mcp-v2", "--stdio", "--unsafe",
                                             "--artifact-root", str(expected_root), "--raw-max-bytes", "3"])):
                server.main()
            configure.assert_called_once_with(expected_root)
            self.assertTrue(expected_root.is_dir())
            raw = Path(temporary) / "raw.bin"
            raw.write_bytes(bytes(4))
            with self.assertRaisesRegex(ValueError, "^raw input exceeds max_raw_bytes=3 bytes; input is not truncated$"):
                upstream.IdalibSupervisor().open_raw(str(raw), "x86_64", 64, "0x0", None)
            with self.assertRaisesRegex(ValueError, "^raw open requires arch='x86_64' and bits=64$"):
                upstream.IdalibSupervisor().open_raw(str(raw), "arm64", 64, "0x0", None)
        self.assertEqual(handoff, ["--host", "127.0.0.1", "--port", "8746",
                                   "--max-workers", "4", "--stdio", "--unsafe"])
        self.assertEqual(set(local_tools), {"artifact_get", "artifact_list", "v2_open_raw",
                                            "v2_artifact_list", "v2_artifact_read", "match_fingerprints",
                                            "v2_build_identity"})
        self.assertTrue(set(local_tools) <= upstream.IDB_MANAGEMENT_TOOLS)
        self.assertIn("ida://artifacts", local_resources)
        first_page = {"artifacts": [{"name": "sample.bin"}], "next_offset": None}
        with patch.object(server, "artifact_store", return_value=SimpleNamespace(list=lambda: first_page)):
            self.assertEqual(local_resources["ida://artifacts"](), first_page)
        self.assertEqual(upstream._handle_resources_read(
            {"params": {"uri": "ida://artifacts"}}), "local")
        self.assertEqual(upstream._handle_resources_read(
            {"params": {"uri": "ida://databases"}}), "stock")

    def test_build_identity_tracks_the_ordered_served_schemas(self):
        tools = [
            {"name": "stock_alpha", "inputSchema": {"type": "object", "required": ["database"]}},
            {"name": "stock_beta", "inputSchema": {"type": "object", "properties": {}}},
        ]
        methods = {}
        worker = object()
        supervisor = SimpleNamespace(
            _schema_or_idle_worker=lambda: worker,
            _worker_build_context=lambda session: {"ida_build": "9.5"},
        )

        def tools_list(request):
            self.assertEqual(request["method"], "tools/list")
            local = [{"name": name, "inputSchema": {"type": "object"}} for name in methods]
            return {"result": {"tools": tools + local}}

        upstream = SimpleNamespace(
            mcp=SimpleNamespace(tool=lambda function: methods.update({function.__name__: function}),
                                tools=SimpleNamespace(methods=methods), resource=lambda uri: lambda fn: fn),
            IDB_MANAGEMENT_TOOLS=set(), _handle_resources_read=lambda request: None,
            _require_supervisor=lambda: supervisor, _handle_tools_list=tools_list,
        )
        root = TEMP_PARENT / "synthetic-artifacts"
        server._register_supervisor_tools(upstream, root, "2.0.0")
        identity = methods["v2_build_identity"]
        first = identity()
        self.assertEqual(first, identity())
        self.assertRegex(first["tool_inventory_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual((first["ida_pro_mcp_version"], first["ida_build"], first["artifact_root"]),
                         ("2.0.0", "9.5", str(root)))
        self.assertEqual(first["python_version"], sys.version.split()[0])
        self.assertEqual(first["v2_version"], server.__version__)
        self.assertEqual(first["v2_source_sha256"], server._source_sha256())
        tools[0]["inputSchema"]["required"].append("extra")
        schema_changed = identity()
        self.assertNotEqual(first["tool_inventory_sha256"], schema_changed["tool_inventory_sha256"])
        tools.reverse()
        reordered = identity()
        self.assertNotEqual(reordered["tool_inventory_sha256"], schema_changed["tool_inventory_sha256"])
        methods["added_tool"] = lambda: None
        self.assertNotEqual(identity()["tool_inventory_sha256"], reordered["tool_inventory_sha256"])

    def test_source_fingerprint_is_copy_stable_and_covers_module_bytes(self):
        with tempfile.TemporaryDirectory(dir=TEMP_PARENT) as temporary:
            root = Path(temporary)
            first, second = root / "source", root / "copy"
            first.mkdir()
            second.mkdir()
            modules = {"server.py": b"x = 1\n", "__init__.py": b""}
            for name, data in modules.items():
                (first / name).write_bytes(data)
            for name in reversed(modules):
                (second / name).write_bytes(modules[name])
                os.utime(second / name, (1_700_000_000, 1_700_000_000))
            with patch.object(server, "__file__", str(first / "server.py")):
                fingerprint = server._source_sha256()
            with patch.object(server, "__file__", str(second / "server.py")):
                self.assertEqual(server._source_sha256(), fingerprint)
                (second / "server.py").write_bytes(b"x = 2\n")
                self.assertNotEqual(server._source_sha256(), fingerprint)

    def test_worker_routing_and_explicit_artifact_root(self):
        class UpstreamSupervisor:
            worker_args = ["--unsafe"]
            inventories = []

            def _worker_rpc(self, worker, payload, *, timeout):
                if payload["method"] == server.BUILD_CONTEXT_METHOD:
                    self.inventories.append(payload["params"]["tool_inventory_sha256"])
                    return {"result": {"ida_build": "9.5"}}
                return payload

            def _pick_port(self):
                return 4321

            def _wait_worker_ready(self, worker):
                pass

        upstream = SimpleNamespace(IdalibSupervisor=UpstreamSupervisor, WorkerSession=SimpleNamespace)
        with tempfile.TemporaryDirectory(dir=TEMP_PARENT) as temporary:
            with patch.dict(os.environ, {"LOCALAPPDATA": temporary}, clear=True):
                root = server._artifact_root()
            self.assertEqual(root, Path(temporary) / "ida_mcp_v2" / "artifacts")
            self.assertTrue(root.is_dir())
            supervisor = server._supervisor_class(upstream, root, raw_max_bytes=1234)()
            with patch.object(server.subprocess, "Popen", return_value=SimpleNamespace(pid=123)) as spawn:
                supervisor._spawn_worker()
            arguments = spawn.call_args.args[0]
            self.assertEqual(arguments[-5:], ["--artifact-root", str(root), "--raw-max-bytes", "1234", "--unsafe"])
        worker = SimpleNamespace(session_id="active")
        with patch.object(server, "_tool_inventory_sha256", return_value="a" * 64):
            for name in (*server.DATABASE_TOOLS, "idb_save"):
                request = {"method": "tools/call", "params": {"name": name, "arguments": {"keep": 4}}}
                forwarded = supervisor._worker_rpc(worker, request)
                args = forwarded["params"]["arguments"]
                self.assertEqual(args.get("database"), "active" if name in server.DATABASE_TOOLS else None)
                self.assertEqual(args["keep"], 4)
                self.assertNotIn("database", request["params"]["arguments"])
        self.assertEqual(supervisor.inventories, ["a" * 64])

    def test_all_stock_extension_groups_are_enabled(self):
        active = SimpleNamespace(data={"custom"})
        worker = SimpleNamespace(_enabled_extensions=active, _extensions_registry={"dbg": {"dbg_status"}},
                                 registry=SimpleNamespace(dispatch=lambda request: active.data))
        server._enable_worker_extensions(worker)
        self.assertEqual(worker.registry.dispatch({}), {"dbg", "custom"})
        self.assertEqual(active.data, {"custom"})

    def test_round_two_argument_validation_without_ida(self):
        for function, args in (
            (tools_raw.raw_request, ("", "x86_64", 64, "0x0", None)),
            (tools_raw.raw_request, ("input", "arm", 64, "0x0", None)),
            (tools_raw.raw_request, ("input", "x86_64", True, "0x0", None)),
            (tools_raw.raw_request, ("input", "x86_64", 64, "0x1", None)),
            (tools_raw.raw_request, ("input", "x86_64", 64, "0x10", "0xf")),
            (tools_raw.validate_raw_extent, (b"x", 0, 1)),
            (tools_ranges.v2_define_code_range, ("db", "0x0", "0x1", 1)),
            (tools_ranges.v2_define_code_range, ("db", "0x0", "0x10001")),
            (tools_ranges.v2_define_func_range, ("db", "0x1", "0x0")),
            (tools_ranges.v2_define_func_range, ("db", "0x0", "0x1", "not/a/name")),
            (tools_script.v2_run_script, ("db", "a.py", [1])),
            (tools_script.v2_run_script, ("db", "")),
            (tools_script.v2_py_eval, ("db", " ")),
            (tools_script.v2_py_eval, ("db", "pass", 0)),
            (tools_script.v2_py_eval, ("db", "pass", 1, "../escape")),
            (tools_artifacts.v2_artifact_read, ("name", True)),
            (tools_artifacts.v2_artifact_read, ("name", 0, 16385)),
        ):
            with self.subTest(function=function.__name__, args=args), self.assertRaises(ValueError):
                function(*args)

    def test_code_dry_run_apply_agreement(self):
        fixture = b"\x0f\x1f\x44\x00\x00" + b"\x90" * 59
        items = {}
        heads = {}
        calls = []

        def decode(ea):
            return 5 if ea == 0 else 1

        def create(ea):
            calls.append(ea)
            end = ea + decode(ea)
            for address in range(ea, end):
                items[address] = ("code" if address == ea else "tail", end)
                heads[address] = ea
            return end - ea

        backend = lambda: (lambda ea, size: fixture[ea:ea + size], decode,
                           lambda ea: items.get(ea, ("unknown", ea + 1)))
        with patch.object(tools_ranges, "_backend", backend), patch.dict(sys.modules, {
            "ida_ua": SimpleNamespace(create_insn=create),
            "ida_bytes": SimpleNamespace(get_item_head=heads.__getitem__),
        }):
            dry = tools_ranges.v2_define_code_range("db", "0x0", "0x40", True)
            self.assertEqual(calls, [])
            live = tools_ranges.v2_define_code_range("db", "0x0", "0x40")
            self.assertEqual((dry["planned_new_heads"], live["applied"], len(calls)), (60, 60, 60))
            self.assertEqual((dry["planned_new_code_bytes"], live["applied_bytes"]), (64, 64))
            self.assertEqual(live["underlying_changed_bytes"], 0)
            self.assertEqual([(r["address"], r["size"]) for r in dry["items"]],
                             [(r["address"], r["size"]) for r in live["items"]])
            retry = tools_ranges.v2_define_code_range("db", "0x0", "0x40")
            self.assertEqual((retry["already"], retry["applied_bytes"], len(calls)), (60, 0, 60))
            for dry_run in (False, True):
                bad = tools_ranges.v2_define_code_range("db", "0x0", "0x4", dry_run)
                self.assertEqual((bad["first_failed_address"], bad["applied_bytes"]), ("0x0", 0))

    def test_raw_mapping_verification_without_ida(self):
        base = 0x140000000
        data = b"\x90\xc3"
        segment = SimpleNamespace(start_ea=base, end_ea=base + len(data), bitness=1)
        original_bit = set()
        entry = []

        def set_addressing(current, bits):
            current.bitness = bits
            return True

        idb = SimpleNamespace(inf_get_procname=lambda: "metapc", inf_is_64bit=lambda: bool(original_bit),
                              inf_set_app_bitness=original_bit.add, inf_set_start_ea=entry.append,
                              inf_get_start_ea=lambda: entry[-1])
        segments = SimpleNamespace(get_segm_qty=lambda: 1, getnseg=lambda index: segment,
                                   set_segm_addressing=set_addressing)
        memory = SimpleNamespace(get_bytes_and_mask=lambda ea, size: (data, b"\x03"))
        with patch.dict(sys.modules, {"ida_ida": idb, "ida_segment": segments, "ida_bytes": memory}):
            result = tools_raw._verify_mapping(data, base, base + 1)
            self.assertEqual((result["start"], result["bits"], result["entry"]), (hex(base), 64, hex(base + 1)))
            with self.assertRaisesRegex(RuntimeError, "loaded bytes differ"):
                tools_raw._verify_mapping(b"\x90\x90", base, None)

    def test_raw_worker_uses_loader_arguments_and_restores_regular_open(self):
        workspace_tmp = Path(__file__).resolve().parents[2] / "_tmp"
        with tempfile.TemporaryDirectory(dir=workspace_tmp) as temporary:
            staged = Path(temporary) / "input.bin"
            data = b"\x90\xc3"
            staged.write_bytes(data)
            calls = []

            def original(*args):
                calls.append(args)
                return 0

            manager = SimpleNamespace(idapro=SimpleNamespace(open_database=original))

            def idb_open(path, analysis, caches, hexrays, ttl, session_id):
                self.assertEqual((analysis, caches, hexrays), (False, False, False))
                manager.idapro.open_database(path, run_auto_analysis=analysis)
                return {"success": True, "session": {"session_id": session_id}}

            methods = {}
            worker = SimpleNamespace(idb_open=idb_open, _PUMP=SimpleNamespace(active=False),
                                     MCP_SERVER=SimpleNamespace(registry=SimpleNamespace(methods=methods)))
            with patch.dict(sys.modules, {"ida_pro_mcp": SimpleNamespace(idalib_session_manager=manager)}):
                tools_raw.install_raw_open(worker, max_raw_bytes=2)
            with patch.object(tools_raw, "_verify_mapping", lambda data, base, entry: {
                "start": hex(base)
            }):
                opened = methods[tools_raw.RAW_OPEN_METHOD](str(staged), "test-raw", 0x140000000, None,
                                                          hashlib.sha256(data).hexdigest())
            self.assertEqual(opened["session"]["session_id"], "test-raw")
            self.assertEqual(calls, [(str(staged), False, "-Tbinary -pmetapc -b14000000")])
            self.assertIs(manager.idapro.open_database, original)
            staged.write_bytes(data + b"\x00")
            with self.assertRaisesRegex(ValueError, "^raw input exceeds max_raw_bytes=2 bytes; input is not truncated$"):
                methods[tools_raw.RAW_OPEN_METHOD](str(staged), "refused", 0, None, hashlib.sha256(data).hexdigest())
            self.assertEqual(len(calls), 1)

    def test_define_function_idempotence_on_existing_heads(self):
        functions = {}
        names = {}
        add_calls = []

        def add_func(start, end):
            add_calls.append((start, end))
            func = SimpleNamespace(start_ea=start, end_ea=end)
            functions.update({ea: func for ea in range(start, end)})
            return True

        def set_name(ea, name, flags):
            names[ea] = name
            return True

        backend = lambda: (lambda ea, size: b"\x90" * size, lambda ea: 1,
                           lambda ea: ("code", ea + 1))
        with patch.object(tools_ranges, "_backend", backend), patch.dict(sys.modules, {
            "ida_funcs": SimpleNamespace(get_func=functions.get, get_fchunk=functions.get, add_func=add_func),
            "ida_idaapi": SimpleNamespace(BADADDR=-1),
            "ida_name": SimpleNamespace(get_name=names.get, get_name_ea=lambda ea, name: -1,
                                        set_name=set_name, SN_CHECK=0),
        }):
            first = tools_ranges.v2_define_func_range("db", "0x0", "0x2", "fixture_")
            retry = tools_ranges.v2_define_func_range("db", "0x0", "0x2", "fixture_")
            overlapping = tools_ranges.v2_define_func_range("db", "0x1", "0x2")
        self.assertEqual((first["items"][0]["status"], first["items"][0]["name"]), ("applied", "fixture_0"))
        self.assertEqual((retry["items"][0]["status"], retry["functions_created"]), ("already", 0))
        self.assertEqual((overlapping["first_failed_address"], add_calls), ("0x1", [(0, 2)]))

    def test_raw_snapshot_registration_and_cleanup(self):
        workspace_tmp = Path(__file__).resolve().parents[2] / "_tmp"
        with tempfile.TemporaryDirectory(dir=workspace_tmp) as temporary:
            root = Path(temporary)
            source = root / "demo.bin"
            source.write_bytes(b"\x90\xc3")
            mkdtemp = tempfile.mkdtemp

            class FakeSupervisor:
                _lock = RLock()
                sessions = {}
                calls = []
                terminated = []
                reject = False

                def _allocate_worker_locked(self):
                    return SimpleNamespace()

                def _worker_rpc(self, worker, request, timeout):
                    params = request["params"]
                    staged = Path(params["input_path"])
                    self.calls.append(staged)
                    self.assert_unpublished(params["session_id"], staged)
                    if self.reject:
                        return {"error": {"message": "different bytes"}}
                    base = params["base"]
                    return {"result": {"session": {"session_id": params["session_id"]}, "mapping": {
                        "start": hex(base), "end": hex(base + 2), "base": hex(base), "size": 2,
                        "arch": "x86_64", "processor": "metapc", "bits": 64,
                        "segment_count": 1, "entry": None,
                    }, "loader_invoked": True}}

                def assert_unpublished(self, session_id, staged):
                    if session_id in self.sessions or staged.read_bytes() != source.read_bytes():
                        raise AssertionError("raw open was published early or staging differs")

                def _register_session_locked(self, worker, path):
                    self.sessions[worker.session_id] = worker

                def _terminate_worker(self, worker):
                    self.terminated.append(worker)

            upstream = SimpleNamespace(IdalibSupervisor=FakeSupervisor, WORKER_OPEN_TIMEOUT_SEC=5)
            supervisor = server._supervisor_class(upstream)()
            with patch.object(server.tempfile, "mkdtemp", lambda **kw: mkdtemp(dir=root, **kw)):
                first = supervisor.open_raw(str(source), "x86_64", 64, "0x0", None)
                second = supervisor.open_raw(str(source), "x86_64", 64, "0x140000000", None)
                self.assertNotEqual(first["database"], second["database"])
                self.assertNotEqual(first["staged_path"], second["staged_path"])
                self.assertEqual(first["sha256"], hashlib.sha256(source.read_bytes()).hexdigest())
                supervisor.reject = True
                with self.assertRaisesRegex(RuntimeError, "different bytes"):
                    supervisor.open_raw(str(source), "x86_64", 64, "0x0", None)
                self.assertFalse(supervisor.calls[-1].parent.exists())
                self.assertEqual((len(supervisor.sessions), len(supervisor.terminated)), (2, 1))

    def test_range_validation_and_byte_inventory(self):
        self.assertEqual(tools_sweep.parse_range("0x10", "18"), (16, 18))
        for start, end in ((True, 10), (-1, 1), (1, 1), (10, 1), (0, "garbage"), (0, 1 << 64)):
            with self.subTest(start=start, end=end), self.assertRaises(ValueError):
                tools_sweep.parse_range(start, end)
        with self.assertRaises(ValueError):
            tools_sweep.sweep_range("id", 0, 2, "out", format="csv")
        with self.assertRaises(ValueError):
            tools_sweep.sweep_range("id", 0, tools_sweep.MAX_SWEEP_BYTES + 1, "out")
        with self.assertRaises(ValueError):
            tools_sweep.disasm_range("id", 0, 2, page_bytes=0)

        blob = b"\x90\x00\xff\x90"
        rows = list(tools_sweep._iter_rows(
            0, 5, lambda address, size: blob[address : address + size] or None,
            lambda address: (2, "example") if address == 0 else None,
            lambda address: "example definition",
        ))
        self.assertEqual([row["size"] for row in rows], [2, 1, 1, 1])
        self.assertEqual([row["kind"] for row in rows], ["INSN", "RAW", "RAW", "RAW"])
        self.assertEqual(rows[-1]["reason"], "no_byte")
        with patch.object(server, "session_provenance", return_value={}), patch.object(
            tools_sweep, "_ida_rows", return_value=iter(rows)
        ):
            page = tools_sweep.disasm_range("id", 0, 5, page_bytes=1)
        self.assertEqual((page["bytes"], page["next_start"]), (2, "0x2"))

    def test_large_json_addresses_require_hex_strings(self):
        boundary = 1 << 53
        self.assertEqual(tools_sweep.parse_range(boundary, hex(boundary + 1)),
                         (boundary, boundary + 1))
        for start, end in ((boundary + 1, hex(boundary + 2)), ("0x0", boundary + 1)):
            with self.assertRaisesRegex(ValueError, "pass a hex string"):
                tools_sweep.parse_range(start, end)
        self.assertEqual(tools_sweep.parse_range("0xfffffffffffffffe", "0xffffffffffffffff"),
                         ((1 << 64) - 2, (1 << 64) - 1))
        with self.assertRaises(ValueError):
            tools_sweep.parse_range("0xffffffffffffffff", "0x10000000000000000")

    def test_data_spans_fence_decode_and_page_as_whole_rows(self):
        blob = bytes(range(12))
        visited = []

        def decode(ea):
            visited.append(ea)
            return (2, "synthetic")

        def ida_rows(start, end, data, max_data_bytes=None):
            return tools_sweep._iter_rows(start, end, lambda ea, size: blob[ea:ea + size],
                                          decode, lambda _: "", data, max_data_bytes)

        data = [{"start": "0x3", "end": "0x8"}]
        with patch.object(server, "session_provenance", return_value={}), patch.object(
            tools_sweep, "_ida_rows", side_effect=ida_rows
        ):
            first = tools_sweep.disasm_range("db", 0, 12, page_bytes=3, data=data)
            second = tools_sweep.disasm_range("db", first["next_start"], 12, page_bytes=1, data=data)
            last = tools_sweep.disasm_range("db", second["next_start"], 12)
        self.assertEqual(first["next_start"], "0x3")
        self.assertEqual([row["kind"] for row in first["rows"]], ["INSN", "RAW"])
        self.assertEqual(first["rows"][-1]["reason"], "crosses_data")
        self.assertEqual(second["rows"], [{"address": "0x3", "size": 5,
                                          "kind": "DATA", "bytes": "0304050607"}])
        self.assertEqual((second["bytes"], second["data_rows"], second["next_start"]), (5, 1, "0x8"))
        self.assertEqual((last["insn_rows"], last["next_start"]), (2, None))
        self.assertFalse(set(visited) & set(range(3, 8)))
        for invalid in (
            [{"start": 3, "end": 8}, {"start": 7, "end": 9}],
            [{"start": 4, "end": 4}],
            [{"start": 11, "end": 13}],
            [{"start": True, "end": 8}],
        ):
            with self.subTest(data=invalid), self.assertRaises(ValueError):
                tools_sweep.disasm_range("db", 0, 12, data=invalid)

    def test_annotation_serialization(self):
        stream = BytesIO()
        rows = [
            {"address": "0x0", "name": "start", "comments": {"regular": "synthetic"}},
            {"address": "0x8", "type": "int", "xrefs": [{"to": "0x0", "type": 1}]},
        ]
        provenance = {"session_id": "synthetic"}
        counts = tools_annot._write_annotations(stream, provenance, rows)
        result = json.loads(stream.getvalue())
        self.assertEqual(result["annotations"], rows)
        self.assertEqual(result["provenance"], provenance)
        self.assertEqual(counts, {"rows": 2, "names": 1, "comments": 1, "types": 1, "xrefs": 1,
                                  "functions": 0, "data_items": 0, "stack_variables": 0})


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=TEMP_PARENT)
        self.addCleanup(temporary.cleanup)
        directory = temporary.name
        self.root = Path(directory) / "artifacts"
        self.store = tools_export.ArtifactStore(self.root)
        self.provenance = {"input_sha256": hashlib.sha256(b"synthetic input").hexdigest()}
        self.content = b'{"row":1}\n{"row":2}\n{"row":3}\n'

    def produce(self, stream):
        stream.write(self.content)
        return {"rows": 3}

    def test_digest_chain_and_retry(self):
        metadata = self.store.publish("three.jsonl", self.produce, provenance=self.provenance)
        self.assertEqual((metadata["rows"], metadata["status"]), (3, "applied"))
        self.assertEqual(metadata["sha256"], hashlib.sha256(self.content).hexdigest())
        self.assertEqual(metadata["provenance"], self.provenance)
        offset, rebuilt = 0, bytearray()
        while offset is not None:
            chunk = self.store.get("three.jsonl", offset=offset, limit=4)
            rebuilt.extend(base64.b64decode(chunk["content_base64"], validate=True))
            offset = chunk["next_offset"]
        self.assertEqual(rebuilt, self.content)
        self.assertEqual(hashlib.sha256(rebuilt).hexdigest(), metadata["sha256"])
        self.assertEqual(self.store.list()["total"], 1)
        retry = self.store.publish("three.jsonl", self.produce, provenance=self.provenance)
        self.assertEqual(retry["status"], "skipped")

    def test_publication_records_the_served_inventory_and_preserves_it_on_retry(self):
        tools = [{"name": "example", "inputSchema": {"type": "object"}}]
        upstream = SimpleNamespace(_handle_tools_list=lambda request: {"result": {"tools": tools}})
        inventory = server._tool_inventory_sha256(upstream)
        with (patch.object(tools_export, "_configured_artifact_root", self.root),
              patch.object(tools_export, "_artifact_inventory", lambda: server._tool_inventory_sha256(upstream))):
            store = tools_export.artifact_store()
            receipt = store.publish("result.jsonl", self.produce, provenance=self.provenance)
            on_disk = json.loads((self.root / "result.jsonl" / "manifest.json").read_bytes())
            self.assertEqual(on_disk["tool_inventory_sha256"], inventory)
            self.assertEqual(receipt["tool_inventory_sha256"], inventory)
            self.assertEqual(tools_artifacts.v2_artifact_read("result.jsonl")["tool_inventory_sha256"], inventory)
            tools.append({"name": "another", "inputSchema": {"type": "object"}})
            retry = store.publish("result.jsonl", self.produce, provenance=self.provenance)
            self.assertEqual((retry["status"], retry["tool_inventory_sha256"]), ("skipped", inventory))
            second = store.publish("another.jsonl", self.produce, provenance=self.provenance)
            self.assertEqual(second["tool_inventory_sha256"], server._tool_inventory_sha256(upstream))
            self.assertNotEqual(second["tool_inventory_sha256"], inventory)

    def test_republish_ignores_changed_provenance_and_reads_legacy_manifest(self):
        original = self.store.publish("result.jsonl", self.produce, provenance=self.provenance)
        manifest = self.root / "result.jsonl" / "manifest.json"
        legacy = json.loads(manifest.read_bytes())
        self.assertEqual(legacy.pop("schema_version"), 1)
        manifest.write_text(json.dumps(legacy), encoding="ascii")
        retry = self.store.publish("result.jsonl", self.produce, provenance={"revision": "new"})
        self.assertEqual((retry["status"], retry["sha256"], retry["provenance"]),
                         ("skipped", original["sha256"], self.provenance))
        self.assertEqual(json.loads(manifest.read_bytes()), legacy)
        with self.assertRaises(FileExistsError):
            self.store.publish("result.jsonl", lambda stream: {"bytes": stream.write(b"new")},
                               provenance=self.provenance)

    def test_case_variant_is_rejected_before_producing(self):
        self.store.publish("Foo.jsonl", self.produce, provenance=self.provenance)

        def unexpected(stream):
            self.fail("A case collision reached the producer")

        with self.assertRaises(FileExistsError):
            self.store.publish("foo.jsonl", unexpected, provenance={})
        self.assertEqual([item["name"] for item in self.store.list()["artifacts"]], ["Foo.jsonl"])

    def test_list_skips_corrupt_manifest_and_paginates(self):
        for name in ("a.jsonl", "b.jsonl", "c.jsonl"):
            self.store.publish(name, self.produce, provenance={})
        (self.root / "b.jsonl" / "manifest.json").write_bytes(b"{")
        first = self.store.list(limit=2)
        self.assertEqual([item["name"] for item in first["artifacts"]], ["a.jsonl"])
        self.assertEqual(first["total"], 3)
        self.assertEqual(first["next_offset"], 2)
        self.assertEqual([item["name"] for item in first["errors"]], ["b.jsonl"])
        self.assertTrue(first["errors"][0]["error"])
        error_only = self.store.list(offset=1, limit=1)
        self.assertEqual((error_only["artifacts"], error_only["next_offset"]), ([], 2))
        last = self.store.list(offset=first["next_offset"], limit=2)
        self.assertEqual([item["name"] for item in last["artifacts"]], ["c.jsonl"])
        self.assertIsNone(last["next_offset"])
        with patch.dict(os.environ, {tools_export.ARTIFACT_ROOT_ENV: str(self.root)}):
            aggregate = tools_artifacts.v2_artifact_list()
        self.assertEqual(aggregate["errors"], first["errors"])
        self.assertEqual(aggregate["count"], 2)

    def test_root_preparation_reclaims_stale_stages(self):
        stale = self.root / ".stage-stale"
        fresh = self.root / ".stage-fresh"
        for stage in (stale, fresh):
            stage.mkdir()
            (stage / "partial").write_bytes(b"123456789")
        old = time.time() - 172800
        os.utime(stale, (old, old))
        os.utime(stale / "partial", (old, old))
        with self.assertLogs(tools_export.__name__, level="INFO") as logs:
            self.assertEqual(self.store.list()["artifacts"], [])
        self.assertFalse(stale.exists())
        self.assertTrue(fresh.is_dir())
        self.assertTrue(any(".stage-stale" in message and "9 bytes" in message for message in logs.output))

    def test_forced_failure_leaves_prior_publication(self):
        self.store.publish("kept.jsonl", self.produce, provenance=self.provenance)

        def failing_producer(stream):
            stream.write(b"partial")
            raise RuntimeError("forced failure")

        for name in ("kept.jsonl", "failed.jsonl"):
            with self.assertRaisesRegex(RuntimeError, "forced failure"):
                self.store.publish(name, failing_producer, provenance=self.provenance)
        self.assertEqual([item.name for item in self.root.iterdir() if item.name != ".store-lock"],
                         ["kept.jsonl"])
        chunk = self.store.get("kept.jsonl")
        self.assertEqual(base64.b64decode(chunk["content_base64"]), self.content)

    def test_path_refusal(self):
        for name in ("../out", "..\\out", "AUX.json", "C:out", "x/y", "x:stream", ".stage", "tail."):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.store.publish(name, self.produce, provenance=self.provenance)
        with self.assertRaises(ValueError):
            tools_export.ArtifactStore(Path("relative"))
        with self.assertRaises(ValueError):
            self.store.list(offset=-1)

    def test_v2_artifact_chunks_and_naming(self):
        data = bytes(range(250)) * 160

        def produce(output):
            output.write(data)
            return {}

        with patch.dict(os.environ, {"IDA_MCP_V2_ARTIFACT_ROOT": str(self.root)}):
            self.store.publish("sample-1.bin", produce, provenance={})
            self.assertEqual(tools_artifacts.v2_artifact_list()["artifacts"][0]["artifact_id"], "sample-1.bin")
            self.assertEqual(tools_artifacts.artifact_list(), tools_artifacts.v2_artifact_list())
            self.assertEqual(inspect.signature(tools_artifacts.artifact_get),
                             inspect.signature(tools_artifacts.v2_artifact_read))
            for invalid in ("../x", "a\\b", "C:x", "a:stream", "LPT1.txt", "tail."):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    tools_artifacts.v2_artifact_read(invalid)
            pages = [tools_artifacts.v2_artifact_read("sample-1.bin", offset)
                     for offset in (0, 16384, 32768)]
            self.assertEqual(pages, [tools_artifacts.artifact_get(artifact_id="sample-1.bin", offset=offset)
                                     for offset in (0, 16384, 32768)])
            self.assertEqual([p["offset"] for p in pages], [0, 16384, 32768])
            self.assertEqual([p["next_offset"] for p in pages], [16384, 32768, None])
            self.assertEqual([p["total_bytes"] for p in pages], [40000] * 3)
            self.assertEqual(b"".join(base64.b64decode(p["content_base64"], validate=True) for p in pages), data)
            self.assertEqual(pages[-1]["sha256"], hashlib.sha256(data).hexdigest())
            (self.root / "sample-1.bin" / "payload").write_bytes(b"!" * len(data))
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                tools_artifacts.v2_artifact_read("sample-1.bin")

    def test_verified_artifact_read_refuses_same_size_tamper(self):
        def produce_json(stream):
            stream.write(b'{"row":1}')
            return {}

        self.store.publish("input.json", produce_json, provenance=self.provenance)
        self.assertEqual(self.store.read_json("input.json"), {"row": 1})
        (self.root / "input.json" / "payload").write_bytes(b'{"row":2}')
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.store.read_json("input.json")

    def test_stdout_guard_restores_descriptors_after_error(self):
        prior_stdout, prior_stderr = sys.stdout, sys.stderr
        prior_fds = [os.fstat(fd) for fd in (1, 2)]
        with (tempfile.TemporaryFile(dir=self.root) as out,
              tempfile.TemporaryFile(dir=self.root) as err):
            with self.assertRaisesRegex(RuntimeError, "capture test"), tools_script.capture_fds(out, err):
                print("python stdout")
                print("python stderr", file=sys.stderr)
                os.write(1, b"fd1")
                os.write(2, b"fd2")
                raise RuntimeError("capture test")
            out.seek(0)
            err.seek(0)
            self.assertEqual(out.read().replace(b"\r\n", b"\n"), b"python stdout\nfd1")
            self.assertEqual(err.read().replace(b"\r\n", b"\n"), b"python stderr\nfd2")
        self.assertIs(sys.stdout, prior_stdout)
        self.assertIs(sys.stderr, prior_stderr)
        for fd, before in zip((1, 2), prior_fds):
            self.assertTrue(os.path.samestat(os.fstat(fd), before))

    def test_worker_tool_bodies_keep_stdout_pipe_empty(self):
        def native_message():
            os.write(1, b"IDA native diagnostic\n")
            print("IDA Python diagnostic", flush=True)

        def get_bytes_and_mask(address, size):
            native_message()
            return b"\x90" * size, b"\xff" * ((size + 7) // 8)

        def get_names():
            native_message()
            return [(0, "synthetic")]

        def worker_main():
            self.assertIn("--unsafe", sys.argv)
            context = mcp.registry.methods[server.BUILD_CONTEXT_METHOD]
            self.assertEqual(context(tool_inventory_sha256="b" * 64), {"ida_build": "9.5"})
            page = tools_sweep.disasm_range("db", 0, 2)
            self.assertEqual((page["bytes"], page["insn_rows"]), (2, 2))
            sweep = tools_sweep.sweep_range("db", 0, 2, "sweep.jsonl")
            self.assertEqual((sweep["rows"], sweep["insn_rows"]), (2, 2))
            self.assertEqual(sweep["tool_inventory_sha256"], "b" * 64)
            annotations = tools_annot.export_annotations("db", "annotations.json")
            self.assertEqual(annotations["names"], 1)

        mcp = SimpleNamespace(registry=SimpleNamespace(dispatch=lambda *args: None, methods={}))
        worker = SimpleNamespace(MCP_SERVER=mcp, main=worker_main)
        modules = {
            "ida_pro_mcp": SimpleNamespace(idalib_server=worker),
            "ida_pro_mcp.ida_mcp.sync": SimpleNamespace(
                get_tool_deadline=lambda: None, _get_tool_timeout_seconds=lambda: 60.0),
            "ida_bytes": SimpleNamespace(get_bytes_and_mask=get_bytes_and_mask, get_cmt=lambda *args: ""),
            "ida_ua": SimpleNamespace(insn_t=lambda: SimpleNamespace(get_canon_mnem=lambda: "nop"),
                                       decode_insn=lambda insn, ea: 1),
            "ida_lines": SimpleNamespace(GENDSM_FORCE_CODE=1, generate_disasm_line=lambda *args: "nop",
                                          tag_remove=lambda line: line),
            "ida_ida": SimpleNamespace(inf_get_min_ea=lambda: 0, inf_get_max_ea=lambda: 2),
            "ida_funcs": SimpleNamespace(get_func=lambda *args: None),
            "idaapi": SimpleNamespace(get_kernel_version=lambda: "9.5"),
            "idautils": SimpleNamespace(Names=get_names, Segments=lambda: [], XrefsFrom=lambda *args: []),
            "idc": SimpleNamespace(get_type=lambda ea: None),
        }
        sys.stdout.flush()
        sys.stderr.flush()
        read_fd, write_fd = os.pipe()
        old_out, old_err = os.dup(1), os.dup(2)
        inherit_out, inherit_err = os.get_inheritable(1), os.get_inheritable(2)
        try:
            with tempfile.TemporaryFile(dir=self.root) as diagnostics:
                os.dup2(write_fd, 1)
                os.close(write_fd)
                os.dup2(diagnostics.fileno(), 2)
                try:
                    with (patch.dict(sys.modules, modules),
                          patch.object(sys, "argv", ["idalib-mcp-v2"]),
                          patch.object(sys, "stdout", sys.stdout),
                          patch.object(sys, "__stdout__", sys.__stdout__),
                          patch.object(server, "_check_upstream"),
                          patch.object(server, "configure_artifact_root") as configure,
                          patch.object(server, "session_provenance", return_value={}),
                          patch.object(registry, "register"),
                          patch.object(tools_raw, "install_raw_open") as install_raw,
                          patch.object(tools_export, "_artifact_inventory", None),
                          patch.dict(os.environ, {tools_export.ARTIFACT_ROOT_ENV: str(self.root)})):
                        server._worker_main(["--port", "4321", "--artifact-root", str(self.root),
                                             "--raw-max-bytes", "1234", "--unsafe"])
                        configure.assert_called_once_with(self.root)
                        install_raw.assert_called_once_with(worker, 1234)
                finally:
                    os.dup2(old_out, 1, inheritable=inherit_out)
                    os.dup2(old_err, 2, inheritable=inherit_err)
                diagnostics.seek(0)
                noise = diagnostics.read()
                self.assertIn(b"IDA native diagnostic", noise)
                self.assertIn(b"IDA Python diagnostic", noise)
            self.assertEqual(os.read(read_fd, 4096), b"")
        finally:
            for fd in (read_fd, old_out, old_err):
                os.close(fd)

    def test_script_fd1_is_exclusive_and_transport_pipe_stays_json(self):
        script_started, finish_script = Event(), Event()
        script = self.root / "concurrent_script.py"
        script.write_text(
            "import os\nfrom _round3c_test_events import started, finish\n"
            "for index in range(32):\n"
            "    os.write(1, ('script-%02d\\n' % index).encode('ascii'))\n"
            "    if index == 0:\n"
            "        started.set()\n"
            "        if not finish.wait(5):\n"
            "            raise RuntimeError('concurrency test timed out')\n",
            encoding="utf-8",
        )
        methods = {}

        def dispatch(request):
            response = {"jsonrpc": "2.0", "id": request["id"]}
            if request["method"] == "ping":
                return {**response, "result": {}}
            params = request["params"]
            body = methods[params["name"]](**params["arguments"])
            return {**response, "result": {"structuredContent": body, "isError": False}}

        def disassemble(*args, **kwargs):
            os.write(1, b"native-disasm\n")
            return {"insn_rows": 1}

        mcp = SimpleNamespace(tools=SimpleNamespace(methods=methods), registry=SimpleNamespace(dispatch=dispatch),
                              _enabled_extensions=local(), _extensions_registry={})
        worker = SimpleNamespace(_PUMP=SimpleNamespace(active=False),
                                 idb_list=lambda: {"sessions": [{"session_id": "db"}]})
        api = SimpleNamespace(MCP_SERVER=mcp, idasync=lambda f: f,
                              tool=lambda f: methods.update({f.__name__: f}))
        modules = {"ida_pro_mcp": SimpleNamespace(ida_mcp=api), "ida_pro_mcp.ida_mcp": api,
                   "ida_pro_mcp.ida_mcp.api_core": SimpleNamespace(invalidate_strings_cache=lambda: None),
                   "_round3c_test_events": SimpleNamespace(started=script_started, finish=finish_script)}

        def call(transport, request_id, name=None, **arguments):
            request = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call" if name else "ping"}
            if name:
                request["params"] = {"name": name, "arguments": arguments}
            response = mcp.registry.dispatch(json.dumps(request).encode("utf-8"))
            os.write(transport, json.dumps(response).encode("utf-8") + b"\n")
            return response["result"]

        sys.stdout.flush()
        sys.stderr.flush()
        read_fd, write_fd = os.pipe()
        old_out, old_err = os.dup(1), os.dup(2)
        inherit_out, inherit_err = os.get_inheritable(1), os.get_inheritable(2)
        try:
            with tempfile.TemporaryFile(dir=self.root) as diagnostics:
                os.dup2(diagnostics.fileno(), 2)
                os.dup2(write_fd, 1)
                try:
                    with (patch.object(sys, "stdout", sys.stdout), patch.object(sys, "__stdout__", sys.__stdout__),
                          patch.dict(sys.modules, modules), patch.object(tools_sweep, "disasm_range", disassemble),
                          patch.object(tools_script, "artifact_store", return_value=self.store)):
                        transport = server._guard_worker_stdout()
                        try:
                            registry.register(worker)
                            server._enable_worker_extensions(mcp)
                            server._coordinate_worker_tools(mcp)
                            with ThreadPoolExecutor(max_workers=2) as executor:
                                running = executor.submit(call, transport, 1, "v2_run_script", database="db",
                                                          script_path=str(script), out_path="concurrent.log")
                                try:
                                    self.assertTrue(script_started.wait(5), "script never captured fd 1")
                                    concurrent = executor.submit(call, transport, 2, "disasm_range", database="db",
                                                                 start=0, end=1).result(timeout=5)
                                    self.assertTrue(concurrent["isError"])
                                    self.assertIn("BUSY:", concurrent["content"][0]["text"])
                                    self.assertEqual(call(transport, 3), {})
                                finally:
                                    finish_script.set()
                                receipt = running.result(timeout=5)["structuredContent"]
                            self.assertEqual(receipt["exit_code"], 0)
                            page = call(transport, 4, "disasm_range", database="db", start=0, end=1)
                            self.assertEqual(page["structuredContent"], {"insn_rows": 1})
                        finally:
                            os.close(transport)
                finally:
                    os.dup2(old_out, 1, inheritable=inherit_out)
                    os.dup2(old_err, 2, inheritable=inherit_err)
                diagnostics.seek(0)
                self.assertIn(b"native-disasm", diagnostics.read())
        finally:
            for fd in (write_fd, old_out, old_err):
                os.close(fd)
            with os.fdopen(read_fd, "rb") as wire:
                responses = [json.loads(line) for line in wire]
        self.assertEqual([response["id"] for response in responses], [2, 3, 1, 4])
        with self.store.open_verified("concurrent.log") as (_, payload):
            self.assertEqual(payload.read().splitlines(), [b"script-%02d" % i for i in range(32)])

    def test_sweep_local_deadline_discards_partial_artifact(self):
        modules = {"ida_pro_mcp.ida_mcp.sync": SimpleNamespace(_get_tool_timeout_seconds=lambda: 2)}

        def rows(*args):
            yield {"address": "0x0", "size": 1, "kind": "RAW", "bytes": "00"}
            clock[0] = 12
            yield {"address": "0x1", "size": 1, "kind": "RAW", "bytes": "00"}

        clock = [10]
        with (patch.dict(sys.modules, modules),
              patch.object(server, "session_provenance", return_value={}),
              patch.object(tools_sweep, "_ida_rows", side_effect=rows),
              patch.object(tools_sweep, "time", SimpleNamespace(monotonic=lambda: clock[0])),
              patch.dict(os.environ, {tools_export.ARTIFACT_ROOT_ENV: str(self.root)})):
            with self.assertRaisesRegex(TimeoutError, "deadline at 0x1"):
                tools_sweep.sweep_range("db", 0, 2, "timeout.jsonl")
        self.assertEqual(self.store.list()["artifacts"], [])
        self.assertEqual(list(self.root.glob(".stage-*")), [])

    def test_script_logs_exit_and_timeout(self):
        script = self.root.parent / "sample.py"
        script.write_text("import os, sys\nos.write(1, b'fd1')\n"
                          "print(sys.argv[1], file=sys.stderr)\nresult = {'ok': True}", encoding="utf-8")
        with patch.dict(os.environ, {"IDA_MCP_V2_ARTIFACT_ROOT": str(self.root)}):
            ran = tools_script.v2_run_script("synthetic", str(script), ["fd2"], out_path="script.log")
            log = (self.root / ran["artifact_id"] / "payload").read_bytes()
            self.assertEqual(log.replace(b"\r\n", b"\n"), b"fd1fd2\n")
            self.assertEqual(ran["stdout_bytes"] + ran["stderr_bytes"], len(log))
            self.assertEqual(ran["sha256"], hashlib.sha256(log).hexdigest())
            self.assertEqual((ran["result"], ran["exit_code"]), ({"ok": True}, 0))
            failed = tools_script.v2_py_eval("synthetic", "print('kept')\nraise ValueError('boom')")
            self.assertEqual((failed["exception"], failed["exit_code"], failed["execution_status"]),
                             ("ValueError", 1, "failed"))
            self.assertGreater(failed["stdout_bytes"], 0)
            self.assertGreater(failed["stderr_bytes"], 0)
            timed = tools_script.v2_py_eval("synthetic", "while True:\n    pass", timeout_s=1)
            self.assertEqual((timed["exit_code"], timed["execution_status"]), (124, "timeout"))

    def test_link_refusal(self):
        self.store.publish("original.jsonl", self.produce, provenance=self.provenance)
        link = self.root / "alias.jsonl"
        if os.name == "nt":
            # Directory junctions are reparse points and require no symlink privilege.
            result = subprocess.run(
                ["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(self.root / "original.jsonl")],
                capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            link.symlink_to(self.root / "original.jsonl", target_is_directory=True)
        try:
            with self.assertRaises(ValueError):
                self.store.get("alias.jsonl")
        finally:
            link.rmdir() if os.name == "nt" else link.unlink()

    def test_root_allows_link_ancestor_but_rejects_link_leaf(self):
        target = self.root.parent / "target"
        target.mkdir()
        link = self.root.parent / "redirected"
        if os.name == "nt":
            created = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(target)],
                                     capture_output=True, check=False)
            self.assertEqual(created.returncode, 0, created.stderr)
        else:
            link.symlink_to(target, target_is_directory=True)
        try:
            store = tools_export.ArtifactStore(link / "artifacts")
            self.assertEqual(store.root.resolve(), target / "artifacts")
            with self.assertRaises(ValueError):
                tools_export.ArtifactStore(link)
        finally:
            link.rmdir() if os.name == "nt" else link.unlink()


def load_tests(loader, tests, pattern):
    for module in ("test_fingerprints", "test_annotations", "test_analysis"):
        tests.addTests(loader.loadTestsFromModule(importlib.import_module(module)))
    return tests


if __name__ == "__main__":
    unittest.main(verbosity=2)
