"""Execute trusted IDAPython input on its database worker and keep the logs."""

import ast
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import hashlib
import json
import os
from pathlib import Path
import reprlib
import shutil
import sys
import tempfile
import time
import traceback
import uuid

from .tools_artifacts import safe_artifact_name
from .tools_export import artifact_store
from .worker_gate import worker_slot


MAX_SCRIPT_BYTES = 1 << 20
MAX_INLINE_BYTES = 256 << 10
MAX_LOG_BYTES = 128 << 20
MAX_TIMEOUT_S = 900
_EVAL_GLOBALS = {"__name__": "__main__"}


class ScriptTimeout(BaseException):
    """The script exceeded its cooperative Python execution deadline."""


@contextmanager
def capture_fds(stdout, stderr):
    """Redirect Python and CRT writes on descriptors 1 and 2, then restore both."""
    for stream in (sys.stdout, sys.stderr):
        stream.flush()
    with ExitStack() as restore:
        for fd, target in ((1, stdout), (2, stderr)):
            saved = os.dup(fd)
            restore.callback(os.close, saved)
            # Python's text wrappers are closed and flushed before these callbacks.
            restore.callback(os.dup2, saved, fd, inheritable=os.get_inheritable(fd))
            os.dup2(target.fileno(), fd)
        with ExitStack() as streams:
            for fd, redirect in ((1, redirect_stdout), (2, redirect_stderr)):
                text = streams.enter_context(os.fdopen(os.dup(fd), "w", encoding="utf-8", errors="backslashreplace",
                                                        buffering=1))
                streams.enter_context(redirect(text))
            try:
                yield
            finally:
                for stream in (sys.__stdout__, sys.__stderr__):
                    if stream is not None and not stream.closed:
                        stream.flush()


def _execution_options(timeout_s: int, out_path: str | None) -> str:
    if type(timeout_s) is not int or not 1 <= timeout_s <= MAX_TIMEOUT_S:
        raise ValueError(f"timeout_s must be an integer from 1 to {MAX_TIMEOUT_S}")
    return safe_artifact_name(out_path if out_path is not None else f"script-{uuid.uuid4().hex}.log")


def _trace_deadline(function, timeout_s):
    deadline = time.monotonic() + timeout_s

    def trace(frame, event, arg):
        if time.monotonic() >= deadline:
            raise ScriptTimeout(f"script exceeded {timeout_s} seconds")
        return trace

    previous = sys.gettrace()
    sys.settrace(trace)
    try:
        result = function()
        if time.monotonic() >= deadline:
            raise ScriptTimeout(f"script exceeded {timeout_s} seconds")
        return result
    finally:
        sys.settrace(previous)


def _result(value):
    try:
        encoded = json.dumps(value, allow_nan=False)
        if len(encoded) <= 4096:
            return json.loads(encoded)
    except (TypeError, ValueError, RecursionError):
        pass
    return {"type": type(value).__name__, "repr": reprlib.repr(value)[:512]}


@worker_slot(exclusive=True)
def _execute(database, function, timeout_s, name, provenance):
    store = artifact_store()
    if os.path.lexists(store.root / name):
        raise FileExistsError(f"An artifact named {name!r} already exists")
    outcome = {"exit_code": 0, "execution_status": "completed", "result": None}

    def produce(output):
        with (tempfile.TemporaryFile(dir=Path(output.name).parent) as stdout,
              tempfile.TemporaryFile(dir=Path(output.name).parent) as stderr):
            with capture_fds(stdout, stderr):
                try:
                    outcome["result"] = _trace_deadline(lambda: _result(function()), timeout_s)
                except ScriptTimeout as exc:
                    outcome.update(exit_code=124, execution_status="timeout")
                    print(str(exc), file=sys.stderr)
                except SystemExit as exc:
                    code = exc.code
                    if code is not None and not isinstance(code, int):
                        print(code, file=sys.stderr)
                    outcome.update(exit_code=0 if code is None else int(code) if isinstance(code, int) else 1,
                                   execution_status="exited")
                except BaseException as exc:
                    outcome.update(exit_code=1, execution_status="failed", exception=type(exc).__name__)
                    traceback.print_exc()

            sizes = [os.fstat(stream.fileno()).st_size for stream in (stdout, stderr)]
            budget = MAX_LOG_BYTES
            for stream, size in zip((stdout, stderr), sizes):
                stream.seek(0)
                if size <= budget:
                    shutil.copyfileobj(stream, output, length=65536)
                else:
                    remaining = budget
                    while remaining:
                        chunk = stream.read(min(65536, remaining))
                        if not chunk:
                            break
                        output.write(chunk)
                        remaining -= len(chunk)
                budget -= min(size, budget)
            outcome["log_truncated"] = sum(sizes) > MAX_LOG_BYTES
            return {"stdout_bytes": sizes[0], "stderr_bytes": sizes[1]}

    receipt = store.publish(name, produce, provenance={"database": database, **provenance})
    return {**receipt, **outcome, "artifact_id": name}


def v2_run_script(database: str, script_path: str, args: list[str] | None = None,
                  timeout_s: int = 120, out_path: str | None = None) -> dict:
    """Run a VM-local UTF-8 Python file on the IDA thread and publish its log."""
    name = _execution_options(timeout_s, out_path)
    if not isinstance(script_path, str) or not script_path.strip() or "\x00" in script_path:
        raise ValueError("script_path must be a nonempty file path")
    if args is not None and (not isinstance(args, list) or any(not isinstance(arg, str) for arg in args)):
        raise ValueError("args must be an array of strings")
    path = Path(script_path).resolve(strict=True)
    if not path.is_file():
        raise ValueError("script_path must name a regular file")
    with path.open("rb") as source:
        data = source.read(MAX_SCRIPT_BYTES + 1)
    if len(data) > MAX_SCRIPT_BYTES:
        raise ValueError("script source exceeds 1 MiB")
    code = data.decode("utf-8-sig")

    def run():
        previous_argv = sys.argv
        previous_path = sys.path
        sys.argv = [str(path), *(args or ())]
        sys.path = [str(path.parent), *previous_path]
        namespace = {"__name__": "__main__", "__file__": str(path)}
        try:
            exec(compile(code, str(path), "exec"), namespace)
            return namespace.get("result")
        finally:
            sys.argv = previous_argv
            sys.path = previous_path

    return _execute(database, run, timeout_s, name, {
        "script_path": str(path), "script_sha256": hashlib.sha256(data).hexdigest(),
    })


def v2_py_eval(database: str, code: str, timeout_s: int = 60, out_path: str | None = None) -> dict:
    """Run inline IDAPython, return the last expression, and publish its log."""
    name = _execution_options(timeout_s, out_path)
    if not isinstance(code, str) or not code.strip():
        raise ValueError("code must be a nonempty string")
    source = code.encode("utf-8")
    if len(source) > MAX_INLINE_BYTES:
        raise ValueError("inline source exceeds 256 KiB")

    def run():
        filename = "<v2_py_eval>"
        tree = ast.parse(code, filename)
        final = tree.body.pop() if tree.body and isinstance(tree.body[-1], ast.Expr) else None
        exec(compile(tree, filename, "exec"), _EVAL_GLOBALS)
        if final is not None:
            return eval(compile(ast.Expression(final.value), filename, "eval"), _EVAL_GLOBALS)
        return None

    return _execute(database, run, timeout_s, name, {"source_sha256": hashlib.sha256(source).hexdigest()})
