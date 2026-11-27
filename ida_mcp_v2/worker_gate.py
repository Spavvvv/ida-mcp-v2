"""Keep FD capture exclusive across the worker's request and IDA threads."""

from contextlib import contextmanager
from threading import Lock


BUSY_SCRIPT = "BUSY: an exclusive v2 script is running in this worker; retry after it finishes."
BUSY_WORKER = "BUSY: another worker request is active; retry the exclusive script after it finishes."
SCRIPT_TOOLS = frozenset({"v2_run_script", "v2_py_eval"})

_lock = Lock()
_active_requests = 0
_exclusive = False


class WorkerBusyError(RuntimeError):
    """The worker cannot run a script and another tool at the same time."""


@contextmanager
def worker_slot(*, exclusive: bool = False):
    global _active_requests, _exclusive
    with _lock:
        if _exclusive:
            raise WorkerBusyError(BUSY_SCRIPT)
        if exclusive and _active_requests:
            raise WorkerBusyError(BUSY_WORKER)
        _active_requests += 1
        _exclusive = exclusive
    try:
        yield
    finally:
        with _lock:
            _active_requests -= 1
            if exclusive:
                _exclusive = False


def require_script_slot_available() -> None:
    """Fail fast before submitting to the pump; the IDA thread claims the slot."""
    with _lock:
        if _exclusive:
            raise WorkerBusyError(BUSY_SCRIPT)
        if _active_requests:
            raise WorkerBusyError(BUSY_WORKER)
