"""Zero-source-edit Python T2 (asyncio / ThreadPoolExecutor) handoff observer.

Emits `agentprov.runtime_t2_handoff/v1` JSONL receipts tying a logical tool call
in `contextvars` to the exact OS worker thread (`threading.get_native_id()`) and
monotonic execution bracket `[worker_enter_ns, worker_exit_ns]`.

Fail-closed by design: operations outside an active `tool_call_scope` emit no
receipt and are never guessed from neighboring calls.
"""
from __future__ import annotations

import asyncio
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import contextmanager
import contextvars
import itertools
import json
import os
import sys
import threading
import time
from typing import Any, Callable, Iterator, Optional

SCHEMA = "agentprov.runtime_t2_handoff/v1"

_ACTIVE_CALL: contextvars.ContextVar[Optional[dict[str, Any]]] = contextvars.ContextVar(
    "agentprov_t2_active_call", default=None
)
_GEN_COUNTER = itertools.count(1)
_WRITE_LOCK = threading.Lock()
_INSTALL_LOCK = threading.Lock()
_THREAD_STATE = threading.local()
_INSTALLED = False
_SINK_PATH: Optional[str] = None
_WARNED_SINK_ERROR = False
_ORIG_TPE_SUBMIT = None
_ORIG_LOOP_RUN_IN_EXECUTOR = None


def _native_tid() -> int:
    get_native = getattr(threading, "get_native_id", None)
    if callable(get_native):
        return int(get_native())
    return int(threading.get_ident())


def _emit_receipt(rec: dict[str, Any], sink_path: Optional[str] = None) -> None:
    global _WARNED_SINK_ERROR
    path = sink_path or _SINK_PATH or os.environ.get("AGENTPROV_T2_HANDOFF_PATH", "")
    if not path:
        return
    data = (json.dumps(rec, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    for attr in ("O_NOFOLLOW", "O_CLOEXEC"):
        flags |= getattr(os, attr, 0)
    with _WRITE_LOCK:
        try:
            fd = os.open(path, flags, 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
        except OSError as exc:
            if not _WARNED_SINK_ERROR:
                _WARNED_SINK_ERROR = True
                try:
                    sys.stderr.write(f"agentprov.t2_handoff: failed to write receipt to {path}: {exc}\n")
                except Exception:
                    pass


@contextmanager
def tool_call_scope(
    call_id: str,
    *,
    run_id: str = "",
    session_id: str = "",
    request_id: str = "",
    operation: str = "",
    target: str = "",
    sink_path: Optional[str] = None,
) -> Iterator[dict[str, Any]]:
    """Bind a logical tool call to the current asyncio task / contextvars scope."""
    if not call_id or not isinstance(call_id, str):
        raise ValueError("non-empty call_id required")
    scope = {
        "call_id": call_id,
        "run_id": run_id or os.environ.get("AGENTPROV_RUN_ID", ""),
        "session_id": session_id or os.environ.get("AGENTPROV_SESSION_ID", ""),
        "request_id": request_id or call_id,
        "operation": operation,
        "target": target,
        "sink_path": sink_path,
    }
    token = _ACTIVE_CALL.set(scope)
    try:
        yield scope
    finally:
        _ACTIVE_CALL.reset(token)


def record_inline_effect(
    operation: str,
    target: str,
    fn: Callable[..., Any],
    *args: Any,
    **kwargs: Any,
) -> Any:
    """Bracket a synchronous / inline event-loop operation on the current thread."""
    scope = _ACTIVE_CALL.get()
    if not scope or getattr(_THREAD_STATE, "in_bracket", False):
        return fn(*args, **kwargs)
    gen = next(_GEN_COUNTER)
    tid = _native_tid()
    enter_ns = time.monotonic_ns()
    _THREAD_STATE.in_bracket = True
    try:
        return fn(*args, **kwargs)
    finally:
        _THREAD_STATE.in_bracket = False
        exit_ns = time.monotonic_ns()
        _emit_receipt(
            {
                "schema": SCHEMA,
                "runtime": "python",
                "mode": "asyncio_inline",
                "run_id": scope["run_id"],
                "session_id": scope["session_id"],
                "call_id": scope["call_id"],
                "request_id": scope["request_id"],
                "generation": gen,
                "pid": os.getpid(),
                "submit_tid": tid,
                "worker_tid": tid,
                "operation": operation or scope.get("operation", ""),
                "target": target or scope.get("target", ""),
                "submit_ns": enter_ns,
                "worker_enter_ns": enter_ns,
                "worker_exit_ns": exit_ns,
            },
            sink_path=scope.get("sink_path"),
        )


def _wrap_worker_fn(
    scope: dict[str, Any],
    fn: Callable[..., Any],
    submit_tid: int,
    submit_ns: int,
    generation: int,
    ctx: contextvars.Context,
) -> Callable[..., Any]:
    def _traced(*args: Any, **kwargs: Any) -> Any:
        worker_tid = _native_tid()
        enter_ns = time.monotonic_ns()
        prev_in_bracket = getattr(_THREAD_STATE, "in_bracket", False)
        _THREAD_STATE.in_bracket = True
        try:
            return ctx.run(fn, *args, **kwargs)
        finally:
            _THREAD_STATE.in_bracket = prev_in_bracket
            exit_ns = time.monotonic_ns()
            _emit_receipt(
                {
                    "schema": SCHEMA,
                    "runtime": "python",
                    "mode": "thread_pool_executor",
                    "run_id": scope["run_id"],
                    "session_id": scope["session_id"],
                    "call_id": scope["call_id"],
                    "request_id": scope["request_id"],
                    "generation": generation,
                    "pid": os.getpid(),
                    "submit_tid": submit_tid,
                    "worker_tid": worker_tid,
                    "operation": scope.get("operation", ""),
                    "target": scope.get("target", ""),
                    "submit_ns": submit_ns,
                    "worker_enter_ns": enter_ns,
                    "worker_exit_ns": exit_ns,
                },
                sink_path=scope.get("sink_path"),
            )

    setattr(_traced, "_agentprov_t2_wrapped", True)
    return _traced


def install_t2_hooks(sink_path: Optional[str] = None) -> bool:
    """Idempotently wrap ThreadPoolExecutor.submit & asyncio loop.run_in_executor."""
    global _INSTALLED, _SINK_PATH, _ORIG_TPE_SUBMIT, _ORIG_LOOP_RUN_IN_EXECUTOR
    with _INSTALL_LOCK:
        if sink_path is not None:
            _SINK_PATH = sink_path
        if _INSTALLED:
            return False

        _ORIG_TPE_SUBMIT = ThreadPoolExecutor.submit

        def _wrapped_submit(self, fn, /, *args, **kwargs):
            scope = _ACTIVE_CALL.get()
            if scope is None or getattr(fn, "_agentprov_t2_wrapped", False):
                return _ORIG_TPE_SUBMIT(self, fn, *args, **kwargs)
            gen = next(_GEN_COUNTER)
            wrapped = _wrap_worker_fn(
                scope, fn, _native_tid(), time.monotonic_ns(), gen, contextvars.copy_context()
            )
            return _ORIG_TPE_SUBMIT(self, wrapped, *args, **kwargs)

        ThreadPoolExecutor.submit = _wrapped_submit

        _ORIG_LOOP_RUN_IN_EXECUTOR = asyncio.BaseEventLoop.run_in_executor

        def _wrapped_run_in_executor(self, executor, func, *args):
            # ThreadPoolExecutor.submit (including CPython's default executor for
            # executor=None / asyncio.to_thread) is handled by _wrapped_submit.
            # Never wrap ProcessPoolExecutor because local closures cannot be pickled.
            scope = _ACTIVE_CALL.get()
            if (
                scope is None
                or getattr(func, "_agentprov_t2_wrapped", False)
                or isinstance(executor, (ThreadPoolExecutor, ProcessPoolExecutor))
            ):
                return _ORIG_LOOP_RUN_IN_EXECUTOR(self, executor, func, *args)
            gen = next(_GEN_COUNTER)
            wrapped = _wrap_worker_fn(
                scope, func, _native_tid(), time.monotonic_ns(), gen, contextvars.copy_context()
            )
            return _ORIG_LOOP_RUN_IN_EXECUTOR(self, executor, wrapped, *args)

        asyncio.BaseEventLoop.run_in_executor = _wrapped_run_in_executor
        _INSTALLED = True
        return True


def uninstall_t2_hooks() -> None:
    """Restore original ThreadPoolExecutor.submit and BaseEventLoop.run_in_executor."""
    global _INSTALLED, _SINK_PATH
    with _INSTALL_LOCK:
        if not _INSTALLED:
            return
        if _ORIG_TPE_SUBMIT is not None:
            ThreadPoolExecutor.submit = _ORIG_TPE_SUBMIT
        if _ORIG_LOOP_RUN_IN_EXECUTOR is not None:
            asyncio.BaseEventLoop.run_in_executor = _ORIG_LOOP_RUN_IN_EXECUTOR
        _INSTALLED = False
        _SINK_PATH = None
