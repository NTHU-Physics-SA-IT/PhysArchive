"""Per-process telemetry. No admission control, request data or external clients."""

import asyncio
import json
import os
import secrets
import threading
import time
from contextlib import contextmanager
from functools import wraps

KINDS = (
    "http",
    "websocket",
    "transaction",
    "staging",
    "storage",
    "compensation",
    "cleanup",
    "reconcile",
)
PREFIX = b"PHYSARCHIVE_DRAIN "
INTERVAL = 2


class Observer:
    def __init__(self, role):
        self.role = role
        self.pid = os.getpid()
        self.generation = secrets.token_hex(16)
        self.lock = threading.Lock()
        self.active = dict.fromkeys(KINDS, 0)
        self.started = dict.fromkeys(KINDS, 0)
        self.sequence = 0
        self.invalid = False
        self.task = None

    def enter(self, kind):
        with self.lock:
            self.started[kind] += 1
            self.active[kind] += 1

    def leave(self, kind):
        with self.lock:
            if not self.active[kind]:
                self.invalid = True
                return
            self.active[kind] -= 1

    def snapshot(self, state="running"):
        with self.lock:
            self.sequence += 1
            return {
                "schema": 1,
                "role": self.role,
                "pid": self.pid,
                "generation": self.generation,
                "sequence": self.sequence,
                "time_ns": time.time_ns(),
                "monotonic_ns": time.monotonic_ns(),
                "state": "invalid"
                if self.invalid or os.getpid() != self.pid
                else state,
                "active": self.active.copy(),
                "started": self.started.copy(),
            }

    async def publish(self, state):
        # Let a stalled event loop or log sink cause stale evidence. Never queue
        # multiple pending snapshots or block the event loop on container logs.
        line = (
            PREFIX
            + json.dumps(self.snapshot(state), separators=(",", ":")).encode()
            + b"\n"
        )
        try:
            if await asyncio.to_thread(os.write, 1, line) != len(line):
                self.invalid = True
        except (OSError, RuntimeError):
            self.invalid = True

    async def run(self):
        while True:
            await self.publish("running")
            await asyncio.sleep(INTERVAL)


_current: Observer | None = None


def start(role):
    global _current
    if _current is not None:
        _current.invalid = True
        return
    observer = Observer(role)
    observer.task = asyncio.create_task(observer.run())
    _current = observer


async def stop():
    global _current
    observer = _current
    if observer is None:
        return
    _current = None
    observer.task.cancel()
    await asyncio.gather(observer.task, return_exceptions=True)
    try:
        async with asyncio.timeout(1):
            await observer.publish("stopped")
    except TimeoutError:
        pass  # The collector also rejects stale or missing workers.


@contextmanager
def activity(kind):
    observer = _current
    if observer is not None:
        observer.enter(kind)
    try:
        yield
    finally:
        if observer is not None:
            observer.leave(kind)


def observed(kind):
    """Keep the counter until the coroutine has actually unwound."""

    def decorate(fn):
        @wraps(fn)
        async def wrapped(*args, **kwargs):
            with activity(kind):
                return await fn(*args, **kwargs)

        return wrapped

    return decorate


async def in_thread(kind, function, /, *args, **kwargs):
    observer = _current
    if observer is None:
        return await asyncio.to_thread(function, *args, **kwargs)
    # Count queued work too. Only the actual worker can release this counter.
    # If the awaiter is cancelled before dispatch is confirmed, we cannot
    # distinguish a cancelled queue entry from a late-starting thread.
    observer.enter(kind)
    dispatched = threading.Event()

    def execute():
        dispatched.set()
        try:
            return function(*args, **kwargs)
        finally:
            observer.leave(kind)

    try:
        return await asyncio.to_thread(execute)
    finally:
        if not dispatched.is_set():
            observer.invalid = True


class DrainMiddleware:
    """Cover the whole ASGI invocation including streams and response callbacks."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        kind = scope["type"]
        if kind not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        with activity(kind):
            return await self.app(scope, receive, send)


def transaction_started(session, transaction):
    if transaction.parent is None and _current is not None:
        _current.enter("transaction")


def transaction_ended(session, transaction):
    if transaction.parent is None and _current is not None:
        _current.leave("transaction")
