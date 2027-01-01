"""Exercise the stdlib worker signal producer without loading app settings or a DB."""

import asyncio
import json
import runpy
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
module = runpy.run_path(str(ROOT / "backend/app/core/drain.py"))
# Run the standalone producer in its own namespace, independent of FastAPI.
api = module["start"].__globals__


class WorkerSignals(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.worker = module["Observer"]("web")
        api["_current"] = self.worker
        self.addCleanup(api.update, _current=None)

    def count(self, kind):
        return self.worker.snapshot()["active"][kind]

    async def test_http_stream_and_response_callback(self):
        async def app(scope, receive, send):
            self.assertEqual(self.count("http"), 1)
            await send({"type": "http.response.body", "body": b"private"})
            await asyncio.sleep(0)
            self.assertEqual(self.count("http"), 1)
            return 42

        sent = []

        async def send(event):
            sent.append(event)

        invoke = module["DrainMiddleware"](app)
        self.assertEqual(await invoke({"type": "http"}, None, send), 42)
        self.assertEqual(sent[0]["body"], b"private")
        self.assertEqual(self.count("http"), 0)
        self.assertEqual(self.worker.snapshot()["started"]["http"], 1)

    async def test_concurrent_websockets_and_cancellation(self):
        ready = asyncio.Event()

        async def app(*args):
            if self.count("websocket") == 2:
                ready.set()
            await asyncio.Event().wait()

        invoke = module["DrainMiddleware"](app)
        tasks = [
            asyncio.create_task(invoke({"type": "websocket"}, None, None))
            for _ in range(2)
        ]
        try:
            await asyncio.wait_for(ready.wait(), 2)
            self.assertEqual(self.count("websocket"), 2)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        self.assertTrue(all(t.cancelled() for t in tasks))
        self.assertEqual(self.count("websocket"), 0)

    async def test_failures_and_lifespan(self):
        error = RuntimeError("private")

        async def app(*args):
            raise error

        for kind in ("lifespan", "http"):
            with self.assertRaises(RuntimeError) as caught:
                await module["DrainMiddleware"](app)({"type": kind}, None, None)
            self.assertIs(caught.exception, error)
        self.assertEqual(sum(self.worker.snapshot()["started"].values()), 1)
        self.assertEqual(sum(self.worker.snapshot()["active"].values()), 0)

    async def test_thread_outlives_cancelled_request(self):
        started, release = threading.Event(), threading.Event()

        def block():
            started.set()
            release.wait(5)

        task = asyncio.create_task(module["in_thread"]("storage", block))
        try:
            self.assertTrue(await asyncio.to_thread(started.wait, 2))
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertEqual(self.count("storage"), 1)
        finally:
            release.set()
        async with asyncio.timeout(2):
            while self.count("storage"):
                await asyncio.sleep(0.01)
        self.assertEqual(self.worker.snapshot()["started"]["storage"], 1)

    async def test_cancel_while_queued_invalidates_evidence(self):
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
        started = asyncio.Event()
        release = threading.Event()
        called = threading.Event()

        def occupy():
            loop.call_soon_threadsafe(started.set)
            release.wait(5)

        blocker = asyncio.create_task(asyncio.to_thread(occupy))
        try:
            await asyncio.wait_for(started.wait(), 2)
            task = asyncio.create_task(module["in_thread"]("storage", called.set))
            await asyncio.sleep(0)
            self.assertEqual(self.count("storage"), 1)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertEqual(self.worker.snapshot()["state"], "invalid")
        finally:
            release.set()
            await blocker
        self.assertFalse(called.is_set())

    async def test_thread_exception_and_arguments(self):
        self.assertEqual(await module["in_thread"]("staging", int, "10", base=2), 2)
        with self.assertRaises(ValueError):
            await module["in_thread"]("staging", int, "private")
        self.assertEqual(self.count("staging"), 0)
        self.assertEqual(self.worker.snapshot()["started"]["staging"], 2)

    async def test_nested_cleanup_and_failed_compensation(self):
        @module["observed"]("compensation")
        async def action():
            with module["activity"]("cleanup"):
                self.assertEqual(self.count("compensation"), 1)
                self.assertEqual(self.count("cleanup"), 1)
                raise RuntimeError("private")

        with self.assertRaises(RuntimeError):
            await action()
        self.assertEqual(sum(self.worker.snapshot()["active"].values()), 0)
        self.assertEqual(sum(self.worker.snapshot()["started"].values()), 2)

    async def test_task_emits_only_aggregate_and_stops(self):
        api["_current"] = None
        lines = []

        def output(fd, line):
            self.assertEqual(fd, 1)
            lines.append(line)
            return len(line)

        with patch.object(api["os"], "write", side_effect=output):
            module["start"]("reconciler")
            try:
                with module["activity"]("reconcile"):
                    async with asyncio.timeout(2):
                        while not lines:
                            await asyncio.sleep(0.01)
            finally:
                await module["stop"]()
        self.assertIsNone(api["_current"])
        self.assertTrue(all(line.startswith(module["PREFIX"]) for line in lines))
        first, last = (
            json.loads(line.removeprefix(module["PREFIX"])) for line in lines
        )
        self.assertEqual(first["state"], "running")
        self.assertEqual(first["active"]["reconcile"], 1)
        self.assertEqual(last["active"]["reconcile"], 0)
        self.assertEqual(last["state"], "stopped")
        self.assertEqual(first["generation"], last["generation"])
        self.assertEqual(first["sequence"] + 1, last["sequence"])
        self.assertNotIn("private", str(lines))

    async def test_write_failure_invalidates_evidence(self):
        with patch.object(api["os"], "write", side_effect=OSError("unavailable")):
            await self.worker.publish("running")
        self.assertEqual(self.worker.snapshot()["state"], "invalid")

    async def test_no_observer(self):
        api["_current"] = None
        with module["activity"]("staging"):
            self.assertEqual(await module["in_thread"]("storage", int, "7"), 7)
        self.assertIsNone(api["_current"])
        self.assertEqual(sum(self.worker.snapshot()["started"].values()), 0)


if __name__ == "__main__":
    unittest.main()
