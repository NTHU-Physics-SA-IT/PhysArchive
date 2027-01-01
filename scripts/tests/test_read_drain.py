"""Application observation fixtures. No app settings, database or host access."""

import io
import json
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

BACKEND = Path(__file__).resolve().parents[2] / "backend"
sys.path.insert(0, str(BACKEND))
try:
    from app.core.drain import KINDS, Observer
    from app.maintenance import read_drain as reader
finally:
    sys.path.pop(0)

SECOND = 1_000_000_000
NOW = 1_800_000_000 * SECOND
MONO_NOW = 132 * SECOND
PINS = [item for n in range(11, 15) for item in ("--worker", f"{n}:{n:032x}")]
ALL = [*PINS, "--reconciler", f"15:{15:032x}"]
UNAVAILABLE = {"schema": 1, "state": "unavailable", "drain_verified": False}


def frames(*, workers=4, seconds=32, now=NOW, mono=MONO_NOW):
    for tick in range(0, seconds + 1, 2):
        for pid in range(11, 11 + workers):
            yield {
                "schema": 1,
                "role": "web" if pid < 15 else "reconciler",
                "pid": pid,
                "generation": f"{pid:032x}",
                "sequence": 50 + tick // 2,
                "time_ns": now - (seconds - tick) * SECOND,
                "monotonic_ns": mono - (seconds - tick) * SECOND,
                "state": "running",
                "active": dict.fromkeys(KINDS, 0),
                "started": dict.fromkeys(KINDS, 10),
            }


def encode(rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


def check(rows, args=PINS, now=NOW, drift=0):
    data = rows if isinstance(rows, bytes) else encode(rows)
    mono = MONO_NOW + (now - NOW) + drift
    with (
        patch.object(reader.time, "time_ns", return_value=now),
        patch.object(reader.time, "monotonic_ns", return_value=mono),
    ):
        return reader.summarize(args, io.BytesIO(data))


class PublisherTests(unittest.IsolatedAsyncioTestCase):
    async def test_strict_prefixed_stream_from_publisher(self):
        workers = [Observer("web") for _ in range(4)]
        lines = []

        def capture(fd, line):
            self.assertEqual(fd, 1)
            lines.append(line)
            return len(line)

        for row in frames():
            worker = workers[row["pid"] - 11]
            worker.pid, worker.generation = row["pid"], row["generation"]
            with (
                patch("os.getpid", return_value=worker.pid),
                patch("time.time_ns", return_value=row["time_ns"]),
                patch("time.monotonic_ns", return_value=row["monotonic_ns"]),
                patch("os.write", side_effect=capture),
            ):
                await worker.publish("running")
        data = b"".join(lines)
        args = ["--prefixed", *PINS]
        self.assertEqual(check(data, args)["state"], "no_change_observed")
        self.assertEqual(check(data + b"unexpected\n", args), UNAVAILABLE)
        self.assertEqual(check(b"PHYSARCHIVE_DRAIN bad\n" + data, args), UNAVAILABLE)
        self.assertEqual(check(encode(frames()), args), UNAVAILABLE)
        self.assertEqual(check(data), UNAVAILABLE)


class ReaderTests(unittest.TestCase):
    def test_quiet_exact_common_window_never_confirms_drain(self):
        out = check(frames(seconds=30), now=NOW + 5 * SECOND)
        self.assertEqual(out["state"], "no_change_observed")
        self.assertEqual(out["common_seconds"], 30)
        self.assertEqual(out["web_workers"], 4)
        self.assertFalse(out["reconciler_observed"])
        self.assertIs(out["drain_verified"], False)
        self.assertEqual(out["started_delta"], dict.fromkeys(KINDS, 0))

    def test_emitter_and_reader_agree_on_record_shape(self):
        workers = [Observer("web") for _ in range(4)]
        rows = []
        for sample in frames():
            worker = workers[sample["pid"] - 11]
            worker.pid, worker.generation = sample["pid"], sample["generation"]
            with (
                patch("os.getpid", return_value=worker.pid),
                patch("time.time_ns", return_value=sample["time_ns"]),
                patch("time.monotonic_ns", return_value=sample["monotonic_ns"]),
            ):
                rows.append(worker.snapshot())
            if len(rows) == 4:
                worker.enter("storage")
                worker.leave("storage")
        out = check(rows)
        self.assertEqual(out["state"], "activity")
        self.assertEqual(out["started_delta"]["storage"], 1)
        self.assertFalse(any(out["active"].values()))

    def test_activity_in_every_category_and_aggregate_totals(self):
        rows = list(frames(workers=5))
        for row in rows[-5:]:
            row["started"] = dict.fromkeys(KINDS, 12)
            row["active"] = dict.fromkeys(KINDS, 1)
        out = check(rows, ALL)
        self.assertEqual(out["state"], "activity")
        self.assertIs(out["drain_verified"], False)
        self.assertTrue(out["reconciler_observed"])
        self.assertEqual(out["active"], dict.fromkeys(KINDS, 5))
        self.assertEqual(out["started_delta"], dict.fromkeys(KINDS, 10))

    def test_baseline_work_finished_during_window(self):
        rows = list(frames(workers=5))
        rows[4]["active"]["reconcile"] = 1
        out = check(rows, ALL)
        self.assertEqual(out["state"], "activity")
        self.assertEqual(out["initial_active"]["reconcile"], 1)
        self.assertEqual(out["active"]["reconcile"], 0)

    def test_enrollment_is_external_and_exact(self):
        for args in (
            [],
            PINS[:-2],
            ALL,
            PINS + ["--worker", ALL[-1]],
            [*PINS[:-1], PINS[1]],
            [*PINS[:-1], f"14:{11:032x}"],
            [*PINS[:-1], f"11:{14:032x}"],
            [*PINS[:-1], f"14:{14:032X}"],
            [*PINS[:-1], f"014:{14:032x}"],
            [*PINS[:-1], "14:" + "a" * 31],
            ["--work", *PINS[1:]],
            ALL + ALL[-2:],
        ):
            with self.subTest(args=args):
                self.assertEqual(check(frames(), args), UNAVAILABLE)
        self.assertEqual(check(frames(workers=3)), UNAVAILABLE)
        self.assertEqual(check(frames(workers=5)), UNAVAILABLE)

    def test_worker_change_or_terminal_state_invalidates_whole_window(self):
        for change in (
            {"pid": 21},
            {"generation": "e" * 32},
            {"role": "reconciler"},
            {"state": "stopped"},
            {"state": "invalid"},
            {"state": "unknown"},
        ):
            rows = list(frames())
            rows[16].update(change)
            self.assertEqual(check(rows), UNAVAILABLE)

    def test_replay_reorder_and_missing_frame(self):
        rows = list(frames())
        self.assertEqual(check(rows + rows[-1:]), UNAVAILABLE)
        self.assertEqual(check(rows[:8] + rows[9:]), UNAVAILABLE)
        rows[8], rows[12] = rows[12], rows[8]
        self.assertEqual(check(rows), UNAVAILABLE)

    def test_clock_jump_and_sample_gap_even_with_contiguous_sequences(self):
        for key in ("monotonic_ns", "time_ns"):
            rows = list(frames())
            rows[8][key] += 250_000_001
            self.assertEqual(check(rows), UNAVAILABLE)
        rows = list(frames())
        for row in rows[:8]:
            row["time_ns"] -= 4 * SECOND
            row["monotonic_ns"] -= 4 * SECOND
        self.assertEqual(check(rows), UNAVAILABLE)

    def test_clock_change_after_last_heartbeat(self):
        for age, drift in (
            (0, 6 * SECOND),
            (0, 250_000_001),
            (0, -1),
            (5 * SECOND, 1),
        ):
            with self.subTest(age=age, drift=drift):
                self.assertEqual(
                    check(frames(), now=NOW + age, drift=drift), UNAVAILABLE
                )

    def test_freshness_and_overlap_are_per_worker(self):
        self.assertEqual(check(frames(), now=NOW - 1), UNAVAILABLE)
        self.assertEqual(check(frames(), now=NOW + 5 * SECOND + 1), UNAVAILABLE)
        rows = list(frames(seconds=30))
        for row in rows[::4]:
            row["time_ns"] -= SECOND
            row["monotonic_ns"] -= SECOND
        # Each worker covers 30 seconds, but only 29 are shared.
        self.assertEqual(check(rows), UNAVAILABLE)
        rows = list(frames(seconds=40))
        for row in rows[::4]:
            row["time_ns"] -= 6 * SECOND
            row["monotonic_ns"] -= 6 * SECOND
        self.assertEqual(check(rows), UNAVAILABLE)

    def test_impossible_counter_transitions(self):
        for field, value in (
            ("started", 9),
            ("started", 2**63),
            ("active", 11),
            ("active", 1),
            ("active", -1),
            ("active", True),
            ("started", 10.0),
        ):
            rows = list(frames())
            rows[-1][field]["cleanup"] = value
            self.assertEqual(check(rows), UNAVAILABLE)

    def test_exact_schema_and_counter_keys(self):
        for change in (
            {"schema": True},
            {"schema": 2},
            {"pid": True},
            {"sequence": False},
            {"sequence": 0},
            {"time_ns": 2.5},
            {"monotonic_ns": False},
            {"active": []},
            {"started": {}},
            {"sensitive": "data"},
            {"active": dict.fromkeys((*KINDS, "other"), 0)},
        ):
            rows = list(frames())
            rows[0].update(change)
            self.assertEqual(check(rows), UNAVAILABLE)

    def test_malformed_stream_never_silently_skips_records(self):
        data = encode(frames())
        for stream in (
            b"",
            data[:-1],
            data + b"\n",
            data + b"\xff\n",
            data + b"[\n",
            b" " * 4096 + data,
            b"PHYSARCHIVE_DRAIN " + data,
            b"[" * 1500 + b"]" * 1500 + b"\n",
            data.replace(b'"schema":', b'"schema": 1, "schema":', 1),
            data.replace(b'"http":', b'"http": 0, "http":', 1),
        ):
            self.assertEqual(check(stream), UNAVAILABLE)
        with patch.object(reader, "MAX_ROWS", 64):
            self.assertEqual(check(data), UNAVAILABLE)

    def test_read_error_discards_partial_results(self):
        stream = io.BytesIO()
        with patch.object(stream, "readline", side_effect=TimeoutError):
            self.assertEqual(reader.summarize(PINS, stream), UNAVAILABLE)

    def test_cli_returns_only_aggregate_json_and_distinct_exit_codes(self):
        for expected, state in enumerate(
            ("no_change_observed", "activity", "unavailable")
        ):
            rows = list(frames(now=time.time_ns(), mono=time.monotonic_ns()))
            if expected == 1:
                rows[-1]["started"]["http"] += 1
            args = PINS if expected < 2 else ["--worker", "SENSITIVE"]
            proc = subprocess.run(
                [sys.executable, "-B", "-S", "-m", "app.maintenance.read_drain", *args],
                cwd=BACKEND,
                input=encode(rows),
                capture_output=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, expected)
            self.assertEqual(proc.stderr, b"")
            result = json.loads(proc.stdout)
            self.assertEqual(result["state"], state)
            self.assertIs(result["drain_verified"], False)
            for private in (
                b"pid",
                b"generation",
                b"sequence",
                b"time_ns",
                b"SENSITIVE",
            ):
                self.assertNotIn(private, proc.stdout)


if __name__ == "__main__":
    unittest.main()
