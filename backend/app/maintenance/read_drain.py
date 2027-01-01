"""Check a finite, trusted JSONL export against independently enrolled workers.

Run from backend with python -m app.maintenance.read_drain and four
--worker PID:GENERATION pairs, optionally adding one --reconciler pair.
Use one backend clock domain. The records themselves do not authenticate
their source or prove completeness beyond the enrolled processes.
"""

import json
import re
import signal
import sys
import time
from typing import BinaryIO

from app.core.drain import KINDS, PREFIX

SECOND = 1_000_000_000
MAX_GAP = 5 * SECOND
MAX_CLOCK_DRIFT = SECOND // 4
MAX_LINE = 4096
MAX_ROWS = 4096
FIELDS = {
    "schema",
    "role",
    "pid",
    "generation",
    "sequence",
    "time_ns",
    "monotonic_ns",
    "state",
    "active",
    "started",
}


def _require(valid: bool) -> None:
    if not valid:
        raise ValueError("incomplete application telemetry")


def _enrollment(args: list[str]) -> dict[int, tuple[str, str]]:
    # Parse only exact pairs. Never echo rejected arguments or log records.
    _require(len(args) in (8, 10))
    roles = {"--worker": "web", "--reconciler": "reconciler"}
    pins = {}
    generations = set()
    for flag, pin in zip(args[::2], args[1::2]):
        _require(
            flag in roles and bool(re.fullmatch("[1-9][0-9]{0,9}:[0-9a-f]{32}", pin))
        )
        pid_text, generation = pin.split(":")
        pid = int(pid_text)
        _require(pid < 2**31 and pid not in pins and generation not in generations)
        pins[pid] = roles[flag], generation
        generations.add(generation)
    _require(args[::2].count("--worker") == 4)
    return pins


def _unique(pairs: list[tuple]) -> dict:
    obj = dict(pairs)
    _require(len(obj) == len(pairs))
    return obj


def _integer(value: object, minimum: int) -> bool:
    return type(value) is int and minimum <= value < 2**63


def _frame(line: bytes, pins: dict[int, tuple[str, str]]) -> dict:
    _require(len(line) <= MAX_LINE and line.endswith(b"\n"))
    row = json.loads(line.decode("utf-8"), object_pairs_hook=_unique)
    _require(isinstance(row, dict) and row.keys() == FIELDS)
    _require(_integer(row["schema"], 1) and row["schema"] == 1)
    _require(row["state"] == "running")
    for key in ("pid", "sequence", "time_ns", "monotonic_ns"):
        _require(_integer(row[key], 1))
    _require(pins.get(row["pid"]) == (row["role"], row["generation"]))
    for counts in (row["active"], row["started"]):
        _require(isinstance(counts, dict) and counts.keys() == set(KINDS))
        _require(all(_integer(n, 0) for n in counts.values()))
    for key in KINDS:
        _require(row["active"][key] <= row["started"][key])
    return row


def _advance(old: dict, new: dict) -> None:
    _require(new["sequence"] == old["sequence"] + 1)
    for key in ("time_ns", "monotonic_ns"):
        _require(0 < new[key] - old[key] <= MAX_GAP)
    for key in KINDS:
        starts = new["started"][key] - old["started"][key]
        # Completed work (started - active) must never decrease either.
        _require(starts >= 0 and new["active"][key] - old["active"][key] <= starts)


def _observe(args: list[str], stream: BinaryIO) -> dict:
    prefixed = args[:1] == ["--prefixed"]
    if prefixed:
        args = args[1:]
    pins = _enrollment(args)
    first, last = {}, {}
    low, high = sys.maxsize, -sys.maxsize
    for index in range(MAX_ROWS + 1):
        line = stream.readline(MAX_LINE + 1)
        if line == b"":
            break
        _require(index < MAX_ROWS)
        if prefixed:
            _require(len(line) <= MAX_LINE and line.startswith(PREFIX))
            line = line[len(PREFIX) :]
        row = _frame(line, pins)
        offset = row["time_ns"] - row["monotonic_ns"]
        low, high = min(low, offset), max(high, offset)
        _require(high - low <= MAX_CLOCK_DRIFT)
        pid = row["pid"]
        if pid in last:
            _advance(last[pid], row)
        else:
            first[pid] = row
        last[pid] = row

    _require(last.keys() == pins.keys())
    # A wall-clock adjustment after the last heartbeat can mask stale data.
    now = time.time_ns()
    mono = time.monotonic_ns()
    offset = now - mono
    _require(max(high, offset) - min(low, offset) <= MAX_CLOCK_DRIFT)
    for row in last.values():
        _require(0 <= now - row["time_ns"] <= MAX_GAP)
        _require(0 <= mono - row["monotonic_ns"] <= MAX_GAP)
    common = min(
        min(row[key] for row in last.values()) - max(row[key] for row in first.values())
        for key in ("time_ns", "monotonic_ns")
    )
    _require(common >= 30 * SECOND)

    # A positive baseline or any new start covers all activity, including
    # work that completed between heartbeats. Count the entire input window.
    initial = {key: sum(row["active"][key] for row in first.values()) for key in KINDS}
    active = {key: sum(row["active"][key] for row in last.values()) for key in KINDS}
    delta = {
        key: sum(last[p]["started"][key] - first[p]["started"][key] for p in pins)
        for key in KINDS
    }
    busy = any(initial.values()) or any(delta.values())
    return {
        "schema": 1,
        "state": "activity" if busy else "no_change_observed",
        "web_workers": 4,
        "reconciler_observed": len(pins) == 5,
        "common_seconds": common // SECOND,
        "initial_active": initial,
        "active": active,
        "started_delta": delta,
        "drain_verified": False,
    }


def summarize(args: list[str], stream: BinaryIO) -> dict:
    try:
        return _observe(args, stream)
    except (OSError, ValueError, RecursionError):
        return {"schema": 1, "state": "unavailable", "drain_verified": False}


def _timeout(signum, frame):
    raise TimeoutError


if __name__ == "__main__":
    # Bound the wait for EOF when the export arrives over a pipe.
    signal.signal(signal.SIGALRM, _timeout)
    signal.alarm(10)
    try:
        result = summarize(sys.argv[1:], sys.stdin.buffer)
    finally:
        signal.alarm(0)
    print(json.dumps(result, separators=(",", ":")))
    sys.exit(
        {"no_change_observed": 0, "activity": 1, "unavailable": 2}[result["state"]]
    )
