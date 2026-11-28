"""Structured audit trace.

Every observation, decision, fetch and outcome the agent produces is appended
to a JSON Lines file. The trace is the evidence judges (and operators) use to
verify autonomy: if it is not in the trace, the agent did not do it.
"""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Trace:
    """Thread-safe append-only JSONL event log."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        self._seq = 0
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                self._seq = sum(1 for _ in fh)

    def emit(self, event: str, **fields) -> dict:
        record = {
            "seq": self._seq,
            "ts": utc_now_iso(),
            "mono": round(time.monotonic(), 3),
            "event": event,
        }
        record.update(fields)
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            self._seq += 1
        return record


def read_events(path: str) -> list[dict]:
    """Read back a trace file (used by tests and tooling)."""
    events = []
    if not os.path.exists(path):
        return events
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events
