"""Persistent state and the human digest.

State writes are atomic (write temp file, fsync, rename) so a kill at any
moment leaves either the old or the new state — never a torn file. A corrupt
state file re-baselines instead of crash-looping.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field


@dataclass
class SourceState:
    sha256: str = ""
    consecutive_errors: int = 0
    quarantined: bool = False
    last_seen_text: str = ""


@dataclass
class State:
    sources: dict[str, SourceState] = field(default_factory=dict)
    cycles: int = 0
    actions: int = 0


def _atomic_write(path: str, content: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", suffix=".part")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


class StateStore:
    def __init__(self, state_dir: str) -> None:
        self.state_dir = state_dir
        self.path = os.path.join(state_dir, "state.json")
        self.status_path = os.path.join(state_dir, "status.json")
        self.state = self._load()

    def _load(self) -> State:
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            sources = {
                name: SourceState(**values)
                for name, values in raw.get("sources", {}).items()
            }
            return State(
                sources=sources,
                cycles=int(raw.get("cycles", 0)),
                actions=int(raw.get("actions", 0)),
            )
        except (OSError, ValueError, TypeError):
            return State()

    def save(self) -> None:
        payload = {
            "cycles": self.state.cycles,
            "actions": self.state.actions,
            "sources": {
                name: {
                    "sha256": s.sha256,
                    "consecutive_errors": s.consecutive_errors,
                    "quarantined": s.quarantined,
                    "last_seen_text": s.last_seen_text,
                }
                for name, s in self.state.sources.items()
            },
        }
        _atomic_write(self.path, json.dumps(payload, indent=2, ensure_ascii=False))

    def write_status(self, status: dict) -> None:
        _atomic_write(self.status_path, json.dumps(status, indent=2, ensure_ascii=False))


class Digest:
    """Append-only Markdown digest of everything the agent files."""

    def __init__(self, path: str) -> None:
        self.path = path
        directory = os.path.dirname(os.path.abspath(path))
        os.makedirs(directory, exist_ok=True)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("# Watchtower digest\n\n")

    def append(self, heading: str, body: str) -> None:
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(f"## {heading}\n\n{body}\n\n")
