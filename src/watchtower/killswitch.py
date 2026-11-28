"""The five-layer kill switch.

An agent you can walk away from must be an agent you can always stop —
including by itself. Five independent layers, any one of which halts the
agent cleanly (current action finishes, reason traced, state flushed):

1. STOP file          — a flag file in the state directory.
2. OS signals         — SIGTERM / SIGINT.
3. HTTP control       — POST /stop on the localhost control endpoint.
4. Dead-man's switch  — a permission file that must be refreshed within a
                        window; a missing file counts as expired.
5. Hard budgets       — max runtime / max actions; the agent stops itself.
"""

from __future__ import annotations

import os
import signal
import threading
import time

STOP_FILENAME = "STOP"
PERMIT_FILENAME = "PERMIT"


class KillSwitch:
    def __init__(
        self,
        state_dir: str,
        deadman_window_seconds: float = 0.0,
        max_runtime_seconds: float = 0.0,
        max_actions: int = 0,
    ) -> None:
        self.state_dir = state_dir
        self.deadman_window = float(deadman_window_seconds or 0)
        self.max_runtime = float(max_runtime_seconds or 0)
        self.max_actions = int(max_actions or 0)
        self.started_at = time.monotonic()
        self.actions = 0
        self._reason: str | None = None
        self._lock = threading.Lock()
        self._signal_installed = False

    # -- paths -------------------------------------------------------------
    @property
    def stop_path(self) -> str:
        return os.path.join(self.state_dir, STOP_FILENAME)

    @property
    def permit_path(self) -> str:
        return os.path.join(self.state_dir, PERMIT_FILENAME)

    # -- external triggers ---------------------------------------------------
    def request_stop(self, reason: str) -> None:
        with self._lock:
            if self._reason is None:
                self._reason = reason

    def install_signal_handlers(self) -> None:
        if self._signal_installed:
            return

        def _handler(signum, _frame):
            self.request_stop(f"signal_{signal.Signals(signum).name}")

        try:
            signal.signal(signal.SIGTERM, _handler)
            signal.signal(signal.SIGINT, _handler)
            self._signal_installed = True
        except (ValueError, OSError):
            # Not on the main thread (e.g. embedded in tests) — layers 1,3,4,5
            # still apply.
            pass

    # -- accounting -----------------------------------------------------------
    def note_action(self) -> None:
        with self._lock:
            self.actions += 1

    # -- checks ---------------------------------------------------------------
    def stop_reason(self) -> str | None:
        """Return the active stop reason, or None to keep running."""
        with self._lock:
            if self._reason is not None:
                return self._reason
        if os.path.exists(self.stop_path):
            return "stop_file"
        if self.max_runtime and (time.monotonic() - self.started_at) >= self.max_runtime:
            return "max_runtime"
        if self.max_actions and self.actions >= self.max_actions:
            return "max_actions"
        if self.deadman_window > 0:
            try:
                mtime = os.path.getmtime(self.permit_path)
            except OSError:
                return "deadman_missing_permit"
            if (time.time() - mtime) > self.deadman_window:
                return "deadman_expired"
        return None

    def should_stop(self) -> bool:
        return self.stop_reason() is not None


# -- operator-side helpers (used by the CLI) -----------------------------------


def write_stop_file(state_dir: str) -> str:
    os.makedirs(state_dir, exist_ok=True)
    path = os.path.join(state_dir, STOP_FILENAME)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("stop requested\n")
    return path


def clear_stop_file(state_dir: str) -> None:
    try:
        os.remove(os.path.join(state_dir, STOP_FILENAME))
    except OSError:
        pass


def touch_permit(state_dir: str) -> str:
    os.makedirs(state_dir, exist_ok=True)
    path = os.path.join(state_dir, PERMIT_FILENAME)
    with open(path, "a", encoding="utf-8"):
        pass
    os.utime(path, None)
    return path
