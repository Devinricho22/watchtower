"""The Watchtower agent loop.

Trigger (timer) → for each allowlisted source: checkpoint the kill switch →
fetch → firewall-sanitise → validate → hash → compare → baseline / no-op /
diff + summarise + digest + trace → update health → interruptible sleep →
repeat. The loop never crashes: per-source errors are budgeted and
quarantined; a last-resort guard stops the agent cleanly rather than
spinning.
"""

from __future__ import annotations

import os
import threading
import time

from . import sources as sources_mod
from .config import Config
from .control import ControlServer
from .killswitch import KillSwitch, clear_stop_file
from .state import Digest, SourceState, StateStore
from .summarize import summarise, summarise_change
from .trace import Trace, utc_now_iso

_SLEEP_SLICE = 0.25


class Agent:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.state_dir = config.resolve(config.state_dir)
        self.trace = Trace(config.resolve(config.trace_path))
        self.store = StateStore(self.state_dir)
        self.digest = Digest(config.resolve(config.digest_path))
        ks = config.kill_switch
        self.kill = KillSwitch(
            self.state_dir,
            deadman_window_seconds=ks.deadman_window_seconds,
            max_runtime_seconds=ks.max_runtime_seconds,
            max_actions=ks.max_actions,
        )
        self.paused = threading.Event()
        self.control: ControlServer | None = None
        self.started_iso = utc_now_iso()
        self.last_cycle_iso: str | None = None
        self.stop_reason_final: str | None = None

    # -- status ---------------------------------------------------------------
    def status(self) -> dict:
        return {
            "agent": "watchtower",
            "started_at": self.started_iso,
            "last_cycle_at": self.last_cycle_iso,
            "cycles": self.store.state.cycles,
            "actions": self.store.state.actions,
            "paused": self.paused.is_set(),
            "sources": {
                name: {
                    "sha256": s.sha256[:12],
                    "consecutive_errors": s.consecutive_errors,
                    "quarantined": s.quarantined,
                }
                for name, s in self.store.state.sources.items()
            },
        }

    # -- per-source work ---------------------------------------------------------
    def _process_source(self, source) -> None:
        cfg = self.config
        state = self.store.state.sources.setdefault(source.name, SourceState())
        if state.quarantined:
            self.trace.emit("source_skipped", source=source.name, reason="quarantined")
            return
        try:
            if source.type == "file":
                location = cfg.resolve(source.location)
                raw = sources_mod.fetch_file(location, cfg.fetch_max_bytes)
            else:
                raw = sources_mod.fetch_url(
                    source.location, cfg.fetch_timeout_seconds, cfg.fetch_max_bytes
                )
        except sources_mod.FetchError as exc:
            state.consecutive_errors += 1
            self.trace.emit(
                "fetch_error",
                source=source.name,
                error=str(exc),
                consecutive_errors=state.consecutive_errors,
            )
            if state.consecutive_errors >= cfg.error_quarantine_threshold:
                state.quarantined = True
                self.trace.emit(
                    "source_quarantined",
                    source=source.name,
                    after_errors=state.consecutive_errors,
                )
            return

        content = sources_mod.process(raw, source.name, source.location)
        state.consecutive_errors = 0
        self.kill.note_action()
        self.store.state.actions += 1

        for finding in content.findings:
            self.trace.emit(
                "firewall_finding",
                source=source.name,
                kind=finding.kind,
                detail=finding.detail,
            )
        for issue in content.quality_issues:
            self.trace.emit("data_quality_issue", source=source.name, issue=issue)

        if not state.sha256:
            summary, method = summarise(content.text)
            self.trace.emit(
                "baseline_set",
                source=source.name,
                sha256=content.sha256,
                encoding=content.encoding,
                chars=len(content.text),
                findings=[f.kind for f in content.findings],
                quality_issues=content.quality_issues,
            )
            body = f"**{source.name}** — first sighting (baseline).\n\n{summary}"
            body += _flags_block(content)
            self.digest.append(f"{utc_now_iso()} · {source.name} · baseline", body)
            self.trace.emit("digest_entry", source=source.name, kind="baseline", method=method)
        elif content.sha256 != state.sha256:
            added, removed = sources_mod.diff_lines(state.last_seen_text, content.text)
            summary = summarise_change(added, removed)
            self.trace.emit(
                "change_detected",
                source=source.name,
                sha256=content.sha256,
                added_lines=len(added),
                removed_lines=len(removed),
                findings=[f.kind for f in content.findings],
                quality_issues=content.quality_issues,
            )
            body = f"**{source.name}** — changed.\n\n{summary}"
            body += _flags_block(content)
            self.digest.append(f"{utc_now_iso()} · {source.name} · change", body)
            self.trace.emit("digest_entry", source=source.name, kind="change")
        else:
            self.trace.emit("no_change", source=source.name, sha256=content.sha256)

        state.sha256 = content.sha256
        state.last_seen_text = content.text

    # -- main loop -----------------------------------------------------------------
    def run(self, once: bool = False) -> int:
        cfg = self.config
        os.makedirs(self.state_dir, exist_ok=True)
        clear_stop_file(self.state_dir)
        self.kill.install_signal_handlers()
        self.trace.emit(
            "agent_started",
            sources=[s.name for s in cfg.sources],
            poll_interval_seconds=cfg.poll_interval_seconds,
            once=once,
        )
        if cfg.kill_switch.control_port:
            self.control = ControlServer(
                cfg.kill_switch.control_port,
                status_provider=self.status,
                on_stop=lambda: self.kill.request_stop("http_control"),
                on_pause=self.paused.set,
                on_resume=self.paused.clear,
            )
            self.control.start()
            self.trace.emit("control_started", port=self.control.port)
        try:
            while True:
                reason = self.kill.stop_reason()
                if reason:
                    self.stop_reason_final = reason
                    break
                if not self.paused.is_set():
                    self._run_cycle()
                if once:
                    break
                if not self._sleep_interruptible(cfg.poll_interval_seconds):
                    self.stop_reason_final = self.kill.stop_reason() or "stopped"
                    break
        except Exception as exc:  # last-resort guard: stop cleanly, never spin
            self.trace.emit("fatal_error", error=repr(exc))
            self.stop_reason_final = "fatal_error"
        finally:
            if self.control:
                self.control.stop()
            self.store.save()
            self.store.write_status(self.status())
            self.trace.emit(
                "agent_stopped",
                reason=self.stop_reason_final or "completed",
                cycles=self.store.state.cycles,
                actions=self.store.state.actions,
            )
        return 0

    def _run_cycle(self) -> None:
        self.store.state.cycles += 1
        self.last_cycle_iso = utc_now_iso()
        self.trace.emit("cycle_started", cycle=self.store.state.cycles)
        for source in self.config.sources:
            reason = self.kill.stop_reason()
            if reason:
                self.stop_reason_final = reason
                break
            self._process_source(source)
        self.store.save()
        self.store.write_status(self.status())
        self.trace.emit("cycle_finished", cycle=self.store.state.cycles)

    def _sleep_interruptible(self, seconds: float) -> bool:
        """Sleep in slices, watching the kill switch. False = stop now."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self.kill.should_stop():
                return False
            time.sleep(min(_SLEEP_SLICE, max(0.0, deadline - time.monotonic())))
        return self.kill.stop_reason() is None


def _flags_block(content) -> str:
    parts = []
    kinds = sorted({f.kind for f in content.findings})
    if kinds:
        parts.append("\n\n_Firewall flags: " + ", ".join(kinds) + "_")
    if content.quality_issues:
        listed = "\n".join(f"- {issue}" for issue in content.quality_issues)
        parts.append("\n\n_Data quality issues:_\n" + listed)
    return "".join(parts)
