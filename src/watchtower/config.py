"""Configuration loading and validation.

A bad config is an operator error, not a runtime surprise: loading fails
cleanly with a readable message and exit code 2, and the agent never starts
(a crash-looping unattended agent is worse than a stopped one).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field


class ConfigError(Exception):
    """Raised for any invalid configuration."""


@dataclass
class SourceConfig:
    name: str
    type: str  # "url" or "file"
    location: str


@dataclass
class KillSwitchConfig:
    deadman_window_seconds: float = 0.0  # 0 = disabled
    max_runtime_seconds: float = 0.0  # 0 = unlimited
    max_actions: int = 0  # 0 = unlimited
    control_port: int = 0  # 0 = disabled


@dataclass
class Config:
    sources: list[SourceConfig]
    state_dir: str = "./state"
    digest_path: str = "./out/digest.md"
    trace_path: str = "./traces/trace.jsonl"
    poll_interval_seconds: float = 30.0
    fetch_timeout_seconds: float = 10.0
    fetch_max_bytes: int = 1_048_576
    error_quarantine_threshold: int = 3
    kill_switch: KillSwitchConfig = field(default_factory=KillSwitchConfig)
    base_dir: str = "."

    def resolve(self, path: str) -> str:
        if os.path.isabs(path):
            return path
        return os.path.normpath(os.path.join(self.base_dir, path))


def _require_number(value, label: str, minimum: float) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ConfigError(f"{label} must be a number, got {value!r}")
    if value < minimum:
        raise ConfigError(f"{label} must be >= {minimum}, got {value}")
    return float(value)


def load_config(path: str) -> Config:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except FileNotFoundError:
        raise ConfigError(f"config file not found: {path}")
    except json.JSONDecodeError as exc:
        raise ConfigError(f"config file is not valid JSON: {exc}")
    if not isinstance(raw, dict):
        raise ConfigError("config root must be a JSON object")

    raw_sources = raw.get("sources")
    if not isinstance(raw_sources, list) or not raw_sources:
        raise ConfigError("config must define a non-empty 'sources' list")
    sources: list[SourceConfig] = []
    seen_names: set[str] = set()
    for i, item in enumerate(raw_sources):
        if not isinstance(item, dict):
            raise ConfigError(f"sources[{i}] must be an object")
        name = item.get("name")
        stype = item.get("type")
        location = item.get("location")
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"sources[{i}].name must be a non-empty string")
        if name in seen_names:
            raise ConfigError(f"duplicate source name: {name!r}")
        seen_names.add(name)
        if stype not in ("url", "file"):
            raise ConfigError(f"sources[{i}].type must be 'url' or 'file', got {stype!r}")
        if not isinstance(location, str) or not location.strip():
            raise ConfigError(f"sources[{i}].location must be a non-empty string")
        if stype == "url" and not location.startswith(("http://", "https://")):
            raise ConfigError(f"sources[{i}].location must start with http:// or https://")
        sources.append(SourceConfig(name=name, type=stype, location=location))

    ks_raw = raw.get("kill_switch") or {}
    if not isinstance(ks_raw, dict):
        raise ConfigError("kill_switch must be an object")
    kill_switch = KillSwitchConfig(
        deadman_window_seconds=_require_number(
            ks_raw.get("deadman_window_seconds", 0), "kill_switch.deadman_window_seconds", 0
        ),
        max_runtime_seconds=_require_number(
            ks_raw.get("max_runtime_seconds", 0), "kill_switch.max_runtime_seconds", 0
        ),
        max_actions=int(
            _require_number(ks_raw.get("max_actions", 0), "kill_switch.max_actions", 0)
        ),
        control_port=int(
            _require_number(ks_raw.get("control_port", 0), "kill_switch.control_port", 0)
        ),
    )
    if kill_switch.control_port > 65535:
        raise ConfigError("kill_switch.control_port must be <= 65535")

    cfg = Config(
        sources=sources,
        state_dir=str(raw.get("state_dir", "./state")),
        digest_path=str(raw.get("digest_path", "./out/digest.md")),
        trace_path=str(raw.get("trace_path", "./traces/trace.jsonl")),
        poll_interval_seconds=_require_number(
            raw.get("poll_interval_seconds", 30), "poll_interval_seconds", 0.1
        ),
        fetch_timeout_seconds=_require_number(
            raw.get("fetch_timeout_seconds", 10), "fetch_timeout_seconds", 0.1
        ),
        fetch_max_bytes=int(
            _require_number(raw.get("fetch_max_bytes", 1_048_576), "fetch_max_bytes", 1024)
        ),
        error_quarantine_threshold=int(
            _require_number(
                raw.get("error_quarantine_threshold", 3), "error_quarantine_threshold", 1
            )
        ),
        kill_switch=kill_switch,
        base_dir=os.path.dirname(os.path.abspath(path)),
    )
    return cfg
