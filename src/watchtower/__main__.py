"""Watchtower CLI.

    python -m watchtower run --config config.json [--once]
    python -m watchtower stop --state-dir ./state
    python -m watchtower keepalive --state-dir ./state
    python -m watchtower status --state-dir ./state
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .agent import Agent
from .config import ConfigError, load_config
from .killswitch import touch_permit, write_stop_file


def _cmd_run(args) -> int:
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"watchtower: invalid config: {exc}", file=sys.stderr)
        return 2
    agent = Agent(config)
    return agent.run(once=args.once)


def _cmd_stop(args) -> int:
    path = write_stop_file(args.state_dir)
    print(f"STOP file written: {path}")
    return 0


def _cmd_keepalive(args) -> int:
    path = touch_permit(args.state_dir)
    print(f"PERMIT refreshed: {path}")
    return 0


def _cmd_status(args) -> int:
    status_path = os.path.join(args.state_dir, "status.json")
    try:
        with open(status_path, "r", encoding="utf-8") as fh:
            print(json.dumps(json.load(fh), indent=2, ensure_ascii=False))
        return 0
    except OSError:
        print("no status file (agent not running or never ran)", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="watchtower", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="run the agent")
    p_run.add_argument("--config", required=True, help="path to config JSON")
    p_run.add_argument("--once", action="store_true", help="run one cycle and exit")
    p_run.set_defaults(func=_cmd_run)

    for name, func, helptext in (
        ("stop", _cmd_stop, "write the STOP file (kill layer 1)"),
        ("keepalive", _cmd_keepalive, "refresh the dead-man PERMIT file (layer 4)"),
        ("status", _cmd_status, "print the live status heartbeat"),
    ):
        p = sub.add_parser(name, help=helptext)
        p.add_argument("--state-dir", default="./state")
        p.set_defaults(func=func)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
