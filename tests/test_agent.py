"""Source normalisation + end-to-end agent behaviour tests."""

import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from watchtower import sources as sources_mod
from watchtower.config import Config, KillSwitchConfig, SourceConfig
from watchtower.trace import read_events


class FeedTests(unittest.TestCase):
    def test_rss_normalisation(self):
        rss = (
            '<?xml version="1.0"?>\n'
            '<rss version="2.0"><channel><title>T</title>'
            "<item><title>Paper One</title><link>https://example.org/1</link></item>"
            "<item><title>Paper Two</title><link>https://example.org/2</link></item>"
            "</channel></rss>"
        )
        out = sources_mod.normalise_feed(rss)
        self.assertIn("Paper One", out)
        self.assertIn("Paper Two", out)

    def test_non_feed_returns_none(self):
        self.assertIsNone(sources_mod.normalise_feed("<html><body>x</body></html>"))


class DiffTests(unittest.TestCase):
    def test_added_and_removed(self):
        added, removed = sources_mod.diff_lines("a\nb\nc", "a\nx\nc\nd")
        self.assertEqual(added, ["x", "d"])
        self.assertEqual(removed, ["b"])


def make_config(tmp, sources, **overrides):
    params = dict(
        sources=sources,
        state_dir=os.path.join(tmp, "state"),
        digest_path=os.path.join(tmp, "out", "digest.md"),
        trace_path=os.path.join(tmp, "traces", "trace.jsonl"),
        poll_interval_seconds=0.5,
        kill_switch=KillSwitchConfig(control_port=0),
        base_dir=tmp,
    )
    params.update(overrides)
    return Config(**params)


class AgentEndToEndTests(unittest.TestCase):
    def test_baseline_then_change_detection(self):
        from watchtower.agent import Agent

        tmp = tempfile.mkdtemp()
        watched = os.path.join(tmp, "notes.txt")
        with open(watched, "w", encoding="utf-8") as fh:
            fh.write("Reading list for November.\nFirst paper about graph theory.\n")
        cfg = make_config(tmp, [SourceConfig("notes", "file", watched)])
        agent = Agent(cfg)
        self.assertEqual(agent.run(once=True), 0)
        with open(watched, "a", encoding="utf-8") as fh:
            fh.write("Second paper about distributed systems and consensus.\n")
        agent2 = Agent(cfg)
        self.assertEqual(agent2.run(once=True), 0)
        events = read_events(cfg.resolve(cfg.trace_path))
        kinds = [e["event"] for e in events]
        self.assertIn("baseline_set", kinds)
        self.assertIn("change_detected", kinds)
        with open(cfg.resolve(cfg.digest_path), encoding="utf-8") as fh:
            digest = fh.read()
        self.assertIn("distributed systems", digest)

    def test_missing_file_quarantines_after_threshold(self):
        from watchtower.agent import Agent

        tmp = tempfile.mkdtemp()
        missing = os.path.join(tmp, "nope.txt")
        cfg = make_config(
            tmp,
            [SourceConfig("gone", "file", missing)],
            error_quarantine_threshold=2,
        )
        agent = Agent(cfg)
        agent.run(once=True)
        agent.run(once=True)
        events = read_events(cfg.resolve(cfg.trace_path))
        kinds = [e["event"] for e in events]
        self.assertIn("source_quarantined", kinds)

    def test_bad_config_exits_code_2(self):
        from watchtower.__main__ import main

        tmp = tempfile.mkdtemp()
        bad = os.path.join(tmp, "bad.json")
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump({"sources": []}, fh)
        self.assertEqual(main(["run", "--config", bad]), 2)

    def test_http_control_stop(self):
        from watchtower.agent import Agent

        tmp = tempfile.mkdtemp()
        watched = os.path.join(tmp, "w.txt")
        with open(watched, "w", encoding="utf-8") as fh:
            fh.write("content\n")
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        cfg = make_config(
            tmp,
            [SourceConfig("w", "file", watched)],
            kill_switch=KillSwitchConfig(control_port=port),
        )
        agent = Agent(cfg)
        thread = threading.Thread(target=agent.run, daemon=True)
        thread.start()
        deadline = time.time() + 5
        status = None
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                    "http://127.0.0.1:" + str(port) + "/status", timeout=2
                ) as resp:
                    status = json.loads(resp.read().decode())
                break
            except Exception:
                time.sleep(0.2)
        self.assertIsNotNone(status)
        self.assertEqual(status["agent"], "watchtower")
        req = urllib.request.Request(
            "http://127.0.0.1:" + str(port) + "/stop", method="POST", data=b""
        )
        with urllib.request.urlopen(req, timeout=2) as resp:
            self.assertEqual(json.loads(resp.read().decode()), {"stopping": True})
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(agent.stop_reason_final, "http_control")


if __name__ == "__main__":
    unittest.main()
