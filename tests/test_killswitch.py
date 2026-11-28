"""Kill-switch layer tests: every layer must stop the agent on its own."""

import os
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from watchtower.killswitch import KillSwitch, touch_permit, write_stop_file


class KillSwitchUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.ks = KillSwitch(self.tmp)

    def test_no_stop_by_default(self):
        self.assertIsNone(self.ks.stop_reason())

    def test_layer1_stop_file(self):
        write_stop_file(self.tmp)
        self.assertEqual(self.ks.stop_reason(), "stop_file")

    def test_layer3_programmatic_request(self):
        self.ks.request_stop("http_control")
        self.assertEqual(self.ks.stop_reason(), "http_control")

    def test_layer4_deadman_missing_permit_counts_expired(self):
        ks = KillSwitch(self.tmp, deadman_window_seconds=60)
        self.assertEqual(ks.stop_reason(), "deadman_missing_permit")

    def test_layer4_deadman_fresh_permit_ok_then_expires(self):
        ks = KillSwitch(self.tmp, deadman_window_seconds=0.3)
        touch_permit(self.tmp)
        self.assertIsNone(ks.stop_reason())
        time.sleep(0.4)
        self.assertEqual(ks.stop_reason(), "deadman_expired")

    def test_layer5_max_actions(self):
        ks = KillSwitch(self.tmp, max_actions=2)
        ks.note_action()
        self.assertIsNone(ks.stop_reason())
        ks.note_action()
        self.assertEqual(ks.stop_reason(), "max_actions")

    def test_layer5_max_runtime(self):
        ks = KillSwitch(self.tmp, max_runtime_seconds=0.2)
        self.assertIsNone(ks.stop_reason())
        time.sleep(0.25)
        self.assertEqual(ks.stop_reason(), "max_runtime")

    def test_first_reason_wins(self):
        self.ks.request_stop("http_control")
        write_stop_file(self.tmp)
        self.assertEqual(self.ks.stop_reason(), "http_control")


class LiveHaltTests(unittest.TestCase):
    """Run the real agent in a thread and stop it from outside."""

    def _make_agent(self, tmp, **kill_overrides):
        from watchtower.config import Config, KillSwitchConfig, SourceConfig

        watched = os.path.join(tmp, "watched.txt")
        with open(watched, "w", encoding="utf-8") as fh:
            fh.write("line one\nline two\n")
        ks = KillSwitchConfig(control_port=0, **kill_overrides)
        cfg = Config(
            sources=[SourceConfig(name="w", type="file", location=watched)],
            state_dir=os.path.join(tmp, "state"),
            digest_path=os.path.join(tmp, "out", "digest.md"),
            trace_path=os.path.join(tmp, "traces", "trace.jsonl"),
            poll_interval_seconds=0.5,
            kill_switch=ks,
            base_dir=tmp,
        )
        from watchtower.agent import Agent

        return Agent(cfg), tmp

    def _run_async(self, agent):
        result = {}

        def target():
            result["rc"] = agent.run()

        thread = threading.Thread(target=target, daemon=True)
        thread.start()
        return thread, result

    def test_stop_file_halts_running_agent(self):
        import tempfile

        tmp = tempfile.mkdtemp()
        agent, _ = self._make_agent(tmp)
        thread, _ = self._run_async(agent)
        time.sleep(1.2)
        write_stop_file(agent.state_dir)
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(agent.stop_reason_final, "stop_file")

    def test_deadman_halts_running_agent(self):
        import tempfile

        tmp = tempfile.mkdtemp()
        agent, _ = self._make_agent(tmp, deadman_window_seconds=0.8)
        # No permit is ever written -> must halt on the missing permit.
        thread, _ = self._run_async(agent)
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(agent.stop_reason_final, "deadman_missing_permit")


if __name__ == "__main__":
    unittest.main()
