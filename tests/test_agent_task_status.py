import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT if (ROOT / "pmys_agent").is_dir() else ROOT / "agent"))

from pmys_agent.runtime import Runtime
from pmys_agent.transport import TransportError


class AgentTaskStatus(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.config = {
            "server_url": "http://testserver",
            "device_id": "fixture",
            "token": "fixture",
            "data_dir": temporary.name,
            "modules": ["policy"],
        }
        self.task = {
            "id": "fixture-task",
            "module": "policy",
            "action": "apply_policies",
            "payload": {},
            "cancelled": False,
        }
        self.plugin = Mock()
        self.plugin.execute.return_value = {"success": True}
        self.status = {"id": self.task["id"], "status": "running", "cancelled": 0}
        self.restart()
        self.agent.state.accept_claim(self.task)

    def restart(self):
        self.agent = Runtime(self.config, install_dependencies=False)
        self.agent.transport.request = Mock(return_value=self.status)
        self.agent.plugins = {"policy": self.plugin}

    def test_cancel_before_restart(self):
        self.restart()
        self.status["cancelled"] = 1
        self.agent.execute(self.agent.state.next_task())
        self.plugin.execute.assert_not_called()
        results = self.agent.state.pending_results()
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0][1]["result"]["cancelled"])
        self.assertFalse(results[0][1]["success"])

    def test_offline_agent_waits_before_starting(self):
        self.agent.transport.request.side_effect = TransportError(0, "offline")
        with self.assertRaises(TransportError):
            self.agent.execute(self.task)
        self.plugin.execute.assert_not_called()
        self.assertEqual(self.agent.state.next_task(), self.task)
        self.assertEqual(self.agent.state.pending_results(), [])
        self.restart()
        self.agent.execute(self.agent.state.next_task())
        self.plugin.execute.assert_called_once()
        self.assertTrue(self.agent.state.pending_results()[0][1]["success"])

    def test_mismatched_or_incomplete_status_does_not_start_a_task(self):
        for status in (None, {}, {**self.status, "id": "other"}, {**self.status, "cancelled": "0"}):
            with self.subTest(status=status):
                self.agent.transport.request.return_value = status
                with self.assertRaises(TransportError):
                    self.agent.execute(self.task)
                self.assertEqual(self.agent.state.next_task(), self.task)
        self.plugin.execute.assert_not_called()

    def test_terminal_task_is_not_replayed_or_replaced(self):
        self.status["status"] = "succeeded"
        self.agent.execute(self.task)
        self.restart()
        self.assertIsNone(self.agent.state.next_task())
        self.assertEqual(self.agent.state.pending_results(), [])
        self.plugin.execute.assert_not_called()

    def test_cancel_active_task(self):
        self.agent.active_task = self.task
        self.status["cancelled"] = True
        self.agent.check_cancellation()
        self.assertTrue(self.agent.cancel_event.is_set())


if __name__ == "__main__":
    unittest.main()
