import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT if (ROOT / "pmys_agent").is_dir() else ROOT / "agent"

with patch.object(sys, "path", [str(AGENT), *sys.path]):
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

    def test_broken_heartbeat_cannot_revoke_modules_or_acknowledge_measurements(self):
        self.agent.active_task = self.task
        self.agent.state.put("modules", ["policy"])
        self.plugin.collect.return_value = {"count": 2}
        for reply in (
            None,
            {},
            {"acknowledged": ["policy"]},
            {"modules": "policy"},
            {"modules": [None]},
            {"modules": [], "ok": False},
            {"modules": [], "cancelled_tasks": "abc"},
            {"modules": [], "acknowledged": [["policy"]]},
        ):
            self.agent.transport.request.return_value = reply
            with (
                self.subTest(reply=reply),
                patch("pmys_agent.runtime.inventory.collect", return_value={}),
            ):
                with self.assertRaises(TransportError):
                    self.agent.heartbeat_once()
                self.assertEqual(self.agent.enabled, {"policy"})
                self.assertEqual(self.agent.state.get("modules"), ["policy"])
                self.assertFalse(self.agent.cancel_event.is_set())
                self.plugin.acknowledge.assert_not_called()
                self.plugin.close.assert_not_called()

    def test_malformed_claim_keeps_the_same_request_until_a_valid_reply(self):
        self.agent.state.acknowledge_claim(self.task["id"])
        request_id = self.agent.state.claim_id()
        for reply in (
            None,
            [],
            {"task": {}},
            {"task": 1},
            {"task": {**self.task, "id": 1}},
            {"task": {**self.task, "module": []}},
            {"task": {**self.task, "action": ""}},
            {"task": {**self.task, "cancelled": "false"}},
        ):
            self.agent.transport.request.return_value = reply
            with self.subTest(reply=reply):
                with self.assertRaises(TransportError):
                    self.agent.claim()
                self.assertEqual(self.agent.state.claim_id(), request_id)
                self.assertIsNone(self.agent.state.next_task())
        self.agent.transport.request.return_value = {"task": None}
        self.assertFalse(self.agent.claim())
        self.assertNotEqual(self.agent.state.claim_id(), request_id)

    def test_result_is_retained_during_an_incomplete_acknowledgement(self):
        self.agent.execute(self.task)
        for reply in (None, [], {"id": "other", "status": "succeeded"}, {"status": "failed"}):
            self.agent.transport.request.return_value = reply
            with self.subTest(reply=reply):
                with self.assertRaises(TransportError):
                    self.agent.flush_results()
                self.assertEqual(len(self.agent.state.pending_results()), 1)
        self.restart()
        self.agent.transport.request.return_value = {"id": self.task["id"], "status": "succeeded"}
        self.agent.flush_results()
        self.assertEqual(self.agent.state.pending_results(), [])
        self.plugin.execute.assert_called_once()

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

    def test_invalid_boolean_fields_are_reported_as_failure(self):
        for number, result in enumerate(
            ({"success": "false"}, {"cancelled": "false"}, {"success": True, "cancelled": True})
        ):
            with self.subTest(result=result):
                task = dict(self.task, id=f"bad-{number}")
                self.agent.state.accept_claim(task)
                self.status["id"] = task["id"]
                self.plugin.execute.return_value = result
                self.agent.execute(task)
                outcome = dict(self.agent.state.pending_results())[task["id"]]
                self.assertIs(outcome["success"], False)
                self.assertEqual(outcome["result"], {})
                self.assertTrue(outcome["error"])

    def test_undecodable_file_name_cannot_block_following_tasks(self):
        self.plugin.execute.return_value = {"path": "bilgi-" + chr(0xDC80)}
        self.agent.execute(self.task)
        self.assertIsNone(self.agent.active_task)
        result = dict(self.agent.state.pending_results())[self.task["id"]]
        self.assertIs(result["success"], False)
        self.assertTrue(result["error"])
        self.restart()
        self.agent.transport.request.return_value = {"id": self.task["id"], "status": "failed"}
        self.agent.flush_results()
        self.assertFalse(self.agent.state.pending_results())
        self.plugin.execute.assert_called_once()

    def test_invalid_cached_result_can_be_delivered_without_reexecution(self):
        key = self.task["id"]
        self.agent.state.start(key)
        self.agent.state.complete(key, {"success": True, "result": {"success": "false"}})
        self.restart()
        self.agent.transport.request.return_value = {"id": key, "status": "failed"}
        self.agent.flush_results()
        sent = self.agent.transport.request.call_args.kwargs["json"]
        self.assertIs(sent["success"], False)
        self.assertEqual(sent["result"], {})
        self.assertFalse(self.agent.state.pending_results())
        self.plugin.execute.assert_not_called()

    def test_non_utf8_exception_is_delivered_once(self):
        self.plugin.execute.side_effect = OSError("dosya-" + chr(0xDC80))
        self.agent.execute(self.task)
        result = dict(self.agent.state.pending_results())[self.task["id"]]
        self.assertFalse(result["success"])
        self.assertIn("dosya-", result["error"])
        result["error"].encode("utf-8")
        self.assertIsNone(self.agent.active_task)

    def test_local_write_failure_is_retried_without_repeating_the_action(self):
        import sqlite3

        with patch.object(
            self.agent.state, "complete", side_effect=sqlite3.OperationalError("busy")
        ):
            with self.assertRaises(sqlite3.OperationalError):
                self.agent.execute(self.task)
            self.assertIsNone(self.agent.active_task)
            with self.assertRaises(sqlite3.OperationalError):
                self.agent.flush_results()
        self.agent.transport.request.return_value = {"id": self.task["id"], "status": "succeeded"}
        self.agent.flush_results()
        self.plugin.execute.assert_called_once()
        self.assertIs(self.agent.transport.request.call_args.kwargs["json"]["success"], True)
        self.assertIsNone(self.agent.unsaved_result)
        self.assertFalse(self.agent.state.pending_results())


if __name__ == "__main__":
    unittest.main()
