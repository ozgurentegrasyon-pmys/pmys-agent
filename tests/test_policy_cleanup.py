import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from pmys_agent.plugins.policy import Plugin
from pmys_agent.vendor.policy import xfce_timeout


class WithdrawalTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.plugin = Plugin(SimpleNamespace(data_dir=self.base))
        self.rule = dict(
            id=7, policy_type__name="check_home_is_separate_partition", source="client"
        )

    def store(self):
        self.plugin.state_file.write_text(json.dumps([self.rule]))

    def test_read_only_assignment_leaves_no_manual_reversal(self):
        self.store()
        result = self.plugin.execute("apply_policies", {"policies": {}})
        self.assertTrue(result["success"])
        self.assertEqual(json.loads(self.plugin.state_file.read_text()), [])

    def test_an_incomplete_task_cannot_withdraw_a_policy(self):
        self.store()
        original = self.plugin.state_file.read_bytes()
        for payload in (
            {},
            {"policies": None},
            {"policies": {"clients": []}},
            {"policies": {"client": [None]}},
        ):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.plugin.execute("apply_policies", payload)
            self.assertEqual(self.plugin.state_file.read_bytes(), original)

    def test_conflicting_assignments_fail_before_writes(self):
        self.store()
        other = dict(self.rule, parameters={"x": 3})
        with self.assertRaises(ValueError):
            self.plugin.execute("apply_policies", {"policies": {"client": [self.rule, other]}})
        self.assertEqual(json.loads(self.plugin.state_file.read_text()), [self.rule])

    def test_auto_lock_uses_saved_xfce_history_after_restart(self):
        original = {key: 23 for key in xfce_timeout.PROPERTIES}
        self.rule.update(policy_type__name="apply_auto_lock_screen")
        self.store()
        from pmys_agent.plugins.policy import assignment_key

        h = xfce_timeout.TimeoutHistory(self.base)
        with patch.object(xfce_timeout, "read_values", return_value=original):
            h.remember(1001, "fixture", assignment_key(self.rule), False, None)
        with (
            patch.object(xfce_timeout, "session", return_value=(1001, "fixture", None)),
            patch.object(xfce_timeout, "set_values", return_value=(True, "ok")) as restore,
        ):
            result = self.plugin.execute("apply_policies", {"policies": {}})
        self.assertTrue(result["success"])
        restore.assert_called_once_with(original, None)
        self.assertFalse(h.assignments())
