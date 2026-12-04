import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pmys_agent.plugins.policy import Plugin, assignment_key
from pmys_agent.vendor.policy import xfce_timeout


class PolicyHistoryTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.history = xfce_timeout.TimeoutHistory(self.root)
        self.rule = {
            "id": 57,
            "username": "fixture",
            "source": "user",
            "policy_type__name": "apply_screensaver_timeout",
        }
        self.key = assignment_key(self.rule)
        self.ac, self.battery = xfce_timeout.PROPERTIES
        self.values = {self.ac: 38}

    def xfconf(self, command):
        output = ""
        if "-l" in command:
            output = "\n".join(self.values)
        else:
            prop = command[command.index("-p") + 1]
            if "--set" in command:
                self.values[prop] = int(command[command.index("--set") + 1])
            elif "--reset" in command:
                self.values.pop(prop)
            else:
                output = str(self.values[prop])
        return SimpleNamespace(returncode=0, stdout=output)

    def test_restarts_restore_the_original_and_remove_created_properties(self):
        self.history.remember(1000, "fixture", self.key, False, self.xfconf)
        self.assertTrue(xfce_timeout.set_blank_timeout(10, self.xfconf)[0])
        other = assignment_key({**self.rule, "id": 58})
        self.history.remember(1000, "fixture", other, False, self.xfconf)
        self.assertTrue(self.history.restore(other)[0])
        self.assertEqual(self.values, {self.ac: 10, self.battery: 10})

        plugin = Plugin(SimpleNamespace(data_dir=self.root))
        with patch.object(
            xfce_timeout, "session", side_effect=ValueError("oturum kapalı")
        ):
            result = plugin.execute("apply_policies", {"policies": {}})
        self.assertFalse(result["success"])
        self.assertEqual(
            [r["id"] for r in json.loads(plugin.state_file.read_text())], [57]
        )
        with patch.object(
            xfce_timeout, "session", return_value=(1000, "fixture", self.xfconf)
        ):
            result = plugin.execute("apply_policies", {"policies": {}})
        self.assertTrue(result["success"])
        self.assertEqual(result["results"][0]["policy_id"], 57)
        self.assertEqual(self.values, {self.ac: 38})
        self.assertEqual(self.history.assignments(), ())

    def test_legacy_timeout_does_not_adopt_the_enforced_value_as_original(self):
        self.history.remember(1000, "fixture", self.key, True, self.xfconf)
        success, _ = self.history.restore(self.key)
        self.assertFalse(success)
        self.assertTrue(self.history.contains(self.key))

    def test_assignment_identity_keeps_users_ids_and_directories_distinct(self):
        a = {
            "policy_type__name": "check_shared_directory_permissions",
            "id": 1,
            "parameters": {"directory": "/first", "permissions": "750"},
        }
        self.assertNotEqual(assignment_key(a), assignment_key({**a, "id": 2}))
        self.assertNotEqual(
            assignment_key(a), assignment_key({**a, "username": "other"})
        )
        self.assertNotEqual(
            assignment_key(a),
            assignment_key({**a, "parameters": {"directory": "/other"}}),
        )
        self.assertEqual(
            assignment_key(a),
            assignment_key(
                {**a, "parameters": {"directory": "/first", "permissions": "700"}}
            ),
        )
