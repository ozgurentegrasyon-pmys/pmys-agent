from importlib import import_module
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "agent" if (root / "agent").is_dir() else root))

laps_worker = import_module('pmys_agent.vendor.policy.laps_worker')
pinning = import_module('pmys_agent.vendor.policy.pinning')
xfce_timeout = import_module('pmys_agent.vendor.policy.xfce_timeout')


class PolicyRepairsTests(unittest.TestCase):
    def test_apt_priority_belongs_to_the_exact_version(self):
        output = """htop:
  Installed: (none)
  Candidate: 3.4.1-5
  Version table:
     3.4.1-5 1001
        500 file:/fixture ./ Packages
     3.4.1 500
        500 file:/fixture ./ Packages
"""
        with patch.object(pinning, "run", return_value=output):
            selected, versions = pinning.apt_view("htop")
        self.assertEqual(selected["Candidate"], "3.4.1-5")
        self.assertEqual(versions, {"3.4.1-5": 1001, "3.4.1": 500})

    def test_disabling_password_age_clears_the_previous_value(self):
        with patch.object(laps_worker, "_run", return_value=SimpleNamespace(returncode=0)) as tool:
            laps_worker.set_password_age("fixture", 7, False)
            tool.assert_called_once_with(["chage", "-M", "-1", "fixture"])

    def test_xfce_mismatch_cannot_be_reported_as_success(self):
        def ignores_update(command):
            return SimpleNamespace(returncode=0, stdout="3")
        self.assertFalse(xfce_timeout.set_blank_timeout(10, ignores_update)[0])

    def test_xfce_requires_the_target_user_session(self):
        with patch.object(xfce_timeout, "get_logged_in_user", return_value=("1000","fixture",":0","fake")):
            with patch.object(xfce_timeout.subprocess, "run") as tool:
                self.assertFalse(xfce_timeout.apply_xfce_timeout("someone-else", 10)[0])
                tool.assert_not_called()


if __name__ == "__main__":
    unittest.main()
