from contextlib import ExitStack
from importlib import import_module
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "agent" if (root / "agent").is_dir() else root))

laps_worker = import_module("pmys_agent.vendor.policy.laps_worker")
pinning = import_module("pmys_agent.vendor.policy.pinning")
xfce_timeout = import_module("pmys_agent.vendor.policy.xfce_timeout")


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

    def test_default_laps_account_requires_sudo_before_mutations(self):
        policy = import_module("pmys_agent.plugins.policy")
        native = import_module("pmys_agent.vendor.policy")
        context = SimpleNamespace(data_dir=Path("/fixture"), server_url="https://fixture.invalid")
        for granted in (False, True):
            with self.subTest(granted=granted), ExitStack() as mocks:
                worker = mocks.enter_context(patch.object(native, "laps_worker", autospec=True))
                worker.generate_password.return_value = "fixture-only"
                mocks.enter_context(patch("os.path.isfile", return_value=True))
                sudo = mocks.enter_context(patch("subprocess.run"))
                sudo.return_value.returncode = 0 if granted else 1
                mocks.enter_context(
                    patch(
                        "pmys_agent.local_access.approved_entries", return_value={"Administrator"}
                    )
                )
                mocks.enter_context(
                    patch.object(
                        Path,
                        "read_text",
                        return_value="Administrator:x:1001:1001::/fixture:/bin/sh",
                    )
                )
                mocks.enter_context(
                    patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=1001))
                )
                worker.password_is_active.return_value = True
                plugin = policy.Plugin(context)
                if granted:
                    result = plugin.execute("set_local_admin_password", {})
                    self.assertTrue(result["success"])
                    self.assertEqual(result["account"], "Administrator")
                    worker.set_password.assert_called_once_with("Administrator", "fixture-only")
                else:
                    with self.assertRaisesRegex(
                        ValueError, "yerel yönetici olarak tanımlanmalıdır"
                    ):
                        plugin.execute("set_local_admin_password", {})
                    self.assertEqual(
                        worker.method_calls, [call.password_is_active("Administrator")]
                    )
                sudo.assert_called_once_with(
                    [
                        "/usr/bin/sudo",
                        "-n",
                        "-l",
                        "-U",
                        "Administrator",
                        "-u",
                        "root",
                        "--",
                        "/usr/bin/sudo",
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )

    def test_xfce_mismatch_cannot_be_reported_as_success(self):
        def ignores_update(command):
            return SimpleNamespace(returncode=0, stdout="3")

        self.assertFalse(xfce_timeout.set_blank_timeout(10, ignores_update)[0])

    def test_xfce_requires_the_target_user_session(self):
        with patch.object(
            xfce_timeout, "get_logged_in_user", return_value=("1000", "fixture", ":0", "fake")
        ):
            with patch.object(xfce_timeout.subprocess, "run") as tool:
                self.assertFalse(xfce_timeout.apply_xfce_timeout("someone-else", 10)[0])
                tool.assert_not_called()


if __name__ == "__main__":
    unittest.main()
