import subprocess
from unittest import TestCase
from unittest.mock import patch

from pmys_agent.vendor.ai import utils


class LoginSessionTests(TestCase):
    sessions = "10 1001 eski seat0\n12 1002 aktif seat0\n"
    desktop = "Active=yes\nUser=1002\nName=aktif\nSeat=seat0\nRemote=no\nDisplay=:1\nClass=user\n"

    def test_logout_during_lookup_does_not_hide_the_next_desktop(self):
        for failure in (
            subprocess.CalledProcessError(1, "loginctl"),
            subprocess.TimeoutExpired("loginctl", 3),
        ):
            with (
                self.subTest(failure=failure),
                patch.object(
                    utils.subprocess,
                    "check_output",
                    side_effect=[self.sessions, failure, self.desktop],
                ) as call,
            ):
                self.assertEqual(
                    utils.get_logged_in_user(True),
                    ("1002", "aktif", ":1", "unix:path=/run/user/1002/bus"),
                )
                self.assertEqual(call.call_count, 3)
                self.assertIn("12", call.call_args.args[0])
                for item in call.call_args_list:
                    self.assertIn("timeout", item.kwargs)
                    self.assertEqual(item.kwargs["stderr"], subprocess.PIPE)

    def test_only_matching_local_user_sessions_are_selected(self):
        for field in (
            "Remote=yes",
            "Seat=",
            "Seat=-",
            "User=1100",
            "Name=eski",
            "Active=no",
            "Class=greeter",
        ):
            with (
                self.subTest(field=field),
                patch.object(
                    utils.subprocess,
                    "check_output",
                    side_effect=["12 1002 aktif seat0", self.desktop + field],
                ),
            ):
                self.assertIsNone(utils.get_logged_in_user())

    def test_no_session_has_a_stable_return_value(self):
        for error in ("", OSError(), subprocess.TimeoutExpired("loginctl", 3)):
            with patch.object(utils.subprocess, "check_output", side_effect=[error, error]):
                self.assertIsNone(utils.get_logged_in_user())
                self.assertEqual(utils.get_logged_in_user(True), (None,) * 4)

    def test_greeter_and_unseated_sessions_are_skipped(self):
        rows = "1 0 root seat0\n2 100 lightdm seat0\n3 1001 misafir -\n12 1002 aktif seat0\n"
        with patch.object(
            utils.subprocess, "check_output", side_effect=[rows, self.desktop]
        ) as call:
            self.assertEqual(utils.get_logged_in_user(), "aktif")
            self.assertIn("12", call.call_args.args[0])
