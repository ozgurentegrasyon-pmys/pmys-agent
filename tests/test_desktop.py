from contextlib import nullcontext
from io import BytesIO
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, patch

from pmys_agent import consent, desktop


class DesktopTests(TestCase):
    def test_prompt_reconnects_after_a_single_handshake_timeout(self):
        delays = []
        stop = MagicMock()
        stop.is_set.side_effect = lambda: len(delays) >= 3
        stop.wait.side_effect = delays.append
        transport = SimpleNamespace(server_url="https://pmys.invalid", token="fake")
        session = MagicMock()
        session.__enter__.return_value.recv.return_value = '{"operator": "test"}'
        with (
            patch.object(desktop, "X0VNC") as path,
            patch.object(desktop, "endpoint", return_value=("wss://pmys.invalid/", None)),
            patch.dict(
                "sys.modules",
                {
                    "websockets.sync.client": SimpleNamespace(
                        connect=MagicMock(side_effect=[session, TimeoutError(), session])
                    ),
                    "websockets.exceptions": SimpleNamespace(ConnectionClosed=ConnectionError),
                },
            ),
            patch.object(desktop, "request") as prompt,
        ):
            path.is_file.return_value = True
            desktop.run(transport, stop, MagicMock())
        self.assertLessEqual(delays[0], 0.5)
        self.assertLessEqual(delays[1], 1)
        self.assertLessEqual(delays[2], 0.5)
        self.assertEqual(prompt.call_count, 2)

    def test_lock_signal_is_bound_to_the_local_session(self):
        self.assertEqual(consent.session_path("750"), b"/org/freedesktop/login1/session/_3750")
        self.assertEqual(consent.session_path("c11"), b"/org/freedesktop/login1/session/c11")
        self.assertEqual(consent.session_path("u-2"), b"/org/freedesktop/login1/session/u_2d2")

    def test_lock_subscription_failure_never_opens_a_prompt(self):
        with patch.object(consent, "gtk_api") as api, patch("builtins.print") as reply:
            g = api.return_value
            g.g_dbus_connection_signal_subscribe.return_value = 0
            ui = consent.Consent("admin", "pmys")
            ui.run("c4")
            reply.assert_called_once_with("unavailable", flush=True)
            g.gtk_main.assert_not_called()
            g.g_object_unref.assert_called_once_with(g.g_bus_get_sync.return_value)

    def session(self, **fields):
        data = dict(
            Class="user",
            Active="yes",
            Type="x11",
            Remote="no",
            LockedHint="no",
            Seat="seat0",
            User="1001",
            Display=":0",
        )
        data.update(fields)
        result = "\n".join(f"{key}={value}" for key, value in data.items())
        with patch.object(desktop, "loginctl", side_effect=["c4", result]):
            return desktop.desktop()

    def test_local_user(self):
        self.assertEqual(self.session(), ("c4", 1001, ":0"))

    def test_unavailable_sessions(self):
        for fields in [
            {"Class": "greeter"},
            {"Class": "manager"},
            {"User": "0"},
            {"Active": "no"},
            {"Remote": "yes"},
            {"Type": "wayland"},
            {"LockedHint": "yes"},
            {"Seat": "seat1"},
            {"Display": "host:0"},
            {"User": "65534"},
            {"Display": ""},
        ]:
            with self.subTest(fields=fields):
                self.assertIsNone(self.session(**fields))

    def test_no_session_does_not_prompt(self):
        replies = []
        with (
            patch.object(desktop, "desktop", return_value=None),
            patch.object(desktop, "application") as app,
        ):
            desktop.request(SimpleNamespace(send=replies.append), "admin", "panel", None)
        app.assert_not_called()
        self.assertEqual(replies, ["no_desktop"])

    def test_no_insecure_connection(self):
        with patch.object(desktop, "CERTIFICATES", ()):
            self.assertIsNone(desktop.endpoint("http://panel"))
            self.assertIsNone(desktop.endpoint("https://user:password@panel"))
            self.assertIsNone(desktop.endpoint("https://panel?redirect=other"))
            url, context = desktop.endpoint("https://pmys.example.test/base")
            self.assertEqual(url, "wss://pmys.example.test/base/api/vnc/agent")
            self.assertTrue(context.check_hostname)

    def test_session_recheck_stays_on_the_approved_desktop(self):
        active = "User=1001\nClass=user\nActive=yes\nType=x11\nRemote=no\nLockedHint=no\nSeat=seat0\nDisplay=:0"
        with patch.object(desktop, "loginctl", return_value=active) as login:
            self.assertEqual(desktop.desktop("c4"), ("c4", 1001, ":0"))
            login.assert_called_once_with("show-session", "c4", "--all")
        for change in [
            "LockedHint=yes",
            "Active=no",
            "Type=wayland",
            "Seat=seat2",
            "Class=greeter",
        ]:
            with patch.object(desktop, "loginctl", return_value=active + "\n" + change):
                self.assertIsNone(desktop.desktop("c4"))

    def test_tigervnc_blocks_input_by_default(self):
        command = desktop.server_command(":0", "/run/pmys-vnc-test/socket")
        self.assertIn("-AcceptKeyEvents=0", command)
        self.assertIn("-AcceptPointerEvents=0", command)
        self.assertEqual(command[command.index("-rfbport") + 1], "-1")
        self.assertEqual(command[command.index("-rfbunixmode") + 1], "0600")
        self.assertEqual(command[command.index("-MaxConnectionTime") + 1], "900")
        for setting in (
            "AcceptCutText",
            "SendCutText",
            "SetPrimary",
            "SendPrimary",
            "AcceptSetDesktopSize",
        ):
            self.assertIn("-" + setting + "=0", command)

    def exercise_request(self, answer, status, expected_control=None):
        user = SimpleNamespace(pw_gid=1001)
        prompt = SimpleNamespace(stdout=BytesIO(answer), poll=lambda: None)
        server = SimpleNamespace(pid=17, poll=lambda: None)
        channel = MagicMock()
        channel.recv.return_value = "start"
        stream = MagicMock()
        stream.getsockopt.return_value = desktop.struct.pack("3i", 17, 1001, 1001)
        with (
            patch.object(desktop, "desktop", return_value=("c4", 1001, ":0")),
            patch.object(desktop.pwd, "getpwuid", return_value=user),
            patch.object(
                desktop, "application", side_effect=[nullcontext(prompt), nullcontext(server)]
            ) as app,
            patch("select.select", return_value=([prompt.stdout], [], [])),
            patch.object(
                desktop.tempfile, "TemporaryDirectory", return_value=nullcontext("/run/mock")
            ),
            patch.object(desktop.os, "chown"),
            patch.object(desktop.os.path, "exists", return_value=True),
            patch.object(desktop.socket, "socket", return_value=nullcontext(stream)),
            patch.object(desktop, "relay") as relay,
        ):
            desktop.request(channel, "admin", "pmys", desktop.threading.Event())
        self.assertEqual(app.call_args_list[0].args[0][-2:], ["--session", "c4"])
        sent = [call.args[0] for call in channel.send.call_args_list]
        self.assertEqual(sent, ["pending", status])
        if expected_control is None:
            self.assertEqual(app.call_count, 1)
            relay.assert_not_called()
            return
        self.assertEqual(app.call_count, 2)
        command = app.call_args_list[1].args[0]
        self.assertIn(f"-AcceptKeyEvents={int(expected_control)}", command)
        self.assertIn(f"-AcceptPointerEvents={int(expected_control)}", command)
        relay.assert_called_once()

    def test_view_only_cannot_be_upgraded_by_the_viewer(self):
        self.exercise_request(b"view_only\n", "view_only", False)

    def test_explicit_full_control_uses_existing_protocol(self):
        self.exercise_request(b"accept\n", "ready", True)

    def test_rejected_expired_and_unknown_responses_never_start_tigervnc(self):
        for answer, status in [
            (b"reject\n", "reject"),
            (b"timeout\n", "timeout"),
            (b"", "unavailable"),
            (b"approve", "unavailable"),
            (b"ready", "unavailable"),
        ]:
            with self.subTest(answer=answer):
                self.exercise_request(answer, status)
