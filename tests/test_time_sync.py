from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from pmys_agent.vendor import policy

if (Path(policy.__file__).parent / "controls").is_dir():
    from pmys_agent.vendor.policy.controls import time_synchronization as sync
else:
    from pmys_agent.vendor.policy.policies import time_synchronization as sync


class TimeSyncTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.ntp = root / "timesyncd.conf"
        self.chrony = root / "chrony.conf"
        self.ntp_drop = root / "conf.d/60-timesyncd.conf"
        self.chrony_drop = root / "sources.d/60-sources.sources"
        self.params = {"ntp_server": "host1", "fallback_servers": ["host2"]}
        self.active = set()
        self.enabled = set()
        self.ps = "USER COMMAND\nroot systemd"
        self.failed = set()
        self.changes = []
        self.restart_ps = None
        paths = patch.multiple(
            sync,
            TIMESYNCD_CONF=str(self.ntp),
            TIMESYNCD_CONF_DIR=str(self.ntp_drop.parent),
            DROPIN_FILE=str(self.ntp_drop),
            CHRONY_CONF=str(self.chrony),
            SOURCES_DIR_CHRONY=str(self.chrony_drop.parent),
            DROPIN_FILE_CHRONY=str(self.chrony_drop),
        )
        paths.start()
        self.addCleanup(paths.stop)
        commands = patch.object(sync, "run_command", side_effect=self.command)
        commands.start()
        self.addCleanup(commands.stop)

    def command(self, args):
        if args[0] == "ps":
            return True, self.ps
        if args[0] != "systemctl":
            raise AssertionError(args)
        service = args[-1].split(".")[0]
        if args[1] == "is-active":
            return (True, "active") if service in self.active else (False, "inactive")
        if args[1] == "is-enabled":
            return (True, "enabled") if service in self.enabled else (False, "disabled")
        self.changes.append(args)
        if self.failed.intersection(args):
            return False, "işlem başarısız"
        if "enable" in args:
            self.enabled.add(service)
        if self.restart_ps is not None and "restart" in args:
            self.ps = self.restart_ps
        if "enable" in args or "restart" in args or "reload-or-restart" in args:
            self.active.add(service)
        return True, ""

    def test_chrony_does_not_satisfy_timesyncd(self):
        self.active.add("chrony")
        self.enabled.add("chrony")
        ok, msg = sync.apply_timesyncd_service_enabled()
        self.assertFalse(ok)
        self.assertIn("chrony", msg.lower())
        self.assertEqual(self.changes, [])

    def test_two_active_services_are_not_compliant_even_if_one_is_disabled(self):
        self.active.update(["chrony", "systemd-timesyncd"])
        self.enabled.add("systemd-timesyncd")
        self.assertFalse(sync.apply_timesyncd_service_enabled()[0])
        self.assertEqual(self.changes, [])

    def test_timesyncd_enable_and_repeat(self):
        self.assertTrue(sync.apply_timesyncd_service_enabled()[0])
        self.assertIn("systemd-timesyncd", self.active & self.enabled)
        self.changes.clear()
        self.assertTrue(sync.apply_timesyncd_service_enabled()[0])
        self.assertEqual(self.changes, [])

    def test_enable_failure_is_not_ignored(self):
        self.failed.add("enable")
        self.assertFalse(sync.apply_timesyncd_service_enabled()[0])

    def test_missing_or_mixed_chronyd_processes_fail(self):
        for output in ("", "root systemd", "root chronyd", "root chronyd\n_chrony chronyd"):
            self.ps = output
            self.assertFalse(sync.check_chrony_running_as_chrony())
        self.ps = "_chrony chronyd"
        self.assertTrue(sync.check_chrony_running_as_chrony())

    def test_chrony_matches_only_server_and_pool_addresses(self):
        for lines in (
            "server host10\npool host2",
            "server host1 # host2",
            "server host1\npool host20",
        ):
            self.chrony.write_text(lines)
            self.assertFalse(sync.check_chrony_authorized_timeserver(self.params)[0])
        self.chrony.write_text("server HOST1 iburst\npool host2")
        self.assertTrue(sync.check_chrony_authorized_timeserver(self.params)[0])

    def test_timesyncd_matches_individual_addresses_and_obeys_list_resets(self):
        for lines in (
            "NTP=host10\nFallbackNTP=host2",
            "NTP=host1\nFallbackNTP=host20",
            "NTP=host1\nNTP=\nFallbackNTP=host2",
        ):
            self.ntp.write_text("[Time]\n" + lines)
            self.assertFalse(
                sync.check_systemd_timesyncd_authorized_timeserver("host1", ["host2"])[0]
            )
        self.ntp.write_text("[Time]\nNTP=HOST1 host10\nFallbackNTP=host2 host20")
        self.assertTrue(sync.check_systemd_timesyncd_authorized_timeserver("host1", ["host2"])[0])

    def test_conflict_prevents_file_writes_and_restarts(self):
        self.active.add("chrony")
        self.assertFalse(sync.apply_systemd_timesyncd_authorized_timeserver(param=self.params)[0])
        self.assertFalse(self.ntp_drop.exists())
        self.active = {"systemd-timesyncd"}
        self.assertFalse(sync.apply_chrony_authorized_timeserver(param=self.params)[0])
        self.assertFalse(self.chrony_drop.exists())
        self.assertEqual(self.changes, [])

    def test_restart_failure_does_not_mark_the_next_attempt_successful(self):
        self.failed.update(["reload-or-restart", "restart"])
        for apply, path in (
            (sync.apply_systemd_timesyncd_authorized_timeserver, self.ntp_drop),
            (sync.apply_chrony_authorized_timeserver, self.chrony_drop),
        ):
            path.parent.mkdir(exist_ok=True)
            path.write_text("original\n")
            for _ in range(2):
                self.assertFalse(apply(param=self.params)[0])
                self.assertEqual(path.read_text(), "original\n")

    def test_fallback_string_is_not_split_into_characters(self):
        self.params["fallback_servers"] = "host2 host3"
        self.assertTrue(sync.apply_systemd_timesyncd_authorized_timeserver(param=self.params)[0])
        self.assertIn("FallbackNTP=host2 host3\n", self.ntp_drop.read_text())
        self.active.clear()
        self.assertTrue(sync.apply_chrony_authorized_timeserver(param=self.params)[0])
        self.assertIn("server host3 iburst\n", self.chrony_drop.read_text())

    def test_wrong_user_requires_successful_restart_and_process_verification(self):
        self.chrony.write_text("user root\n")
        self.active.add("chrony")
        self.ps = "root chronyd"
        self.failed.add("restart")
        self.assertFalse(sync.apply_chrony_running_as_chrony()[0])
        self.assertEqual(self.chrony.read_text(), "user root\n")
        self.failed.clear()
        self.assertFalse(sync.apply_chrony_running_as_chrony()[0])
        self.restart_ps = "_chrony chronyd"
        self.assertTrue(sync.apply_chrony_running_as_chrony()[0])
        self.assertEqual(self.chrony.read_text(), "user _chrony\n")
