import os
import stat
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from pmys_agent.plugins.policy import Plugin
from pmys_agent.vendor.policy import access_rules, file_history
from pmys_agent.vendor.policy.validation import checked


class ManagedPolicyTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.ctx = SimpleNamespace(data_dir=self.root / "db")
        self.targets = {name: self.root / name for name in file_history.PATHS}
        self.enterContext(patch.dict(file_history.PATHS, self.targets))
        self.name = "configure_local_login_banner"
        self.target = self.targets[self.name]
        self.rule = dict(
            id=10, policy_type__name=self.name, parameters={"banner_text": "Birinci ileti"}
        )

    def apply(self, *rules):
        return Plugin(self.ctx).execute("apply_policies", {"policies": {"client": list(rules)}})

    def test_every_file_round_trips_on_update_and_removal(self):
        for name, path in self.targets.items():
            with self.subTest(name=name):
                path.write_bytes(b"\xc4\xb0lk\r\n")
                path.chmod(0o640)
                original = path.read_bytes()
                params = self.rule["parameters"] if name.startswith("configure") else {}
                rule = dict(self.rule, policy_type__name=name, parameters=params)
                self.assertTrue(self.apply(rule)["success"])
                self.assertNotEqual(path.read_bytes(), original)
                self.assertTrue(self.apply(rule)["success"])
                self.assertTrue(self.apply()["success"])
                self.assertEqual(path.read_bytes(), original)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)

    def test_created_file_is_removed_only_after_last_assignment(self):
        other = dict(self.rule, id=11)
        self.assertTrue(self.apply(self.rule, other)["success"])
        self.assertTrue(self.apply(other)["success"])
        self.assertEqual(self.target.read_text(), "Birinci ileti\n")
        self.assertTrue(self.apply()["success"])
        self.assertFalse(self.target.exists())

    def test_edited_assignment_restores_the_original_after_restart(self):
        self.target.write_text("İlk ileti")
        self.assertTrue(self.apply(self.rule)["success"])
        self.assertTrue(
            self.apply(dict(self.rule, parameters={"banner_text": "Değişti"}))["success"]
        )
        self.assertEqual(self.target.read_text(), "Değişti\n")
        Plugin(self.ctx).state_file.unlink()
        self.assertTrue(self.apply()["success"])
        self.assertEqual(self.target.read_text(), "İlk ileti")

    def test_distinct_owners_cannot_overwrite_one_another(self):
        other = dict(self.rule, id=11, parameters={"banner_text": "Farklı"})
        with self.assertRaises(ValueError):
            self.apply(self.rule, other)
        self.assertFalse(self.target.exists())

    def test_missing_profile_history_does_not_adopt_an_enforced_value(self):
        rule = dict(id=1, policy_type__name="apply_umask", parameters={"value": "077"})
        self.assertTrue(self.apply(rule)["success"])
        file_history.FileHistory(self.ctx.data_dir).path.unlink()
        self.assertFalse(self.apply(rule)["success"])
        self.assertFalse(self.apply()["success"])
        self.assertTrue(self.targets["apply_umask"].exists())

    def test_manual_edit_wins_over_refresh_and_revert(self):
        self.assertTrue(self.apply(self.rule)["success"])
        self.target.write_text("Yerel ayar")
        self.assertFalse(self.apply(self.rule)["success"])
        self.assertFalse(self.apply()["success"])
        self.assertEqual(self.target.read_text(), "Yerel ayar")

    def test_symlink_and_hardlink_cannot_change_another_file(self):
        other = self.root / "original"
        other.write_text("yerel")
        self.target.symlink_to(other)
        self.assertFalse(self.apply(self.rule)["success"])
        self.target.unlink()
        os.link(other, self.target)
        self.assertFalse(self.apply(self.rule)["success"])
        self.assertEqual(other.read_text(), "yerel")

    def test_profile_masks_never_weaken_existing_restrictions(self):
        path = self.targets["apply_umask"]
        self.assertTrue(
            self.apply(
                dict(self.rule, policy_type__name="apply_umask", parameters={"value": "027"})
            )["success"]
        )
        for shell in ("/bin/bash", "/bin/dash"):
            for current, expected in (("0022", "0027"), ("0077", "0077")):
                with self.subTest(shell=shell, current=current):
                    result = subprocess.check_output(
                        [shell, "-c", 'umask "$1"; . "$2"; umask', "test", current, str(path)],
                        text=True,
                    )
                    self.assertEqual(result.strip(), expected)

    def test_timeout_has_no_effect_on_noninteractive_jobs(self):
        value = file_history.contents("apply_ensure_shell_timeout", {})
        for shell in ("/bin/bash", "/bin/dash"):
            result = subprocess.check_output(
                [shell, "-c", "unset TMOUT\n" + value + 'echo "${TMOUT:-empty}"'], text=True
            )
            self.assertEqual(result.strip(), "empty")

    def test_unexpected_values_do_not_reach_the_filesystem(self):
        for kind, args in [
            ("apply_timesyncd_service", {"preferred_daemon": "invalid"}),
            ("apply_umask", {"value": "000"}),
            ("apply_root_umask", {"desired_umask": "022"}),
            ("apply_ensure_shell_timeout", {"file": "/tmp/x"}),
            (
                "enforce_file_permissions",
                {"file_path": "/tmp/x", "owner": "root", "group": "root", "permissions": "644"},
            ),
            ("enforce_mount_option", {"mount_point": "/", "mount_option": "nodev"}),
            (
                "check_shared_directory_permissions",
                {
                    "owner": "user",
                    "group": "user",
                    "directory": "/home/user/../x",
                    "permissions": "750",
                },
            ),
        ]:
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                checked(kind, None, args)

    def test_only_extra_permissions_are_removed(self):
        self.target.write_text("deneme")
        self.target.chmod(0o664)
        with (
            patch.object(
                access_rules.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())
            ),
            patch.object(
                access_rules.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid())
            ),
        ):
            self.assertTrue(
                access_rules.inspect_permissions(self.target, "fixture", "fixture", 0o640)[0]
            )
            self.assertEqual(self.target.stat().st_mode & 0o777, 0o640)
            self.target.chmod(0o600)
            self.assertTrue(
                access_rules.inspect_permissions(self.target, "fixture", "fixture", 0o640)[0]
            )
            self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)

    def test_unmodified_file_has_nothing_to_revert(self):
        rule = dict(
            id=184,
            policy_type__name="enforce_file_permissions",
            parameters=dict(file_path="/etc/passwd", owner="root", group="root", permissions="644"),
        )
        self.target.touch(mode=0o600)
        with (
            patch.object(
                access_rules,
                "secure_descriptor",
                side_effect=lambda *args: os.open(self.target, os.O_RDONLY),
            ),
            patch.object(access_rules.os, "stat", wraps=os.stat) as read_stat,
            patch.object(
                access_rules.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())
            ),
            patch.object(
                access_rules.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=os.getgid())
            ),
        ):
            true_stat = read_stat._mock_wraps
            read_stat.side_effect = lambda path, **kw: true_stat(
                self.target if str(path) == "/etc/passwd" else path, **kw
            )
            self.assertTrue(self.apply(rule)["success"])
        self.assertTrue(self.apply()["success"])
