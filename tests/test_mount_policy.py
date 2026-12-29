import ctypes
import os
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from pmys_agent.vendor.policy import mount_policy as policy


class MountPolicyTests(TestCase):
    uuid = "00112233-4455-6677-8899-aabbccddeeff"

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(policy, "ROOT", self.root))
        self.enterContext(patch.object(policy, "OWNER", os.geteuid()))
        for directory in (
            "etc",
            "tmp",
            "home",
            "var",
            "proc/self/fdinfo",
            "proc/1/ns",
            "proc/self/ns",
        ):
            (self.root / directory).mkdir(parents=True, exist_ok=True)
        (self.root / "etc").chmod(0o755)
        self.ns = self.root / "proc/self/ns/mnt"
        self.ns.touch()
        os.link(self.ns, self.root / "proc/1/ns/mnt")
        self.path = self.root / "etc/fstab"
        self.info = self.root / "proc/self/mountinfo"
        self.verify = self.enterContext(patch.object(subprocess, "run", side_effect=self.command))
        self.syscall = Mock(side_effect=self.set_flag)
        self.library = self.enterContext(
            patch.object(
                ctypes,
                "CDLL",
                return_value=SimpleNamespace(
                    mount_setattr=self.syscall,
                ),
            )
        )
        self.mounted = policy._mounted
        self.enterContext(patch.object(policy, "_mounted", side_effect=self.active))
        self.device()

    def device(self, target="/tmp", kind="tmpfs"):
        self.target = target
        self.kind = kind
        self.source = "tmpfs" if kind == "tmpfs" else "UUID=" + self.uuid
        self.original = (
            f"# TEST\n{self.source}\t{target}   {kind}  defaults,relatime  0  2   # deneme\n"
        )
        self.path.write_text(self.original)
        self.path.chmod(0o640)
        self.flags = {"rw", "relatime"}
        self.refresh()

    def refresh(self):
        source = "tmpfs" if self.kind == "tmpfs" else "/dev/vda3"
        self.info.write_text(
            "45 1 8:1 / / rw - ext4 /dev/vda1 rw\n"
            f"91 45 0:22 / {self.target} {','.join(sorted(self.flags))} - {self.kind} {source} rw\n"
        )

    def active(self, target, fd, source, kind):
        (self.root / f"proc/self/fdinfo/{fd}").write_text("mnt_id:\t91\n")
        return self.mounted(target, fd, source, kind)

    def command(self, command, **kwargs):
        self.assertEqual(command[0], "/usr/bin/findmnt")
        self.assertFalse(kwargs.get("shell"))
        if "--verify" in command:
            self.assertEqual(Path(command[-1]).parent, self.root / "etc")
            return SimpleNamespace(returncode=0, stdout="")
        self.assertEqual(command[-1], "UUID")
        return SimpleNamespace(returncode=0, stdout=self.uuid)

    def set_flag(self, fd, path, flags, attrs, length):
        self.assertEqual((path, flags, length), (b"", 0x1000, 32))
        self.assertEqual(list(attrs)[2:], [0, 0])
        self.assertNotEqual(bool(attrs[0]), bool(attrs[1]))
        option = {2: "nosuid", 4: "nodev", 8: "noexec"}[attrs[0] or attrs[1]]
        (self.flags.add if attrs[0] else self.flags.discard)(option)
        self.refresh()
        return 0

    def apply(self, option="nodev"):
        return policy.enforce_mount_option(
            None, {"mount_point": self.target, "mount_option": option}
        )

    def tearDown(self):
        self.assertFalse(list((self.root / "etc").glob(".pmys-fstab-*")))

    def test_catalog_only_adds_the_selected_flag_and_preserves_metadata(self):
        for target, options in (
            ("/tmp", ("nodev", "nosuid", "noexec")),
            ("/home", ("nodev", "nosuid")),
            ("/var", ("nodev", "nosuid")),
        ):
            for option in options:
                with self.subTest(target=target, option=option):
                    self.device(target, "tmpfs" if target == "/tmp" else "ext4")
                    self.syscall.reset_mock()
                    self.assertTrue(self.apply(option)[0])
                    self.assertEqual(
                        self.path.read_text(),
                        self.original.replace("relatime", f"relatime,{option}"),
                    )
                    self.assertEqual(self.flags, {"rw", "relatime", option})
                    self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)
                    self.assertTrue(self.apply(option)[0])
                    self.syscall.assert_called_once()

    def test_combined_options_are_not_replaced(self):
        for flag in ("noexec", "nosuid", "nodev"):
            self.assertTrue(self.apply(flag)[0])
        self.assertIn("defaults,relatime,noexec,nosuid,nodev", self.path.read_text())
        self.assertEqual(self.flags, {"rw", "relatime", "noexec", "nosuid", "nodev"})

    def test_input_must_exactly_match_a_catalog_pair(self):
        for target, flag in (
            ("/var", "noexec"),
            ("/home", "noexec"),
            ("/tmp", "dev"),
            ("/tmp", "noexec,dev"),
            ("/", "nosuid"),
            ("/tmp/", "nodev"),
            ("/tmp", {}),
            ([], "nosuid"),
            (None, "nodev"),
        ):
            values = {"mount_point": target, "mount_option": flag}
            self.assertFalse(policy.enforce_mount_option(None, values)[0])
        for raw in (None, [], {}, {"mount_point": "/tmp", "mount_option": "noexec", "extra": True}):
            self.assertFalse(policy.enforce_mount_option(None, raw)[0])
        self.syscall.assert_not_called()
        self.verify.assert_not_called()

    def test_missing_shared_or_duplicate_mounts_are_not_modified(self):
        saved = self.info.read_text()
        for bad in (
            "",
            saved + saved,
            saved.replace("0:22", "8:1"),
            saved.replace(" / /tmp", " /sub /tmp"),
            saved.replace("91 45", "101 45"),
            saved.replace("tmpfs tmpfs", "xfs tmpfs"),
        ):
            self.info.write_text(bad)
            self.assertFalse(self.apply()[0])
            self.assertEqual(self.path.read_text(), self.original)
        self.syscall.assert_not_called()

    def test_symlinked_target_and_table_are_rejected(self):
        folder = self.root / "tmp"
        folder.rmdir()
        folder.symlink_to(self.root / "var")
        self.assertFalse(self.apply()[0])
        folder.unlink()
        folder.mkdir()
        saved = self.path.with_name("saved")
        self.path.rename(saved)
        self.path.symlink_to(saved)
        self.assertFalse(self.apply()[0])
        self.assertEqual(saved.read_text(), self.original)
        self.syscall.assert_not_called()

    def test_ambiguous_table_entries_are_not_edited(self):
        for bad in (
            "",
            self.original * 2,
            self.original + self.original.replace("/tmp", "/tmp/"),
            self.original.replace("defaults", "dev"),
            self.original.replace("defaults", "bind"),
            self.original.replace("tmpfs", "nfs"),
            self.original.replace("defaults", "noauto"),
        ):
            self.path.write_text(bad)
            self.assertFalse(self.apply()[0])
            self.assertEqual(self.path.read_text(), bad)
        self.syscall.assert_not_called()

    def test_partition_identity_must_match(self):
        self.device("/home", "ext4")
        self.verify.side_effect = None
        self.verify.return_value = SimpleNamespace(stdout="unrelated", returncode=0)
        self.assertFalse(self.apply()[0])
        self.syscall.assert_not_called()

    def test_failed_verify_and_timeout_never_change_state(self):
        for answer in (
            SimpleNamespace(returncode=1, stdout=""),
            subprocess.TimeoutExpired("findmnt", 10),
        ):
            self.verify.side_effect = [answer]
            self.assertFalse(self.apply()[0])
            self.assertEqual(self.path.read_text(), self.original)
        self.syscall.assert_not_called()

    def test_unavailable_kernel_or_library_leaves_table_intact(self):
        self.syscall.side_effect = None
        self.syscall.return_value = -1
        self.assertFalse(self.apply()[0])
        self.library.return_value = SimpleNamespace()
        self.assertFalse(self.apply()[0])
        self.assertEqual(self.path.read_text(), self.original)

    def test_commit_failure_undoes_only_the_new_flag(self):
        self.flags.add("nosuid")
        self.refresh()
        with patch.object(os, "replace", side_effect=OSError()):
            self.assertFalse(self.apply()[0])
        self.assertEqual(self.flags, {"nosuid", "rw", "relatime"})
        self.assertEqual(self.path.read_text(), self.original)
        self.assertEqual(self.syscall.call_count, 2)

    def test_preexisting_flag_survives_failed_table_write(self):
        self.flags.add("nodev")
        self.refresh()
        with patch.object(os, "replace", side_effect=OSError()):
            self.assertFalse(self.apply()[0])
        self.syscall.assert_not_called()
        self.assertEqual(self.path.read_text(), self.original)

    def test_external_change_is_not_lost(self):
        def change(*args):
            self.path.write_text(self.original + "# admin\n")
            return self.set_flag(*args)

        self.syscall.side_effect = change
        self.assertFalse(self.apply()[0])
        self.assertEqual(self.flags, {"rw", "relatime"})
        self.assertEqual(self.path.read_text(), self.original + "# admin\n")

    def test_unconfirmed_remount_does_not_persist(self):
        self.syscall.side_effect = [0, 0]
        self.assertFalse(self.apply()[0])
        self.assertEqual(self.path.read_text(), self.original)

    def test_failed_rollback_is_reported(self):
        def fail_revert(*args):
            return -1 if args[3][1] else self.set_flag(*args)

        self.syscall.side_effect = fail_revert
        with patch.object(os, "replace", side_effect=OSError()):
            ok, message = self.apply()
        self.assertFalse(ok)
        self.assertIn("Elle kontrol", message)
        self.assertEqual(self.path.read_text(), self.original)

    def test_different_mount_namespace_fails_closed(self):
        self.ns.unlink()
        self.ns.touch()
        self.assertFalse(self.apply()[0])
        self.syscall.assert_not_called()

    def test_preserves_tmpfs_mode_size_and_unrelated_records(self):
        old = (
            self.original.replace("defaults", "size=50%,mode=1777,defaults")
            + "UUID=z /srv ext4 defaults 0 2\n"
        )
        self.path.write_text(old)
        self.assertTrue(self.apply()[0])
        self.assertEqual(self.path.read_text(), old.replace("relatime", "relatime,nodev"))

    def test_conflicting_or_ambiguous_settings_are_rejected(self):
        for values in (
            "rw,ro",
            "exec,noexec",
            "nosuid,suid",
            "loop=abc",
            "user",
            "x-systemd.automount",
        ):
            self.path.write_text(self.original.replace("defaults", values))
            self.assertFalse(self.apply()[0])
        self.syscall.assert_not_called()

    def test_edited_staging_file_cannot_replace_the_real_table(self):
        def tamper(command, **kwargs):
            Path(command[-1]).write_text("başka bir ayar")
            return SimpleNamespace(returncode=0, stdout="")

        self.verify.side_effect = tamper
        self.assertFalse(self.apply()[0])
        self.assertEqual(self.path.read_text(), self.original)
        self.syscall.assert_not_called()

    def test_changed_table_before_activation_is_preserved(self):
        def change(command, **kwargs):
            self.path.write_text(self.original + "# alternate\n")
            return SimpleNamespace(returncode=0, stdout="")

        self.verify.side_effect = change
        self.assertFalse(self.apply()[0])
        self.assertEqual(self.path.read_text(), self.original + "# alternate\n")
        self.syscall.assert_not_called()
