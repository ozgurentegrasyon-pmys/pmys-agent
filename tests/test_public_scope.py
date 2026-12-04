import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from pmys_agent.plugins import ai, compliance, policy
from pmys_agent.state import State
from pmys_agent.vendor.compliance.file_processor import extract_text
from package_agent import build_agent


class PublicScopeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.context = SimpleNamespace(
            data_dir=self.directory,
            server_url="https://pmys.example.org",
            device_id="fixture",
        )
        self.plugin = compliance.Plugin(self.context)

    def test_unknown_tasks_and_raw_telemetry_are_never_dispatched(self):
        plugin = ai.Plugin(self.context)
        with patch("subprocess.run") as run, self.assertRaises(ValueError):
            plugin.execute("run_script", {"script_content": "fixture"})
        run.assert_not_called()
        self.assertFalse(plugin.queue.publish("", {"action": "command_audit"}))
        self.assertEqual(plugin.queue.collect(), [])
        self.assertTrue(plugin.queue.publish("", {"action": "system_anomaly_check"}))
        self.assertEqual(len(plugin.queue.collect()), 1)

    def test_old_pending_result_is_omitted_on_upgrade(self):
        state = State(self.directory / "data")
        task = {"id": "x", "module": "ai", "action": "run_script"}
        state.accept_claim(task)
        state.start("x")
        with state.connection() as database:
            database.execute(
                "UPDATE tasks SET state='completed', result=?",
                (state.encode({"result": {"output": "private"}}),),
            )
        self.assertEqual(state.pending_results()[0][1]["result"], {})

    def test_unlisted_policy_and_account_do_not_reach_operating_system(self):
        plugin = policy.Plugin(self.context)
        with patch("subprocess.run") as run:
            data = plugin.execute(
                "apply_policies",
                {"policies": {"client": [{"policy_type__name": "run_command"}]}},
            )
            self.assertFalse(data["success"])
            with (
                patch("pmys_agent.local_access.approved_entries", return_value=set()),
                self.assertRaises(ValueError),
            ):
                plugin.execute("set_local_admin_password", {"account": "root"})
        run.assert_not_called()

    def test_only_locally_authorized_documents_are_read(self):
        root = self.directory / "documents"
        root.mkdir()
        allowed = root / "project.txt"
        allowed.write_text("synthetic")
        outside = self.directory / "outside.txt"
        outside.write_text("fixture")
        (root / "link.txt").symlink_to(outside)
        with patch.object(self.plugin, "local_roots", return_value=[root]):
            for path in [
                outside,
                root / "link.txt",
                root / ".private.txt",
                root / "passwords.txt",
                root / "server.conf",
                root / ".." / "outside.txt",
            ]:
                with self.subTest(path=path), self.assertRaises(ValueError):
                    list(self.plugin.enumerate_files({"files": [str(path)]}))
            self.assertEqual(
                list(self.plugin.enumerate_files({"path": "HOME"})), [allowed]
            )
            self.assertEqual(extract_text(allowed), "synthetic")
            os.link(outside, root / "hard.txt")
            with self.assertRaises(ValueError):
                extract_text(root / "hard.txt")
        with (
            patch.object(self.plugin, "local_roots", return_value=[]),
            self.assertRaises(ValueError),
        ):
            list(self.plugin.enumerate_files({"path": "HOME"}))

    def test_shortcuts_select_only_approved_folders_and_subtrees(self):
        root = self.directory / "fixture"
        archive = root / "Belgeler" / "arsiv"
        desktop = root / "Desktop"
        archive.mkdir(parents=True)
        desktop.mkdir()
        (root / "Downloads").symlink_to(self.directory)
        self.assertEqual(list(self.plugin.paths("BELGELER", [root, archive])), [archive.parent])
        self.assertEqual(list(self.plugin.paths("BELGELER", [archive])), [archive])
        self.assertEqual(list(self.plugin.paths("MASAUSTU", [root])), [desktop])
        for roots in ([root], [archive]):
            with self.assertRaises(ValueError):
                list(self.plugin.paths("INDIRILENLER", roots))

    def test_replaced_parent_is_rejected_at_descriptor_open(self):
        root = self.directory / "docs"
        parent = root / "folder"
        parent.mkdir(parents=True)
        selected = parent / "sample.txt"
        selected.write_text("fixture")
        with patch.object(self.plugin, "local_roots", return_value=[root]):
            self.assertEqual(
                list(self.plugin.enumerate_files({"files": [str(selected)]})),
                [selected],
            )
        parent.rename(self.directory / "moved")
        parent.symlink_to(self.directory / "moved", target_is_directory=True)
        with self.assertRaises(OSError):
            extract_text(selected)

    def test_package_is_independent_of_workspace_metadata(self):
        root = self.directory / "source"
        root.mkdir()
        for name in ("pmys_agent", "systemd"):
            (root / name).mkdir()
        for name in (
            "LICENSE",
            "install.sh",
            "requirements.txt",
            "pmys_agent/example.py",
        ):
            (root / name).write_text("fixture")
        target = root / "dist" / "archive.tar.gz"
        build_agent(root, target)
        first = target.read_bytes()
        (root / "private-fixture").write_text("fixture")
        os.utime(root / "pmys_agent/example.py", (100, 100))
        build_agent(root, target)
        self.assertEqual(first, target.read_bytes())


class PolicyCatalogTests(unittest.TestCase):
    def test_controls_match_public_manifest(self):
        import json
        from pmys_agent.vendor.policy import policies

        manifest = Path(policies.__file__).with_name("supported.json")
        self.assertEqual(json.loads(manifest.read_text()), sorted(policies.SUPPORTED))
        self.assertTrue(
            all(callable(handler) for handler in policies.SUPPORTED.values())
        )

    def test_ntp_addresses_are_unscoped_and_canonical_in_both_controls(self):
        from pmys_agent.vendor.policy.validation import NTP_CONTROLS, checked

        for name in NTP_CONTROLS:
            for invalid in (
                "fe80::1%eth0",
                "fe80::1%",
                "fe80::1%local preference",
                "ntp.example.org\n",
                "fe80::1%scope\tvalue",
                "ntp.example.org\x00",
            ):
                for fields in (
                    {"ntp_server": invalid},
                    {"fallback_servers": [invalid]},
                    {"fallback_servers": invalid},
                ):
                    with (
                        self.subTest(name=name, fields=fields),
                        self.assertRaises(ValueError),
                    ):
                        checked(name, None, fields)
            self.assertEqual(
                checked(
                    name,
                    None,
                    {
                        "ntp_server": "2001:0db8:0:0::1",
                        "fallback_servers": "NTP.example.org  192.0.2.3",
                    },
                ),
                {
                    "ntp_server": "2001:db8::1",
                    "fallback_servers": ["ntp.example.org", "192.0.2.3"],
                },
            )

    def test_unsafe_remote_inputs_are_rejected_before_system_access(self):
        from pmys_agent.vendor.policy.validation import checked

        samples = (
            ("apply_sshd_access", {"ForceCommand": "fixture"}),
            ("apply_sshd_access", {"AllowUsers": "fixture\nExtraDirective value"}),
            ("apply_pw_complexity", {"dcredit": "not-a-number"}),
            ("apply_sshd_banner", {"BannerMessage": "one\ntwo"}),
            ("apply_ssh_port_change", {"Port": -2}),
            (
                "configure_sysctl_parameter",
                {"keys": ["kernel.core_pattern"], "value": 0},
            ),
            (
                "configure_sysctl_parameter",
                {"keys": ["net.ipv4.ip_forward"], "value": 1},
            ),
            (
                "apply_systemd_timesyncd_authorized_timeserver",
                {"ntp_server": "a\nExecStart=fixture"},
            ),
            ("check_required_software", {"required": "/tmp/local.deb"}),
            ("check_module_disabled", {"module_name": "/arbitrary/path"}),
        )
        for name, params in samples:
            with self.subTest(name=name, params=params), self.assertRaises(ValueError):
                checked(name, None, params)

    def test_fixture_applies_static_kernel_and_banner_and_enumerates_host(self):
        from pmys_agent.vendor.policy.controls import hardening
        from pmys_agent.vendor.policy.validation import checked

        test_params = checked(
            "configure_sysctl_parameter",
            None,
            {"keys": ["net.ipv4.tcp_syncookies"], "value": "1"},
        )
        with (
            patch("subprocess.check_output", return_value="0"),
            patch("subprocess.run") as command,
            patch.object(hardening, "atomic_text") as save,
        ):
            self.assertTrue(hardening.network_kernel(None, test_params)[0])
            command.assert_called_once_with(
                ["sysctl", "-w", "net.ipv4.tcp_syncookies=1"], check=True, timeout=10
            )
            self.assertIn("net.ipv4.tcp_syncookies = 1", save.call_args.args[1])
        with tempfile.TemporaryDirectory() as directory, patch("os.fchown") as owner:
            path = Path(directory) / "motd"
            apply = hardening.banner(path)
            params = checked("configure_message_of_the_day", None, {"banner_text": "Yetkili oturum."})
            self.assertTrue(apply(None, params)[0])
            self.assertEqual(path.read_text(), "Yetkili oturum.\n")
            path.chmod(0o666)
            self.assertTrue(apply(None, params)[0])
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            if os.geteuid() != 0:
                self.assertEqual(owner.call_args.args[1:], (0, 0))
        self.assertEqual(
            checked(
                "apply_chrony_authorized_timeserver",
                None,
                {
                    "ntp_server": "ntp.example.org",
                    "fallback_servers": "second.example.org",
                },
            )["fallback_servers"],
            ["second.example.org"],
        )
