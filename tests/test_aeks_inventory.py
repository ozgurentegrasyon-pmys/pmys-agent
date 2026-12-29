from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from pmys_agent.plugins.aeks import Plugin


class PostureInventoryTests(TestCase):
    def setUp(self):
        self.home = TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        self.plugin = Plugin(SimpleNamespace(data_dir=Path(self.home.name)))
        self.run = self.enterContext(patch("pmys_agent.plugins.aeks.subprocess.run"))

    def query(self, kind, name=None):
        return self.plugin.execute("posture_query", {"query_type": kind, "query_param": name})

    def answer(self, text="", code=0, error=""):
        self.run.return_value = CompletedProcess([], code, text, error)

    def test_only_installed_packages_are_returned(self):
        self.answer("app-a\tinstalled\napp-b\tconfig-files\napp-c:amd64\tinstalled\n")
        data = self.query("package_search", "app-*")
        self.assertEqual(data["status"], "installed")
        self.assertEqual(data["data"].splitlines(), ["app-a", "app-c:amd64"])
        self.assertEqual(data["query_param"], "app-*")
        self.assertEqual(self.run.call_args.kwargs["env"]["LC_ALL"], "C")

    def test_residual_configuration_is_not_installed(self):
        self.answer("app\tconfig-files\n")
        result = self.query("package_search", "app")
        self.assertEqual(result["status"], "not_found")
        self.assertEqual(result["data"], "")

    def test_no_match_is_distinct_from_unavailable_package_database(self):
        self.answer("", 1, "dpkg-query: no packages found matching app\n")
        self.assertEqual(self.query("package_search", "app")["status"], "not_found")
        for code, text, error in (
            (1, "", "permission denied"),
            (2, "", "db error"),
            (0, "", ""),
            (0, "unknown", ""),
            (0, "pkg\tpartial", ""),
        ):
            self.answer(text, code, error)
            with self.subTest(code=code, text=text), self.assertRaises(RuntimeError):
                self.query("package_search", "app")

    def test_invalid_name_is_rejected_before_running_a_tool(self):
        for name in ("", " ", "bad name", None, False, "*", []):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.query("package_search", name)
        self.run.assert_not_called()

    def test_only_the_first_status_line_can_determine_firewall_state(self):
        self.answer("Status: active\n\nRule for inactive profile\n")
        self.assertEqual(self.query("firewall_check")["status"], "active")
        self.assertEqual(self.run.call_args.kwargs["env"]["LC_ALL"], "C")
        self.answer("Status: inactive\n")
        self.assertEqual(self.query("firewall_check")["status"], "inactive")
        for text in ("", "Status: unknown", "bad output\nStatus: active"):
            self.answer(text)
            with self.subTest(text=text), self.assertRaises(RuntimeError):
                self.query("firewall_check")

    def test_unavailable_command_is_not_a_measurement(self):
        for kind in ("firewall_check", "package_search"):
            for exc in (FileNotFoundError(), PermissionError(), TimeoutExpired("tool", 15)):
                self.run.side_effect = exc
                with self.subTest(kind=kind, exc=exc), self.assertRaises(RuntimeError):
                    self.query(kind, "app")

    def test_release_fields_are_read_without_unrelated_entries(self):
        text = """# ignored='
NAME="Pardus GNU/Linux"
VERSION_ID=25.0
VERSION="25.0 (yirmibes)"
"""
        with patch.object(Path, "read_text", return_value=text):
            result = self.query("version_check")
        self.assertEqual(
            result["data"],
            {
                "os_name": "Pardus GNU/Linux",
                "version_id": "25.0",
                "version": "25.0 (yirmibes)",
                "id_like": "",
            },
        )

    def test_release_failures_are_not_successful_measurements(self):
        for text in ("", "NAME=  ", "VERSION_ID=25", 'NAME="Pardus', "NAME=Pardus\x00"):
            with self.subTest(text=text), patch.object(Path, "read_text", return_value=text):
                with self.assertRaisesRegex(RuntimeError, "İşletim sistemi"):
                    self.query("version_check")
        with patch.object(Path, "read_text", side_effect=OSError):
            with self.assertRaisesRegex(RuntimeError, "İşletim sistemi"):
                self.query("version_check")
