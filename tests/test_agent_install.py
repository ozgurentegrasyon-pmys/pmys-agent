import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import textwrap
import time
import unittest


INSTALLER = Path(__file__).resolve().parents[1] / "install.sh"


def script(path, content):
    path.write_text("#!/bin/sh\nset -eu\n" + textwrap.dedent(content).lstrip())
    path.chmod(0o755)


class InstallTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "archive"
        self.live = self.root / "opt/pmys-agent"
        self.config = self.root / "etc/pmys-agent/config.json"
        self.data = self.root / "var/lib/pmys-agent"
        self.unit = self.root / "etc/systemd/system/pmys-agent.service"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.unit.parent.mkdir(parents=True)
        package = self.source / "pmys_agent"
        package.mkdir(parents=True)
        (package / "__init__.py").touch()
        (package / "__main__.py").write_text("old")
        (self.source / "systemd").mkdir()
        (self.source / "systemd/pmys-agent.service").write_text("unit-v1")
        (self.source / "requirements.txt").write_text("requirements-v1")
        code = INSTALLER.read_text()
        for directory in (
            "/opt/pmys-agent",
            "/etc/pmys-agent",
            "/var/lib/pmys-agent",
            "/etc/systemd/system",
        ):
            code = code.replace(directory, str(self.root) + directory)
        (self.source / "install.sh").write_text(code)
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", FIXTURE=str(self.root))
        script(self.bin / "id", "echo 0")
        script(self.bin / "apt-get", ":")
        script(
            self.bin / "python3",
            """
            if [ "$1" != "-m" ]; then exec "$REAL_PYTHON" "$@"; fi
            mkdir -p "$4/bin"
            cp "$FIXTURE/bin/venv-python" "$4/bin/python"
        """,
        )
        self.env["REAL_PYTHON"] = shutil.which("python3")
        script(
            self.bin / "venv-python",
            """
            case "$2" in
                pip) exit 0 ;;
                pmys_agent)
                    echo "$3" >> "$FIXTURE/calls"
                    case "$3" in
                        enroll) printf '{}' > "$FIXTURE/etc/pmys-agent/config.json" ;;
                        prepare)
                            if [ -f "$FIXTURE/pause" ]; then
                                touch "$FIXTURE/paused"
                                while [ -f "$FIXTURE/pause" ]; do sleep 0.05; done
                            fi
                            if [ -f "$FIXTURE/fail-prepare" ]; then exit 1; fi ;;
                    esac ;;
            esac
        """,
        )
        script(
            self.bin / "systemctl",
            """
            case "$1" in
                is-active) test -f "$FIXTURE/active" ;;
                is-enabled) test -f "$FIXTURE/enabled" ;;
                start) touch "$FIXTURE/active" ;;
                stop) rm -f "$FIXTURE/active" ;;
                disable) rm -f "$FIXTURE/enabled" ;;
                enable)
                    touch "$FIXTURE/enabled"
                    if [ "$2" = "--now" ]; then touch "$FIXTURE/active"; fi
                    if [ -f "$FIXTURE/fail-enable" ]; then exit 1; fi ;;
                daemon-reload) : ;;
            esac
        """,
        )

    def command(self, *args, source=None):
        return ["sh", str((source or self.source) / "install.sh"), *args]

    def install(self, *args, source=None, succeeds=True):
        result = subprocess.run(
            self.command(*args, source=source), env=self.env, capture_output=True, text=True
        )
        self.assertEqual(result.returncode == 0, succeeds, result.stderr)

    def test_first_install_update_and_manifest_in_place(self):
        (self.source / "pmys_agent/obsolete.py").write_text("obsolete")
        self.install("--server", "https://fixture.invalid")
        self.assertTrue((self.root / "active").is_file())
        (self.data / "tasks.db").write_text("queued")
        self.config.write_text('{"device_id": "saved"}')
        (self.source / "pmys_agent/obsolete.py").unlink()
        (self.source / "pmys_agent/__main__.py").write_text("new")
        self.install()
        self.assertFalse((self.live / "pmys_agent/obsolete.py").exists())
        self.assertEqual((self.live / "pmys_agent/__main__.py").read_text(), "new")
        shutil.copytree(self.source, self.live, dirs_exist_ok=True)
        (self.live / "pmys_agent/obsolete.py").touch()
        self.install(source=self.live)
        self.assertTrue((self.live / "pmys_agent/obsolete.py").exists())
        (self.live / "pmys-agent.files").write_text(
            "pmys_agent/__init__.py\npmys_agent/__main__.py\n"
        )
        self.install(source=self.live)
        self.assertFalse((self.live / "pmys_agent/obsolete.py").exists())
        self.assertEqual(json.loads(self.config.read_text()), {"device_id": "saved"})
        self.assertEqual((self.data / "tasks.db").read_text(), "queued")
        self.assertEqual((self.root / "calls").read_text().count("enroll"), 1)

    def test_failed_activation_restores_code_and_original_service_state(self):
        self.install("--server", "https://fixture.invalid")
        (self.source / "pmys_agent/__main__.py").write_text("new")
        (self.source / "requirements.txt").write_text("requirements-v2")
        (self.source / "systemd/pmys-agent.service").write_text("unit-v2")
        (self.root / "fail-enable").touch()
        for previously_running in (True, False):
            if not previously_running:
                (self.root / "active").unlink()
                (self.root / "enabled").unlink()
            self.install(succeeds=False)
            self.assertEqual((self.live / "pmys_agent/__main__.py").read_text(), "old")
            self.assertEqual((self.live / "requirements.txt").read_text(), "requirements-v1")
            self.assertEqual(self.unit.read_text(), "unit-v1")
            self.assertEqual((self.root / "active").exists(), previously_running)
            self.assertEqual((self.root / "enabled").exists(), previously_running)

    def test_interrupted_update_is_recovered_before_next_attempt(self):
        self.install("--server", "https://fixture.invalid")
        (self.source / "pmys_agent/__main__.py").write_text("new")
        (self.root / "pause").touch()
        proc = subprocess.Popen(
            self.command(), env=self.env, start_new_session=True, stdout=subprocess.DEVNULL
        )
        try:
            end = time.monotonic() + 10
            while not (self.root / "paused").exists() and time.monotonic() < end:
                time.sleep(0.05)
            self.assertTrue((self.root / "paused").exists())
        finally:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)
        (self.root / "pause").unlink()
        (self.source / "pmys-agent.files").write_text("invalid")
        self.install(succeeds=False)
        self.assertTrue((self.root / "active").exists())
        self.assertEqual((self.live / "pmys_agent/__main__.py").read_text(), "old")

    def test_data_in_the_package_is_preserved(self):
        self.install("--server", "https://fixture.invalid")
        unusual = self.live / "pmys_agent/tasks"
        unusual.mkdir()
        (unusual / "work.db").write_text("queued")
        self.config.write_text(json.dumps({"data_dir": str(unusual)}))
        self.install(succeeds=False)
        self.assertEqual((unusual / "work.db").read_text(), "queued")
        self.assertTrue((self.root / "active").exists())

    def test_rejects_invalid_packaged_paths_before_stopping(self):
        self.install("--server", "https://fixture.invalid")
        (self.source / "pmys_agent/link").symlink_to(self.config)
        (self.source / "pmys_agent/dirlink").symlink_to(self.config.parent)
        for name in (
            "",
            "../escape",
            "/etc/passwd",
            "pmys_agent/../install.sh",
            "pmys_agent/missing",
            "pmys_agent/link",
            "pmys_agent/dirlink/config.json",
        ):
            with self.subTest(name=name):
                (self.source / "pmys-agent.files").write_text(
                    "pmys_agent/__init__.py\npmys_agent/__main__.py\n" + name + "\n"
                )
                self.install(succeeds=False)
                self.assertTrue((self.root / "active").is_file())
                self.assertEqual(self.config.read_text(), "{}")

    def test_parallel_installer_cannot_replace_code(self):
        self.install("--server", "https://fixture.invalid")
        (self.root / "pause").touch()
        proc = subprocess.Popen(
            self.command(), env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            end = time.monotonic() + 10
            while not (self.root / "paused").exists() and time.monotonic() < end:
                time.sleep(0.05)
            self.assertTrue((self.root / "paused").exists())
            self.install(succeeds=False)
        finally:
            (self.root / "pause").unlink()
            _, error = proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 0, error)


if __name__ == "__main__":
    unittest.main()
