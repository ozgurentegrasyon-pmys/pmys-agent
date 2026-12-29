import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from package_agent import build_agent


class PackageTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.source = Path(workspace.name)
        self.package = self.source / "pmys_agent"
        self.package.mkdir()
        (self.source / "systemd").mkdir()
        self.target = self.source / "dist" / "pmys.tar.gz"
        for name in ("install.sh", "requirements.txt", "LICENSE", "pmys_agent/app.py"):
            (self.source / name).write_text("fixture")

    def test_package_and_manifest_only_include_runtime_files(self):
        build_agent(self.source, self.target)
        original = self.target.read_bytes()
        for name in (
            ".env",
            ".env.dev",
            "tests/test.py",
            "pmys_agent/app.py~",
            "pmys_agent/cache.tmp",
            "pmys_agent/.ruff_cache/data",
            "pmys_agent/__pycache__/app.pyc",
            "pmys_agent/.git/config",
        ):
            path = self.source / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text("fixture")
        build_agent(self.source, self.target)
        self.assertEqual(original, self.target.read_bytes())
        with tarfile.open(self.target) as archive:
            self.assertEqual(
                archive.extractfile("./pmys-agent.files").read(), b"pmys_agent/app.py\n"
            )
            self.assertEqual(archive.getmember("./install.sh").mode, 0o755)

    def test_invalid_path_preserves_previous_package(self):
        build_agent(self.source, self.target)
        original = self.target.read_bytes()
        (self.package / "invalid").symlink_to(self.source / "LICENSE")
        with self.assertRaises(ValueError):
            build_agent(self.source, self.target)
        self.assertEqual(self.target.read_bytes(), original)
        self.assertEqual(list(self.target.parent.iterdir()), [self.target])
