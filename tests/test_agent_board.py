import sys
import unittest
from pathlib import Path
from unittest.mock import mock_open, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pmys_agent.vendor.aeks import utils

FALLBACK = ["dmidecode", "-s", "baseboard-serial-number"]


class BoardSerialTests(unittest.TestCase):
    def test_sysfs_value_takes_precedence(self):
        with (
            patch("builtins.open", mock_open(read_data=" Example XYZ\n")),
            patch.object(utils, "run_command") as decoder,
        ):
            self.assertEqual(utils.get_baseboard_serial(), "Example XYZ")
            decoder.assert_not_called()

    def test_missing_vm_attribute_uses_fallback_without_error(self):
        with (
            patch("builtins.open", side_effect=FileNotFoundError),
            patch.object(utils, "run_command", return_value="DMI fallback") as decoder,
            self.assertNoLogs(level="ERROR"),
        ):
            self.assertEqual(utils.get_baseboard_serial(), "DMI fallback")
            decoder.assert_called_once_with(FALLBACK)

    def test_empty_attribute_and_unavailable_fallback_preserve_none(self):
        with (
            patch("builtins.open", mock_open(read_data="\n")),
            patch.object(utils, "run_command", return_value=None) as decoder,
        ):
            self.assertIsNone(utils.get_baseboard_serial())
            decoder.assert_called_once_with(FALLBACK)

    def test_unexpected_read_failure_is_reported_and_fallback_still_runs(self):
        with (
            patch("builtins.open", side_effect=PermissionError("denied")),
            patch.object(utils, "run_command", return_value="fallback") as decoder,
            self.assertLogs(level="ERROR") as log,
        ):
            self.assertEqual(utils.get_baseboard_serial(), "fallback")
            self.assertIn("denied", log.output[0])
            decoder.assert_called_once_with(FALLBACK)


if __name__ == "__main__":
    unittest.main(verbosity=2)
