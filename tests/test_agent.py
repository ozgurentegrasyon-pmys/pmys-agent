import concurrent.futures as cf
from contextlib import contextmanager
import json
import logging
from pathlib import Path
import sys
import tempfile
from threading import Event, RLock
import unittest
from unittest.mock import MagicMock, patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pmys_agent import inventory, transport
from pmys_agent.__main__ import write_configuration
from pmys_agent.runtime import Runtime


class Regression(unittest.TestCase):
    @contextmanager
    def simulated_machine(self):
        with tempfile.TemporaryDirectory() as path:
            d = Path(path)

            def local(p):
                return {
                    "/etc/machine-id": d / "os-id",
                    "/var/lib/dbus/machine-id": d / "dbus-id",
                }.get(str(p), Path(p))

            with patch.object(inventory, "Path", local):
                yield d

    def test_os_identity_placeholder(self):
        with self.simulated_machine() as d:
            expected = uuid.uuid4().hex
            (d / "os-id").write_text("uninitialized\n")
            (d / "dbus-id").write_text(expected)
            self.assertEqual(inventory.machine_id(d), expected)

    def test_zero_os_identity(self):
        with self.simulated_machine() as d:
            (d / "os-id").write_text("0" * 32)
            expected = str(uuid.uuid4())
            (d / "machine-id").write_text(expected)
            self.assertEqual(inventory.machine_id(d), expected)

    def test_preserves_existing_system_ids(self):
        with self.simulated_machine() as d:
            expected = "custom-legacy-company-id"
            (d / "os-id").write_text(expected)
            (d / "machine-id").write_text(str(uuid.uuid4()))
            self.assertEqual(inventory.machine_id(d), expected)

    def test_atomic_private_fallback(self):
        with self.simulated_machine() as d:
            with cf.ThreadPoolExecutor(max_workers=12) as pool:
                ids = list(pool.map(lambda _: inventory.machine_id(d), range(36)))
            self.assertEqual(len(set(ids)), 1)
            self.assertEqual((d / "machine-id").read_text(), ids[0])
            self.assertEqual((d / "machine-id").stat().st_mode & 0o777, 0o600)
            self.assertTrue(uuid.UUID(ids[0]).int)

    def test_partial_config_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text("original")
            with self.assertRaises(TypeError):
                write_configuration(path, {"sample": object()})
            self.assertEqual(path.read_text(), "original")
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_config_preserves_neighbor(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            neighbor = path.with_suffix(".new")
            neighbor.write_text("unchanged")
            write_configuration(path, {"example": "değer"})
            self.assertEqual(json.loads(path.read_text()), {"example": "değer"})
            self.assertEqual(neighbor.read_text(), "unchanged")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_non_success_http(self):
        api = transport.Transport("http://127.0.0.1:8080")
        response = MagicMock(ok=True, is_redirect=False, status_code=300)
        response.json.return_value = {"ok": True}
        with patch.object(transport.requests, "request", return_value=response):
            with self.assertRaises(transport.TransportError) as raised:
                api.request("GET", "/test")
        self.assertEqual(raised.exception.status, 300)

    def test_empty_authority_userinfo(self):
        with self.assertRaises(ValueError):
            transport.Transport("https://@example.invalid")
        with self.assertRaises(ValueError):
            transport.Transport("http://:8080")

    def test_valid_http(self):
        api = transport.Transport("https://example.invalid/prefix")
        response = MagicMock(ok=True, is_redirect=False, status_code=200)
        response.json.return_value = {"ok": True}
        with patch.object(transport.requests, "request", return_value=response):
            self.assertEqual(api.request("GET", "/test"), {"ok": True})

    def test_withdrawal_even_on_local_ack_failure(self):
        instance = Runtime.__new__(Runtime)
        p1, p2 = MagicMock(), MagicMock()
        p1.collect.return_value = p2.collect.return_value = {}
        p1.acknowledge.side_effect = OSError("temporary local problem")
        p1.close.side_effect = OSError("sample close failure")
        instance.enabled = {"ai", "policy"}
        instance.plugins = {"ai": p1, "policy": p2}
        instance.logger = logging.getLogger("test")
        instance.directory = "."
        instance.plugin_lock = RLock()
        instance.active_task = {"id": "sample", "module": "policy"}
        instance.cancel_event = Event()
        instance.state = MagicMock()
        instance.transport = MagicMock()
        instance.transport.request.return_value = {
            "acknowledged": ["ai"],
            "modules": [],
            "cancelled_tasks": [],
        }
        with patch.object(inventory, "collect", return_value={}):
            instance.heartbeat_once()
        p2.close.assert_called_once()
        self.assertEqual(instance.plugins, {})
        self.assertEqual(instance.enabled, set())
        self.assertTrue(instance.cancel_event.is_set())


if __name__ == "__main__":
    unittest.main()
