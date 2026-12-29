import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from pmys_agent.plugins.policy import Plugin
from pmys_agent.runtime import Runtime
from pmys_agent.vendor.policy import policies


class PolicyCapabilitiesTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.plugin = Plugin(SimpleNamespace(data_dir=Path(folder.name)))
        self.sessions = self.enterContext(patch("pmys_agent.plugins.policy.psutil.users"))

    def test_sessions_and_version_are_preserved(self):
        self.sessions.return_value = [
            SimpleNamespace(name=name) for name in ("ikinci", "", "birinci", "ikinci")
        ]
        snapshot = self.plugin.collect()
        self.assertEqual(snapshot["logged_in_users"], ["birinci", "ikinci"])
        self.assertEqual(snapshot["version"], 1)
        self.assertEqual(json.loads(json.dumps(snapshot)), snapshot)

    def test_capabilities_are_independent_of_the_active_session(self):
        self.sessions.return_value = []
        first = self.plugin.collect()
        self.assertEqual(first["logged_in_users"], [])
        first["supported_policy_types"].clear()
        self.sessions.return_value = [SimpleNamespace(name="deneme")]
        names = self.plugin.collect()["supported_policy_types"]
        self.assertTrue(names)
        self.assertEqual(names, sorted(set(names)))
        self.assertTrue(all(isinstance(name, str) and name.strip() for name in names))

    def test_only_supported_operations_are_reported(self):
        fixture = Path(policies.__file__).with_name("supported.json")
        allowed = json.loads(fixture.read_text(encoding="utf-8"))
        names = self.plugin.collect()["supported_policy_types"]
        self.assertEqual(names, sorted(allowed))
        self.assertEqual(names, sorted(policies.SUPPORTED))
        self.assertTrue(all(callable(policies.SUPPORTED[name]) for name in names))

    def test_heartbeat_includes_the_policy_capabilities(self):
        self.sessions.return_value = [SimpleNamespace(name="deneme")]
        transport = Mock()
        transport.request.return_value = {"modules": ["policy"]}
        runtime = SimpleNamespace(
            plugins={"policy": self.plugin},
            plugin_lock=Lock(),
            enabled={"policy"},
            transport=transport,
            directory=self.plugin.context.data_dir,
            state=Mock(),
            active_task=None,
        )
        with patch("pmys_agent.runtime.inventory.collect", return_value={}):
            Runtime.heartbeat_once(runtime)
        transport.request.assert_called_once()
        telemetry = transport.request.call_args.kwargs["json"]["telemetry"]
        self.assertEqual(telemetry, {"policy": self.plugin.collect()})
