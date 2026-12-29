from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from pmys_agent.context import Context
from pmys_agent.desktop import endpoint
from pmys_agent.transport import Transport, panel_certificate


class PanelCertificateTests(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.pem = self.root / "panel.crt"
        self.pem.touch()
        self.base = "https://panel.test:8443"
        certificates = patch("pmys_agent.transport.PANEL_CERTIFICATES", (self.pem,))
        certificates.start()
        self.addCleanup(certificates.stop)

    def test_only_private_https_port_uses_the_configured_certificate(self):
        self.assertIsNone(panel_certificate("http://panel.test:8443"))
        self.assertIsNone(panel_certificate("https://panel.test"))
        self.assertEqual(panel_certificate(self.base), str(self.pem))
        self.pem.unlink()
        self.assertIsNone(panel_certificate(self.base))

    def test_panel_requests_and_screen_sharing_use_the_same_certificate(self):
        result = Mock(status_code=200)
        result.json.return_value = {"status": "ok"}
        with patch("pmys_agent.transport.requests.request", return_value=result) as request:
            Transport(self.base).request("GET", "/health")
            self.assertEqual(request.call_args.kwargs["verify"], str(self.pem))
            self.assertFalse(request.call_args.kwargs["allow_redirects"])
        with patch("pmys_agent.desktop.ssl.create_default_context") as make_context:
            url, _ = endpoint(self.base)
            self.assertEqual(url, "wss://panel.test:8443/api/vnc/agent")
            make_context.assert_called_once_with(cafile=str(self.pem))

    def test_model_redirect_uses_public_roots_and_no_panel_auth(self):
        transport = Transport(self.base, "test")
        client = Context("test", transport, self.root, self.root / "models", None)
        redirect = Mock(status_code=302, headers={"Location": "https://models.test:8443/a.gguf"})
        final = SimpleNamespace(status_code=200)
        with patch("pmys_agent.context.requests.get", side_effect=[redirect, final]) as get:
            self.assertIs(client.model_response(self.base + "/api/agent/models/a"), final)
        first, last = get.call_args_list
        self.assertEqual(first.kwargs["verify"], str(self.pem))
        self.assertIs(last.kwargs["verify"], True)
        self.assertNotIn("Authorization", last.kwargs["headers"])
