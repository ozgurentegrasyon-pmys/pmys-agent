from pathlib import Path
from urllib.parse import urlsplit
import requests


PANEL_CERTIFICATES = (
    Path("/etc/pmys-agent/support-ca.crt"),
    Path("/opt/pmys-agent/vnc/panel-ca.crt"),
)


def panel_certificate(url):
    address = urlsplit(url)
    if address.scheme == "https" and address.port == 8443:
        return next((str(path) for path in PANEL_CERTIFICATES if path.is_file()), None)
    return None


class TransportError(RuntimeError):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


class Transport:
    def __init__(self, server_url, token=None):
        address = urlsplit(server_url)
        if (
            address.scheme not in ("http", "https")
            or not address.hostname
            or address.username is not None
            or address.password is not None
            or address.query
            or address.fragment
        ):
            raise ValueError("PMYS sunucu adresi geçersiz.")
        self.server_url = server_url.rstrip("/")
        self.token = token

    def request(self, method, path, json=None, timeout=30):
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("İstek yolu sunucu köküne göre belirtilmelidir.")
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        try:
            response = requests.request(
                method,
                self.server_url + path,
                json=json,
                headers=headers,
                timeout=(10, timeout),
                allow_redirects=False,
                verify=panel_certificate(self.server_url) or True,
            )
        except requests.RequestException as error:
            raise TransportError(0, "PMYS sunucusuna ulaşılamadı.") from error
        if not 200 <= response.status_code < 300:
            raise TransportError(
                response.status_code, f"PMYS isteği başarısız oldu (HTTP {response.status_code})."
            )
        try:
            return response.json()
        except ValueError as error:
            raise TransportError(
                response.status_code, "PMYS sunucusundan geçerli bir JSON yanıtı alınamadı."
            ) from error
