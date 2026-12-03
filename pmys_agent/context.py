import fcntl
import hashlib
import logging
import os
import shutil
import re
import threading
from pathlib import Path
from urllib.parse import urljoin, urlsplit
import requests

from .model_manifest import IDENTIFIER, ModelManifest


class TaskCancelled(RuntimeError):
    pass


class Context:
    def __init__(self, device_id, transport, data_dir, model_dir, cancel_event):
        self.device_id = device_id
        self.server_url = transport.server_url
        self.transport = transport
        self.data_dir = Path(data_dir)
        self.model_dir = Path(model_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self.cancel_event = cancel_event
        self.logger = logging.getLogger("pmys-agent")
        self.model_lock = threading.Lock()
        self.verified = {}

    def request(self, method, path, json=None, timeout=30):
        return self.transport.request(method, path, json=json, timeout=timeout)

    def model_response(self, url, offset=0):
        origin = urlsplit(self.server_url)
        for _ in range(6):
            destination = urlsplit(url)
            same_origin = (destination.scheme, destination.netloc) == (origin.scheme, origin.netloc)
            if destination.scheme != "https" and not (same_origin and destination.scheme == "http"):
                raise ValueError("Model downloads require HTTPS")
            if destination.username or destination.password:
                raise ValueError("Model URL must not include credentials")
            headers = (
                {"Authorization": "Bearer " + self.transport.token}
                if same_origin and self.transport.token
                else {}
            )
            headers["Accept-Encoding"] = "identity"
            if offset:
                headers["Range"] = f"bytes={offset}-"
            response = requests.get(
                url, headers=headers, stream=True, timeout=(15, 120), allow_redirects=False
            )
            if response.status_code not in (301, 302, 303, 307, 308):
                return response
            location = response.headers.get("Location")
            response.close()
            if not location:
                raise ValueError("Model redirect has no destination")
            url = urljoin(url, location)
        raise ValueError("Too many model redirects")

    def model_manifest(self, slot):
        if not isinstance(slot, str) or not IDENTIFIER.fullmatch(slot):
            raise ValueError("Geçersiz model kimliği.")
        return ModelManifest.parse(slot, self.request("GET", "/api/agent/models/" + slot))

    @staticmethod
    def file_identity(stat, digest):
        return (stat.st_ino, stat.st_size, stat.st_ctime_ns, stat.st_mtime_ns, digest)

    def valid_model_file(self, path, manifest):
        if not path.is_file():
            return False
        stat = path.stat()
        identity = self.file_identity(stat, manifest.digest)
        if manifest.size is not None and stat.st_size != manifest.size:
            return False
        if self.verified.get(path) == identity:
            return True
        with path.open("rb") as stream:
            if stream.read(4) != b"GGUF":
                return False
            stream.seek(0)
            if hashlib.file_digest(stream, "sha256").hexdigest() != manifest.digest:
                return False
        self.verified[path] = identity
        return True

    def download_model(self, manifest, partial):
        url = manifest.url
        if url.startswith("/") and not url.startswith("//"):
            url = self.server_url + url
        offset = partial.stat().st_size if partial.exists() else 0
        if manifest.size is not None and offset >= manifest.size:
            if self.valid_model_file(partial, manifest):
                return
            partial.unlink(missing_ok=True)
            offset = 0
        if manifest.size and shutil.disk_usage(self.model_dir).free < manifest.size - offset:
            raise OSError("Model dosyası için yeterli disk alanı yok.")
        with self.model_response(url, offset) as response:
            if offset and response.status_code == 416:
                partial.unlink(missing_ok=True)
                return self.download_model(manifest, partial)
            response.raise_for_status()
            if response.status_code == 206:
                content_range = re.fullmatch(
                    r"bytes (\d+)-(\d+)/(\d+)", response.headers.get("Content-Range", "")
                )
                if not content_range:
                    raise ValueError("Model indirme aralığı geçersiz.")
                start, end, total = map(int, content_range.groups())
                if (
                    start != offset
                    or not start <= end < total
                    or (manifest.size and total != manifest.size)
                ):
                    raise ValueError("Model indirme aralığı dosyayla eşleşmiyor.")
            elif response.status_code == 200:
                offset = 0
            else:
                raise ValueError("Model indirme yanıtı geçersiz.")
            size = offset
            fd = os.open(
                partial, os.O_WRONLY | os.O_CREAT | (os.O_APPEND if offset else os.O_TRUNC), 0o600
            )
            with os.fdopen(fd, "ab" if offset else "wb") as stream:
                for chunk in response.iter_content(1024 * 1024):
                    if self.cancel_event.is_set():
                        raise TaskCancelled("Model download cancelled")
                    if not chunk:
                        continue
                    size += len(chunk)
                    if manifest.size is not None and size > manifest.size:
                        partial.unlink(missing_ok=True)
                        raise ValueError("Model dosyası bildirilen boyutu aşıyor.")
                    stream.write(chunk)
                stream.flush()
                os.fsync(stream.fileno())
        if manifest.size and size < manifest.size:
            raise OSError("Model indirme işlemi tamamlanamadı.")
        if not self.valid_model_file(partial, manifest):
            partial.unlink(missing_ok=True)
            raise ValueError("Model boyutu, biçimi veya SHA256 doğrulaması başarısız.")

    def get_model(self, slot, manifest=None):
        manifest = manifest or self.model_manifest(slot)
        if manifest.slot != slot:
            raise ValueError("Model bildirimi istenen kullanım alanına ait değil.")
        path = self.model_dir / (manifest.digest + ".gguf")
        legacy = self.model_dir / (slot + "-" + manifest.digest[:16] + ".gguf")
        with self.model_lock, (self.model_dir / ".model-cache.lock").open("ab") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not self.valid_model_file(path, manifest):
                if self.valid_model_file(legacy, manifest):
                    if path.exists():
                        return legacy
                    os.link(legacy, path)
                else:
                    partial = path.with_suffix(".part")
                    self.download_model(manifest, partial)
                    partial.replace(path)
                    self.verified.pop(partial, None)
            if not legacy.exists():
                os.link(path, legacy)
            self.verified[path] = self.file_identity(path.stat(), manifest.digest)
            return path
