import os
import re
import shlex
import subprocess
import time
from pathlib import Path


class Plugin:
    def __init__(self, context):
        self.context = context
        self.directory = Path(context.data_dir) / "aeks"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.cached = None
        self.collected_at = 0

    def collect(self):
        if self.cached is not None and time.monotonic() - self.collected_at < 600:
            return self.cached
        from pmys_agent.vendor.aeks import cert_utils, device_main_info, butunluk

        ca = self.directory / "ca.crt"
        key = self.directory / "ca.key"
        cert = self.directory / "device_unique_id_cert.pem"
        if not cert_utils.ca_is_usable(str(ca), str(key)):
            cert_utils.create_ca_cert_and_key(str(ca), str(key))
            os.chmod(key, 0o600)
        identity = device_main_info.collect_device_info(
            str(self.directory / "ek_pub.pem"),
            str(ca),
            str(key),
            str(cert),
            device_key_path=str(self.directory / "device.key"),
        )
        identity["ca_certificate_chain_pem"] = ca.read_text(encoding="utf-8")
        identity["client_certificate_pem"] = identity.get("device_unique_id_509X")
        vendor = Path(device_main_info.__file__).parent
        identity["integrity_hash"] = butunluk.calculate_master_hash(str(vendor))
        self.cached = {"identity": identity}
        self.collected_at = time.monotonic()
        return self.cached

    def execute(self, action, payload):
        if action == "collect-identity":
            self.cached = None
            return self.collect()
        if action == "initialize-tpm":
            from pmys_agent.vendor.aeks.tpm_check import check_tpm_hardware

            status, message = check_tpm_hardware(str(self.directory / "ek_pub.pem"))
            self.cached = None
            return {"status": status, "message": message}
        if action != "posture_query":
            raise ValueError("Unsupported AEKS action")
        query_type = payload.get("query_type")
        parameter = payload.get("query_param")
        if query_type == "version_check":
            result = {"status": "success", "data": self._release()}
        elif query_type == "firewall_check":
            process = self._read_status(["ufw", "status"])
            lines = process.stdout.strip().splitlines()
            match = re.fullmatch(r"Status:\s+(active|inactive)", lines[0]) if lines else None
            if process.returncode or not match:
                raise RuntimeError("Güvenlik duvarının durumu okunamadı.")
            result = {"status": match[1], "message": lines[0]}
        elif query_type == "package_search":
            if not isinstance(parameter, str) or not re.fullmatch(
                r"[a-zA-Z0-9][a-zA-Z0-9.+:*-]{0,199}", parameter
            ):
                raise ValueError("Invalid package name")
            result = self._package_status(parameter)
        else:
            raise ValueError("Unsupported posture query")
        return dict(result, query_type=query_type, query_param=parameter)

    @staticmethod
    def _release():
        fields = {
            "NAME": "os_name",
            "VERSION_ID": "version_id",
            "VERSION": "version",
            "ID_LIKE": "id_like",
        }
        info = dict.fromkeys(fields.values(), "")
        try:
            for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
                key, sep, value = line.partition("=")
                if sep and key in fields:
                    tokens = shlex.split(value, comments=True)
                    if len(tokens) > 1 or "\x00" in value:
                        raise ValueError
                    info[fields[key]] = tokens[0].strip() if tokens else ""
            if not info["os_name"]:
                raise ValueError
        except (OSError, ValueError) as exc:
            raise RuntimeError("İşletim sistemi bilgileri okunamadı.") from exc
        return info

    @staticmethod
    def _read_status(command):
        try:
            return subprocess.run(
                command,
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
                env={**os.environ, "LC_ALL": "C"},
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("Durum sorgusu zaman aşımına uğradı.") from exc
        except (OSError, UnicodeError) as exc:
            raise RuntimeError("Sistem aracı çalıştırılamadı veya yanıtı okunamadı.") from exc

    def _package_status(self, parameter):
        pattern = "${binary:Package}\t${db:Status-Status}\n"
        process = self._read_status(["dpkg-query", "-W", "-f=" + pattern, parameter])
        missing = "dpkg-query: no packages found matching " + parameter
        if (
            process.returncode == 1
            and not process.stdout.strip()
            and process.stderr.strip() == missing
        ):
            return {"status": "not_found", "data": ""}
        if process.returncode or not process.stdout.strip():
            raise RuntimeError("Paket listesi okunamadı.")
        packages = []
        for line in process.stdout.splitlines():
            name, _, state = line.partition("\t")
            if not name or state not in {
                "not-installed",
                "config-files",
                "half-installed",
                "unpacked",
                "half-configured",
                "triggers-awaited",
                "triggers-pending",
                "installed",
            }:
                raise RuntimeError("Paket durumu doğrulanamadı.")
            if state == "installed":
                packages.append(name)
        return {"status": "installed" if packages else "not_found", "data": "\n".join(packages)}
