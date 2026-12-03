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
            info = {}
            for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    parsed = shlex.split(value)
                    info[key] = parsed[0] if parsed else ""
            result = {
                "status": "success",
                "data": {
                    "os_name": info.get("NAME", ""),
                    "version_id": info.get("VERSION_ID", ""),
                    "version": info.get("VERSION", ""),
                    "id_like": info.get("ID_LIKE", ""),
                },
            }
        elif query_type == "firewall_check":
            process = subprocess.run(
                ["ufw", "status"], text=True, capture_output=True, timeout=15, check=False
            )
            if process.returncode:
                raise RuntimeError(process.stderr.strip() or "Firewall status unavailable")
            result = {
                "status": "inactive" if "inactive" in process.stdout.lower() else "active",
                "message": process.stdout.strip(),
            }
        elif query_type == "package_search":
            if not isinstance(parameter, str) or not re.fullmatch(
                r"[a-zA-Z0-9][a-zA-Z0-9.+:*-]{0,199}", parameter
            ):
                raise ValueError("Invalid package name")
            output_format = "$" + "{binary:Package}\n"
            process = subprocess.run(
                ["dpkg-query", "-W", "-f=" + output_format, parameter],
                text=True,
                capture_output=True,
                timeout=15,
                check=False,
            )
            result = {
                "status": "installed" if process.returncode == 0 else "not_found",
                "data": process.stdout.strip(),
            }
        else:
            raise ValueError("Unsupported posture query")
        return dict(result, query_type=query_type, query_param=parameter)
