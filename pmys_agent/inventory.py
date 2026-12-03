import os
import platform
import socket
import tempfile
import uuid
from pathlib import Path
import psutil


def read_machine_id(path):
    try:
        value = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return ""
    if len(value) < 8 or value.lower() == "uninitialized" or not value.strip("0-"):
        return ""
    return value


def machine_id(directory):
    local = Path(directory) / "machine-id"
    for path in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id"), local):
        value = read_machine_id(path)
        if value:
            return value

    local.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=local.parent, mode="w", encoding="ascii") as temporary:
        value = str(uuid.uuid4())
        temporary.write(value)
        temporary.flush()
        os.fsync(temporary.fileno())
        try:
            os.link(temporary.name, local)
        except FileExistsError:
            existing = read_machine_id(local)
            if not existing:
                raise ValueError("Ajan veri dizinindeki cihaz kimliği okunamadı veya geçersiz.")
            return existing
    return value


def collect(directory):
    addresses = psutil.net_if_addrs()
    preferred = []
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            parts = line.split()
            if len(parts) > 2 and parts[1] == "00000000":
                preferred.append(parts[0])
    except OSError:
        pass
    mac, ip = "", ""
    for interface in preferred + sorted(addresses):
        values = addresses.get(interface, [])
        ipv4 = next(
            (
                value.address
                for value in values
                if value.family == socket.AF_INET and not value.address.startswith("127.")
            ),
            "",
        )
        if ipv4:
            ip = ipv4
            mac = next(
                (
                    value.address.lower().replace("-", ":")
                    for value in values
                    if value.family == psutil.AF_LINK
                ),
                "",
            )
            break
    try:
        system = platform.freedesktop_os_release()
    except OSError:
        system = {}
    return {
        "hostname": socket.gethostname(),
        "platform": system.get("NAME", platform.system()),
        "os_version": system.get("VERSION_ID", platform.release()),
        "architecture": platform.machine(),
        "mac_address": mac,
        "ip_address": ip,
        "machine_id": machine_id(directory),
        "users": sorted({user.name for user in psutil.users()}),
        "cpu_count": os.cpu_count() or 1,
        "memory_total": psutil.virtual_memory().total,
        "disk_total": psutil.disk_usage(Path(directory).anchor or "/").total,
    }
