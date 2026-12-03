import subprocess
import os
from .logger import logger
import sys
import time
import psutil


def get_base_path():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    else:
        return os.path.dirname(__file__)


def get_ip_address():
    result = subprocess.run(
        ["hostname", "-I"], capture_output=True, text=True, check=True
    )
    ip_address = result.stdout.strip().split()[0]
    return ip_address if ip_address else None


def get_mac_by_ip(target_ip):
    for interface_name, interface_addrs in psutil.net_if_addrs().items():
        ip = None
        mac = None
        for addr in interface_addrs:
            if addr.family.name == "AF_INET":
                ip = addr.address
            elif addr.family.name == "AF_PACKET":
                mac = addr.address
        if ip == target_ip:
            return mac
    return None


def get_hostname():
    return subprocess.check_output(["hostname"], text=True).strip()


def get_desktop_env():
    try:
        output = subprocess.check_output(["ps", "-e"], text=True).lower()
        if "xfce4-session" in output or "xfwm4" in output:
            return "xfce"
        elif "gnome-session" in output or "gnome-shell" in output:
            return "gnome"
        elif "ksmserver" in output or "plasma" in output:
            return "kde"
        elif "mate-session" in output:
            return "mate"
        elif "lxsession" in output:
            return "lxde"
        else:
            return "bilinmiyor"
    except Exception:
        return "bilinmiyor"


def get_logged_in_user(detailed=None):
    try:
        output = subprocess.check_output(
            ["loginctl", "list-sessions", "--no-legend"], text=True
        ).strip()
        for line in output.splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            session_id = parts[0]
            uid = parts[1]
            user = parts[2]
            if user in ["root", "lightdm"]:
                continue

            def session_property(property_name):
                return subprocess.check_output(
                    [
                        "loginctl",
                        "show-session",
                        str(session_id),
                        "-p",
                        property_name,
                        "--value",
                    ],
                    text=True,
                ).strip()

            is_active = session_property("Active")
            seat = session_property("Seat")
            display = session_property("Display")
            if is_active == "yes" and seat and (seat != "-"):
                dbus = f"unix:path=/run/user/{uid}/bus"
                if detailed:
                    return (uid, user, display, dbus)
                return user
    except Exception as e:
        logger.error(f"[get_logged_in_user] Hata: {str(e)}")
    if detailed:
        return (None, None, None, None)
    return None


def get_system_stats():
    return {
        "cpu_percent": psutil.cpu_percent(interval=1),
        "ram_percent": psutil.virtual_memory().percent,
        "disk_percent": psutil.disk_usage("/").percent,
    }


def get_real_system_stats():
    try:
        boot_time = psutil.boot_time()
        uptime_seconds = time.time() - boot_time
        uptime_hours = round(uptime_seconds / 3600, 2)
        swap = psutil.swap_memory()
        cpu_temp = None
        try:
            temps = psutil.sensors_temperatures()
            if temps:
                sensor_name = list(temps.keys())[0]
                if temps[sensor_name]:
                    cpu_temp = temps[sensor_name][0].current
        except Exception:
            pass
        stats = {
            "cpu_usage": psutil.cpu_percent(interval=1),
            "ram_usage": psutil.virtual_memory().percent,
            "ram_total_gb": round(psutil.virtual_memory().total / 1024**3, 2),
            "swap_usage": swap.percent,
            "cpu_temp": cpu_temp,
            "disk_usage": psutil.disk_usage("/").percent,
            "uptime_hours": uptime_hours,
            "process_count": len(psutil.pids()),
        }
        return stats
    except Exception as e:
        return {"error": str(e)}


def get_security_configs():
    from pathlib import Path
    import re

    configs = {}
    rules = (
        (
            "sshd_config",
            "/etc/ssh/sshd_config",
            {
                "permitrootlogin",
                "passwordauthentication",
                "pubkeyauthentication",
                "permitemptypasswords",
                "maxauthtries",
            },
        ),
        (
            "password_policy",
            "/etc/security/pwquality.conf",
            {"minlen", "minclass", "dcredit", "ucredit", "lcredit", "ocredit", "difok"},
        ),
    )
    for label, filename, allowed in rules:
        try:
            lines = Path(filename).read_text().splitlines()
        except OSError:
            continue
        selected = []
        for line in lines:
            parts = re.split(r"[=\s]+", line.partition("#")[0].strip())
            if (
                len(parts) == 2
                and parts[0].lower() in allowed
                and re.fullmatch(
                    r"yes|no|prohibit-password|without-password|forced-commands-only|-?[0-9]{1,5}",
                    parts[1].lower(),
                )
            ):
                selected.append(" ".join(parts))
        configs[label] = "\n".join(selected)
    return configs


def get_pending_updates():
    try:
        result = subprocess.check_output(
            ["apt", "list", "--upgradable"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=30,
        )
        lines = result.strip().split("\n")
        updates = []
        for line in lines[1:]:
            if line and "/" in line:
                paket_adi = line.split("/")[0]
                updates.append(paket_adi)
        return {"bekleyen_yamalar": updates, "toplam_eksik": len(updates)}
    except Exception as e:
        return {"hata": f"Yama sorgulama başarısız: {e}"}
