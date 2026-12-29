import os
import subprocess
import sys
import time

import psutil


def get_base_path():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    else:
        return os.path.dirname(__file__)


def get_ip_address():
    result = subprocess.run(["hostname", "-I"], capture_output=True, text=True, check=True)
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
    empty = (None, None, None, None) if detailed else None
    options = {"text": True, "timeout": 3, "stderr": subprocess.PIPE}
    try:
        sessions = subprocess.check_output(["loginctl", "list-sessions", "--no-legend"], **options)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return empty
    for line in sessions.splitlines():
        fields = line.split()
        if len(fields) < 3 or (len(fields) > 3 and fields[3] == "-"):
            continue
        sid, uid, name = fields[:3]
        if not uid.isdecimal() or uid == "0" or name in {"root", "lightdm", "sddm", "gdm", "gdm3"}:
            continue
        try:
            info = subprocess.check_output(["loginctl", "show-session", sid, "--all"], **options)
        except (OSError, subprocess.SubprocessError, UnicodeError):
            continue
        session = dict(row.split("=", 1) for row in info.splitlines() if "=" in row)
        if (
            session.get("User") != uid
            or session.get("Name") != name
            or session.get("Active") != "yes"
            or session.get("Seat") in (None, "", "-")
            or session.get("Remote") == "yes"
            or session.get("Class") in ("greeter", "manager", "background", "lock-screen")
        ):
            continue
        if detailed:
            return uid, name, session.get("Display", ""), f"unix:path=/run/user/{uid}/bus"
        return name
    return empty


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
    import re
    from pathlib import Path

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
