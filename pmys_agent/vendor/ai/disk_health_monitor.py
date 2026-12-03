import json
import os
import re
import shutil
import subprocess
import time
from .logger import logger

DISK_HEALTH_INTERVAL_SECONDS = max(
    300, int(os.environ.get("DISK_HEALTH_INTERVAL_SECONDS", "21600"))
)


def get_physical_disks():
    try:
        result = subprocess.run(
            ["lsblk", "-dn", "-o", "PATH,TYPE"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            return []
        disks = []
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) != 2:
                continue
            path = parts[0]
            device_type = parts[1]
            if device_type == "disk":
                disks.append(path)
        return disks
    except Exception as exc:
        logger.error(f"[DiskHealth] Disk listesi alınamadı: {exc}")
        return []


def run_smartctl_json(device):
    smartctl = shutil.which("smartctl")
    if not smartctl:
        for candidate in ("/usr/sbin/smartctl", "/sbin/smartctl"):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                smartctl = candidate
                break
    if not smartctl:
        return (None, "smartctl_not_found")
    commands = [
        [smartctl, "-a", "-j", device],
        ["sudo", "-n", smartctl, "-a", "-j", device],
    ]
    last_error = "smartctl_failed"
    access_error_patterns = (
        "permission denied",
        "open device",
        "operation not permitted",
        "requires root",
    )
    for command in commands:
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=20)
            stdout = result.stdout.strip()
            stderr = result.stderr.strip()
            if stdout:
                try:
                    parsed = json.loads(stdout)
                except json.JSONDecodeError:
                    last_error = "invalid_smartctl_json"
                    continue
                smartctl_info = parsed.get("smartctl", {})
                messages = smartctl_info.get("messages", [])
                message_text = " ".join(
                    (
                        str(message.get("string", ""))
                        for message in messages
                        if isinstance(message, dict)
                    )
                ).lower()
                access_error = any((pattern in message_text for pattern in access_error_patterns))
                if access_error:
                    last_error = "smartctl_permission_denied"
                    continue
                return (parsed, None)
            stderr_lower = stderr.lower()
            if (
                "permission denied" in stderr_lower
                or "password is required" in stderr_lower
                or "a terminal is required" in stderr_lower
                or ("operation not permitted" in stderr_lower)
            ):
                last_error = "smartctl_permission_denied"
            elif result.returncode != 0:
                last_error = f"smartctl_failed_exit_{result.returncode}"
        except subprocess.TimeoutExpired:
            last_error = "smartctl_timeout"
        except (FileNotFoundError, PermissionError, OSError) as exc:
            last_error = str(exc)
    return (None, last_error)


def parse_raw_value(value):
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if value is None:
        return 0
    match = re.search("-?\\d+", str(value))
    if not match:
        return 0
    try:
        return int(match.group())
    except ValueError:
        return 0


def get_device_capacity_gb(device):
    try:
        result = subprocess.run(
            ["lsblk", "-b", "-dn", "-o", "SIZE", device],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode == 0 and result.stdout.strip():
            size_bytes = int(result.stdout.strip())
            return round(size_bytes / 1024**3, 3)
    except Exception:
        pass
    return 0.0


def parse_ata_smart(device, smart_json):
    smart_support = smart_json.get("smart_support", {})
    if isinstance(smart_support, dict) and smart_support.get("available") is False:
        device_info = smart_json.get("device", {})
        return {
            "device": device,
            "sensor_available": False,
            "sensor_reason": "smart_not_supported_by_device",
            "device_type": device_info.get("type"),
            "device_protocol": device_info.get("protocol"),
        }
    attributes = smart_json.get("ata_smart_attributes", {}).get("table", [])
    if not attributes:
        return {
            "device": device,
            "sensor_available": False,
            "sensor_reason": "ata_smart_attributes_unavailable",
        }
    attribute_map = {}
    for attribute in attributes:
        try:
            attr_id = int(attribute.get("id"))
        except (TypeError, ValueError):
            continue
        raw = attribute.get("raw", {})
        raw_value = raw.get("value", 0) if isinstance(raw, dict) else raw
        attribute_map[attr_id] = parse_raw_value(raw_value)
    smart_5 = int(attribute_map.get(5, 0))
    smart_197 = int(attribute_map.get(197, 0))
    smart_198 = int(attribute_map.get(198, 0))
    smart_9 = int(attribute_map.get(9, 0))
    smart_194 = int(attribute_map.get(194, 0))
    if smart_194 <= 0:
        try:
            smart_194 = int(smart_json.get("temperature", {}).get("current", 0))
        except (TypeError, ValueError):
            smart_194 = 0
    if smart_9 <= 0:
        try:
            smart_9 = int(smart_json.get("power_on_time", {}).get("hours", 0))
        except (TypeError, ValueError):
            smart_9 = 0
    smart_status = smart_json.get("smart_status", {})
    smart_status_passed = smart_status.get("passed") if isinstance(smart_status, dict) else None
    capacity_gb = get_device_capacity_gb(device)
    return {
        "device": device,
        "sensor_available": True,
        "smart_schema": "ata",
        "smart_5": smart_5,
        "smart_197": smart_197,
        "smart_198": smart_198,
        "smart_9": smart_9,
        "smart_194": smart_194,
        "capacity_gb": capacity_gb,
        "disk_age_years": round(smart_9 / 8760.0, 3),
        "smart_status_passed": smart_status_passed,
    }


def get_disk_smart_data(device):
    smart_json, error = run_smartctl_json(device)
    if smart_json is None:
        return {"device": device, "sensor_available": False, "sensor_reason": error}
    return parse_ata_smart(device, smart_json)


def get_all_disk_smart_data():
    disks = get_physical_disks()
    results = []
    for device in disks:
        results.append(get_disk_smart_data(device))
    return results


def start_disk_health_monitor(uuid, mq_manager, interval=DISK_HEALTH_INTERVAL_SECONDS):
    logger.info(" Disk Arızası Erken Uyarı Sistemi başlatıldı.")
    while not mq_manager.stop_event.is_set():
        try:
            disks = get_all_disk_smart_data()
            for smart_data in disks:
                message = {
                    "uuid": uuid,
                    "action": "disk_failure_predict",
                    "details": smart_data,
                    "timestamp": time.time(),
                }
                mq_manager.publish("client_status", message)
                if smart_data.get("sensor_available"):
                    logger.info(
                        f" SMART | {smart_data['device']} | 5={smart_data['smart_5']} | 197={smart_data['smart_197']} | 198={smart_data['smart_198']} | Temp={smart_data['smart_194']}"
                    )
                else:
                    logger.warning(
                        f" SMART alınamadı | {smart_data.get('device')} | {smart_data.get('sensor_reason')}"
                    )
        except Exception as exc:
            logger.error(f"Disk Health Monitor Hatası: {exc}")
        mq_manager.stop_event.wait(interval)
