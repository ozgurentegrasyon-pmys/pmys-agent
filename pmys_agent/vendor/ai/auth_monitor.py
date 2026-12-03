import hashlib
import ipaddress
import os
import re
import subprocess
import time
from .logger import logger

SSH_AUTH_PATTERN = re.compile(
    "\\b(?P<result>Accepted|Failed)\\s+(?P<method>\\S+)\\s+for\\s+(?:(?P<invalid>invalid user)\\s+)?(?P<user>\\S+)\\s+from\\s+(?P<ip>\\S+)\\s+port\\s+(?P<port>\\d+)",
    re.IGNORECASE,
)
SSH_INVALID_USER_PATTERN = re.compile(
    "\\bInvalid\\s+user\\s+(?P<user>\\S+)\\s+from\\s+(?P<ip>\\S+)\\s+port\\s+(?P<port>\\d+)\\b",
    re.IGNORECASE,
)
_seen_events = {}
SEEN_EVENT_TTL_SECONDS = 10 * 60


def classify_ip(ip_string):
    try:
        ip_obj = ipaddress.ip_address(ip_string)
        is_internal = bool(ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local)
        if ip_obj.version == 4:
            subnet = str(ipaddress.ip_network(f"{ip_string}/24", strict=False))
        else:
            subnet = str(ipaddress.ip_network(f"{ip_string}/64", strict=False))
        return {
            "valid": True,
            "is_internal": int(is_internal),
            "ip_version": ip_obj.version,
            "subnet": subnet,
        }
    except ValueError:
        return {"valid": False, "is_internal": 0, "ip_version": None, "subnet": None}


def _cleanup_seen_events():
    current_time = time.time()
    stale_keys = [
        key
        for key, seen_at in _seen_events.items()
        if current_time - seen_at > SEEN_EVENT_TTL_SECONDS
    ]
    for key in stale_keys:
        _seen_events.pop(key, None)


def _is_new_event(raw_line):
    fingerprint = hashlib.sha256(raw_line.encode("utf-8", errors="ignore")).hexdigest()
    if fingerprint in _seen_events:
        return False
    _seen_events[fingerprint] = time.time()
    return True


def _read_ssh_journal(window_seconds=75):
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    command = [
        "journalctl",
        "-u",
        "ssh",
        "--since",
        f"{window_seconds} seconds ago",
        "--no-pager",
        "-o",
        "short-unix",
    ]
    result = subprocess.run(command, capture_output=True, text=True, env=env, timeout=10)
    if result.returncode != 0:
        logger.warning(f"[AuthMonitor] journalctl okunamadı: {result.stderr.strip()}")
        return []
    return [line for line in result.stdout.splitlines() if line.strip()]


def get_recent_ssh_attempts():
    connections = []
    try:
        _cleanup_seen_events()
        lines = _read_ssh_journal()
        for line in lines:
            auth_match = SSH_AUTH_PATTERN.search(line)
            invalid_user_match = None
            if auth_match is None:
                invalid_user_match = SSH_INVALID_USER_PATTERN.search(line)
            if auth_match is None and invalid_user_match is None:
                continue
            if not _is_new_event(line):
                continue
            if auth_match is not None:
                result_text = auth_match.group("result").lower()
                auth_method = auth_match.group("method").lower()
                username = auth_match.group("user") or "unknown"
                ip = auth_match.group("ip")
                is_invalid_user = int(auth_match.group("invalid") is not None)
                port_text = auth_match.group("port")
            else:
                result_text = "failed"
                auth_method = "invalid_user"
                username = invalid_user_match.group("user") or "unknown"
                ip = invalid_user_match.group("ip")
                is_invalid_user = 1
                port_text = invalid_user_match.group("port")
            try:
                source_port = int(port_text)
            except (TypeError, ValueError):
                source_port = 0
            ip_info = classify_ip(ip)
            if not ip_info["valid"]:
                continue
            is_success = int(result_text == "accepted")
            try:
                event_timestamp = float(line.split(" ", 1)[0])
            except (TypeError, ValueError, IndexError):
                event_timestamp = time.time()
            local_event_time = time.localtime(event_timestamp)
            connections.append(
                {
                    "ip": ip,
                    "subnet": ip_info["subnet"],
                    "ip_version": ip_info["ip_version"],
                    "user": username,
                    "is_internal": ip_info["is_internal"],
                    "is_success": is_success,
                    "is_invalid_user": is_invalid_user,
                    "auth_method": auth_method,
                    "source_port": source_port,
                    "hour": local_event_time.tm_hour + local_event_time.tm_min / 60.0,
                    "weekday": local_event_time.tm_wday,
                    "event_timestamp": event_timestamp,
                }
            )
    except Exception as e:
        logger.error(f"[AuthMonitor] Hata: {e}")
    return connections


def start_auth_monitor(uuid, mq_manager, interval=60):
    logger.info(" Olağandışı SSH Bağlantı İzleme servisi başlatıldı.")
    while not mq_manager.stop_event.is_set():
        try:
            attempts = get_recent_ssh_attempts()
            if attempts:
                message = {
                    "uuid": uuid,
                    "action": "ssh_anomaly_check",
                    "details": attempts,
                    "timestamp": time.time(),
                }
                mq_manager.publish("client_status", message)
                logger.info(f" {len(attempts)} adet SSH authentication olayı analize gönderildi.")
        except Exception as e:
            logger.error(f"Auth Monitor Hatası: {e}")
        mq_manager.stop_event.wait(interval)
