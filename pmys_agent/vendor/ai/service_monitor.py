import os
import shutil
import subprocess
import time
from .logger import logger

SERVICE_WINDOW_MINUTES = 10
_previous_restart_counts = {}
_last_sent_signatures = {}


def _run_command(command, timeout=15, env=None):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=timeout, env=env)
    except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError, OSError):
        return None


def get_service_names():
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return []
    result = _run_command(
        [
            systemctl,
            "list-units",
            "--type=service",
            "--all",
            "--no-legend",
            "--plain",
            "--no-pager",
        ]
    )
    if result is None or result.returncode != 0:
        return []
    services = []
    for line in result.stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        unit = parts[0].strip()
        if unit.endswith(".service"):
            services.append(unit)
    return services


def get_service_metadata(service_names):
    systemctl = shutil.which("systemctl")
    if not systemctl or not service_names:
        return {}
    result_map = {}
    chunk_size = 40
    for start in range(0, len(service_names), chunk_size):
        chunk = service_names[start : start + chunk_size]
        command = [
            systemctl,
            "show",
            "--no-pager",
            "--property=Id",
            "--property=ActiveState",
            "--property=SubState",
            "--property=NRestarts",
            "--property=Result",
            "--property=ExecMainStatus",
        ] + chunk
        result = _run_command(command, timeout=20)
        if result is None or result.returncode != 0:
            continue
        blocks = result.stdout.strip().split("\n\n")
        for block in blocks:
            values = {}
            for line in block.splitlines():
                if "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
            service_name = values.get("Id")
            if not service_name:
                continue
            try:
                n_restarts = int(values.get("NRestarts", 0) or 0)
            except ValueError:
                n_restarts = 0
            try:
                exec_status = int(values.get("ExecMainStatus", 0) or 0)
            except ValueError:
                exec_status = 0
            result_map[service_name] = {
                "service_name": service_name,
                "active_state": values.get("ActiveState", "unknown"),
                "sub_state": values.get("SubState", "unknown"),
                "n_restarts": n_restarts,
                "result": values.get("Result", ""),
                "exec_main_status": exec_status,
            }
    return result_map


def read_service_journal(service_name, window_minutes=SERVICE_WINDOW_MINUTES):
    journalctl = shutil.which("journalctl")
    if not journalctl:
        return (None, False)
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    arguments = [
        journalctl,
        "-u",
        service_name,
        "--since",
        f"{window_minutes} minutes ago",
        "--no-pager",
        "-o",
        "cat",
    ]
    result = _run_command(arguments, timeout=15, env=env)
    if result is not None and result.returncode == 0:
        return (result.stdout, True)
    sudo_result = _run_command(["sudo", "-n"] + arguments, timeout=15, env=env)
    if sudo_result is not None and sudo_result.returncode == 0:
        return (sudo_result.stdout, True)
    return (None, False)


def build_service_sequence(journal_text):
    if not journal_text:
        return []
    sequence = []
    for line in journal_text.splitlines():
        message = line.strip().lower()
        if not message:
            continue
        state = None
        if "scheduled restart job" in message or "restart counter is at" in message:
            state = "R"
        elif "failed with result" in message or "failed to start" in message:
            state = "F"
        elif "starting " in message:
            state = "S"
        elif "started " in message:
            state = "A"
        elif "stopped " in message or "deactivated successfully" in message:
            state = "I"
        if state is None:
            continue
        if sequence and sequence[-1] == state:
            continue
        sequence.append(state)
    return sequence


def get_service_loop_candidates(window_minutes=SERVICE_WINDOW_MINUTES):
    service_names = get_service_names()
    metadata_map = get_service_metadata(service_names)
    observations = []
    for service_name, metadata in metadata_map.items():
        n_restarts = int(metadata.get("n_restarts", 0))
        previous_restarts = _previous_restart_counts.get(service_name)
        if previous_restarts is None:
            restart_delta = 0
        else:
            restart_delta = max(0, n_restarts - previous_restarts)
        _previous_restart_counts[service_name] = n_restarts
        active_state = metadata.get("active_state", "")
        sub_state = metadata.get("sub_state", "")
        should_inspect = (
            active_state in {"failed", "activating", "deactivating"}
            or sub_state in {"auto-restart", "failed", "activating"}
            or restart_delta > 0
            or (n_restarts > 0)
        )
        if not should_inspect:
            continue
        journal_text, journal_available = read_service_journal(
            service_name, window_minutes=window_minutes
        )
        if not journal_available:
            continue
        sequence = build_service_sequence(journal_text)
        restart_events = sequence.count("R")
        failed_events = sequence.count("F")
        start_events = sequence.count("S")
        has_recent_signal = (
            restart_events > 0
            or failed_events > 0
            or restart_delta > 0
            or (active_state == "failed")
            or (sub_state == "auto-restart")
        )
        if not has_recent_signal:
            continue
        observation = {
            "service_name": service_name,
            "sequence": sequence[-20:],
            "window_minutes": window_minutes,
            "active_state": active_state,
            "sub_state": sub_state,
            "n_restarts": n_restarts,
            "restart_delta": restart_delta,
            "restart_events": restart_events,
            "failed_events": failed_events,
            "start_events": start_events,
            "result": metadata.get("result"),
            "exec_main_status": metadata.get("exec_main_status"),
            "journal_available": True,
        }
        signature = (
            tuple(observation["sequence"]),
            observation["active_state"],
            observation["sub_state"],
            observation["n_restarts"],
            observation["restart_events"],
            observation["failed_events"],
        )
        if _last_sent_signatures.get(service_name) == signature:
            continue
        _last_sent_signatures[service_name] = signature
        observations.append(observation)
    return observations


def start_service_monitor(uuid, mq_manager, interval=30):
    logger.info(" Servis Döngü / Çökme telemetri servisi başlatıldı.")
    while not mq_manager.stop_event.is_set():
        try:
            observations = get_service_loop_candidates()
            if observations:
                message = {
                    "uuid": uuid,
                    "action": "service_loop_check",
                    "details": observations,
                    "timestamp": time.time(),
                }
                success = mq_manager.publish("client_status", message)
                if success:
                    logger.info(
                        f" Service lifecycle telemetrisi gönderildi: {len(observations)} servis."
                    )
        except Exception as exc:
            logger.error(f"[ServiceMonitor] Hata: {exc}")
        mq_manager.stop_event.wait(interval)
