import os
import pwd
import time
import psutil
from .logger import logger

OOM_TRIGGER_PERCENT = float(os.environ.get("OOM_TRIGGER_PERCENT", "90"))
OOM_TOP_PROCESS_COUNT = int(os.environ.get("OOM_TOP_PROCESS_COUNT", "10"))


def _is_system_account(username, uid):
    if uid == 0:
        return 1
    try:
        nobody_uid = pwd.getpwnam("nobody").pw_uid
        if uid < 1000 and uid != nobody_uid:
            return 1
    except Exception:
        pass
    return 0


def get_top_memory_hogs():
    try:
        memory = psutil.virtual_memory()
        ram_usage = float(memory.percent)
        if ram_usage <= OOM_TRIGGER_PERCENT:
            return None
        process_objects = []
        for process in psutil.process_iter(
            [
                "pid",
                "name",
                "username",
                "memory_percent",
                "memory_info",
                "create_time",
                "nice",
                "status",
                "uids",
            ]
        ):
            try:
                process.cpu_percent(None)
                process_objects.append(process)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        time.sleep(1)
        processes = []
        current_time = time.time()
        for process in process_objects:
            try:
                info = process.as_dict(
                    attrs=[
                        "pid",
                        "name",
                        "username",
                        "memory_percent",
                        "memory_info",
                        "create_time",
                        "nice",
                        "status",
                        "uids",
                    ]
                )
                pid = int(info.get("pid", 0))
                if pid <= 1:
                    continue
                cpu_usage = max(0.0, float(process.cpu_percent(None)))
                memory_percent = max(0.0, float(info.get("memory_percent") or 0))
                memory_info = info.get("memory_info")
                rss_mb = memory_info.rss / 1024**2 if memory_info else 0.0
                create_time = float(info.get("create_time") or current_time)
                uptime_hours = max(0.0, (current_time - create_time) / 3600.0)
                username = str(info.get("username") or "unknown")
                uid = -1
                uids = info.get("uids")
                if uids is not None:
                    try:
                        uid = int(uids.real)
                    except Exception:
                        uid = -1
                is_system_user = (
                    _is_system_account(username, uid) if uid >= 0 else int(username == "root")
                )
                try:
                    nice_value = int(info.get("nice", 0))
                except (TypeError, ValueError):
                    nice_value = 0
                processes.append(
                    {
                        "pid": pid,
                        "name": str(info.get("name") or "unknown"),
                        "username": username,
                        "cpu_usage": round(cpu_usage, 3),
                        "ram_usage": round(memory_percent, 4),
                        "rss_mb": round(rss_mb, 3),
                        "uptime_hours": round(uptime_hours, 3),
                        "nice_value": nice_value,
                        "is_system_user": int(is_system_user),
                        "status": str(info.get("status") or "unknown"),
                    }
                )
            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied,
                psutil.ZombieProcess,
                ValueError,
            ):
                continue
        processes.sort(key=lambda item: item["rss_mb"], reverse=True)
        processes = processes[:OOM_TOP_PROCESS_COUNT]
        return {
            "ram_percent": round(ram_usage, 2),
            "available_memory_mb": round(memory.available / 1024**2, 2),
            "processes": processes,
        }
    except Exception as exc:
        logger.error(f"[OOM Monitor] Telemetri hatası: {exc}")
        return None


def start_oom_monitor(uuid, mq_manager, interval=15):
    logger.info(" Akıllı OOM koruma servisi başlatıldı.")
    while not mq_manager.stop_event.is_set():
        try:
            hogs = get_top_memory_hogs()
            if hogs:
                message = {
                    "uuid": uuid,
                    "action": "oom_intervention_request",
                    "details": hogs,
                    "timestamp": time.time(),
                }
                mq_manager.publish("client_status", message)
                logger.warning(
                    f" RAM darboğazı (%{hogs['ram_percent']}) | {len(hogs['processes'])} proses OOM analizine gönderildi."
                )
        except Exception as exc:
            logger.error(f"OOM Monitor Hatası: {exc}")
        mq_manager.stop_event.wait(interval)
