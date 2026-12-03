import os
import psutil
import time
from .logger import logger

DISK_MONITOR_PARTITION = os.environ.get("DISK_MONITOR_PARTITION", "/")


def get_disk_forecast_metrics():
    try:
        usage = psutil.disk_usage(DISK_MONITOR_PARTITION)
        total_bytes = int(usage.total)
        used_bytes = int(usage.used)
        free_bytes = int(usage.free)
        current_usage = float(usage.percent)
        return {
            "partition": DISK_MONITOR_PARTITION,
            "current_usage": round(current_usage, 4),
            "total_bytes": total_bytes,
            "used_bytes": used_bytes,
            "free_bytes": free_bytes,
            "total_gb": round(total_bytes / 1024**3, 3),
            "used_gb": round(used_bytes / 1024**3, 3),
            "free_gb": round(free_bytes / 1024**3, 3),
        }
    except Exception as exc:
        logger.error(f"[Disk Monitor] Hata: {exc}")
        return None


def start_disk_monitor(uuid, mq_manager, interval=300):
    logger.info(" Disk Büyüme Öngörü servisi başlatıldı.")
    while not mq_manager.stop_event.is_set():
        try:
            stats = get_disk_forecast_metrics()
            if stats:
                message = {
                    "uuid": uuid,
                    "action": "disk_forecast_check",
                    "details": stats,
                    "timestamp": time.time(),
                }
                mq_manager.publish("client_status", message)
                logger.info(
                    f" Disk telemetry | {stats['partition']} | %{stats['current_usage']} | {stats['used_gb']}/{stats['total_gb']} GB"
                )
        except Exception as exc:
            logger.error(f"Disk Monitor Hatası: {exc}")
        mq_manager.stop_event.wait(interval)
