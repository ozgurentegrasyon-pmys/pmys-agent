import time
import numpy as np
import psutil
from .logger import logger

HARDWARE_WINDOW_SECONDS = 60
HARDWARE_SAMPLE_INTERVAL = 5


def collect_hardware_window(
    window_seconds=HARDWARE_WINDOW_SECONDS, sample_interval=HARDWARE_SAMPLE_INTERVAL
):
    cpu_samples = []
    ram_samples = []
    start_time = time.time()
    sample_count = max(1, int(window_seconds / sample_interval))
    try:
        for _ in range(sample_count):
            cpu_usage = psutil.cpu_percent(interval=sample_interval)
            ram_usage = psutil.virtual_memory().percent
            cpu_samples.append(float(cpu_usage))
            ram_samples.append(float(ram_usage))
        end_time = time.time()
        if not cpu_samples or not ram_samples:
            return None
        uptime_hours = (time.time() - psutil.boot_time()) / 3600.0
        return {
            "cpu_mean": round(float(np.mean(cpu_samples)), 2),
            "cpu_max": round(float(np.max(cpu_samples)), 2),
            "cpu_p95": round(float(np.percentile(cpu_samples, 95)), 2),
            "ram_mean": round(float(np.mean(ram_samples)), 2),
            "ram_max": round(float(np.max(ram_samples)), 2),
            "ram_p95": round(float(np.percentile(ram_samples, 95)), 2),
            "uptime_hours": round(float(uptime_hours), 2),
            "sample_count": len(cpu_samples),
            "window_seconds": round(end_time - start_time, 2),
        }
    except Exception as exc:
        logger.error(f"[EnergyMonitor] Telemetry hatası: {exc}")
        return None


def start_energy_monitor(uuid, mq_manager, interval=300):
    logger.info(" Donanım Kullanım / Green IT telemetri servisi başlatıldı.")
    while not mq_manager.stop_event.is_set():
        loop_start = time.monotonic()
        try:
            stats = collect_hardware_window()
            if stats:
                message = {
                    "uuid": uuid,
                    "action": "hardware_utilization_check",
                    "details": stats,
                    "timestamp": time.time(),
                }
                success = mq_manager.publish("client_status", message)
                if success:
                    logger.info(
                        f" Donanım telemetrisi gönderildi | CPU avg=%{stats['cpu_mean']} | RAM avg=%{stats['ram_mean']}"
                    )
        except Exception as exc:
            logger.error(f"[EnergyMonitor] Ana döngü hatası: {exc}")
        elapsed = time.monotonic() - loop_start
        sleep_seconds = max(5, interval - elapsed)
        mq_manager.stop_event.wait(sleep_seconds)
