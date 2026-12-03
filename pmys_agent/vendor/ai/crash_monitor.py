import time
import numpy as np
import psutil
from .logger import logger

CRASH_WINDOW_SECONDS = 60
CRASH_SAMPLE_INTERVAL = 5


def get_cpu_temperature():
    try:
        temperatures = psutil.sensors_temperatures(fahrenheit=False)
        if not temperatures:
            return None
        preferred_groups = {"coretemp", "k10temp", "zenpower", "cpu_thermal"}
        preferred_values = []
        fallback_values = []
        for group_name, entries in temperatures.items():
            for entry in entries:
                try:
                    current = float(entry.current)
                except (TypeError, ValueError):
                    continue
                if not 0 < current < 130:
                    continue
                fallback_values.append(current)
                if group_name.lower() in preferred_groups:
                    preferred_values.append(current)
        if preferred_values:
            return max(preferred_values)
        if fallback_values:
            return max(fallback_values)
    except Exception as exc:
        logger.debug(f"[CrashMonitor] Sıcaklık sensörü okunamadı: {exc}")
    return None


def collect_crash_sample(sample_interval=CRASH_SAMPLE_INTERVAL):
    try:
        cpu_times = psutil.cpu_times_percent(interval=sample_interval)
        cpu_usage = max(0.0, min(100.0, 100.0 - float(cpu_times.idle)))
        ram = psutil.virtual_memory()
        swap = psutil.swap_memory()
        io_wait = None
        if hasattr(cpu_times, "iowait"):
            try:
                io_wait = float(cpu_times.iowait)
            except (TypeError, ValueError):
                io_wait = None
        cpu_temp = get_cpu_temperature()
        return {
            "cpu_usage": round(cpu_usage, 3),
            "ram_usage": round(float(ram.percent), 3),
            "swap_usage": round(float(swap.percent), 3),
            "cpu_temp": round(float(cpu_temp), 3) if cpu_temp is not None else None,
            "io_wait": round(io_wait, 3) if io_wait is not None else None,
            "swap_configured": int(swap.total > 0),
        }
    except Exception as exc:
        logger.error(f"[CrashMonitor] Örnekleme hatası: {exc}")
        return None


def _values(samples, key):
    result = []
    for sample in samples:
        value = sample.get(key)
        if value is None:
            continue
        try:
            value = float(value)
        except (TypeError, ValueError):
            continue
        if np.isfinite(value):
            result.append(value)
    return np.asarray(result, dtype=float)


def _mean(values):
    if len(values) == 0:
        return None
    return round(float(np.mean(values)), 3)


def _max(values):
    if len(values) == 0:
        return None
    return round(float(np.max(values)), 3)


def _std(values):
    if len(values) == 0:
        return None
    return round(float(np.std(values)), 3)


def build_crash_metric_window(
    window_seconds=CRASH_WINDOW_SECONDS, sample_interval=CRASH_SAMPLE_INTERVAL
):
    samples = []
    sample_count = max(1, int(window_seconds / sample_interval))
    window_start = time.time()
    for _ in range(sample_count):
        sample = collect_crash_sample(sample_interval=sample_interval)
        if sample is not None:
            samples.append(sample)
    window_end = time.time()
    if not samples:
        return None
    cpu_values = _values(samples, "cpu_usage")
    ram_values = _values(samples, "ram_usage")
    swap_values = _values(samples, "swap_usage")
    temp_values = _values(samples, "cpu_temp")
    io_wait_values = _values(samples, "io_wait")
    if len(cpu_values) == 0 or len(ram_values) == 0:
        return None
    return {
        "cpu_mean": _mean(cpu_values),
        "cpu_max": _max(cpu_values),
        "cpu_std": _std(cpu_values),
        "ram_mean": _mean(ram_values),
        "ram_max": _max(ram_values),
        "ram_std": _std(ram_values),
        "swap_mean": _mean(swap_values),
        "swap_max": _max(swap_values),
        "swap_std": _std(swap_values),
        "cpu_temp_mean": _mean(temp_values),
        "cpu_temp_max": _max(temp_values),
        "cpu_temp_std": _std(temp_values),
        "io_wait_mean": _mean(io_wait_values),
        "io_wait_max": _max(io_wait_values),
        "io_wait_std": _std(io_wait_values),
        "cpu_temp_available": int(len(temp_values) > 0),
        "io_wait_available": int(len(io_wait_values) > 0),
        "swap_configured": int(any((sample.get("swap_configured") == 1 for sample in samples))),
        "sample_count": len(samples),
        "window_start": window_start,
        "window_end": window_end,
        "window_seconds": round(window_end - window_start, 3),
    }


def start_crash_monitor(
    uuid,
    mq_manager,
    window_seconds=CRASH_WINDOW_SECONDS,
    sample_interval=CRASH_SAMPLE_INTERVAL,
):
    logger.info(
        f" Kapanma / Çökme Öngörüsü telemetri servisi başlatıldı. Window={window_seconds}s | Sample={sample_interval}s"
    )
    while not mq_manager.stop_event.is_set():
        try:
            stats = build_crash_metric_window(
                window_seconds=window_seconds, sample_interval=sample_interval
            )
            if not stats:
                logger.warning("[CrashMonitor] Crash telemetry window oluşturulamadı.")
                mq_manager.stop_event.wait(5)
                continue
            message = {
                "uuid": uuid,
                "action": "crash_prediction_check",
                "details": stats,
                "timestamp": time.time(),
            }
            success = mq_manager.publish("client_status", message)
            if success:
                logger.info(
                    f" Crash telemetry gönderildi | CPU mean=%{stats['cpu_mean']} | RAM mean=%{stats['ram_mean']} | Swap mean=%{stats['swap_mean']} | Temp={stats['cpu_temp_mean']} | I/O wait={stats['io_wait_mean']}"
                )
            else:
                logger.warning("[CrashMonitor] RabbitMQ gönderimi başarısız.")
        except Exception as exc:
            logger.error(f"[CrashMonitor] Ana döngü hatası: {exc}")
            mq_manager.stop_event.wait(5)
