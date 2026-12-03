import time
import psutil
import numpy as np
from .logger import logger


def collect_metric_sample(sample_interval=5):
    try:
        net_start = psutil.net_io_counters()
        cpu_usage = psutil.cpu_percent(interval=sample_interval)
        net_end = psutil.net_io_counters()
        ram_usage = psutil.virtual_memory().percent
        transferred_bytes = (
            net_end.bytes_sent - net_start.bytes_sent + (net_end.bytes_recv - net_start.bytes_recv)
        )
        transferred_mb = transferred_bytes / (1024 * 1024)
        network_mb_s = transferred_mb / sample_interval
        return {
            "cpu_usage": float(cpu_usage),
            "ram_usage": float(ram_usage),
            "network_io_mb": float(network_mb_s),
        }
    except Exception as e:
        logger.error(f"[Metrics Monitor] Örnek toplama hatası: {e}")
        return None


def build_metric_window(window_seconds=60, sample_interval=5):
    samples = []
    window_start = time.time()
    sample_count = max(1, int(window_seconds / sample_interval))
    for _ in range(sample_count):
        sample = collect_metric_sample(sample_interval=sample_interval)
        if sample is not None:
            samples.append(sample)
    window_end = time.time()
    if not samples:
        return None
    cpu_values = np.array([sample["cpu_usage"] for sample in samples], dtype=float)
    ram_values = np.array([sample["ram_usage"] for sample in samples], dtype=float)
    network_values = np.array([sample["network_io_mb"] for sample in samples], dtype=float)
    return {
        "cpu_mean": round(float(np.mean(cpu_values)), 2),
        "cpu_max": round(float(np.max(cpu_values)), 2),
        "cpu_std": round(float(np.std(cpu_values)), 2),
        "cpu_p95": round(float(np.percentile(cpu_values, 95)), 2),
        "ram_mean": round(float(np.mean(ram_values)), 2),
        "ram_max": round(float(np.max(ram_values)), 2),
        "ram_std": round(float(np.std(ram_values)), 2),
        "network_mean": round(float(np.mean(network_values)), 4),
        "network_max": round(float(np.max(network_values)), 4),
        "network_std": round(float(np.std(network_values)), 4),
        "sample_count": len(samples),
        "window_start": window_start,
        "window_end": window_end,
        "window_seconds": round(window_end - window_start, 2),
    }


def start_metrics_monitor(uuid, mq_manager, interval=60, sample_interval=5):
    logger.info(
        f" Kaynak Anomali İzleme servisi başlatıldı. Pencere={interval}s, Örnekleme={sample_interval}s"
    )
    while not mq_manager.stop_event.is_set():
        try:
            stats = build_metric_window(window_seconds=interval, sample_interval=sample_interval)
            if not stats:
                logger.warning("[Metrics Monitor] Pencere oluşturulamadı.")
                continue
            message = {
                "uuid": uuid,
                "action": "system_anomaly_check",
                "details": stats,
                "timestamp": str(time.time()),
            }
            success = mq_manager.publish("client_status", message)
            if success:
                logger.info(
                    f" 1 dakikalık ML pencere verisi gönderildi: CPU ort=%{stats['cpu_mean']} CPU max=%{stats['cpu_max']} RAM ort=%{stats['ram_mean']} NET ort={stats['network_mean']} MB/s"
                )
            else:
                logger.warning("[Metrics Monitor] RabbitMQ gönderimi başarısız.")
        except Exception as e:
            logger.error(f"[Metrics Monitor] Ana döngü hatası: {e}")
