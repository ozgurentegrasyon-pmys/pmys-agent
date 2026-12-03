import os
import time
import psutil
from .logger import logger

SWAP_SAMPLE_SECONDS = max(1, int(os.environ.get("SWAP_SAMPLE_SECONDS", "2")))


def detect_zram_swap():
    try:
        with open("/proc/swaps", "r") as file_handle:
            lines = file_handle.readlines()
        for line in lines[1:]:
            parts = line.split()
            if not parts:
                continue
            swap_device = parts[0]
            if "zram" in swap_device.lower():
                return 1
    except Exception:
        pass
    return 0


def get_tuning_metrics(sample_seconds=SWAP_SAMPLE_SECONDS):
    try:
        memory = psutil.virtual_memory()
        swap_start = psutil.swap_memory()
        io_start = psutil.disk_io_counters()
        if io_start is None:
            return None
        psutil.cpu_percent(interval=None)
        started_at = time.monotonic()
        time.sleep(sample_seconds)
        cpu_usage = psutil.cpu_percent(interval=None)
        swap_end = psutil.swap_memory()
        io_end = psutil.disk_io_counters()
        if io_end is None:
            return None
        elapsed = max(time.monotonic() - started_at, 0.001)
        read_bytes = max(0, io_end.read_bytes - io_start.read_bytes)
        write_bytes = max(0, io_end.write_bytes - io_start.write_bytes)
        disk_read_mb_s = read_bytes / elapsed / 1024**2
        disk_write_mb_s = write_bytes / elapsed / 1024**2
        disk_io_mb_s = disk_read_mb_s + disk_write_mb_s
        swap_in_bytes = max(0, swap_end.sin - swap_start.sin)
        swap_out_bytes = max(0, swap_end.sout - swap_start.sout)
        swap_in_mb_s = swap_in_bytes / elapsed / 1024**2
        swap_out_mb_s = swap_out_bytes / elapsed / 1024**2
        with open("/proc/sys/vm/swappiness", "r") as file_handle:
            current_swappiness = int(file_handle.read().strip())
        return {
            "ram_usage": round(float(memory.percent), 2),
            "swap_usage": round(float(swap_end.percent), 2),
            "cpu_usage": round(float(cpu_usage), 2),
            "disk_read_mb_s": round(disk_read_mb_s, 4),
            "disk_write_mb_s": round(disk_write_mb_s, 4),
            "disk_io": round(disk_io_mb_s, 4),
            "swap_in_mb_s": round(swap_in_mb_s, 4),
            "swap_out_mb_s": round(swap_out_mb_s, 4),
            "swap_is_zram": detect_zram_swap(),
            "current_swappiness": current_swappiness,
            "available_memory_mb": round(memory.available / 1024**2, 2),
            "swap_total_mb": round(swap_end.total / 1024**2, 2),
            "sample_seconds": round(elapsed, 3),
        }
    except Exception as exc:
        logger.error(f"[Swap Monitor] Telemetri hatası: {exc}")
        return None


def start_swap_monitor(uuid, mq_manager, interval=20):
    logger.info(" Dinamik Sayfalama (Swappiness) Tuning servisi başlatıldı.")
    while not mq_manager.stop_event.is_set():
        try:
            stats = get_tuning_metrics()
            if stats:
                message = {
                    "uuid": uuid,
                    "action": "swappiness_check",
                    "details": stats,
                    "timestamp": time.time(),
                }
                mq_manager.publish("client_status", message)
                logger.info(
                    f" Kernel tuning | RAM=%{stats['ram_usage']} | Swap=%{stats['swap_usage']} | Disk={stats['disk_io']} MB/s | SwapOut={stats['swap_out_mb_s']} MB/s | vm.swappiness={stats['current_swappiness']}"
                )
        except Exception as exc:
            logger.error(f"Swap Monitor Hatası: {exc}")
        mq_manager.stop_event.wait(interval)
