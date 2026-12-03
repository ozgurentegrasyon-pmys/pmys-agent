import math
import os
import shutil
import stat
import subprocess
import threading
import time
from collections import Counter, deque
import psutil
from .logger import logger

RANSOMWARE_WINDOW_SECONDS = max(5, int(os.environ.get("RANSOMWARE_WINDOW_SECONDS", "10")))
RANSOMWARE_MAX_EVENTS = max(1000, int(os.environ.get("RANSOMWARE_MAX_EVENTS", "20000")))
RANSOMWARE_MAX_ENTROPY_FILES = max(5, int(os.environ.get("RANSOMWARE_MAX_ENTROPY_FILES", "30")))
RANSOMWARE_ENTROPY_SAMPLE_BYTES = max(
    8192, int(os.environ.get("RANSOMWARE_ENTROPY_SAMPLE_BYTES", "65536"))
)
RANSOMWARE_HIGH_ENTROPY_THRESHOLD = float(
    os.environ.get("RANSOMWARE_HIGH_ENTROPY_THRESHOLD", "7.2")
)


def get_watch_directories():
    configured = os.environ.get("RANSOMWARE_WATCH_DIRS", "").strip()
    if configured:
        directories = [
            os.path.realpath(path.strip()) for path in configured.split(os.pathsep) if path.strip()
        ]
    else:
        home = os.path.expanduser("~")
        candidates = [
            os.path.join(home, "Desktop"),
            os.path.join(home, "Documents"),
            os.path.join(home, "Downloads"),
            os.path.join(home, "Masaüstü"),
            os.path.join(home, "Belgeler"),
            os.path.join(home, "İndirilenler"),
        ]
        directories = [os.path.realpath(path) for path in candidates if os.path.isdir(path)]
        if not directories:
            directories = [os.path.realpath(home)]
    result = []
    seen = set()
    for directory in directories:
        if not os.path.isdir(directory):
            continue
        if directory in seen:
            continue
        seen.add(directory)
        result.append(directory)
    return result


def calculate_shannon_entropy(file_path, max_bytes=RANSOMWARE_ENTROPY_SAMPLE_BYTES):
    try:
        if os.path.islink(file_path):
            return None
        file_stat = os.stat(file_path)
        if not stat.S_ISREG(file_stat.st_mode):
            return None
        file_size = file_stat.st_size
        if file_size <= 0:
            return 0.0
        sample_size = min(max_bytes, file_size)
        with open(file_path, "rb") as file_handle:
            if file_size <= sample_size:
                data = file_handle.read(sample_size)
            else:
                half = sample_size // 2
                first_part = file_handle.read(half)
                file_handle.seek(max(0, file_size - half))
                last_part = file_handle.read(half)
                data = first_part + last_part
        if not data:
            return 0.0
        counts = Counter(data)
        total = len(data)
        entropy = 0.0
        for count in counts.values():
            probability = count / total
            entropy -= probability * math.log2(probability)
        return round(entropy, 4)
    except (PermissionError, FileNotFoundError, OSError):
        return None


class FileActivitySensor:
    def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)

    def __init__(self):
        self.watch_directories = get_watch_directories()
        self.events = deque(maxlen=RANSOMWARE_MAX_EVENTS)
        self.lock = threading.Lock()
        self.process = None
        self.thread = None
        self.available = False

    def start(self):
        inotify_path = shutil.which("inotifywait")
        if not inotify_path:
            logger.warning(
                "[RansomwareMonitor] inotifywait bulunamadı. Dosya entropy sensörü devre dışı."
            )
            self.available = False
            return
        if not self.watch_directories:
            logger.warning("[RansomwareMonitor] İzlenecek dizin bulunamadı.")
            self.available = False
            return
        command = [
            inotify_path,
            "-m",
            "-r",
            "-q",
            "-e",
            "close_write",
            "-e",
            "moved_to",
            "--format",
            "%w%f",
        ]
        command.extend(self.watch_directories)
        try:
            self.process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
            self.available = True
            self.thread = threading.Thread(target=self._reader_loop, daemon=True)
            self.thread.start()
            logger.info(
                f"[RansomwareMonitor] Dosya aktivite sensörü aktif. İzlenen dizin sayısı: {len(self.watch_directories)}"
            )
        except Exception as exc:
            self.available = False
            logger.warning(f"[RansomwareMonitor] inotify başlatılamadı: {exc}")

    def _reader_loop(self):
        if self.process is None or self.process.stdout is None:
            return
        try:
            for line in self.process.stdout:
                path = line.strip()
                if not path:
                    continue
                with self.lock:
                    self.events.append((time.monotonic(), path))
        except Exception:
            pass
        finally:
            self.available = False

    def drain_events(self):
        with self.lock:
            result = list(self.events)
            self.events.clear()
        return result


def summarize_file_activity(sensor):
    events = sensor.drain_events()
    if not sensor.available:
        return {
            "file_event_sensor_available": False,
            "entropy_available": False,
            "file_events_count": None,
            "changed_files_count": None,
            "sampled_files_count": None,
            "entropy_mean": None,
            "entropy_max": None,
            "high_entropy_ratio": None,
        }
    file_events_count = len(events)
    unique_paths = []
    seen_paths = set()
    for _, path in reversed(events):
        if path in seen_paths:
            continue
        seen_paths.add(path)
        unique_paths.append(path)
    changed_files_count = len(unique_paths)
    sample_paths = unique_paths[:RANSOMWARE_MAX_ENTROPY_FILES]
    entropies = []
    for path in sample_paths:
        entropy = calculate_shannon_entropy(path)
        if entropy is not None:
            entropies.append(entropy)
    sampled_files_count = len(entropies)
    if sampled_files_count > 0:
        entropy_mean = sum(entropies) / sampled_files_count
        entropy_max = max(entropies)
        high_entropy_count = sum(
            (1 for entropy in entropies if entropy >= RANSOMWARE_HIGH_ENTROPY_THRESHOLD)
        )
        high_entropy_ratio = high_entropy_count / sampled_files_count
    else:
        entropy_mean = 0.0
        entropy_max = 0.0
        high_entropy_ratio = 0.0
    return {
        "file_event_sensor_available": True,
        "entropy_available": True,
        "file_events_count": file_events_count,
        "changed_files_count": changed_files_count,
        "sampled_files_count": sampled_files_count,
        "entropy_mean": round(entropy_mean, 4),
        "entropy_max": round(entropy_max, 4),
        "high_entropy_ratio": round(high_entropy_ratio, 4),
    }


def collect_ransomware_window(sensor, window_seconds=10):
    try:
        io_start = psutil.disk_io_counters()
        if io_start is None:
            return None
        started_at = time.monotonic()
        time.sleep(window_seconds)
        io_end = psutil.disk_io_counters()
        if io_end is None:
            return None
        elapsed = max(time.monotonic() - started_at, 0.001)
        write_bytes = max(0, io_end.write_bytes - io_start.write_bytes)
        read_bytes = max(0, io_end.read_bytes - io_start.read_bytes)
        write_ops = max(0, io_end.write_count - io_start.write_count)
        read_ops = max(0, io_end.read_count - io_start.read_count)
        write_speed_mb_s = write_bytes / elapsed / 1024**2
        read_speed_mb_s = read_bytes / elapsed / 1024**2
        write_ops_s = write_ops / elapsed
        read_ops_s = read_ops / elapsed
        avg_write_kb_per_op = write_bytes / write_ops / 1024.0 if write_ops > 0 else 0.0
        avg_read_kb_per_op = read_bytes / read_ops / 1024.0 if read_ops > 0 else 0.0
        file_metrics = summarize_file_activity(sensor)
        return {
            "write_speed_mb_s": round(write_speed_mb_s, 4),
            "read_speed_mb_s": round(read_speed_mb_s, 4),
            "write_ops_s": round(write_ops_s, 4),
            "read_ops_s": round(read_ops_s, 4),
            "avg_write_kb_per_op": round(avg_write_kb_per_op, 4),
            "avg_read_kb_per_op": round(avg_read_kb_per_op, 4),
            "window_seconds": round(elapsed, 3),
            **file_metrics,
        }
    except Exception as exc:
        logger.error(f"[RansomwareMonitor] Window hatası: {exc}")
        return None


def start_ransomware_monitor(uuid, mq_manager, interval=RANSOMWARE_WINDOW_SECONDS):
    logger.info(" Ransomware I/O + Entropy izleme servisi başlatıldı.")
    sensor = FileActivitySensor()
    sensor.start()
    mq_manager.cleanups.append(sensor.stop)
    while not mq_manager.stop_event.is_set():
        try:
            stats = collect_ransomware_window(sensor, window_seconds=interval)
            if stats:
                message = {
                    "uuid": uuid,
                    "action": "ransomware_check",
                    "details": stats,
                    "timestamp": time.time(),
                }
                mq_manager.publish("client_status", message)
                logger.info(
                    f" Ransomware telemetry | write={stats['write_speed_mb_s']} MB/s | changed={stats.get('changed_files_count')} | entropy={stats.get('entropy_mean')}"
                )
        except Exception as exc:
            logger.error(f"Ransomware Monitor Hatası: {exc}")
    sensor.stop()
