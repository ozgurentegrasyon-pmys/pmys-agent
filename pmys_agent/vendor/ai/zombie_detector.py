import psutil
import time

_previous_process_io = {}


def collect_process_data():
    processes = []
    now = time.time()
    for proc in psutil.process_iter(
        [
            "pid",
            "ppid",
            "name",
            "cpu_percent",
            "memory_percent",
            "status",
            "create_time",
            "num_threads",
        ]
    ):
        try:
            info = proc.info
            runtime = now - (info.get("create_time") or now)
            try:
                io = proc.io_counters()
                io_read = io.read_bytes
                io_write = io.write_bytes
            except (psutil.AccessDenied, AttributeError, psutil.NoSuchProcess):
                io_read = io_write = 0
            try:
                open_files_count = len(proc.open_files())
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                open_files_count = 0
            try:
                connections_count = len(proc.connections())
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                connections_count = 0
            processes.append(
                {
                    "pid": info["pid"],
                    "ppid": info.get("ppid", 0) or 0,
                    "name": info.get("name", "") or "",
                    "cpu_percent": info.get("cpu_percent", 0.0) or 0.0,
                    "memory_percent": info.get("memory_percent", 0.0) or 0.0,
                    "status": info.get("status", "unknown") or "unknown",
                    "create_time": info.get("create_time", now),
                    "runtime": runtime,
                    "num_threads": info.get("num_threads", 1) or 1,
                    "open_files": open_files_count,
                    "connections": connections_count,
                    "io_read_bytes": io_read,
                    "io_write_bytes": io_write,
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return processes


def build_process_telemetry_snapshot():
    global _previous_process_io
    processes = collect_process_data()
    if not processes:
        return []
    current_time = time.time()
    current_keys = set()
    telemetry = []
    for proc in processes:
        try:
            pid = int(proc.get("pid", 0))
            create_time = float(proc.get("create_time", current_time))
            process_key = (pid, int(create_time))
            current_keys.add(process_key)
            current_read = int(proc.get("io_read_bytes", 0))
            current_write = int(proc.get("io_write_bytes", 0))
            previous = _previous_process_io.get(process_key)
            io_read_mb_s = 0.0
            io_write_mb_s = 0.0
            if previous:
                elapsed = current_time - previous["timestamp"]
                if elapsed > 0:
                    read_delta = max(0, current_read - previous["read_bytes"])
                    write_delta = max(0, current_write - previous["write_bytes"])
                    io_read_mb_s = read_delta / elapsed / 1024**2
                    io_write_mb_s = write_delta / elapsed / 1024**2
            _previous_process_io[process_key] = {
                "timestamp": current_time,
                "read_bytes": current_read,
                "write_bytes": current_write,
            }
            runtime_hours = max(0.0, float(proc.get("runtime", 0)) / 3600.0)
            telemetry.append(
                {
                    "pid": pid,
                    "ppid": int(proc.get("ppid", 0)),
                    "name": str(proc.get("name", ""))[:100],
                    "create_time": create_time,
                    "cpu_percent": round(float(proc.get("cpu_percent", 0)), 3),
                    "memory_percent": round(float(proc.get("memory_percent", 0)), 4),
                    "status": str(proc.get("status", "unknown")),
                    "runtime_hours": round(runtime_hours, 3),
                    "num_threads": int(proc.get("num_threads", 0)),
                    "open_files": int(proc.get("open_files", 0)),
                    "connections": int(proc.get("connections", 0)),
                    "io_read_mb_s": round(io_read_mb_s, 6),
                    "io_write_mb_s": round(io_write_mb_s, 6),
                    "is_zombie": proc.get("status") == "zombie",
                }
            )
        except (ValueError, TypeError, KeyError):
            continue
    stale_keys = set(_previous_process_io.keys()) - current_keys
    for key in stale_keys:
        _previous_process_io.pop(key, None)
    return telemetry
