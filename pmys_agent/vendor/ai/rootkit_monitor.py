import os
import subprocess
import time
import psutil
from .logger import logger

known_modules = set()


def get_loaded_modules():
    modules = {}
    try:
        with open("/proc/modules", "r") as file_handle:
            for line in file_handle:
                parts = line.split()
                if len(parts) < 2:
                    continue
                module_name = parts[0]
                try:
                    module_size_bytes = int(parts[1])
                except (TypeError, ValueError):
                    module_size_bytes = 0
                modules[module_name] = module_size_bytes
    except Exception as exc:
        logger.error(f"[RootkitMonitor] /proc/modules okunamadı: {exc}")
    return modules


def get_modinfo_field(module_name, field):
    try:
        result = subprocess.run(
            ["/usr/sbin/modinfo", "-F", field, module_name],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode != 0:
            return None
        value = result.stdout.strip()
        return value if value else None
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None


def is_package_manager_running():
    package_processes = {
        "apt",
        "apt-get",
        "dpkg",
        "unattended-upgrade",
        "unattended-upgr",
        "packagekitd",
    }
    try:
        for process in psutil.process_iter(["name"]):
            try:
                process_name = str(process.info.get("name") or "").lower()
                if process_name in package_processes:
                    return 1
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    except Exception:
        pass
    return 0


def is_package_managed(module_path):
    if not module_path:
        return 0
    if not os.path.isfile(module_path):
        return 0
    try:
        result = subprocess.run(
            ["dpkg-query", "-S", module_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return int(result.returncode == 0)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return 0


def is_module_tainted(module_name):
    path = f"/sys/module/{module_name}/taint"
    try:
        with open(path, "r") as file_handle:
            value = file_handle.read().strip()
        return int(bool(value))
    except (FileNotFoundError, PermissionError, OSError):
        return 0


def analyze_module(module_name, module_size_bytes, apt_running):
    filename = get_modinfo_field(module_name, "filename")
    signer = get_modinfo_field(module_name, "signer")
    intree = get_modinfo_field(module_name, "intree")
    metadata_available = filename is not None
    is_signed = int(bool(signer))
    is_in_tree = int(str(intree or "").strip().lower() in {"y", "yes", "1", "true"})
    package_managed = is_package_managed(filename) if filename else 0
    module_size_kb = module_size_bytes / 1024.0
    return {
        "module_name": module_name,
        "module_size_kb": round(module_size_kb, 3),
        "is_apt_running": int(apt_running),
        "is_signed": is_signed,
        "is_in_tree": is_in_tree,
        "is_package_managed": int(package_managed),
        "is_tainted": is_module_tainted(module_name),
        "metadata_available": bool(metadata_available),
    }


def get_kernel_anomalies():
    global known_modules
    current_modules = get_loaded_modules()
    if not current_modules:
        return []
    current_names = set(current_modules.keys())
    if not known_modules:
        known_modules = current_names
        return []
    new_modules = current_names - known_modules
    if not new_modules:
        return []
    known_modules.update(new_modules)
    apt_running = is_package_manager_running()
    results = []
    for module_name in sorted(new_modules):
        stats = analyze_module(module_name, current_modules[module_name], apt_running)
        results.append(stats)
    return results


def start_rootkit_monitor(uuid, mq_manager, interval=60):
    logger.info(" Kernel modül / Rootkit izleme servisi başlatıldı.")
    while not mq_manager.stop_event.is_set():
        try:
            new_modules = get_kernel_anomalies()
            for stats in new_modules:
                message = {
                    "uuid": uuid,
                    "action": "rootkit_check",
                    "details": stats,
                    "timestamp": time.time(),
                }
                mq_manager.publish("client_status", message)
                logger.warning(
                    f" Yeni kernel modülü: {stats['module_name']} | signed={stats['is_signed']} | in_tree={stats['is_in_tree']} | package={stats['is_package_managed']}"
                )
        except Exception as exc:
            logger.error(f"Rootkit Monitor Hatası: {exc}")
        mq_manager.stop_event.wait(interval)
