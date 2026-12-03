import os
import re
import time
import subprocess
from collections import defaultdict
from .logger import logger

MIN_PACKAGE_SIZE_KB = 5120
EXECUTABLE_DIRS = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/")


def _base_package_name(package_name):
    return str(package_name).split(":", 1)[0].strip()


def _parse_dependency_names(depends_text):
    result = set()
    if not depends_text:
        return result
    for dependency_group in str(depends_text).split(","):
        for alternative in dependency_group.split("|"):
            item = alternative.strip()
            if not item:
                continue
            item = re.sub("\\s*\\(.*?\\)", "", item).strip()
            item = _base_package_name(item)
            if item:
                result.add(item)
    return result


def _read_package_file_list(package_name):
    candidates = [f"/var/lib/dpkg/info/{package_name}.list"]
    base_name = _base_package_name(package_name)
    if base_name != package_name:
        candidates.append(f"/var/lib/dpkg/info/{base_name}.list")
    for path in candidates:
        try:
            if not os.path.isfile(path):
                continue
            with open(path, "r", encoding="utf-8", errors="ignore") as file_handle:
                return (path, [line.strip() for line in file_handle if line.strip()])
        except (PermissionError, OSError):
            continue
    return (None, [])


def _find_package_executables(package_files):
    executables = []
    for path in package_files:
        if not path.startswith(EXECUTABLE_DIRS):
            continue
        try:
            if os.path.isfile(path) and os.access(path, os.X_OK):
                executables.append(path)
        except OSError:
            continue
    return executables


def _get_last_usage(executable_paths, current_time):
    access_times = []
    for path in executable_paths:
        try:
            access_time = os.stat(path).st_atime
            if access_time > 0:
                access_times.append(access_time)
        except (FileNotFoundError, PermissionError, OSError):
            continue
    if not access_times:
        return {
            "days_since_last_used": 3650,
            "usage_signal_available": False,
            "last_access_epoch": None,
        }
    last_access = max(access_times)
    days = int(max(0, current_time - last_access) / 86400)
    return {
        "days_since_last_used": min(days, 3650),
        "usage_signal_available": True,
        "last_access_epoch": last_access,
    }


def _get_running_services():
    try:
        result = subprocess.run(
            [
                "systemctl",
                "--no-pager",
                "--no-legend",
                "--type=service",
                "--state=running",
                "--plain",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if result.returncode != 0:
            return set()
        services = set()
        for line in result.stdout.splitlines():
            parts = line.split()
            if not parts:
                continue
            unit_name = parts[0].strip().lower()
            if unit_name.endswith(".service"):
                services.add(unit_name)
        return services
    except Exception:
        return set()


def _package_running_service(package_files, running_services):
    for path in package_files:
        if not path.endswith(".service"):
            continue
        unit_name = os.path.basename(path).lower()
        if unit_name in running_services:
            return 1
    return 0


def _has_license_or_copyright(package_name, package_files):
    base_name = _base_package_name(package_name).lower()
    expected_fragment = f"/usr/share/doc/{base_name}/"
    for path in package_files:
        lower_path = path.lower()
        if expected_fragment in lower_path and (
            lower_path.endswith("/copyright") or "license" in os.path.basename(lower_path)
        ):
            return 1
    return 0


def get_installed_packages():
    logger.info("[AppCleaner] Kurulu paketler analiz ediliyor...")
    current_time = time.time()
    try:
        command = [
            "dpkg-query",
            "-W",
            "-f=${Package}\t${Installed-Size}\t${Status}\t${Depends}\t${Pre-Depends}\n",
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        if result.returncode != 0:
            logger.error("[AppCleaner] dpkg-query başarısız.")
            return []
        dpkg_output = result.stdout
    except Exception as exc:
        logger.error(f"[AppCleaner] dpkg-query hatası: {exc}")
        return []
    raw_packages = []
    for line in dpkg_output.splitlines():
        parts = line.split("\t")
        if len(parts) < 5:
            continue
        package_name = parts[0].strip()
        installed_size = parts[1].strip()
        status = parts[2].strip()
        depends_text = parts[3].strip()
        pre_depends_text = parts[4].strip()
        if status != "install ok installed":
            continue
        try:
            total_size_kb = int(installed_size or 0)
        except ValueError:
            total_size_kb = 0
        dependency_names = _parse_dependency_names(depends_text) | _parse_dependency_names(
            pre_depends_text
        )
        raw_packages.append(
            {
                "package_name": package_name,
                "base_package_name": _base_package_name(package_name),
                "total_size_kb": total_size_kb,
                "dependencies": dependency_names,
            }
        )
    reverse_dependencies = defaultdict(set)
    for package in raw_packages:
        owner = package["base_package_name"]
        for dependency in package["dependencies"]:
            if dependency == owner:
                continue
            reverse_dependencies[dependency].add(owner)
    running_services = _get_running_services()
    packages = []
    for package in raw_packages:
        size_kb = package["total_size_kb"]
        if size_kb < MIN_PACKAGE_SIZE_KB:
            continue
        package_name = package["package_name"]
        base_name = package["base_package_name"]
        info_file, package_files = _read_package_file_list(package_name)
        install_epoch = None
        days_since_install = 0
        if info_file:
            try:
                install_epoch = os.stat(info_file).st_mtime
                days_since_install = int(max(0, current_time - install_epoch) / 86400)
            except OSError:
                pass
        executable_paths = _find_package_executables(package_files)
        binary_exists = int(bool(executable_paths))
        usage = _get_last_usage(executable_paths, current_time)
        dependency_count = len(package["dependencies"])
        reverse_dep_count = len(reverse_dependencies.get(base_name, set()))
        is_background_service = _package_running_service(package_files, running_services)
        has_license_file = _has_license_or_copyright(package_name, package_files)
        packages.append(
            {
                "package_name": package_name,
                "total_size_kb": size_kb,
                "days_since_install": days_since_install,
                "days_since_last_used": usage["days_since_last_used"],
                "binary_exists": binary_exists,
                "has_license_file": has_license_file,
                "dependency_count": dependency_count,
                "reverse_dep_count": reverse_dep_count,
                "is_background_service": is_background_service,
                "usage_signal_available": usage["usage_signal_available"],
                "last_access_source": "filesystem_atime",
                "executable_count": len(executable_paths),
            }
        )
    logger.info(
        f"[AppCleaner] Tarama tamamlandı. {len(packages)} büyük paket analize gönderilecek."
    )
    return packages


def start_app_cleaner_service(uuid, mq_manager, interval=86400):
    logger.info(" Kullanılmayan Yazılım telemetri servisi başlatıldı.")
    while not mq_manager.stop_event.is_set():
        try:
            packages = get_installed_packages()
            if packages:
                message = {
                    "uuid": uuid,
                    "action": "app_usage_data",
                    "details": packages,
                    "timestamp": time.time(),
                }
                success = mq_manager.publish("client_status", message)
                if success:
                    logger.info(f"[AppCleaner] {len(packages)} paket backend'e gönderildi.")
                else:
                    logger.warning("[AppCleaner] RabbitMQ gönderimi başarısız.")
            else:
                logger.warning("[AppCleaner] Analize gönderilecek paket bulunamadı.")
        except Exception as exc:
            logger.error(f"[AppCleaner] Servis hatası: {exc}")
        mq_manager.stop_event.wait(interval)
