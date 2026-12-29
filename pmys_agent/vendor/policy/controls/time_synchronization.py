import os
import re
import stat
import tempfile
from pathlib import Path

from ..changes import Unchanged
from ..utils import run_command


TIMESYNCD_CONF = "/etc/systemd/timesyncd.conf"
TIMESYNCD_CONF_DIR = "/etc/systemd/timesyncd.conf.d"
DROPIN_FILE = os.path.join(TIMESYNCD_CONF_DIR, "60-timesyncd.conf")
CHRONY_CONF = "/etc/chrony/chrony.conf"
SOURCES_DIR_CHRONY = "/etc/chrony/sources.d"
DROPIN_FILE_CHRONY = os.path.join(SOURCES_DIR_CHRONY, "60-sources.sources")
TIMESYNCD = "systemd-timesyncd.service"
CHRONY = "chrony.service"
SERVICES = (TIMESYNCD, CHRONY, "ntp.service", "ntpsec.service", "openntpd.service")


def _conflict(target):
    for service in SERVICES:
        if service == target:
            continue
        ok, state = run_command(["systemctl", "is-active", service])
        state = state.strip()
        if ok or state in {"active", "activating", "reloading", "deactivating"}:
            return f"{service} çalıştığı için {target} yapılandırılamadı."
        if state not in {"inactive", "failed", "unknown", "not-found"}:
            return f"{service} durumu doğrulanamadı. {state}"
    return ""


def _enabled(service):
    active, state = run_command(["systemctl", "is-active", service])
    enabled, mode = run_command(["systemctl", "is-enabled", service])
    if active and state.strip() == "active" and enabled and mode.strip() == "enabled":
        return True, f"{service} çalışıyor ve açılışta başlatılıyor."
    return False, f"{service} etkin değil veya çalışmıyor."


def _enable(service):
    conflict = _conflict(service)
    if conflict:
        return False, conflict
    ok, message = _enabled(service)
    if ok:
        return Unchanged(message)
    for options in (["unmask"], ["enable", "--now"]):
        ok, output = run_command(["systemctl", *options, service])
        if not ok:
            return False, f"{service} etkinleştirilemedi. {output}"
    return _enabled(service)


def check_timesyncd_service():
    conflict = _conflict(TIMESYNCD)
    if conflict:
        return False, conflict
    return _enabled(TIMESYNCD)


def apply_timesyncd_service_enabled(username=None, param=None):
    return _enable(TIMESYNCD)


def _addresses(primary, fallback):
    if isinstance(fallback, str):
        fallback = fallback.split()
    if not isinstance(fallback, (list, tuple)) or len(fallback) > 8:
        raise ValueError("Yedek NTP sunucuları geçersiz.")
    hosts = [primary, *fallback]
    if any(
        not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9:.\-]{1,253}", host)
        for host in hosts
    ):
        raise ValueError("NTP sunucu adresi geçersiz.")
    return [host.lower() for host in hosts]


def _sources(main, directory, pattern):
    for path in [Path(main), *sorted(Path(directory).glob(pattern))]:
        try:
            with path.open(encoding="utf-8") as source:
                yield source
        except FileNotFoundError:
            continue


def check_systemd_timesyncd_authorized_timeserver(ntp_server, fallback_servers):
    try:
        primary, *fallback = _addresses(ntp_server, fallback_servers)
        settings = {"NTP": set(), "FallbackNTP": set()}
        for source in _sources(TIMESYNCD_CONF, TIMESYNCD_CONF_DIR, "*.conf"):
            section = ""
            for line in source:
                line = line.strip()
                if line.startswith("["):
                    section = line
                key, separator, value = line.partition("=")
                key = key.strip()
                if section != "[Time]" or not separator or key not in settings:
                    continue
                if value.strip():
                    settings[key].update(value.lower().split())
                else:
                    settings[key].clear()
        if primary in settings["NTP"] and set(fallback) <= settings["FallbackNTP"]:
            return True, "systemd-timesyncd için gerekli zaman sunucuları tanımlı."
        return False, "systemd-timesyncd için gerekli zaman sunucuları eksik."
    except (OSError, ValueError) as exc:
        return False, str(exc)


def check_chrony_authorized_timeserver(param=None):
    param = param or {}
    try:
        expected = _addresses(param.get("ntp_server"), param.get("fallback_servers", []))
        found = set()
        for source in _sources(CHRONY_CONF, SOURCES_DIR_CHRONY, "*.sources"):
            for line in source:
                fields = line.lower().split()
                if len(fields) >= 2 and fields[0] in {"server", "pool"}:
                    found.add(fields[1])
        missing = [host for host in expected if host not in found]
        if missing:
            return False, f"Chrony için eksik zaman sunucuları: {', '.join(missing)}"
        return True, "Chrony için gerekli zaman sunucuları tanımlı."
    except (OSError, ValueError) as exc:
        return False, str(exc)


def _replace(path, data, metadata):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        try:
            stream.write(data)
            stream.flush()
            if metadata:
                os.fchown(stream.fileno(), metadata.st_uid, metadata.st_gid)
            os.fchmod(stream.fileno(), stat.S_IMODE(metadata.st_mode) if metadata else 0o644)
            os.replace(stream.name, path)
        finally:
            Path(stream.name).unlink(missing_ok=True)


def _configure(filename, content, service, verify):
    path = Path(filename)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        return False, f"Yapılandırma dosyası uygun değil. {path}"
    metadata = path.stat() if path.exists() else None
    original = path.read_bytes() if metadata else None
    _replace(path, content.encode("utf-8"), metadata)
    verified = False
    try:
        ok, output = run_command(["systemctl", "restart", service])
        if not ok:
            return False, f"{service} yeniden başlatılamadı. {output}"
        active, state = run_command(["systemctl", "is-active", service])
        if not active or state.strip() != "active":
            return False, f"{service} yeniden başlatıldıktan sonra çalışmıyor."
        verified, message = verify()
        return verified, message
    finally:
        if not verified:
            if original is None:
                path.unlink(missing_ok=True)
            else:
                _replace(path, original, metadata)


def _apply_sources(service, param):
    conflict = _conflict(service)
    if conflict:
        return False, conflict
    try:
        hosts = _addresses(param.get("ntp_server"), param.get("fallback_servers", []))
        if service == TIMESYNCD:

            def verify():
                return check_systemd_timesyncd_authorized_timeserver(hosts[0], hosts[1:])

            path = DROPIN_FILE
            content = f"[Time]\nNTP={hosts[0]}\nFallbackNTP={' '.join(hosts[1:])}\n"
        else:

            def verify():
                return check_chrony_authorized_timeserver(param)

            path = DROPIN_FILE_CHRONY
            content = "".join(f"server {host} iburst\n" for host in hosts)
        valid, message = verify()
        if valid:
            active, state = run_command(["systemctl", "is-active", service])
            if active and state.strip() == "active":
                return True, message
        return _configure(path, content, service, verify)
    except (OSError, ValueError) as exc:
        return False, str(exc)


def apply_systemd_timesyncd_authorized_timeserver(username=None, param=None):
    return _apply_sources(TIMESYNCD, param or {})


def apply_chrony_authorized_timeserver(username=None, param=None):
    return _apply_sources(CHRONY, param or {})


def _chrony_users():
    success, output = run_command(["ps", "-eo", "user:20,comm"])
    if not success:
        return set()
    users = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1] == "chronyd":
            users.add(fields[0])
    return users


def check_chrony_running_as_chrony():
    return _chrony_users() == {"_chrony"}


def apply_chrony_running_as_chrony(username=None, param=None):
    conflict = _conflict(CHRONY)
    if conflict:
        return False, conflict
    users = _chrony_users()
    if not users:
        return False, "Çalışan bir chronyd süreci doğrulanamadı."
    if users == {"_chrony"}:
        return True, "chronyd, _chrony hesabıyla çalışıyor."

    def verify():
        if check_chrony_running_as_chrony():
            return True, "chronyd, _chrony hesabıyla çalışıyor."
        return False, "Yeniden başlatma sonrasında _chrony hesabı doğrulanamadı."

    try:
        lines = Path(CHRONY_CONF).read_text(encoding="utf-8").splitlines()
        config = [line for line in lines if line.split(maxsplit=1)[:1] != ["user"]]
        config.append("user _chrony")
        return _configure(CHRONY_CONF, "\n".join(config) + "\n", CHRONY, verify)
    except (OSError, ValueError) as exc:
        return False, str(exc)


def apply_timesyncd_service(username=None, param=None):
    preferred = (param or {}).get("preferred_daemon", "systemd-timesyncd")
    if not isinstance(preferred, str) or preferred.lower() not in {"systemd-timesyncd", "chrony"}:
        return False, "Geçersiz zaman eşitleme hizmeti."
    return _enable(preferred.lower() + ".service")


def check_timesyncd_service_enabled():
    return check_timesyncd_service()


def check_timesync_service():
    conflict = _conflict(CHRONY)
    if conflict:
        return False, conflict
    return _enabled(CHRONY)


def apply_timesync_service(username=None, param=None):
    return _enable(CHRONY)
