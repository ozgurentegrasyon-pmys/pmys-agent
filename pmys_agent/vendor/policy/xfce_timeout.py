import os
import subprocess

from ..ai.utils import get_logged_in_user


def set_blank_timeout(minutes, execute):
    for source in ("ac", "battery"):
        prop = f"/xfce4-power-manager/blank-on-{source}"
        command = ["xfconf-query", "-c", "xfce4-power-manager", "-p", prop]
        current = execute(command)
        if current.returncode == 0 and current.stdout.strip() == str(minutes):
            continue
        create = ["--create", "--type", "uint"] if current.returncode else []
        if execute([*command, *create, "--set", str(minutes)]).returncode:
            return False, "XFCE ekran bekleme süresi ayarlanamadı."
        current = execute(command)
        if current.returncode or current.stdout.strip() != str(minutes):
            return False, "XFCE ekran bekleme süresi doğrulanamadı."
    return True, f"XFCE ekran bekleme süresi priz ve pil için {minutes} dakika."


def apply_xfce_timeout(username, minutes):
    if not 1 <= minutes <= 1440:
        return False, "Ekran koruyucu süresi 1–1440 dakika olmalıdır."
    uid, active, display, bus = get_logged_in_user(detailed=True)
    if not active or (username and username != active) or not uid or not bus:
        return False, "Hedef kullanıcı için etkin bir XFCE oturumu bulunamadı."
    environment = {
        **os.environ, "DISPLAY": display or "", "DBUS_SESSION_BUS_ADDRESS": bus,
        "XDG_RUNTIME_DIR": f"/run/user/{uid}",
    }

    def execute(command):
        return subprocess.run(
            ["runuser", "-u", active, "--", *command], env=environment,
            capture_output=True, text=True, timeout=15,
        )

    try:
        return set_blank_timeout(minutes, execute)
    except (OSError, subprocess.SubprocessError):
        return False, "XFCE oturum ayarlarına erişilemedi."
