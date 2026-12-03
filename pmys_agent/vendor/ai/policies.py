import os
import re
import subprocess

from .utils import get_desktop_env, get_logged_in_user


def auto_lock_screen(username, parameters):
    try:
        minutes = int(parameters.get("time", 0))
        if not 1 <= minutes <= 1440:
            raise ValueError("Ekran kilidi süresi 1-1440 dakika olmalıdır.")
        uid, active_user, display, dbus = get_logged_in_user(detailed=True)
        if not active_user or active_user != username or not dbus:
            raise ValueError("Hedef kullanıcı etkin oturumla eşleşmiyor.")
        environment = {
            **os.environ,
            "DISPLAY": display or "",
            "DBUS_SESSION_BUS_ADDRESS": dbus,
        }
        desktop = get_desktop_env()
        if desktop == "gnome":
            commands = [
                [
                    "gsettings",
                    "set",
                    "org.gnome.desktop.screensaver",
                    "lock-enabled",
                    "true",
                ],
                [
                    "gsettings",
                    "set",
                    "org.gnome.desktop.session",
                    "idle-delay",
                    str(minutes * 60),
                ],
            ]
        elif desktop == "xfce":
            commands = [
                [
                    "xfconf-query",
                    "-c",
                    "xfce4-power-manager",
                    "-p",
                    "/xfce4-power-manager/blank-on-ac",
                    "-s",
                    str(minutes),
                ],
                [
                    "xfconf-query",
                    "-c",
                    "xfce4-power-manager",
                    "-p",
                    "/xfce4-power-manager/blank-on-battery",
                    "-s",
                    str(minutes),
                ],
                [
                    "xfconf-query",
                    "-c",
                    "xfce4-session",
                    "-p",
                    "/shutdown/LockScreen",
                    "-s",
                    "true",
                ],
            ]
        else:
            raise ValueError("Masaüstü ortamı desteklenmiyor.")
        for command in commands:
            subprocess.run(
                ["runuser", "-u", active_user, "--", *command],
                env=environment,
                check=True,
                timeout=30,
            )
        return True, f"Ekran kilidi {minutes} dakikaya ayarlandı."
    except (ValueError, KeyError, subprocess.SubprocessError) as exc:
        return False, str(exc)


def password_expiration_interval(username, parameters):
    try:
        if not isinstance(username, str) or not re.fullmatch(
            r"[a-z_][a-z0-9_-]*[$]?", username
        ):
            raise ValueError("Geçersiz kullanıcı adı.")
        import pwd

        if not 1000 <= pwd.getpwnam(username).pw_uid < 65534:
            raise ValueError("Sistem hesaplarının parola kuralları değiştirilemez.")
        maximum = int(parameters.get("max_days", 90))
        warning = int(parameters.get("warning_before", 7))
        if not 1 <= maximum <= 99999 or not 0 <= warning <= maximum:
            raise ValueError("Geçersiz parola süresi.")
        subprocess.run(
            ["chage", "-M", str(maximum), "-W", str(warning), username],
            check=True,
            timeout=30,
        )
        return True, f"{username} için parola süresi {maximum} gün olarak ayarlandı."
    except (ValueError, KeyError, subprocess.SubprocessError) as exc:
        return False, str(exc)
