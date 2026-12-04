import json
import os
import sqlite3
import subprocess
from contextlib import closing

from ..ai.utils import get_logged_in_user


CHANNEL = "xfce4-power-manager"
PROPERTIES = (
    "/xfce4-power-manager/blank-on-ac",
    "/xfce4-power-manager/blank-on-battery",
)


def session(username, uid=None):
    active_uid, active, display, bus = get_logged_in_user(detailed=True)
    if not active or not active_uid or not bus or (username and active != username):
        raise ValueError("Hedef kullanıcı için etkin bir XFCE oturumu bulunamadı.")
    if uid is not None and str(active_uid) != str(uid):
        raise ValueError("XFCE kullanıcısının yerel kimliği değişmiş.")
    env = {
        **os.environ,
        "DISPLAY": display or "",
        "DBUS_SESSION_BUS_ADDRESS": bus,
        "XDG_RUNTIME_DIR": f"/run/user/{active_uid}",
    }

    def execute(command):
        return subprocess.run(
            ["runuser", "-u", active, "--", *command],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )

    return active_uid, active, execute


def read_values(execute):
    listing = execute(["xfconf-query", "-c", CHANNEL, "-l"])
    if listing.returncode:
        channels = execute(["xfconf-query", "-l"])
        if channels.returncode or CHANNEL in channels.stdout.splitlines():
            raise ValueError("XFCE ekran ayarları okunamadı.")
        return dict.fromkeys(PROPERTIES)
    present = set(listing.stdout.splitlines())
    values = {}
    for prop in PROPERTIES:
        values[prop] = None
        if prop in present:
            reply = execute(["xfconf-query", "-c", CHANNEL, "-p", prop])
            if (
                reply.returncode
                or not reply.stdout.strip().isascii()
                or not reply.stdout.strip().isdigit()
            ):
                raise ValueError("XFCE ekran bekleme süresi okunamadı.")
            values[prop] = int(reply.stdout.strip())
    return values


def set_values(values, execute):
    current = read_values(execute)
    for prop, target in values.items():
        if current[prop] == target:
            continue
        command = ["xfconf-query", "-c", CHANNEL, "-p", prop]
        if target is None:
            command.append("--reset")
        else:
            if current[prop] is None:
                command.extend(["--create", "--type", "uint"])
            command.extend(["--set", str(target)])
        if execute(command).returncode:
            return False, "XFCE ekran bekleme süresi ayarlanamadı."
    if read_values(execute) != values:
        return False, "XFCE ekran bekleme süresi doğrulanamadı."
    return True, "XFCE ekran ayarları doğrulandı."


def set_blank_timeout(minutes, execute):
    return set_values(dict.fromkeys(PROPERTIES, minutes), execute)


class TimeoutHistory:
    def __init__(self, directory):
        self.path = directory / "xfce-timeouts.sqlite3"

    def remember(self, uid, username, owner, previous, execute):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS originals (uid INTEGER PRIMARY KEY, username TEXT NOT NULL, original TEXT)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS owners (uid INTEGER NOT NULL, assignment TEXT NOT NULL, PRIMARY KEY (uid, assignment))"
            )
            row = db.execute(
                "SELECT username FROM originals WHERE uid=?", (uid,)
            ).fetchone()
            if row is None:
                seen = db.execute(
                    "SELECT 1 FROM owners WHERE assignment=?", (owner,)
                ).fetchone()
                original = (
                    None if previous and not seen else json.dumps(read_values(execute))
                )
                db.execute(
                    "INSERT INTO originals VALUES (?, ?, ?)", (uid, username, original)
                )
            elif row[0] != username:
                raise ValueError("Kaydedilen XFCE kullanıcısı oturumla eşleşmiyor.")
            db.execute("INSERT OR IGNORE INTO owners VALUES (?, ?)", (uid, owner))

    def assignments(self):
        if not self.path.exists():
            return ()
        with closing(sqlite3.connect(self.path)) as db:
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='owners'"
            ).fetchone():
                return ()
            return tuple(
                row[0]
                for row in db.execute(
                    "SELECT DISTINCT assignment FROM owners ORDER BY assignment"
                )
            )

    def contains(self, owner):
        if not self.path.exists():
            return False
        with closing(sqlite3.connect(self.path)) as db:
            return bool(
                db.execute(
                    "SELECT 1 FROM owners WHERE assignment=?", (owner,)
                ).fetchone()
            )

    def restore(self, owner):
        if not self.contains(owner):
            return None
        with closing(sqlite3.connect(self.path)) as db:
            users = list(
                db.execute(
                    "SELECT uid, username, original FROM originals JOIN owners USING(uid) WHERE assignment=?",
                    (owner,),
                )
            )
            for uid, username, original in users:
                with db:
                    shared = db.execute(
                        "SELECT 1 FROM owners WHERE uid=? AND assignment<>?",
                        (uid, owner),
                    ).fetchone()
                    if not shared:
                        if original is None:
                            return (
                                False,
                                "Önceki XFCE ayarı kayıtlı değil. Yerel yöneticinin geri alması gerekli.",
                            )
                        _, _, execute = session(username, uid)
                        success, message = set_values(json.loads(original), execute)
                        if not success:
                            return False, message
                        db.execute("DELETE FROM originals WHERE uid=?", (uid,))
                    db.execute(
                        "DELETE FROM owners WHERE uid=? AND assignment=?", (uid, owner)
                    )
        return True, "XFCE ekran politikası kaldırıldı."


def apply_xfce_timeout(username, minutes, history=None, owner=None, previous=False):
    if not 1 <= minutes <= 1440:
        return False, "Ekran koruyucu süresi 1–1440 dakika olmalıdır."
    try:
        uid, active, execute = session(username)
        if history is not None:
            history.remember(uid, active, owner, previous, execute)
        return set_blank_timeout(minutes, execute)
    except (ValueError, OSError, subprocess.SubprocessError, sqlite3.Error) as error:
        return False, str(error)
