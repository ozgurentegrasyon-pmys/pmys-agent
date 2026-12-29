import base64
import json
import os
import stat
from pathlib import Path
from tempfile import NamedTemporaryFile


PATHS = {
    "configure_message_of_the_day": Path("/etc/motd"),
    "configure_local_login_banner": Path("/etc/issue"),
    "configure_remote_login_banner": Path("/etc/issue.net"),
    "apply_min_password_length": Path("/etc/security/pwquality.conf.d/99-pmys-minlen.conf"),
    "apply_pwquality_difok": Path("/etc/security/pwquality.conf.d/99-pmys-difok.conf"),
    "apply_ensure_shell_timeout": Path("/etc/profile.d/90-pmys-timeout.sh"),
    "apply_umask": Path("/etc/profile.d/90-pmys-umask.sh"),
    "apply_root_umask": Path("/etc/profile.d/91-pmys-root-umask.sh"),
}
PROFILE = {"apply_ensure_shell_timeout", "apply_umask", "apply_root_umask"}


def contents(name, values):
    if name == "apply_ensure_shell_timeout":
        return 'case $- in\n    *i*) if [ -n "${BASH_VERSION:-}" ]; then\n        case ${TMOUT:-} in\n            ""|*[!0-9]*|0) TMOUT=900 ;;\n            *) if [ "$TMOUT" -gt 900 ]; then TMOUT=900; fi ;;\n        esac\n        readonly TMOUT\n        export TMOUT\n    fi ;;\nesac\n'
    if name in {"apply_umask", "apply_root_umask"}:
        mask = values.get("value", values.get("desired_umask", "027"))
        if mask not in ("027", "0027", "077", "0077"):
            raise ValueError("İzin maskesi 027 veya 077 olmalıdır.")
        body = "umask \"$(printf '%03o' \"$((0$(umask) | " + mask + '))")"\n'
        if name == "apply_root_umask":
            body = 'if [ "$(id -u)" = 0 ]; then\n    ' + body + "fi\n"
        return body
    if name == "apply_min_password_length":
        return f"minlen = {int(values.get('minlen', 14))}\n"
    if name == "apply_pwquality_difok":
        return f"difok = {int(values.get('difok', 2))}\n"
    message = values.get("banner_text")
    if (
        not isinstance(message, str)
        or not message.strip()
        or not message.isprintable()
        or len(message) > 1024
    ):
        raise ValueError("Oturum iletisi geçersiz.")
    return message + "\n"


def read_file(path):
    if path.parent.resolve() != path.parent:
        raise ValueError("Politika dizini bağlantı olamaz.")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 65536:
            raise ValueError("Yapılandırma dosyası işlenemiyor.")
        data = stream.read(65537)
        if len(data) != info.st_size:
            raise ValueError("Yapılandırma dosyası okunurken değişti.")
        return dict(
            data=base64.b64encode(data).decode(),
            uid=info.st_uid,
            gid=info.st_gid,
            mode=stat.S_IMODE(info.st_mode),
        )


def write_file(path, target, expected):
    if target is None:
        if read_file(path) != expected:
            raise ValueError("Yerel yapılandırma değişti.")
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(base64.b64decode(target["data"], validate=True))
            stream.flush()
            if os.geteuid() == 0:
                os.fchown(stream.fileno(), target["uid"], target["gid"])
            os.fchmod(stream.fileno(), target["mode"])
            os.fsync(stream.fileno())
            if read_file(path) != expected:
                raise ValueError("Yerel yapılandırma değişti.")
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)


class FileHistory:
    def __init__(self, directory):
        self.path = directory / "policy-files.json"
        self.entries = json.loads(self.path.read_text()) if self.path.exists() else {}

    def save(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with NamedTemporaryFile("w", dir=self.path.parent, delete=False) as file:
            tmp = Path(file.name)
            try:
                json.dump(self.entries, file)
                file.flush()
                os.fsync(file.fileno())
                tmp.replace(self.path)
            finally:
                tmp.unlink(missing_ok=True)

    def assignments(self):
        return tuple(key for row in self.entries.values() for key in row["owners"])

    def apply(self, name, values, key, previous):
        path = PATHS[name]
        data = contents(name, values).encode()
        expected = dict(
            data=base64.b64encode(data).decode(), mode=0o644, uid=os.geteuid(), gid=os.getegid()
        )
        current = read_file(path)
        row = self.entries.get(name)
        if row is None:
            if previous:
                return (
                    False,
                    "Atamadan önceki ayar kayıtlı değil. Yerel yönetici denetimi gerekiyor.",
                )
            if current and (current["mode"] & 0o7000 or current["uid"] != os.geteuid()):
                return False, "Yapılandırma dosyasının sahipliği veya izinleri uygun değil."
            row = self.entries[name] = {"original": current, "last": current, "owners": []}
        if current != row["last"] and ("pending" not in row or current != row["pending"]):
            return False, "Dosya yerel olarak değiştirilmiş. Değişiklik korunuyor."
        if key not in row["owners"]:
            row["owners"].append(key)
        row["pending"] = expected
        self.save()
        if current != expected:
            write_file(path, expected, current)
        if read_file(path) != expected:
            raise ValueError("Yapılandırma kaydedilemedi.")
        row["last"] = row.pop("pending")
        self.save()
        if name in PROFILE:
            return True, "Ayar yeni kabuk oturumlarında geçerli olacak."
        return True, "Yapılandırma doğrulandı."

    def restore(self, name, key):
        row = self.entries.get(name)
        if not row or key not in row["owners"]:
            return False, "Önceki ayar kayıtlı değil. Yerel yönetici denetimi gerekiyor."
        if len(row["owners"]) == 1:
            path = PATHS[name]
            current = read_file(path)
            if current != row["original"]:
                if current != row["last"] and ("pending" not in row or current != row["pending"]):
                    return False, "Dosya yerel olarak değiştirilmiş. Değişiklik korunuyor."
                write_file(path, row["original"], current)
                if read_file(path) != row["original"]:
                    return False, "Önceki yapılandırma doğrulanamadı."
            del self.entries[name]
            message = "Önceki yapılandırma geri yüklendi."
        else:
            row["owners"].remove(key)
            message = "Aynı ayar için başka bir atama bulunuyor."
        self.save()
        return True, message


def profile_rule(username, parameters, *, history, name, owner, previous=False):
    if name not in PROFILE:
        raise ValueError("Kabuk profili tanınmıyor.")
    return history.apply(name, parameters, owner, previous)
