import ctypes
import fcntl
import os
import re
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .changes import Unchanged


ALLOWED = {
    "/tmp": {"nodev", "nosuid", "noexec"},
    "/home": {"nodev", "nosuid"},
    "/var": {"nodev", "nosuid"},
}
FLAGS = {"nosuid": 2, "nodev": 4, "noexec": 8}
ROOT = Path("/")
OWNER = 0
FINDMNT = "/usr/bin/findmnt"


class MountError(Exception):
    pass


def _check(valid, message):
    if not valid:
        raise MountError(message)


def _findmnt(*args):
    result = subprocess.run(
        [FINDMNT, *args],
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
        env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
    )
    _check(result.returncode == 0, "Bağlama yapılandırması doğrulanamadı.")
    return result.stdout.strip()


def _entry(data, target, option):
    lines = data.splitlines(keepends=True)
    matches = []
    for index, line in enumerate(lines):
        parts = list(re.finditer(rb"\S+", line.split(b"#", 1)[0]))
        if len(parts) < 2:
            continue
        raw = parts[1].group()
        name = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), raw)
        if os.path.normpath(b"/" + name.lstrip(b"/")) == target.encode():
            _check(raw == target.encode(), "Bağlama dizini tam yol olarak belirtilmeli.")
            matches.append((index, parts))
    _check(len(matches) == 1, "Dizin için fstab dosyasında tek bir kayıt bulunmalı.")
    index, parts = matches[0]
    _check(4 <= len(parts) <= 6, "Bağlama kaydı eksik veya hatalı.")
    source, _, kind, values = (p.group().decode("ascii") for p in parts[:4])
    _check(kind in {"ext4", "xfs", "tmpfs"}, "Bu dosya sistemi desteklenmiyor.")
    options = values.split(",")
    _check(
        len(set(options)) == len(options)
        and all(re.fullmatch(r"[a-zA-Z0-9_.-]+(?:=[a-zA-Z0-9_.%-]+)?", value) for value in options)
        and all(
            value.split("=", 1)[0] not in {"loop", "offset", "bind", "rbind"} for value in options
        )
        and not any({flag, flag[2:]} <= set(options) for flag in FLAGS)
        and not {"ro", "rw"} <= set(options)
        and not set(options).intersection(
            {
                option[2:],
                "remount",
                "move",
                "user",
                "users",
                "group",
                "owner",
                "noauto",
                "x-systemd.automount",
                "_netdev",
            }
        ),
        "Bağlama seçenekleri çakışıyor veya desteklenmiyor.",
    )
    if option not in options:
        pos = parts[3].end()
        lines[index] = lines[index][:pos] + b"," + option.encode() + lines[index][pos:]
    return source, kind, b"".join(lines)


def _mounted(target, fd, source, kind):
    info = (ROOT / "proc/self/mountinfo").read_text().splitlines()
    records = [line.split() for line in info]
    matches = [r for r in records if len(r) >= 10 and r[4] == target]
    _check(len(matches) == 1, "Dizin bağımsız ve tek bir bağlama noktası olmalı.")
    (row,) = matches
    split = row.index("-")
    _check(
        row[3] == "/" and row[split + 1] == kind and sum(r[2] == row[2] for r in records) == 1,
        "Bağlama kaynağı veya dosya sistemi uyuşmuyor.",
    )
    descriptor = (ROOT / f"proc/self/fdinfo/{fd}").read_text()
    _check(
        re.search(rf"^mnt_id:\s+{re.escape(row[0])}$", descriptor, re.M), "Bağlama noktası değişti."
    )
    if kind == "tmpfs":
        _check(source == row[split + 2] == "tmpfs", "tmpfs kaynağı uyuşmuyor.")
    elif re.fullmatch(r"UUID=[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", source):
        uuid = _findmnt("--noheadings", "--raw", "--mountpoint", target, "--output", "UUID")
        _check(uuid.lower() == source[5:].lower(), "Disk kimliği uyuşmuyor.")
    else:
        _check(
            re.fullmatch(r"/dev/[a-zA-Z0-9_-]+", source) and source == row[split + 2],
            "Disk kaynağı uyuşmuyor veya desteklenmiyor.",
        )
        device = (ROOT / source[1:]).lstat()
        _check(
            stat.S_ISBLK(device.st_mode)
            and row[2] == f"{os.major(device.st_rdev)}:{os.minor(device.st_rdev)}",
            "Bağlı disk doğrulanamadı.",
        )
    return row[0], frozenset(row[5].split(","))


def _attribute(fd, option, enabled):
    libc = ctypes.CDLL(None, use_errno=True)
    operation = getattr(libc, "mount_setattr", None)
    _check(operation is not None, "Bu sistemde güvenli bağlama değişikliği desteklenmiyor.")
    flag = FLAGS[option]
    attrs = (ctypes.c_uint64 * 4)(flag if enabled else 0, 0 if enabled else flag, 0, 0)
    operation.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
        ctypes.c_void_p,
        ctypes.c_size_t,
    ]
    operation.restype = ctypes.c_int
    if operation(fd, b"", 0x1000, attrs, ctypes.sizeof(attrs)) != 0:
        raise MountError("Çekirdek, bağlama seçeneğinin değiştirilmesini kabul etmedi.")


@contextmanager
def _candidate(path, data, metadata):
    with tempfile.NamedTemporaryFile(
        dir=path.parent, prefix=".pmys-fstab-", delete=False
    ) as output:
        temporary = Path(output.name)
        try:
            fd = output.fileno()
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            output.write(data)
            output.flush()
            os.fchown(fd, metadata.st_uid, metadata.st_gid)
            os.fchmod(fd, stat.S_IMODE(metadata.st_mode))
            os.fsync(fd)
            staged = os.fstat(fd)
            _findmnt("--verify", "--tab-file", str(temporary))
            _unchanged(temporary, staged)
            yield temporary, staged
        finally:
            temporary.unlink(missing_ok=True)


def _unchanged(path, metadata):
    current = path.lstat()
    _check(
        os.path.samestat(metadata, current) and metadata.st_ctime_ns == current.st_ctime_ns,
        "Dosya işlem sırasında değişti. Ayarları yeniden kontrol edin.",
    )


def _apply(target, option, fd, source_file):
    path = ROOT / "etc/fstab"
    fcntl.flock(source_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    meta = os.fstat(source_file.fileno())
    _check(
        stat.S_ISREG(meta.st_mode)
        and meta.st_uid == OWNER
        and not meta.st_mode & 0o7022
        and meta.st_nlink == 1
        and meta.st_size <= 1024 * 1024
        and not os.listxattr(source_file.fileno()),
        "fstab dosyasının sahipliği, izinleri veya dosya türü uygun değil.",
    )
    original = source_file.read()
    source, kind, changed = _entry(original, target, option)

    def live():
        return _mounted(target, fd, source, kind)

    identity, options = live()
    if original == changed and option in options:
        _unchanged(path, meta)
        return Unchanged(f"{target} için {option} zaten etkin.")
    applied = False
    with _candidate(path, changed, meta) as (temporary, staged):
        _unchanged(path, meta)
        _check(live() == (identity, options), "Bağlama seçenekleri değişti.")
        try:
            if option not in options:
                _attribute(fd, option, True)
                applied = True
            _check(live() == (identity, options | {option}), "Bağlama seçeneği doğrulanamadı.")
            _unchanged(path, meta)
            if changed != original:
                _unchanged(temporary, staged)
                os.replace(temporary, path)
        except Exception:
            if applied:
                try:
                    _attribute(fd, option, False)
                    _check(live() == (identity, options), "Önceki durum doğrulanamadı.")
                except Exception as exc:
                    raise MountError(
                        f"{target} için önceki durum doğrulanamadı. Elle kontrol edin."
                    ) from exc
            raise
    return True, f"{target} için {option} etkinleştirildi."


def enforce_mount_option(username, parameters):
    if type(parameters) is not dict or parameters.keys() != {"mount_point", "mount_option"}:
        return False, "Bağlama noktası ve seçenek belirtilmeli."
    target, option = parameters["mount_point"], parameters["mount_option"]
    if type(target) is not str or type(option) is not str or option not in ALLOWED.get(target, ()):
        return False, "Bu dizin ve bağlama seçeneği birlikte kullanılamaz."
    try:
        etc = ROOT / "etc"
        directory = etc.lstat()
        _check(
            stat.S_ISDIR(directory.st_mode)
            and directory.st_uid == OWNER
            and not directory.st_mode & 0o022,
            "Yapılandırma dizini güvenli değil.",
        )
        _check(
            os.path.samefile(ROOT / "proc/self/ns/mnt", ROOT / "proc/1/ns/mnt"),
            "Ajan sistemin bağlama alanına erişemiyor.",
        )
        fd = os.open(ROOT / target[1:], os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            source = os.open(etc / "fstab", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(source, "rb") as stream:
                return _apply(target, option, fd, stream)
        finally:
            os.close(fd)
    except MountError as exc:
        return False, str(exc)
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return False, "Bağlama bilgileri güvenle doğrulanamadı. İşlem tamamlanmadı."
