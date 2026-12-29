import grp
import os
import pwd
import stat
from pathlib import Path

from .changes import Unchanged
from .validation import checked


def secure_descriptor(path, directory):
    flags = os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK
    current = os.open("/", flags | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            parent = os.open(part, flags | os.O_DIRECTORY, dir_fd=current)
            os.close(current)
            current = parent
        return os.open(path.name, flags | (os.O_DIRECTORY if directory else 0), dir_fd=current)
    finally:
        os.close(current)


def inspect_permissions(filename, owner, group, maximum, directory=False):
    descriptor = secure_descriptor(Path(filename), directory)
    try:
        before = os.fstat(descriptor)
        if directory:
            if not stat.S_ISDIR(before.st_mode):
                return False, "Paylaşım dizini doğrulanamadı."
        elif not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            return False, "Dosya türü veya bağlantı sayısı uygun değil."
        uid, gid = pwd.getpwnam(owner).pw_uid, grp.getgrnam(group).gr_gid
        if directory and (uid < 1000 or gid < 1000 or uid == 65534):
            return False, "Paylaşım sistem hesaplarına atanamaz."
        if (before.st_uid, before.st_gid) != (uid, gid):
            return False, "Sahip veya grup farklı. Yerel yönetici denetimi gerekiyor."
        mode = stat.S_IMODE(before.st_mode)
        desired = mode & maximum
        if directory and (desired & 0o700 != 0o700 or mode & 0o7000):
            return False, "Dizin özel izinler içeriyor veya sahibi dizine tam erişemiyor."
        if mode != desired:
            os.fchmod(descriptor, desired)
        after = os.fstat(descriptor)
        if not os.path.samestat(after, os.stat(filename, follow_symlinks=False)):
            return False, "İzin denetimi sırasında dosya değişti."
        if (after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)) != (uid, gid, desired):
            return False, "Sahiplik ve izinler doğrulanamadı."
        if desired != mode:
            return True, "Fazla erişim izinleri kaldırıldı."
        return Unchanged("Sahiplik ve izinler uygun.")
    finally:
        os.close(descriptor)


def enforce_file_permissions(username, parameters):
    data = checked("enforce_file_permissions", username, parameters)
    return inspect_permissions(
        data["file_path"], data["owner"], data["group"], int(data["permissions"], 8)
    )


def check_shared_directory_permissions(username, parameters):
    data = checked("check_shared_directory_permissions", username, parameters)
    if username and data["owner"] != username:
        return False, "Paylaşım sahibi ile hedef kullanıcı farklı."
    return inspect_permissions(
        data["directory"], data["owner"], data["group"], int(data["permissions"], 8), True
    )
