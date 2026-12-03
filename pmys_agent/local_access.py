import os
import stat


def approved_entries(path):
    try:
        with os.fdopen(
            os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding="utf-8"
        ) as source:
            metadata = os.fstat(source.fileno())
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != 0
                or metadata.st_mode & 0o022
            ):
                raise PermissionError(
                    "Yerel yetki dosyasının sahibi ve yazma izinleri geçersiz."
                )
            return {
                line.strip()
                for line in source
                if line.strip() and not line.lstrip().startswith("#")
            }
    except FileNotFoundError:
        return set()
