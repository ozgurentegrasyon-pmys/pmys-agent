import os
from pathlib import Path
import subprocess
from tempfile import NamedTemporaryFile

from ..validation import FILESYSTEM_MODULES, NETWORK_MODULES, SYSCTLS


def atomic_text(path, value):
    path = Path(path)
    if path.is_symlink() or path.parent.resolve() != path.parent:
        raise ValueError("Yapılandırma yolu güvenilir değil.")
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if path.exists() and path.read_text() == value:
        return
    with NamedTemporaryFile(
        "w", encoding="utf-8", dir=path.parent, delete=False
    ) as target:
        temp = Path(target.name)
        try:
            target.write(value)
            target.flush()
            os.fsync(target.fileno())
            temp.chmod(0o644)
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def apply_kernel(key, desired, allowed):
    if key not in allowed or allowed[key] != desired:
        raise ValueError("Çekirdek ayarı izinli değil.")
    live = int(
        subprocess.check_output(["sysctl", "-n", key], text=True, timeout=10).strip()
    )
    if key == "kernel.yama.ptrace_scope" and 1 <= live <= 3:
        desired = live
    if live != desired:
        subprocess.run(["sysctl", "-w", f"{key}={desired}"], check=True, timeout=10)
    atomic_text(
        Path("/etc/sysctl.d") / ("99-pmys-" + key + ".conf"), f"{key} = {desired}\n"
    )


def enable_aslr(username, parameters):
    apply_kernel("kernel.randomize_va_space", 2, {"kernel.randomize_va_space": 2})
    return True, "ASLR ayarı doğrulandı."


def restrict_ptrace(username, parameters):
    apply_kernel("kernel.yama.ptrace_scope", 1, {"kernel.yama.ptrace_scope": 1})
    return True, "ptrace kapsamı doğrulandı."


def network_kernel(username, parameters):
    for key in parameters["keys"]:
        apply_kernel(key, int(parameters["value"]), SYSCTLS)
    return True, "Ağ çekirdek ayarları doğrulandı."


def disable_module(username, parameters):
    name = parameters["module_name"]
    if name not in FILESYSTEM_MODULES | NETWORK_MODULES:
        raise ValueError("Çekirdek modülü izinli değil.")
    atomic_text(
        Path("/etc/modprobe.d") / f"pmys-{name}.conf",
        f"install {name} /bin/false\nblacklist {name}\n",
    )
    if (Path("/sys/module") / name).exists():
        subprocess.run(["modprobe", "-r", name], check=True, timeout=20)
    return True, "Çekirdek modülünün yüklenmesi engellendi."


def banner(filename):
    def apply(username, parameters):
        value = parameters.get("banner_text")
        if not value:
            return False, "İleti metni gerekli."
        atomic_text(filename, value + "\n")
        with os.fdopen(os.open(filename, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
            metadata = os.fstat(handle.fileno())
            if metadata.st_uid != 0 or metadata.st_gid != 0:
                os.fchown(handle.fileno(), 0, 0)
            if metadata.st_mode & 0o7777 != 0o644:
                os.fchmod(handle.fileno(), 0o644)
        return True, "Oturum açma iletisi güncellendi."

    return apply


def pwquality(key, default):
    def apply(username, parameters):
        value = int(parameters.get(key, default))
        atomic_text(
            Path("/etc/security/pwquality.conf.d") / f"99-pmys-{key}.conf",
            f"{key} = {value}\n",
        )
        return True, "Parola kalite ayarı kaydedildi."

    return apply


def faillock(key, default):
    def apply(username, parameters):
        value = int(parameters.get(key, default))
        path = Path("/etc/security/faillock.conf")
        original = path.read_text() if path.exists() else ""
        lines = [
            line
            for line in original.splitlines()
            if line.partition("=")[0].strip() != key
        ]
        atomic_text(path, "\n".join([*lines, f"{key} = {value}"]) + "\n")
        return True, "Hatalı giriş sınırı güncellendi."

    return apply


def separate_tmp(username, parameters):
    if os.path.ismount("/tmp"):
        return True, "/tmp ayrı bağlanmış."
    return (
        False,
        "/tmp ayrı bağlı değil. Bölümleme yerel yönetici tarafından yapılmalıdır.",
    )


def core_dumps(username, parameters):
    atomic_text("/etc/security/limits.d/99-pmys-core.conf", "* hard core 0\n")
    apply_kernel("fs.suid_dumpable", 0, {"fs.suid_dumpable": 0})
    return True, "Çekirdek dökümü kısıtlaması kaydedildi."


def bluetooth_off(username, parameters):
    unit = "bluetooth.service"
    status = subprocess.run(
        ["systemctl", "show", "-p", "LoadState", "--value", unit],
        text=True,
        capture_output=True,
        timeout=15,
    )
    if status.stdout.strip() in {"not-found", "masked"}:
        return True, "Bluetooth servisi devre dışı."
    status.check_returncode()
    subprocess.run(["systemctl", "mask", "--now", unit], check=True, timeout=30)
    return True, "Bluetooth servisi devre dışı."


def ipv6(enabled):
    def apply(username, parameters):
        value = int(not enabled)
        keys = {
            f"net.ipv6.conf.{scope}.disable_ipv6": value for scope in ("all", "default")
        }
        if not Path("/proc/sys/net/ipv6").exists():
            return (not enabled), "Çekirdek IPv6 desteği etkin değil."
        for key in keys:
            apply_kernel(key, value, keys)
        return True, "IPv6 ayarı doğrulandı."

    return apply


def boot_permissions(username, parameters):
    for path in (Path("/boot/grub/grub.cfg"), Path("/boot/grub2/grub.cfg")):
        if path.is_file() and path.resolve() == path:
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as handle:
                os.fchown(handle.fileno(), 0, 0)
                os.fchmod(handle.fileno(), 0o600)
            return True, "Önyükleme yapılandırmasının izinleri güncellendi."
    return False, "Yerel GRUB yapılandırması bulunamadı."


def age_policy(flag, parameter, default, filename, directive):
    def apply(username, parameters):
        amount = int(parameters.get(parameter, default))
        accounts = []
        for line in Path("/etc/passwd").read_text().splitlines():
            fields = line.split(":")
            if (
                len(fields) == 7
                and fields[2].isdigit()
                and 1000 <= int(fields[2]) < 65534
                and not fields[6].endswith(("/nologin", "/false"))
            ):
                accounts.append(fields[0])
        if username:
            if username not in accounts:
                raise ValueError("Hedef yerel etkileşimli hesapla eşleşmiyor.")
            accounts = [username]
        else:
            path = Path(filename)
            if not path.is_file() or path.resolve() != path:
                raise ValueError("Hesap yapılandırma dosyası bulunamadı.")
            sep = "=" if filename.endswith("useradd") else " "
            lines = [
                line
                for line in path.read_text().splitlines()
                if line.split("#", 1)[0].replace("=", " ").split()[:1] != [directive]
            ]
            atomic_text(path, "\n".join([*lines, f"{directive}{sep}{amount}"]) + "\n")
        for account in accounts:
            subprocess.run(
                ["chage", flag, str(amount), account], check=True, timeout=30
            )
        return True, "Yerel hesapların parola süresi güncellendi."

    return apply
