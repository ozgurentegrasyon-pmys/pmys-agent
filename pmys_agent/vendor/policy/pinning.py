import fcntl
import os
from pathlib import Path
import re
import subprocess
from tempfile import NamedTemporaryFile


PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}")
VERSION = re.compile(r"[0-9][0-9A-Za-z.+:~_-]{0,127}")
MODE = "installed-or-candidate"
MARKER = "Explanation: PMYS"


def run(arguments):
    return subprocess.run(
        arguments,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "LC_ALL": "C"},
    ).stdout


def apt_view(package):
    text = run(["apt-cache", "policy", package])
    selected = {}
    priorities = {}
    for line in text.splitlines():
        value = line.strip()
        for field in ("Installed", "Candidate"):
            prefix = field + ": "
            if value.startswith(prefix):
                selected[field] = value[len(prefix) :]
        entry = re.fullmatch(r"(?:\*\*\*\s+)?(\S+)\s+(-?\d+)", value)
        if entry and VERSION.fullmatch(entry[1]):
            priorities[entry[1]] = int(entry[2])
    return selected, priorities


def write_pin(path, text):
    with NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
            temporary.chmod(0o644)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def apply(package, requested):
    selected, priorities = apt_view(package)
    path = Path("/etc/apt/preferences.d") / (package + ".pref")
    if path.is_symlink() or path.parent.resolve() != path.parent:
        return False, "APT tercih yolu güvenilir değil."
    previous = path.read_text() if path.exists() else None
    saved = None
    marked = False
    if previous is not None:
        lines = previous.splitlines()
        marked = lines[:1] == [MARKER]
        if marked:
            lines = lines[1:]
        if (
            len(lines) != 3
            or lines[0] != f"Package: {package}"
            or lines[2] != "Pin-Priority: 1001"
            or not lines[1].startswith("Pin: version ")
        ):
            return False, "Mevcut APT tercih dosyası bu politikaya ait değil."
        saved = lines[1].removeprefix("Pin: version ")
        if not VERSION.fullmatch(saved):
            return False, "Mevcut APT tercih dosyasında tam sürüm bulunamadı."
    installed = selected.get("Installed")
    if installed == "(none)":
        installed = None
    version = requested
    if requested == MODE:
        if saved and (marked or saved in priorities):
            version = saved
        else:
            version = installed or selected.get("Candidate")
    if version not in priorities:
        return False, "İstenen sürüm kurulu paket veya APT sürüm listesinde bulunamadı."
    if installed and installed != version:
        return False, f"Kurulu sürüm {installed}. Sabitlemek için önce {version} sürümünü kurun."
    desired = f"{MARKER}\nPackage: {package}\nPin: version {version}\nPin-Priority: 1001\n"
    changed = previous != desired
    if changed:
        write_pin(path, desired)
    try:
        after, priorities = apt_view(package)
        if after.get("Candidate") != version or priorities.get(version) != 1001:
            raise ValueError("APT, istenen sürümü 1001 öncelikle seçmedi.")
        if installed and package not in run(["apt-mark", "showhold", package]).splitlines():
            run(["apt-mark", "hold", package])
    except (OSError, ValueError, subprocess.SubprocessError):
        if changed:
            if previous is None:
                path.unlink()
            else:
                write_pin(path, previous)
        raise
    return True, f"{package} için sabitlenen APT sürümü: {version}."


def check_package_pinning(username, parameters):
    package = parameters.get("package")
    requested = parameters.get("version")
    if not isinstance(package, str) or not PACKAGE.fullmatch(package):
        return False, "Geçersiz paket adı."
    if not isinstance(requested, str) or (requested != MODE and not VERSION.fullmatch(requested)):
        return False, "Tam paket sürümü veya installed-or-candidate gerekli."
    try:
        with open("/run/lock/pmys-apt-pinning.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return apply(package, requested)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        if isinstance(error, ValueError):
            return False, str(error)
        return False, "APT sabitlemesi uygulanamadı. Paket listesi ve APT araçlarını denetleyin."
