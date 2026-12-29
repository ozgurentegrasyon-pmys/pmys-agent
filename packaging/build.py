import argparse
import ast
import csv
import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from vnc.build import DEFAULT_CACHE, assemble


ROOT = Path(__file__).resolve().parents[1]
DEBIAN = ROOT / "packaging" / "debian"
PREFIX = Path("opt/pmys-agent/runtime")


IGNORE_BUILD_FILES = shutil.ignore_patterns(
    "__pycache__",
    "*.pyc",
    "*.pyo",
    ".ruff_cache",
    ".mypy_cache",
    ".pytest_cache",
    ".git",
    ".env",
    ".env.*",
    ".venv",
    "*.tmp",
    "*.bak",
    "*.orig",
    "*.swp",
    "*~",
    ".DS_Store",
)


def install(source, destination, mode=0o644):
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def remove_runtime_readmes(runtime, site):
    removed = set()
    for path in runtime.rglob("*"):
        name = path.stem.casefold()
        if name != "readme" and not name.endswith("-readme"):
            continue
        if path.is_symlink() or not path.is_file():
            continue
        if path.name == "README.ctypes":
            install(path, runtime / "share/licenses/macholib")
        if path.is_relative_to(site):
            removed.add(path.relative_to(site).as_posix())
        path.unlink()

    if not removed:
        return
    for record in site.glob("*.dist-info/RECORD"):
        with record.open(newline="", encoding="utf-8") as stream:
            rows = list(csv.reader(stream))
        kept = [row for row in rows if not row or row[0] not in removed]
        if len(kept) != len(rows):
            with record.open("w", newline="", encoding="utf-8") as stream:
                csv.writer(stream, lineterminator="\n").writerows(kept)


def package(runtime, output, revision, cache=DEFAULT_CACHE, offline=False, panel_ca=None):
    version = ast.literal_eval(
        (ROOT / "pmys_agent/__init__.py").read_text().split("=", 1)[1].strip()
    )
    version = f"{version}-{revision}"
    output.mkdir(parents=True, exist_ok=True)
    result = output / f"pmys-agent_{version}_amd64.deb"
    if not (runtime / "bin/python3").is_file():
        raise ValueError("Çalışma ortamında bin/python3 bulunamadı.")
    (site,) = (runtime / "lib").glob("python3.*/site-packages")
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "1704067200"))
    with tempfile.TemporaryDirectory(prefix=".pmys-deb-", dir=output) as tmp:
        tree = Path(tmp) / "root"
        files = tree / PREFIX
        shutil.copytree(runtime, files, symlinks=True, ignore=IGNORE_BUILD_FILES)
        ca = site.relative_to(runtime) / "certifi/cacert.pem"
        if not (files / ca).is_file():
            raise ValueError("Çalışma ortamında sertifika paketi bulunamadı.")
        (files / "cacert.pem").symlink_to(ca)
        installed = files / site.relative_to(runtime)
        assemble(files.parent / "vnc", installed, cache, offline)
        remove_runtime_readmes(files, installed)
        if panel_ca:
            import ssl

            pem = panel_ca.read_text(encoding="ascii").strip()
            if (
                not pem.startswith("-----BEGIN CERTIFICATE-----")
                or not pem.endswith("-----END CERTIFICATE-----")
                or pem.count("-----BEGIN") != 1
            ):
                raise ValueError("Yalnızca sunucunun açık sertifikası kullanılabilir.")
            ssl.create_default_context(cadata=pem)
            install(panel_ca, files.parent / "vnc/panel-ca.crt")
        agent = installed / "pmys_agent"
        shutil.copytree(ROOT / "pmys_agent", agent, ignore=IGNORE_BUILD_FILES)
        install(DEBIAN / "dependencies.py", agent / "dependencies.py")
        install(DEBIAN / "pmys-agent", tree / "usr/bin/pmys-agent", 0o755)
        install(DEBIAN / "pmys-agent.service", tree / "lib/systemd/system/pmys-agent.service")
        docs = tree / "usr/share/doc/pmys-agent"
        install(ROOT / "LICENSE", docs / "copyright")
        for name in ("preinst", "postinst", "prerm", "postrm"):
            install(DEBIAN / name, tree / "DEBIAN" / name, 0o755)
        size = 0
        sums = []
        for item in sorted(tree.rglob("*")):
            if item.is_symlink():
                continue
            if item.is_dir():
                item.chmod(0o755)
            elif item.is_file():
                item.chmod(0o755 if item.stat().st_mode & stat.S_IXUSR else 0o644)
                if "DEBIAN" not in item.relative_to(tree).parts:
                    size += (item.stat().st_size + 1023) // 1024
                    with item.open("rb") as reader:
                        digest = hashlib.md5(usedforsecurity=False)
                        for chunk in iter(lambda: reader.read(1 << 20), b""):
                            digest.update(chunk)
                    sums.append(f"{digest.hexdigest()}  {item.relative_to(tree)}\n")
        meta = tree / "DEBIAN"
        control = (DEBIAN / "control").read_text()
        (meta / "control").write_text(
            control.replace("@VERSION@", version).replace("@SIZE@", str(size))
        )
        (meta / "md5sums").write_text("".join(sums))
        for item in [*tree.rglob("*"), tree]:
            os.utime(item, (epoch, epoch), follow_symlinks=False)
        staged = Path(tmp) / result.name
        subprocess.run(
            ["dpkg-deb", "--root-owner-group", "-Zxz", "-z4", "--build", tree, staged],
            env={**os.environ, "SOURCE_DATE_EPOCH": str(epoch), "DPKG_DEB_THREADS_MAX": "2"},
            check=True,
        )
        staged.replace(result)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PMYS ajanının amd64 Debian paketini oluşturur.")
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--revision", type=int, default=20)
    parser.add_argument(
        "--cache", type=Path, default=DEFAULT_CACHE, help="VNC paketlerinin önbellek dizini"
    )
    parser.add_argument(
        "--offline", action="store_true", help="Yalnızca önbellekteki dosyaları kullan"
    )
    parser.add_argument("--panel-ca", type=Path, help="Yerel panelin açık TLS sertifikası")
    args = parser.parse_args()
    if args.revision < 1:
        parser.error("Paket revizyonu pozitif olmalıdır.")
    print(
        package(
            args.runtime.resolve(),
            args.output.resolve(),
            args.revision,
            args.cache.resolve(),
            args.offline,
            args.panel_ca,
        )
    )
