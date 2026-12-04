import argparse
import ast
import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEBIAN = ROOT / "packaging" / "debian"
PREFIX = Path("opt/pmys-agent/runtime")


def install(source, destination, mode=0o644):
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def package(runtime, output, revision):
    version = ast.literal_eval((ROOT / "pmys_agent/__init__.py").read_text().split("=", 1)[1].strip())
    version = f"{version}-{revision}"
    output.mkdir(parents=True, exist_ok=True)
    result = output / f"pmys-agent_{version}_amd64.deb"
    if not (runtime / "bin/python3").is_file():
        raise ValueError("Çalışma ortamında bin/python3 bulunamadı.")
    site, = (runtime / "lib").glob("python3.*/site-packages")
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "1704067200"))
    with tempfile.TemporaryDirectory(prefix=".pmys-deb-", dir=output) as tmp:
        tree = Path(tmp) / "root"
        files = tree / PREFIX
        shutil.copytree(runtime, files, symlinks=True, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"))
        ca = site.relative_to(runtime) / "certifi/cacert.pem"
        if not (files / ca).is_file():
            raise ValueError("Çalışma ortamında sertifika paketi bulunamadı.")
        (files / "cacert.pem").symlink_to(ca)
        agent = files / site.relative_to(runtime) / "pmys_agent"
        shutil.copytree(ROOT / "pmys_agent", agent, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"))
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
        (meta / "control").write_text(control.replace("@VERSION@", version).replace("@SIZE@", str(size)))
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
    parser.add_argument("--revision", type=int, default=1)
    args = parser.parse_args()
    if args.revision < 1:
        parser.error("Paket revizyonu pozitif olmalıdır.")
    print(package(args.runtime.resolve(), args.output.resolve(), args.revision))
