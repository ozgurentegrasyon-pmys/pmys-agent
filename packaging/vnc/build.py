import argparse
import concurrent.futures
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen


HERE = Path(__file__).resolve().parent
SOURCES = json.loads((HERE / "sources.json").read_text())
DEFAULT_CACHE = Path.home() / ".cache/pmys-vnc"


def verified(path, entry):
    algorithm = "sha512" if "sha512" in entry else "sha256"
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest() == entry[algorithm]


def fetch(pkg, cache, offline):
    entry = SOURCES[pkg]
    url = urlsplit(entry["url"])
    name = entry["filename"]
    host = "files.pythonhosted.org" if pkg == "websockets" else "depo.pardus.org.tr"
    if (url.scheme, url.netloc) != ("https", host) or Path(name).name != name:
        raise ValueError(name)
    target = cache / name
    if target.is_file() and verified(target, entry):
        return target
    if offline:
        raise ValueError(f"Önbellekte doğrulanmış dosya bulunamadı: {name}")
    urls = [entry["url"]]
    if host == "depo.pardus.org.tr":
        urls.append(url._replace(netloc="ulakbimdepo2.pardus.org.tr").geturl())
    for address in urls:
        with tempfile.NamedTemporaryFile(dir=cache, delete=False) as output:
            partial = Path(output.name)
            try:
                with urlopen(address, timeout=45) as response:
                    if urlsplit(response.url).scheme != "https":
                        raise ValueError(f"Güvensiz yönlendirme: {name}")
                    shutil.copyfileobj(response, output)
                output.flush()
                if not verified(partial, entry):
                    raise ValueError(f"Paket özeti geçersiz: {name}")
                os.replace(partial, target)
                return target
            except OSError:
                if address == urls[-1]:
                    raise
            finally:
                partial.unlink(missing_ok=True)


def install_wheel(archive, site):
    with zipfile.ZipFile(archive) as wheel:
        for item in wheel.infolist():
            path = Path(item.filename)
            if (
                path.parts[0] not in {"websockets", "websockets-15.0.1.dist-info"}
                or ".." in path.parts
            ):
                raise ValueError(item.filename)
            if not item.is_dir():
                target = site / path
                target.parent.mkdir(parents=True, exist_ok=True)
                with wheel.open(item) as src, target.open("xb") as dest:
                    shutil.copyfileobj(src, dest)


def install_tigervnc(packages, tree):
    packages = packages.resolve()
    licenses = tree / "licenses"
    for folder in (tree / "bin", tree / "lib", licenses):
        folder.mkdir(parents=True)
    for pkg, entry in SOURCES.items():
        if pkg == "websockets":
            continue
        for name, src in entry["files"].items():
            path = (packages / src).resolve(strict=True)
            path.relative_to(packages)
            dest = tree / ("bin" if name == "X0tigervnc" else "lib") / name
            shutil.copyfile(path, dest)
            dest.chmod(0o755 if name in ("X0tigervnc", "ld-linux-x86-64.so.2") else 0o644)
        doc = (packages / "usr/share/doc" / pkg / "copyright").resolve(strict=True)
        doc.relative_to(packages)
        shutil.copyfile(doc, licenses / (pkg + ".txt"))
    for license_path in sorted((packages / "usr/share/common-licenses").iterdir()):
        if license_path.is_file() and not license_path.is_symlink():
            shutil.copyfile(license_path, licenses / license_path.name)
    launcher = tree / "bin/pmys-x0vnc"
    shutil.copyfile(HERE / "pmys-x0vnc", launcher)
    launcher.chmod(0o755)
    shutil.copyfile(HERE / "sources.json", licenses / "sources.json")
    command = [
        str(tree / "lib/ld-linux-x86-64.so.2"),
        "--inhibit-cache",
        "--library-path",
        str(tree / "lib"),
        "--list",
        str(tree / "bin/X0tigervnc"),
    ]
    for line in subprocess.check_output(command, text=True).splitlines():
        if " => " in line:
            path = Path(line.split(" => ", 1)[1].split(" (0x", 1)[0])
            path.resolve(strict=True).relative_to(tree.resolve())


def assemble(destination, site, cache=DEFAULT_CACHE, offline=False):
    if destination.exists():
        raise FileExistsError(destination)
    cache.mkdir(parents=True, exist_ok=True)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as d:
        packages = Path(d) / "packages"
        tree = Path(d) / "vnc"
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as threads:
            archives = list(threads.map(lambda name: fetch(name, cache, offline), SOURCES))
        for archive in archives:
            if archive.suffix == ".deb":
                subprocess.run(["dpkg-deb", "--extract", archive, packages], check=True)
        install_tigervnc(packages, tree)
        install_wheel(cache / SOURCES["websockets"]["filename"], site)
        tree.replace(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("destination", type=Path)
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--offline", action="store_true")
    options = parser.parse_args()
    assemble(
        options.destination / "vnc",
        options.destination / "site-packages",
        options.cache,
        options.offline,
    )
