import argparse
import concurrent.futures
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

from finish import finish

HERE = Path(__file__).resolve().parent
LOCK = json.loads((HERE / "sources.json").read_text())


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fetch(asset, cache):
    url = asset["url"]
    if urlsplit(url).scheme != "https":
        raise ValueError(url)
    target = cache / (asset["sha256"] + "-" + asset["filename"])
    if target.is_file() and digest(target) == asset["sha256"]:
        return target
    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as output:
        partial = Path(output.name)
        try:
            with urllib.request.urlopen(url, timeout=120) as response:
                shutil.copyfileobj(response, output)
            output.flush()
            if digest(partial) != asset["sha256"]:
                raise ValueError(asset["filename"] + " dosyasının SHA-256 özeti uyuşmuyor.")
            os.replace(partial, target)
        finally:
            partial.unlink(missing_ok=True)
    return target


def extract(archive, target):
    with tarfile.open(archive) as stream:
        stream.extractall(target, filter="data")


def assemble(target, cache, jobs):
    if target.exists():
        raise ValueError("Çıktı dizini zaten var: " + str(target))
    target.parent.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)
    assets = [LOCK["python"], LOCK["llama_source"]]
    for name in ("wheels", "build_wheels", "debian", "python_licenses"):
        assets.extend(LOCK[name])
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        contents = dict(
            zip((a["filename"] for a in assets), pool.map(lambda a: fetch(a, cache), assets))
        )
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".pmys-runtime-") as directory:
        work = Path(directory)
        extract(contents[LOCK["python"]["filename"]], work)
        root = work / "python"
        src = work / "src"
        src.mkdir()
        extract(contents[LOCK["llama_source"]["filename"]], src)
        for asset in LOCK["debian"]:
            subprocess.run(
                ["dpkg-deb", "-x", contents[asset["filename"]], work / "debblas"], check=True
            )
        for asset in LOCK["build_wheels"]:
            with zipfile.ZipFile(contents[asset["filename"]]) as wheel:
                wheel.extractall(work / "build-python")
        wheelhouse = work / "wheels"
        wheelhouse.mkdir()
        for asset in LOCK["wheels"]:
            source = contents[asset["filename"]]
            destination = wheelhouse / asset["filename"]
            try:
                os.link(source, destination)
            except OSError:
                shutil.copyfile(source, destination)
        shutil.copyfile(HERE / "build-llama.sh", work / "build-llama.sh")
        container = [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "-e",
            "CMAKE_BUILD_PARALLEL_LEVEL=" + str(jobs),
            "-v",
            f"{work}:/work",
            "-w",
            "/work",
            LOCK["builder"],
        ]
        subprocess.run(container + ["/bin/bash", "/work/build-llama.sh"], check=True)
        wheels = sorted(wheelhouse.glob("*.whl")) + list((work / "compiled").glob("*.whl"))
        if len(wheels) != len(LOCK["wheels"]) + 1:
            raise RuntimeError("Model motoru wheel dosyası hazırlanamadı.")
        subprocess.run(
            [
                root / "bin/python3.11",
                "-B",
                "-m",
                "pip",
                "--isolated",
                "install",
                "--no-compile",
                "--disable-pip-version-check",
                "--no-deps",
                "--no-index",
                *wheels,
            ],
            check=True,
        )
        native = root / "lib/python3.11/site-packages/llama_cpp/lib"
        for soname in ("libopenblas.so.0", "libgfortran.so.5", "libquadmath.so.0"):
            shutil.copyfile(work / "debblas/usr/lib/x86_64-linux-gnu" / soname, native / soname)
        patch = "for f in python/lib/python3.11/site-packages/llama_cpp/lib/*.so*; do /usr/local/bin/patchelf --set-rpath '$ORIGIN' \"$f\" || exit; done"
        subprocess.run(container + ["/bin/bash", "-c", patch], check=True)
        notices = root / "share/licenses/python"
        notices.mkdir(parents=True, exist_ok=True)
        for asset in LOCK["python_licenses"]:
            shutil.copyfile(contents[asset["filename"]], notices / asset["filename"])
        finish(work, root)
        subprocess.run([sys.executable, HERE / "check.py", root], check=True)
        subprocess.run([root / "bin/python3.11", "-B", HERE / "smoke.py"], check=True)
        root.rename(target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--cache", type=Path, default=Path.home() / ".cache/pmys-runtime")
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs değeri en az 1 olmalıdır.")
    assemble(args.output.resolve(), args.cache.resolve(), args.jobs)
