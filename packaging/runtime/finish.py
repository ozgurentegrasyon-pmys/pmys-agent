import base64
import csv
import hashlib
import shutil
import sys
from pathlib import Path


def remove(path):
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def finish(work, runtime):
    lib = runtime / "lib"
    stdlib = lib / "python3.11"
    packages = stdlib / "site-packages"
    notices = runtime / "share/licenses"
    notices.mkdir(parents=True, exist_ok=True)
    for name, source in {
        "OpenBLAS": work / "debblas/usr/share/doc/libopenblas-base/copyright",
        "GCC-runtime": work / "debblas/usr/share/doc/gcc-8-base/copyright",
        "llama.cpp": work / "src/llama_cpp_python-0.3.16/vendor/llama.cpp/LICENSE",
    }.items():
        shutil.copyfile(source, notices / name)
    shutil.copytree(
        work / "src/llama_cpp_python-0.3.16/vendor/llama.cpp/licenses",
        notices / "llama.cpp-vendor",
        dirs_exist_ok=True,
    )
    for path in (runtime / "bin").iterdir():
        if path.name not in {"python", "python3", "python3.11"}:
            remove(path)
    for pattern in (
        "include",
        "lib/pkgconfig",
        "lib/tcl*",
        "lib/tk*",
        "lib/itcl*",
        "lib/thread*",
        "lib/libtcl*",
        "share/man",
        "lib/python3.11/ensurepip",
        "lib/python3.11/tkinter",
        "lib/python3.11/idlelib",
        "lib/python3.11/turtledemo",
        "lib/python3.11/turtle.py",
        "lib/python3.11/crypt.py",
        "lib/python3.11/lib-dynload/_crypt.*",
        "lib/python3.11/lib-dynload/_tkinter.*",
        "lib/python3.11/lib-dynload/_test*",
        "lib/python3.11/lib-dynload/_ctypes_test.*",
        "lib/python3.11/site-packages/lib64",
        "lib/python3.11/site-packages/pip",
        "lib/python3.11/site-packages/pip-*.dist-info",
        "lib/python3.11/site-packages/*.dist-info/direct_url.json",
    ):
        for path in runtime.glob(pattern):
            remove(path)
    for path in list(runtime.rglob("__pycache__")):
        remove(path)
    for record in packages.glob("*.dist-info/RECORD"):
        with record.open(newline="", encoding="utf-8") as stream:
            rows = [row for row in csv.reader(stream) if (packages / row[0]).is_file()]
        if record.parent.name.startswith("llama_cpp_python-"):
            rows = [row for row in rows if not row[0].startswith("llama_cpp/lib/")]
            for library in sorted((packages / "llama_cpp/lib").glob("*.so*")):
                digest = base64.urlsafe_b64encode(hashlib.sha256(library.read_bytes()).digest())
                rows.append(
                    [
                        str(library.relative_to(packages)),
                        "sha256=" + digest.decode().rstrip("="),
                        str(library.stat().st_size),
                    ]
                )
        with record.open("w", newline="", encoding="utf-8") as stream:
            csv.writer(stream, lineterminator="\n").writerows(rows)
    for path in runtime.rglob("*"):
        if not path.is_symlink():
            path.chmod(0o755 if path.is_dir() or path.stat().st_mode & 0o111 else 0o644)


if __name__ == "__main__":
    finish(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
