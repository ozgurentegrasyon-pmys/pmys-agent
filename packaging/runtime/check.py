import argparse
import json
import re
import subprocess
from pathlib import Path


def inspect(runtime):
    external = set()
    names = {path.name for path in runtime.rglob("*") if path.is_file()}
    limits = {"GLIBC": (2, 28), "GLIBCXX": (3, 4, 25), "CXXABI": (1, 3, 11)}
    maximum = {key: () for key in limits}
    bad_paths = []
    count = 0
    for path in runtime.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
        count += 1
        data = subprocess.check_output(["readelf", "-V", "-d", path], text=True)
        for needed in re.findall(r"NEEDED[^\n]*\[([^]]+)\]", data):
            if Path(needed).name not in names:
                external.add(needed)
        for key in limits:
            for value in re.findall(key + r"_([\d.]+)", data):
                maximum[key] = max(maximum[key], tuple(map(int, value.split("."))))
        for path_list in re.findall(r"(?:RUNPATH|RPATH)[^\n]*\[([^]]+)\]", data):
            if any(item.startswith("/") for item in path_list.split(":")):
                bad_paths.append([str(path.relative_to(runtime)), path_list])
    result = {
        "elf": count,
        "external": sorted(external),
        "max": {k: ".".join(map(str, v)) for k, v in maximum.items()},
        "bad_paths": bad_paths,
    }
    print(json.dumps(result, indent=2))
    allowed = {
        "ld-linux-x86-64.so.2",
        "libc.so.6",
        "libdl.so.2",
        "libgcc_s.so.1",
        "libm.so.6",
        "libpthread.so.0",
        "librt.so.1",
        "libstdc++.so.6",
        "libutil.so.1",
        "libz.so.1",
    }
    if bad_paths or external - allowed or any(maximum[k] > limit for k, limit in limits.items()):
        raise SystemExit("Çalışma ortamı Pardus 19 ikili uyumluluk sınırını aşıyor.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("runtime", type=Path)
    inspect(parser.parse_args().runtime.resolve())
