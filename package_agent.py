import argparse
import gzip
import io
import tarfile
from pathlib import Path
from tempfile import NamedTemporaryFile

PACKAGE_ROOTS = ("LICENSE", "install.sh", "requirements.txt", "systemd", "pmys_agent")
IGNORED_NAMES = {
    ".git",
    ".DS_Store",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "__pycache__",
    ".env",
    ".venv",
}
IGNORED_SUFFIXES = (".pyc", ".pyo", ".tmp", ".bak", ".swp", ".orig", "~")


def package_paths(source):
    for name in sorted(PACKAGE_ROOTS):
        root = source / name
        yield root
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(source)
            if IGNORED_NAMES.intersection(relative.parts):
                continue
            if any(
                part.endswith(IGNORED_SUFFIXES) or part.startswith(".env.")
                for part in relative.parts
            ):
                continue
            yield path


def add_path(archive, path, name):
    if path.is_symlink() or not (path.is_file() or path.is_dir()) or "\n" in name or "\r" in name:
        raise ValueError(f"Geçersiz paket yolu: {name}")
    member = archive.gettarinfo(str(path), arcname="./" + name)
    member.uid = member.gid = member.mtime = 0
    member.uname = member.gname = ""
    member.mode = 0o755 if path.is_dir() or name == "install.sh" else 0o644
    if path.is_dir():
        archive.addfile(member)
        return
    with path.open("rb") as stream:
        archive.addfile(member, stream)


def write_archive(archive, source):
    package_files = []
    for path in package_paths(source):
        name = path.relative_to(source).as_posix()
        add_path(archive, path, name)
        if path.is_file() and name.startswith("pmys_agent/"):
            package_files.append(name)
    listing = ("\n".join(sorted(package_files)) + "\n").encode("utf-8")
    manifest = tarfile.TarInfo("./pmys-agent.files")
    manifest.mode = 0o644
    manifest.size = len(listing)
    archive.addfile(manifest, io.BytesIO(listing))


def build_agent(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=destination.parent, prefix=".pmys-agent-", delete=False) as raw:
        temporary = Path(raw.name)
        try:
            with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as zipped:
                with tarfile.open(fileobj=zipped, mode="w") as archive:
                    write_archive(archive, source)
            raw.flush()
            temporary.chmod(0o644)
            temporary.replace(destination)
        finally:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=root / "dist/pmys-agent.tar.gz")
    build_agent(root, parser.parse_args().output)
