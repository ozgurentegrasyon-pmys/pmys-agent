import argparse
import gzip
import io
import tarfile
from pathlib import Path
from tempfile import NamedTemporaryFile


def build_agent(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    package_files = []
    with NamedTemporaryFile(
        dir=destination.parent, prefix=".pmys-agent-", delete=False
    ) as raw:
        temporary = Path(raw.name)
        try:
            with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as zipped:
                with tarfile.open(fileobj=zipped, mode="w") as archive:
                    roots = (
                        "LICENSE",
                        "install.sh",
                        "requirements.txt",
                        "systemd",
                        "pmys_agent",
                    )
                    paths = []
                    for root in roots:
                        item = source / root
                        paths.append(item)
                        if item.is_dir():
                            paths.extend(item.rglob("*"))
                    for path in sorted(paths):
                        relative = path.relative_to(source)
                        if "__pycache__" in relative.parts or path.suffix in {
                            ".pyc",
                            ".pyo",
                        }:
                            continue
                        name = relative.as_posix()
                        if (
                            path.is_symlink()
                            or not (path.is_file() or path.is_dir())
                            or "\n" in name
                            or "\r" in name
                        ):
                            raise ValueError(f"Geçersiz paket yolu: {name}")
                        member = archive.gettarinfo(str(path), arcname="./" + name)
                        member.uid = member.gid = member.mtime = 0
                        member.uname = member.gname = ""
                        member.mode = (
                            0o755 if path.is_dir() or name == "install.sh" else 0o644
                        )
                        if path.is_file():
                            if relative.parts[0] == "pmys_agent":
                                package_files.append(name)
                            with path.open("rb") as stream:
                                archive.addfile(member, stream)
                        else:
                            archive.addfile(member)
                    listing = ("\n".join(sorted(package_files)) + "\n").encode("utf-8")
                    manifest = tarfile.TarInfo("./pmys-agent.files")
                    manifest.mode = 0o644
                    manifest.size = len(listing)
                    archive.addfile(manifest, io.BytesIO(listing))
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
