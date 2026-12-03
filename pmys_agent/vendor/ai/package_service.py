import re
import subprocess

PACKAGE_NAME_RE = re.compile("^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?$")


def inspect_package_dependencies(package_name, timeout=30):
    package_name = str(package_name or "").strip().lower()
    if not PACKAGE_NAME_RE.fullmatch(package_name):
        raise ValueError("Geçersiz Debian paket adı.")
    sections = []
    success = True
    for title, command in (
        ("DEPENDS", ["apt-cache", "depends", "--", package_name]),
        ("RDEPENDS", ["apt-cache", "rdepends", "--", package_name]),
    ):
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, check=False
        )
        success = success and result.returncode == 0
        sections.append(f"--- {title} ---\n{result.stdout}{result.stderr}")
    return (success, "\n".join(sections)[:100000])
