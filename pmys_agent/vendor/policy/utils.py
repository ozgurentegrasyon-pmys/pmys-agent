import pwd

import grp


def get_username(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def get_groupname(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def get_all_sshd_config_files():
    from pathlib import Path

    root = Path("/etc/ssh")
    paths = [root / "sshd_config", *sorted((root / "sshd_config.d").glob("*.conf"))]
    return [str(path) for path in paths if path.resolve() == path and path.is_file()]


def run_command(cmd, timeout=30):
    import subprocess

    if not isinstance(cmd, list) or not cmd:
        raise ValueError("Geçersiz sistem aracı.")
    if cmd[0] == "sudo":
        cmd = cmd[1:]
    if not cmd or cmd[0] not in TOOLS:
        raise ValueError("Desteklenmeyen sistem aracı.")
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return result.returncode == 0, (result.stdout + result.stderr).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return False, type(exc).__name__


TOOLS = frozenset(
    {
        "aa-enforce",
        "apt-key",
        "gpg",
        "apparmor_status",
        "apt",
        "apt-cache",
        "apt-get",
        "awk",
        "chmod",
        "chown",
        "cp",
        "dpkg",
        "dpkg-query",
        "file",
        "getent",
        "grep",
        "mv",
        "pam-auth-update",
        "ps",
        "sed",
        "service",
        "ssh",
        "ssh-keygen",
        "sshd",
        "stat",
        "systemctl",
        "touch",
    }
)
