import subprocess
import secrets
import string


def _run(cmd, input_text=None):
    return subprocess.run(
        cmd,
        input=input_text.encode() if isinstance(input_text, str) else input_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
        timeout=30,
    )


def password_is_active(username):
    result = _run(["passwd", "-S", username])
    fields = result.stdout.decode(errors="replace").split()
    return (
        result.returncode == 0
        and len(fields) >= 2
        and fields[0] == username
        and fields[1] == "P"
    )


def set_password(username: str, password: str):
    r = _run(["chpasswd"], input_text=f"{username}:{password}\n")
    if r.returncode != 0:
        raise RuntimeError(f"chpasswd failed: {r.stdout.decode(errors='ignore')}")


def set_password_age(username: str, rotation_days: int, enforce_max_age: bool):
    if enforce_max_age and rotation_days and (rotation_days > 0):
        result = _run(["chage", "-M", str(rotation_days), username])
        if result.returncode:
            raise RuntimeError("Password age policy could not be applied")


def generate_password(
    length=16, use_upper=True, use_lower=True, use_digits=True, use_symbols=True
):
    pools, must = ([], [])
    if use_upper:
        pools.append(string.ascii_uppercase)
        must.append(secrets.choice(string.ascii_uppercase))
    if use_lower:
        pools.append(string.ascii_lowercase)
        must.append(secrets.choice(string.ascii_lowercase))
    if use_digits:
        pools.append(string.digits)
        must.append(secrets.choice(string.digits))
    if use_symbols:
        syms = "!@#$%^&*()-_=+[]{}:,.?"
        pools.append(syms)
        must.append(secrets.choice(syms))
    if not pools:
        pools = [string.ascii_lowercase]
        must = [secrets.choice(string.ascii_lowercase)]
    allchars = "".join(pools)
    pw = must[:]
    while len(pw) < max(1, int(length or 16)):
        pw.append(secrets.choice(allchars))
    for i in range(len(pw) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        pw[i], pw[j] = (pw[j], pw[i])
    return "".join(pw)
