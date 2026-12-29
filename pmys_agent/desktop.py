import json
import os
import pwd
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager, suppress
from pathlib import Path
from urllib.parse import urlsplit

from .transport import PANEL_CERTIFICATES, panel_certificate

X0VNC = Path("/opt/pmys-agent/vnc/bin/pmys-x0vnc")
CERTIFICATES = PANEL_CERTIFICATES


def endpoint(server):
    address = urlsplit(server)
    if (
        not address.hostname
        or address.username
        or address.password
        or address.query
        or address.fragment
    ):
        return None
    if address.scheme == "https":
        return "wss://" + address.netloc + address.path.rstrip(
            "/"
        ) + "/api/vnc/agent", ssl.create_default_context(cafile=panel_certificate(server))
    if address.scheme == "http":
        trust = next((p for p in CERTIFICATES if p.is_file()), None)
        if trust:
            host = address.hostname
            if ":" in host:
                host = "[" + host + "]"
            return "wss://" + host + ":8443/api/vnc/agent", ssl.create_default_context(
                cafile=str(trust)
            )
    return None


def loginctl(*args):
    return subprocess.check_output(
        ["/usr/bin/loginctl", *args],
        timeout=3,
        text=True,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    ).strip()


def desktop(sid=None):
    try:
        if sid is None:
            sid = loginctl("show-seat", "seat0", "-p", "ActiveSession", "--value")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", sid):
            return None
        values = dict(
            s.split("=", 1) for s in loginctl("show-session", sid, "--all").splitlines() if "=" in s
        )
        required = {
            "Class": "user",
            "Type": "x11",
            "Active": "yes",
            "Remote": "no",
            "LockedHint": "no",
            "Seat": "seat0",
        }
        if any(values.get(k) != v for k, v in required.items()):
            return None
        uid = int(values["User"])
        if (
            uid < 1000
            or uid == 65534
            or not re.fullmatch(r":[0-9]{1,3}(?:\.0)?", values["Display"])
        ):
            return None
        return sid, uid, values["Display"]
    except (KeyError, ValueError, OSError, subprocess.SubprocessError):
        return None


@contextmanager
def application(command, user, display):
    env = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "DISPLAY": display,
        "USER": user.pw_name,
        "LOGNAME": user.pw_name,
        "HOME": user.pw_dir,
        "XAUTHORITY": user.pw_dir + "/.Xauthority",
        "GDK_BACKEND": "x11",
        "XDG_RUNTIME_DIR": f"/run/user/{user.pw_uid}",
    }
    process = subprocess.Popen(
        command,
        cwd=user.pw_dir,
        user=user.pw_uid,
        group=user.pw_gid,
        extra_groups=[],
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        umask=0o077,
    )
    try:
        yield process
    finally:
        process.stdin.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        process.stdout.close()


def relay(channel, stream, active, stop):
    finished = threading.Event()

    def transmit():
        try:
            while not finished.is_set():
                data = stream.recv(65536)
                if not data:
                    break
                channel.send(data)
        except Exception:
            pass
        finally:
            finished.set()

    sender = threading.Thread(target=transmit, name="pmys-vnc-screen", daemon=True)
    sender.start()
    try:
        while not finished.is_set() and not stop.is_set() and active():
            try:
                data = channel.recv(timeout=0.2)
            except TimeoutError:
                continue
            if not isinstance(data, bytes) or not data:
                return
            stream.sendall(data)
    finally:
        finished.set()
        with suppress(OSError):
            stream.shutdown(socket.SHUT_RDWR)
        sender.join(timeout=1)


def server_command(display, path, *, view_only=True):
    control = 0 if view_only else 1
    return [
        str(X0VNC),
        "-display",
        display,
        "-rfbport",
        "-1",
        "-rfbunixpath",
        path,
        "-rfbunixmode",
        "0600",
        "-SecurityTypes",
        "None",
        "-NeverShared",
        "-DisconnectClients=0",
        "-AcceptCutText=0",
        "-SendCutText=0",
        "-SetPrimary=0",
        "-SendPrimary=0",
        "-AcceptSetDesktopSize=0",
        f"-AcceptKeyEvents={control}",
        f"-AcceptPointerEvents={control}",
        "-MaxConnectionTime",
        "900",
    ]


def request(channel, operator, hostname, stop):
    import select

    session = desktop()
    if not session:
        channel.send("no_desktop")
        return
    sid, uid, display = session
    user = pwd.getpwuid(uid)
    dialog = [
        sys.executable,
        "-I",
        "-B",
        str(Path(__file__).with_name("consent.py")),
        "--operator",
        operator,
        "--host",
        hostname,
        "--session",
        sid,
    ]
    with ExitStack() as stack:
        prompt = stack.enter_context(application(dialog, user, display))
        channel.send("pending")
        deadline = time.monotonic() + 32
        while not stop.is_set() and time.monotonic() < deadline:
            if desktop(sid) != session:
                channel.send("no_desktop")
                return
            if select.select([prompt.stdout], [], [], 0.4)[0]:
                answer = prompt.stdout.readline(32).strip()
                if answer not in (b"accept", b"view_only"):
                    channel.send(
                        answer.decode() if answer in (b"reject", b"timeout") else "unavailable"
                    )
                    return
                break
            try:
                channel.recv(timeout=0)
                return
            except TimeoutError:
                pass
        else:
            channel.send("timeout")
            return
        if prompt.poll() is not None or desktop(sid) != session or stop.is_set():
            return
        folder = stack.enter_context(tempfile.TemporaryDirectory(prefix="pmys-vnc-", dir="/run"))
        os.chown(folder, uid, user.pw_gid)
        path = os.path.join(folder, "display.sock")
        view_only = answer == b"view_only"
        command = server_command(display, path, view_only=view_only)
        server = stack.enter_context(application(command, user, display))
        stream = stack.enter_context(socket.socket(socket.AF_UNIX))
        for _ in range(60):
            if server.poll() is not None or prompt.poll() is not None or stop.is_set():
                channel.send("unavailable")
                return
            if os.path.exists(path):
                break
            time.sleep(0.05)
        stream.connect(path)
        pid, owner, _ = struct.unpack(
            "3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        if (
            owner != uid
            or pid != server.pid
            or desktop(sid) != session
            or prompt.poll() is not None
        ):
            channel.send("unavailable")
            return
        channel.send("view_only" if view_only else "ready")
        if channel.recv(timeout=6) != "start":
            return
        deadline = time.monotonic() + 900
        last_check = 0

        def active():
            nonlocal last_check
            now = time.monotonic()
            if prompt.poll() is not None or server.poll() is not None or now >= deadline:
                return False
            if now - last_check >= 0.6:
                last_check = now
                return desktop(sid) == session
            return True

        relay(channel, stream, active, stop)
        expired = time.monotonic() >= deadline
        if (
            not expired
            and prompt.poll() is not None
            and select.select([prompt.stdout], [], [], 0)[0]
        ):
            expired = prompt.stdout.readline(32).strip() == b"timeout"
        if expired:
            channel.close(code=4008)


def run(transport, stop, logger):
    if not X0VNC.is_file():
        return
    from websockets.sync.client import connect
    from websockets.exceptions import ConnectionClosed

    delay = 1
    while not stop.is_set():
        pause = delay
        try:
            target = endpoint(transport.server_url)
            if not target:
                return
            url, context = target
            with connect(
                url,
                ssl=context,
                proxy=None,
                additional_headers={"Authorization": "Bearer " + transport.token},
                compression=None,
                max_size=65536,
                open_timeout=5,
                close_timeout=2,
                max_queue=8,
            ) as channel:
                while not stop.is_set():
                    try:
                        raw = channel.recv(timeout=1)
                    except TimeoutError:
                        delay = pause = 1
                        continue
                    operator = json.loads(raw)["operator"]
                    if not isinstance(operator, str) or not re.fullmatch(
                        r"[A-Za-z0-9_.-]{1,64}", operator
                    ):
                        break
                    delay = 1
                    pause = 0.25
                    request(channel, operator, urlsplit(url).hostname, stop)
                    break
        except ConnectionClosed:
            if pause >= 1:
                delay = min(delay * 2, 60)
        except Exception as error:
            logger.warning("Masaüstü paylaşımı kullanılamıyor (%s).", type(error).__name__)
            delay = min(delay * 2, 60)
        stop.wait(pause)
