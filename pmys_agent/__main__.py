import argparse
import getpass
import json
import logging
import os
import signal
import tempfile
import hashlib
import uuid
from contextlib import contextmanager
from pathlib import Path
from . import inventory
from .dependencies import Dependencies
from .runtime import Runtime
from .state import State
from .transport import Transport


def write_configuration(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


@contextmanager
def exclusive(directory):
    import fcntl

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    with (directory / "agent.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError("Başka bir PMYS ajan işlemi bu veri dizinini kullanıyor.") from error
        yield


def enroll(arguments):
    config = Path(arguments.config)
    if config.exists() and not arguments.replace:
        raise ValueError(
            "Bu ajan zaten kayıtlı. Yeniden kaydetmek için --replace seçeneğini kullanın."
        )
    directory = Path(arguments.data_dir)
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    key = (
        Path(arguments.key_file).read_text(encoding="utf-8").strip()
        if arguments.key_file
        else getpass.getpass("PMYS kayıt anahtarı: ")
    )
    state = State(directory)
    if config.exists():
        previous = json.loads(config.read_text(encoding="utf-8"))
        state.bind(previous["server_url"], previous["device_id"], allow_switch=True)
    state.check_server_switch(arguments.server)
    fingerprint = hashlib.sha256(key.encode()).hexdigest()
    receipt = state.get("enrollment_request")
    if (
        not receipt
        or receipt.get("key_hash") != fingerprint
        or receipt.get("server_url") != arguments.server.rstrip("/")
    ):
        receipt = {
            "key_hash": fingerprint,
            "server_url": arguments.server.rstrip("/"),
            "request_id": str(uuid.uuid4()),
        }
        state.put("enrollment_request", receipt)
    details = inventory.collect(directory)
    response = Transport(arguments.server).request(
        "POST",
        "/api/agent/enroll",
        json={
            "enrollment_key": key,
            "machine_id": details["machine_id"],
            "inventory": details,
            "request_id": receipt["request_id"],
        },
    )
    value = {
        "server_url": arguments.server.rstrip("/"),
        "device_id": response["device_id"],
        "token": response["token"],
        "modules": response.get("modules", []),
        "data_dir": str(directory),
    }
    state.bind(value["server_url"], value["device_id"], allow_switch=True)
    write_configuration(config, value)
    state.put("modules", value["modules"])
    state.put("enrollment_request", None)
    print("Ajan PMYS sunucusuna kaydedildi.")


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(
        prog="pmys-agent", description="PMYS istemci ajanını kaydedin, hazırlayın veya çalıştırın."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    registration = commands.add_parser("enroll", help="İstemciyi PMYS sunucusuna kaydeder.")
    registration.add_argument(
        "--server", required=True, help="PMYS sunucusunun HTTP veya HTTPS adresi."
    )
    registration.add_argument("--key-file", help="Kayıt anahtarını içeren dosya.")
    registration.add_argument("--replace", action="store_true", help="Mevcut ajan kaydını yeniler.")
    registration.add_argument(
        "--data-dir", default="/var/lib/pmys-agent", help="Ajanın yerel verilerini sakladığı dizin."
    )
    registration.add_argument(
        "--config", default="/etc/pmys-agent/config.json", help="Ajan yapılandırma dosyasının yolu."
    )
    for name, description in (
        ("run", "Ajan hizmetini çalıştırır."),
        ("prepare", "Atanan modüllerin bağımlılıklarını kurar."),
    ):
        command = commands.add_parser(name, help=description)
        command.add_argument(
            "--config",
            default="/etc/pmys-agent/config.json",
            help="Ajan yapılandırma dosyasının yolu.",
        )
    arguments = parser.parse_args()
    if arguments.command == "enroll":
        with exclusive(arguments.data_dir):
            enroll(arguments)
        return
    config = json.loads(Path(arguments.config).read_text(encoding="utf-8"))
    directory = Path(config.get("data_dir", "/var/lib/pmys-agent"))
    directory.mkdir(parents=True, exist_ok=True)
    with exclusive(directory):
        if arguments.command == "prepare":
            state = State(directory)
            dependencies = Dependencies(state, logging.getLogger("pmys-agent"))
            for module in state.get("modules", config.get("modules", [])):
                dependencies.ensure(module)
            return
        runtime = Runtime(config)

        def stop(signum, frame):
            runtime.cancel_event.set()
            runtime.stop_event.set()

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        runtime.run()


if __name__ == "__main__":
    main()
