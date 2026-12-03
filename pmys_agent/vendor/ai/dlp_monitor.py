import ipaddress
import re
import socket
import subprocess
import time
import pwd
import psutil
from .logger import logger
from .utils import get_logged_in_user

last_bytes_acked = {}
BYTES_ACKED_PATTERN = re.compile("\\bbytes_acked:(\\d+)\\b")
PROCESS_PID_PATTERN = re.compile("\\bpid=(\\d+)\\b")
UID_PATTERN = re.compile("\\buid:(\\d+)\\b")


def parse_endpoint(endpoint):
    try:
        endpoint = endpoint.strip()
        if endpoint.startswith("["):
            match = re.match("^\\[(.+)\\]:(\\d+)$", endpoint)
            if not match:
                return (None, None)
            ip = match.group(1)
            port = int(match.group(2))
            return (ip, port)
        if ":" not in endpoint:
            return (None, None)
        ip, port = endpoint.rsplit(":", 1)
        return (ip, int(port))
    except (ValueError, TypeError):
        return (None, None)


def classify_ip(ip):
    try:
        clean_ip = ip.split("%", 1)[0]
        address = ipaddress.ip_address(clean_ip)
        return {
            "valid": True,
            "is_external": 1 if address.is_global else 0,
            "is_loopback": address.is_loopback,
        }
    except ValueError:
        return {"valid": False, "is_external": 0, "is_loopback": False}


def read_tcp_connections():
    try:
        result = subprocess.run(
            ["ss", "-tinpeH", "state", "established"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if result.returncode != 0:
            logger.warning(f"[DLP Monitor] ss komutu başarısız: {result.stderr.strip()}")
            return []
        output = result.stdout
    except FileNotFoundError:
        logger.error("[DLP Monitor] 'ss' komutu bulunamadı. iproute2 paketi kurulu olmalıdır.")
        return []
    except subprocess.TimeoutExpired:
        logger.warning("[DLP Monitor] ss komutu zaman aşımına uğradı.")
        return []
    except Exception as e:
        logger.error(f"[DLP Monitor] ss çalıştırma hatası: {e}")
        return []
    connections = []
    current = None
    for raw_line in output.splitlines():
        if not raw_line.strip():
            continue
        if not raw_line[0].isspace():
            if current:
                connections.append(current)
            current = {"connection_line": raw_line.strip(), "stats_lines": []}
        elif current:
            current["stats_lines"].append(raw_line.strip())
    if current:
        connections.append(current)
    return connections


def get_large_data_transfers(excluded_endpoints=None):
    if excluded_endpoints is None:
        excluded_endpoints = set()
    transfers = []
    listening_ports = get_listening_tcp_ports()
    current_connection_keys = set()
    try:
        connections = read_tcp_connections()
        for connection in connections:
            conn_line = connection["connection_line"]
            stat_text = " ".join(connection["stats_lines"])
            local_endpoint, remote_endpoint = extract_endpoints(conn_line)
            if local_endpoint is None or remote_endpoint is None:
                continue
            local_ip, local_port = parse_endpoint(local_endpoint)
            if local_ip is None:
                continue
            dst_ip, dst_port = parse_endpoint(remote_endpoint)
            if dst_ip is None:
                continue
            direction = get_connection_direction(local_port, listening_ports)
            clean_dst_ip = dst_ip.split("%", 1)[0]
            if (clean_dst_ip, int(dst_port)) in excluded_endpoints:
                continue
            ip_info = classify_ip(dst_ip)
            if not ip_info["valid"]:
                continue
            if ip_info["is_loopback"]:
                continue
            bytes_match = BYTES_ACKED_PATTERN.search(stat_text)
            if not bytes_match:
                continue
            total_bytes_acked = int(bytes_match.group(1))
            connection_key = f"{local_endpoint}->{remote_endpoint}"
            current_connection_keys.add(connection_key)
            previous_bytes = last_bytes_acked.get(connection_key)
            last_bytes_acked[connection_key] = total_bytes_acked
            if previous_bytes is None:
                continue
            interval_bytes = total_bytes_acked - previous_bytes
            if interval_bytes <= 0:
                continue
            transfer_mb = interval_bytes / (1024 * 1024)
            username = get_socket_username(conn_line, peer_ip=dst_ip)
            transfers.append(
                {
                    "username": username,
                    "dst_ip": dst_ip,
                    "dst_port": int(dst_port),
                    "local_ip": local_ip,
                    "local_port": int(local_port),
                    "direction": direction,
                    "is_external": ip_info["is_external"],
                    "transfer_mb": float(transfer_mb),
                    "hour": time.localtime().tm_hour,
                }
            )
        stale_keys = set(last_bytes_acked.keys()) - current_connection_keys
        for key in stale_keys:
            last_bytes_acked.pop(key, None)
    except Exception as e:
        logger.error(f"[DLP Monitor] Veri toplama hatası: {e}")
    return transfers


def aggregate_transfers(collected_transfers, min_transfer_mb=0.1):
    buckets = {}
    for transfer in collected_transfers:
        key = (
            transfer["username"],
            transfer["dst_ip"],
            transfer["dst_port"],
            transfer["is_external"],
            transfer["direction"],
        )
        if key not in buckets:
            buckets[key] = {
                "username": transfer["username"],
                "dst_ip": transfer["dst_ip"],
                "dst_port": transfer["dst_port"],
                "local_ip": transfer["local_ip"],
                "local_port": transfer["local_port"],
                "direction": transfer["direction"],
                "is_external": transfer["is_external"],
                "transfer_mb": 0.0,
                "observation_count": 0,
                "hour": transfer["hour"],
            }
        buckets[key]["transfer_mb"] += transfer["transfer_mb"]
        buckets[key]["observation_count"] += 1
    results = []
    for data in buckets.values():
        if data["transfer_mb"] < min_transfer_mb:
            continue
        data["transfer_mb"] = round(data["transfer_mb"], 3)
        results.append(data)
    return results


def start_dlp_monitor(uuid, mq_manager, interval=60, sample_interval=5, min_transfer_mb=0.1):
    logger.info(
        f" Ağ Veri Sızıntısı (DLP) İzleme servisi başlatıldı. Pencere={interval}s, örnekleme={sample_interval}s"
    )
    excluded_endpoints = get_pmys_broker_endpoints(mq_manager)
    if excluded_endpoints:
        logger.info(
            f"[DLP Monitor] PMYS kontrol trafiği DLP analizinden hariç: {excluded_endpoints}"
        )
    while not mq_manager.stop_event.is_set():
        try:
            window_start = time.time()
            monotonic_start = time.monotonic()
            collected_transfers = []
            while time.monotonic() - monotonic_start < interval:
                transfers = get_large_data_transfers(excluded_endpoints=excluded_endpoints)
                if transfers:
                    collected_transfers.extend(transfers)
                elapsed = time.monotonic() - monotonic_start
                remaining = interval - elapsed
                if remaining <= 0:
                    break
                mq_manager.stop_event.wait(min(sample_interval, remaining))
            aggregated = aggregate_transfers(collected_transfers, min_transfer_mb=min_transfer_mb)
            window_end = time.time()
            if aggregated:
                message = {
                    "uuid": uuid,
                    "action": "dlp_anomaly_check",
                    "details": aggregated,
                    "timestamp": str(window_end),
                    "window": {
                        "start": window_start,
                        "end": window_end,
                        "seconds": round(window_end - window_start, 2),
                        "sample_interval": sample_interval,
                    },
                }
                success = mq_manager.publish("client_status", message)
                if success:
                    total_mb = sum((item["transfer_mb"] for item in aggregated))
                    external_count = sum((1 for item in aggregated if item["is_external"] == 1))
                    logger.info(
                        f" DLP pencere verisi gönderildi: {len(aggregated)} hedef, {round(total_mb, 2)} MB, {external_count} dış hedef."
                    )
                else:
                    logger.warning("[DLP Monitor] RabbitMQ gönderimi başarısız.")
        except Exception as e:
            logger.error(f"[DLP Monitor] Ana döngü hatası: {e}")
            mq_manager.stop_event.wait(5)


def extract_endpoints(conn_line):
    parts = conn_line.split()
    if not parts:
        return (None, None)
    if parts[0].upper() in {"ESTAB", "ESTABLISHED"}:
        if len(parts) < 5:
            return (None, None)
        return (parts[3], parts[4])
    if len(parts) < 4:
        return (None, None)
    return (parts[2], parts[3])


def get_socket_username(conn_line, peer_ip=None):
    pid_match = PROCESS_PID_PATTERN.search(conn_line)
    if pid_match:
        try:
            pid = int(pid_match.group(1))
            username = psutil.Process(pid).username()
            if username:
                return username
        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
            ValueError,
        ):
            pass
        except Exception as e:
            logger.debug(f"[DLP Monitor] PID kullanıcı tespit hatası: {e}")
    uid_match = UID_PATTERN.search(conn_line)
    if uid_match:
        try:
            uid = int(uid_match.group(1))
            username = pwd.getpwuid(uid).pw_name
            if username:
                return username
        except (KeyError, ValueError):
            pass
        except Exception as e:
            logger.debug(f"[DLP Monitor] UID kullanıcı tespit hatası: {e}")
    session_username = get_session_username_by_peer_ip(peer_ip)
    if session_username:
        return session_username
    try:
        logged_user = get_logged_in_user()
        if logged_user:
            return logged_user
    except Exception:
        pass
    return "unknown"


def get_pmys_broker_endpoints(mq_manager):
    endpoints = set()
    try:
        params = mq_manager.conn_params
        broker_host = params.host
        broker_port = int(params.port)
        addresses = socket.getaddrinfo(broker_host, broker_port, type=socket.SOCK_STREAM)
        for address in addresses:
            broker_ip = address[4][0]
            broker_ip = broker_ip.split("%", 1)[0]
            endpoints.add((broker_ip, broker_port))
    except Exception as e:
        logger.warning(f"[DLP Monitor] RabbitMQ endpoint tespit edilemedi: {e}")
    return endpoints


def get_listening_tcp_ports():
    ports = set()
    try:
        connections = psutil.net_connections(kind="tcp")
        for conn in connections:
            if conn.status == psutil.CONN_LISTEN and conn.laddr:
                ports.add(int(conn.laddr.port))
    except Exception as e:
        logger.warning(f"[DLP Monitor] Listening portlar okunamadı: {e}")
    return ports


def get_connection_direction(local_port, listening_ports):
    if local_port in listening_ports:
        return "inbound"
    return "outbound"


def get_session_username_by_peer_ip(peer_ip):
    if not peer_ip:
        return None
    try:
        result = subprocess.run(["who"], capture_output=True, text=True, timeout=5, check=False)
        if result.returncode != 0:
            return None
        for line in result.stdout.splitlines():
            parts = line.split()
            if not parts:
                continue
            username = parts[0]
            match = re.search("\\(([^)]+)\\)", line)
            if not match:
                continue
            session_ip = match.group(1)
            if session_ip == peer_ip:
                return username
    except Exception as e:
        logger.debug(f"[DLP Monitor] who kullanıcı eşleştirme hatası: {e}")
    return None
