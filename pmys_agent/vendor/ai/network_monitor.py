import os
import re
import shutil
import subprocess
import time
import psutil
from .logger import logger

NETWORK_CAPTURE_SECONDS = max(3, int(os.environ.get("NETWORK_CAPTURE_SECONDS", "5")))
NETWORK_MAX_FLOWS = max(1, int(os.environ.get("NETWORK_MAX_FLOWS", "10")))


def get_default_interface():
    try:
        with open("/proc/net/route", "r") as file_handle:
            for line in file_handle.readlines()[1:]:
                parts = line.split()
                if len(parts) < 4:
                    continue
                interface = parts[0]
                destination = parts[1]
                flags = int(parts[3], 16)
                if destination == "00000000" and flags & 2:
                    return interface
    except Exception:
        pass
    try:
        stats = psutil.net_if_stats()
        counters = psutil.net_io_counters(pernic=True)
        candidates = []
        for name, stat in stats.items():
            if name == "lo" or not stat.isup:
                continue
            counter = counters.get(name)
            total_bytes = counter.bytes_sent + counter.bytes_recv if counter else 0
            candidates.append((total_bytes, name))
        if candidates:
            candidates.sort(reverse=True)
            return candidates[0][1]
    except Exception:
        pass
    return None


def get_interface_ips(interface):
    addresses = set()
    try:
        for address in psutil.net_if_addrs().get(interface, []):
            value = address.address
            if not value:
                continue
            value = value.split("%")[0]
            addresses.add(value)
    except Exception:
        pass
    return addresses


def build_connection_map():
    connection_map = {}
    try:
        connections = psutil.net_connections(kind="inet")
    except Exception:
        return connection_map
    for conn in connections:
        try:
            if not conn.laddr:
                continue
            local_ip = conn.laddr.ip if hasattr(conn.laddr, "ip") else conn.laddr[0]
            local_port = conn.laddr.port if hasattr(conn.laddr, "port") else conn.laddr[1]
            remote_ip = None
            remote_port = None
            if conn.raddr:
                remote_ip = conn.raddr.ip if hasattr(conn.raddr, "ip") else conn.raddr[0]
                remote_port = conn.raddr.port if hasattr(conn.raddr, "port") else conn.raddr[1]
            protocol = "tcp" if conn.type == 1 else "udp"
            pid = conn.pid
            process_name = None
            if pid:
                try:
                    process_name = psutil.Process(pid).name()
                except (
                    psutil.NoSuchProcess,
                    psutil.AccessDenied,
                    psutil.ZombieProcess,
                ):
                    process_name = None
            exact_key = (
                protocol,
                str(local_ip),
                int(local_port),
                str(remote_ip) if remote_ip else None,
                int(remote_port) if remote_port else None,
            )
            value = {"pid": pid, "process_name": process_name}
            connection_map[exact_key] = value
            local_key = (protocol, str(local_ip), int(local_port), None, None)
            connection_map[local_key] = value
        except Exception:
            continue
    return connection_map


IPV4_PATTERN = re.compile(
    "(?:\\bIP\\s+|\\bIPv4,\\s+length\\s+\\d+:\\s+)(\\d{1,3}(?:\\.\\d{1,3}){3})\\.(\\d+)\\s+>\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})\\.(\\d+):"
)
IPV6_PATTERN = re.compile(
    "(?:\\bIP6\\s+|\\bIPv6,\\s+length\\s+\\d+:\\s+)(.+?)\\.(\\d+)\\s+>\\s+(.+?)\\.(\\d+):"
)
FRAME_LENGTH_PATTERN = re.compile("\\blength\\s+(\\d+):")
PAYLOAD_LENGTH_PATTERN = re.compile("\\blength\\s+(\\d+)\\b")


def parse_packet_line(line):
    protocol = None
    if " UDP" in line:
        protocol = "udp"
    elif "Flags [" in line or " tcp " in line.lower():
        protocol = "tcp"
    if protocol is None:
        return None
    match = IPV4_PATTERN.search(line)
    if match is None:
        match = IPV6_PATTERN.search(line)
    if match is None:
        return None
    src_ip = match.group(1).split("%")[0]
    src_port = int(match.group(2))
    dst_ip = match.group(3).split("%")[0]
    dst_port = int(match.group(4))
    frame_match = FRAME_LENGTH_PATTERN.search(line)
    if frame_match:
        packet_size = int(frame_match.group(1))
    else:
        payload_matches = PAYLOAD_LENGTH_PATTERN.findall(line)
        packet_size = int(payload_matches[-1]) if payload_matches else 0
    return {
        "protocol": protocol,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "packet_size": max(packet_size, 0),
    }


def resolve_process(connection_maps, protocol, local_ip, local_port, remote_ip, remote_port):
    exact_key = (protocol, local_ip, local_port, remote_ip, remote_port)
    fallback_key = (protocol, local_ip, local_port, None, None)
    for conn_map in connection_maps:
        value = conn_map.get(exact_key)
        if value:
            return value
        value = conn_map.get(fallback_key)
        if value:
            return value
    return {"pid": None, "process_name": None}


def capture_network_flows(interval=NETWORK_CAPTURE_SECONDS):
    tcpdump = shutil.which("tcpdump")
    if not tcpdump:
        logger.error("[NetworkMonitor] tcpdump bulunamadı.")
        return []
    interface = get_default_interface()
    if not interface:
        logger.error("[NetworkMonitor] Aktif ağ interface'i bulunamadı.")
        return []
    local_ips = get_interface_ips(interface)
    if not local_ips:
        logger.error("[NetworkMonitor] Interface IP'si bulunamadı.")
        return []
    connection_map_before = build_connection_map()
    command = [
        tcpdump,
        "-i",
        interface,
        "-nn",
        "-tt",
        "-l",
        "-e",
        "-q",
        "-s",
        "96",
        "tcp or udp",
    ]
    started_at = time.monotonic()
    process = None
    try:
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        try:
            stdout, stderr = process.communicate(timeout=interval)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                stdout, stderr = process.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout, stderr = process.communicate()
    except PermissionError:
        logger.error("[NetworkMonitor] tcpdump capture yetkisi yok.")
        return []
    except Exception as exc:
        logger.error(f"[NetworkMonitor] tcpdump hatası: {exc}")
        return []
    elapsed = max(time.monotonic() - started_at, 0.001)
    connection_map_after = build_connection_map()
    connection_maps = [connection_map_before, connection_map_after]
    flows = {}
    for line in stdout.splitlines():
        packet = parse_packet_line(line)
        if not packet:
            continue
        try:
            packet_timestamp = float(line.split(None, 1)[0])
        except (ValueError, IndexError):
            continue
        src_local = packet["src_ip"] in local_ips
        dst_local = packet["dst_ip"] in local_ips
        if not src_local and (not dst_local):
            continue
        if src_local:
            direction = "out"
            local_ip = packet["src_ip"]
            local_port = packet["src_port"]
            remote_ip = packet["dst_ip"]
            remote_port = packet["dst_port"]
        else:
            direction = "in"
            local_ip = packet["dst_ip"]
            local_port = packet["dst_port"]
            remote_ip = packet["src_ip"]
            remote_port = packet["src_port"]
        flow_key = (packet["protocol"], local_ip, local_port, remote_ip, remote_port)
        flow = flows.setdefault(
            flow_key,
            {
                "protocol": packet["protocol"],
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "out_bytes": 0,
                "in_bytes": 0,
                "out_packets": 0,
                "in_packets": 0,
                "small_out_packets": 0,
                "first_seen": packet_timestamp,
                "last_seen": packet_timestamp,
            },
        )
        packet_size = packet["packet_size"]
        flow["first_seen"] = min(flow["first_seen"], packet_timestamp)
        flow["last_seen"] = max(flow["last_seen"], packet_timestamp)
        if direction == "out":
            flow["out_bytes"] += packet_size
            flow["out_packets"] += 1
            if packet_size <= 200:
                flow["small_out_packets"] += 1
        else:
            flow["in_bytes"] += packet_size
            flow["in_packets"] += 1
    results = []
    for flow in flows.values():
        total_packets = flow["out_packets"] + flow["in_packets"]
        if total_packets < 5:
            continue
        upload_kbps = flow["out_bytes"] / 1024.0 / elapsed
        download_kbps = flow["in_bytes"] / 1024.0 / elapsed
        out_rate = flow["out_packets"] / elapsed
        in_rate = flow["in_packets"] / elapsed
        avg_out_size = flow["out_bytes"] / flow["out_packets"] if flow["out_packets"] > 0 else 0.0
        avg_in_size = flow["in_bytes"] / flow["in_packets"] if flow["in_packets"] > 0 else 0.0
        upload_download_ratio = upload_kbps / max(download_kbps, 0.1)
        small_out_ratio = (
            flow["small_out_packets"] / flow["out_packets"] if flow["out_packets"] > 0 else 0.0
        )
        flow_duration = max(0.0, flow["last_seen"] - flow["first_seen"])
        process_info = resolve_process(
            connection_maps,
            flow["protocol"],
            flow["local_ip"],
            flow["local_port"],
            flow["remote_ip"],
            flow["remote_port"],
        )
        process_name = process_info.get("process_name")
        results.append(
            {
                "interface": interface,
                "protocol": flow["protocol"],
                "local_port": flow["local_port"],
                "remote_ip": flow["remote_ip"],
                "remote_port": flow["remote_port"],
                "pid": process_info.get("pid"),
                "process_name": process_name,
                "process_attribution_available": bool(process_name),
                "upload_kbps": round(upload_kbps, 4),
                "download_kbps": round(download_kbps, 4),
                "out_packet_rate_sec": round(out_rate, 4),
                "in_packet_rate_sec": round(in_rate, 4),
                "avg_out_packet_size": round(avg_out_size, 2),
                "avg_in_packet_size": round(avg_in_size, 2),
                "upload_download_ratio": round(upload_download_ratio, 4),
                "small_out_packet_ratio": round(small_out_ratio, 4),
                "flow_duration_sec": round(flow_duration, 3),
                "protocol_udp": int(flow["protocol"] == "udp"),
                "sample_seconds": round(elapsed, 3),
            }
        )
    results.sort(key=lambda item: item["upload_kbps"] + item["download_kbps"], reverse=True)
    return results[:NETWORK_MAX_FLOWS]


def start_network_monitor(uuid, mq_manager, interval=30):
    logger.info(" Ağ Trafiği Flow Sınıflandırma servisi başlatıldı.")
    while not mq_manager.stop_event.is_set():
        try:
            flows = capture_network_flows()
            for stats in flows:
                message = {
                    "uuid": uuid,
                    "action": "network_traffic_classify",
                    "details": stats,
                    "timestamp": time.time(),
                }
                mq_manager.publish("client_status", message)
            if flows:
                logger.info(f" {len(flows)} gerçek network flow ML analizi için gönderildi.")
        except Exception as exc:
            logger.error(f"Network Monitor Hatası: {exc}")
        mq_manager.stop_event.wait(interval)
