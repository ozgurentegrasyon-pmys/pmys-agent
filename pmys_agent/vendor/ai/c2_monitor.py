import ipaddress
import os
import socket
import statistics
import time
import psutil
from .logger import logger

C2_SAMPLE_INTERVAL = max(1, int(os.environ.get("C2_SAMPLE_INTERVAL", "5")))


def _ignored_ips():
    raw = os.environ.get("C2_IGNORE_IPS", "")
    return {item.strip() for item in raw.split(",") if item.strip()}


def classify_destination_ip(ip_string):
    try:
        ip_obj = ipaddress.ip_address(ip_string)
        if (
            ip_obj.is_loopback
            or ip_obj.is_unspecified
            or ip_obj.is_multicast
            or ip_obj.is_link_local
        ):
            return None
        is_internal = bool(ip_obj.is_private)
        if ip_obj.version == 4:
            subnet = str(ipaddress.ip_network(f"{ip_string}/24", strict=False))
        else:
            subnet = str(ipaddress.ip_network(f"{ip_string}/64", strict=False))
        return {
            "ip_version": ip_obj.version,
            "is_external": int(not is_internal),
            "subnet": subnet,
        }
    except ValueError:
        return None


def get_network_snapshot():
    snapshot = []
    ignored = _ignored_ips()
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, psutil.Error) as exc:
        logger.warning(f"[C2Monitor] Socket bilgisi okunamadı: {exc}")
        return snapshot
    for conn in connections:
        try:
            if not conn.raddr:
                continue
            dst_ip = str(conn.raddr.ip)
            dst_port = int(conn.raddr.port)
            if dst_ip in ignored:
                continue
            ip_info = classify_destination_ip(dst_ip)
            if not ip_info:
                continue
            if conn.type == socket.SOCK_STREAM:
                protocol = "tcp"
                if conn.status != psutil.CONN_ESTABLISHED:
                    continue
            elif conn.type == socket.SOCK_DGRAM:
                protocol = "udp"
            else:
                continue
            local_port = 0
            if conn.laddr:
                try:
                    local_port = int(conn.laddr.port)
                except Exception:
                    local_port = 0
            snapshot.append(
                {
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "subnet": ip_info["subnet"],
                    "ip_version": ip_info["ip_version"],
                    "is_external": ip_info["is_external"],
                    "protocol": protocol,
                    "local_port": local_port,
                    "pid": int(conn.pid) if conn.pid else None,
                }
            )
        except Exception:
            continue
    return snapshot


def collect_c2_window(window_seconds=60, sample_interval=5):
    window_seconds = max(sample_interval, int(window_seconds))
    sample_interval = max(1, int(sample_interval))
    aggregates = {}
    window_start = time.monotonic()
    total_samples = 0
    while True:
        elapsed = time.monotonic() - window_start
        if total_samples > 0 and elapsed >= window_seconds:
            break
        snapshot = get_network_snapshot()
        total_samples += 1
        sample_time = time.monotonic() - window_start
        snapshot_groups = {}
        for conn in snapshot:
            key = (conn["dst_ip"], conn["dst_port"], conn["protocol"])
            group = snapshot_groups.setdefault(key, [])
            group.append(conn)
        for key, conns in snapshot_groups.items():
            example = conns[0]
            agg = aggregates.setdefault(
                key,
                {
                    "dst_ip": example["dst_ip"],
                    "dst_port": example["dst_port"],
                    "subnet": example["subnet"],
                    "ip_version": example["ip_version"],
                    "is_external": example["is_external"],
                    "protocol": example["protocol"],
                    "samples_seen": 0,
                    "connection_observations": 0,
                    "local_ports": set(),
                    "pids": set(),
                    "observation_times": [],
                },
            )
            agg["samples_seen"] += 1
            agg["connection_observations"] += len(conns)
            agg["observation_times"].append(sample_time)
            for conn in conns:
                local_port = conn.get("local_port")
                if local_port:
                    agg["local_ports"].add(local_port)
                pid = conn.get("pid")
                if pid:
                    agg["pids"].add(pid)
        remaining = window_seconds - (time.monotonic() - window_start)
        if remaining <= 0:
            break
        time.sleep(min(sample_interval, remaining))
    results = []
    for agg in aggregates.values():
        observation_times = agg["observation_times"]
        gaps = []
        for index in range(1, len(observation_times)):
            gaps.append(observation_times[index] - observation_times[index - 1])
        if gaps:
            mean_gap_seconds = sum(gaps) / len(gaps)
            if len(gaps) >= 2:
                gap_std_seconds = statistics.pstdev(gaps)
            else:
                gap_std_seconds = 0.0
        else:
            mean_gap_seconds = 0.0
            gap_std_seconds = 0.0
        persistence_ratio = agg["samples_seen"] / total_samples if total_samples else 0.0
        results.append(
            {
                "dst_ip": agg["dst_ip"],
                "dst_port": agg["dst_port"],
                "subnet": agg["subnet"],
                "ip_version": agg["ip_version"],
                "is_external": agg["is_external"],
                "protocol": agg["protocol"],
                "samples_seen": agg["samples_seen"],
                "total_samples": total_samples,
                "connection_observations_60s": agg["connection_observations"],
                "persistence_ratio_60s": round(persistence_ratio, 4),
                "unique_local_ports_60s": len(agg["local_ports"]),
                "unique_pids_60s": len(agg["pids"]),
                "mean_gap_seconds": round(mean_gap_seconds, 3),
                "gap_std_seconds": round(gap_std_seconds, 3),
                "window_seconds": window_seconds,
            }
        )
    return results


def start_c2_monitor(uuid, mq_manager, interval=60):
    logger.info(" Botnet/C2 Trafik İzleme servisi başlatıldı.")
    while not mq_manager.stop_event.is_set():
        try:
            connections = collect_c2_window(
                window_seconds=interval, sample_interval=C2_SAMPLE_INTERVAL
            )
            if connections:
                message = {
                    "uuid": uuid,
                    "action": "c2_anomaly_check",
                    "details": connections,
                    "timestamp": time.time(),
                }
                mq_manager.publish("client_status", message)
                logger.info(
                    f" {len(connections)} network destination davranışı C2 analizine gönderildi."
                )
        except Exception as e:
            logger.error(f"C2 Monitor Hatası: {e}")
