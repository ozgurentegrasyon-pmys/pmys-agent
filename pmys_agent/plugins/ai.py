import importlib
import json
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from contextlib import contextmanager
from types import SimpleNamespace
from urllib.parse import urlparse


TELEMETRY_ACTIONS = frozenset(
    (
        "app_usage_data",
        "crash_prediction_check",
        "disk_failure_predict",
        "disk_forecast_check",
        "dlp_anomaly_check",
        "hardware_utilization_check",
        "network_traffic_classify",
        "oom_intervention_request",
        "process_telemetry",
        "ransomware_check",
        "rootkit_check",
        "security_audit",
        "service_loop_check",
        "ssh_anomaly_check",
        "swappiness_check",
        "system_anomaly_check",
        "user_activity",
    )
)


class EventQueue:
    def __init__(self, directory, server_url):
        self.stop_event = threading.Event()
        self.cleanups = []
        self.path = Path(directory) / "telemetry-public-v1.sqlite3"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        endpoint = urlparse(server_url)
        self.conn_params = SimpleNamespace(
            host=endpoint.hostname,
            port=endpoint.port or (443 if endpoint.scheme == "https" else 80),
        )
        with self.connect() as database:
            database.execute(
                "CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, payload TEXT NOT NULL, created REAL NOT NULL)"
            )
        os.chmod(self.path, 0o600)

    @contextmanager
    def connect(self):
        database = sqlite3.connect(self.path, timeout=30)
        try:
            with database:
                yield database
        finally:
            database.close()

    def publish(self, routing_key, message):
        if self.stop_event.is_set() or message.get("action") not in TELEMETRY_ACTIONS:
            return False
        serialized = json.dumps(message, ensure_ascii=False, allow_nan=False)
        with self.connect() as database:
            database.execute(
                "INSERT INTO events VALUES (?, ?, ?)",
                (str(uuid.uuid4()), serialized, time.time()),
            )
        return True

    def collect(self):
        with self.connect() as database:
            rows = database.execute(
                "SELECT id, payload FROM events ORDER BY created LIMIT 100"
            ).fetchall()
        batch = []
        size = 0
        for event_id, serialized in rows:
            payload = json.loads(serialized)
            if payload.get("action") not in TELEMETRY_ACTIONS:
                self.acknowledge([{"id": event_id}])
                continue
            if batch and size + len(serialized.encode("utf-8")) > 4 * 1024 * 1024:
                break
            batch.append({"id": event_id, "payload": payload})
            size += len(serialized.encode("utf-8"))
        return batch

    def acknowledge(self, events):
        with self.connect() as database:
            database.executemany(
                "DELETE FROM events WHERE id = ?",
                [(str(event["id"]),) for event in events],
            )

    def close(self):
        self.stop_event.set()
        for cleanup in self.cleanups:
            cleanup()


class Plugin:
    monitors = (
        ("activity_service", "start_activity_monitor", 300),
        ("app_cleaner_service", "start_app_cleaner_service", 86400),
        ("service_monitor", "start_service_monitor", 30),
        ("auth_monitor", "start_auth_monitor", 60),
        ("dlp_monitor", "start_dlp_monitor", 60),
        ("c2_monitor", "start_c2_monitor", 60),
        ("metrics_monitor", "start_metrics_monitor", 60),
        ("crash_monitor", "start_crash_monitor", 60),
        ("energy_monitor", "start_energy_monitor", 300),
        ("ransomware_monitor", "start_ransomware_monitor", 10),
        ("oom_monitor", "start_oom_monitor", 20),
        ("swap_monitor", "start_swap_monitor", 20),
        ("disk_monitor", "start_disk_monitor", 30),
        ("rootkit_monitor", "start_rootkit_monitor", 30),
        ("disk_health_monitor", "start_disk_health_monitor", 120),
        ("network_monitor", "start_network_monitor", 30),
    )

    def __init__(self, context):
        self.context = context
        self.directory = Path(context.data_dir) / "ai"
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.queue = EventQueue(self.directory, context.server_url)
        self.started = False
        self.lock = threading.Lock()
        self.last_process_snapshot = -60
        self.last_audit = -3600

    def module(self, name):
        return importlib.import_module("pmys_agent.vendor.ai." + name)

    def start(self):
        with self.lock:
            if self.started:
                return
            for name, function, interval in self.monitors:
                if self.queue.stop_event.is_set():
                    break
                try:
                    target = getattr(self.module(name), function)
                    threading.Thread(
                        target=target,
                        args=(self.context.device_id, self.queue, interval),
                        name="ai-" + name,
                        daemon=True,
                    ).start()
                except Exception:
                    self.context.logger.exception("AI monitor could not start: %s", name)
            self.started = True

    def security_audit(self):
        utils = self.module("utils")
        return {
            "configs": utils.get_security_configs(),
            "patches": utils.get_pending_updates(),
        }

    def collect(self):
        if self.queue.stop_event.is_set():
            return {}
        self.start()
        current = time.monotonic()
        if current - self.last_process_snapshot >= 60:
            processes = self.module("zombie_detector").build_process_telemetry_snapshot()
            self.queue.publish(
                "client_status",
                {
                    "action": "process_telemetry",
                    "details": {
                        "processes": processes,
                        "process_count": len(processes),
                        "sample_interval_sec": 60,
                    },
                },
            )
            self.last_process_snapshot = current
        if current - self.last_audit >= 3600:
            self.queue.publish(
                "client_status", {"action": "security_audit", **self.security_audit()}
            )
            self.last_audit = current
        return {
            "stats": {
                **self.module("utils").get_real_system_stats(),
                "agent_actions": ["apply_policy", "package_dependency_check", "security_audit"],
            },
            "events": self.queue.collect(),
        }

    def acknowledge(self, telemetry):
        self.queue.acknowledge(telemetry.get("events", []))

    def close(self):
        self.queue.close()

    def execute(self, action, payload):
        if not isinstance(payload, dict):
            raise ValueError("Task payload must be an object")
        if action == "package_dependency_check":
            result = {
                "job_id": payload.get("job_id"),
                "package_name": payload.get("package_name"),
                "simulation_action": payload.get("simulation_action", "remove"),
            }
            try:
                result["success"], result["output"] = self.module(
                    "package_service"
                ).inspect_package_dependencies(payload.get("package_name"))
                result["error"] = "" if result["success"] else "Package inspection failed"
            except Exception as exc:
                result.update(success=False, output="", error=str(exc))
            return result
        if action == "security_audit":
            return self.security_audit()
        if action == "apply_policy":
            policy_type = payload.get("policy_type")
            if policy_type not in {"auto_lock_screen", "password_expiration_interval"}:
                raise ValueError("Unsupported AI policy")
            success, message = getattr(self.module("policies"), policy_type)(
                payload.get("username"), payload.get("parameters", {})
            )
            return {
                "success": success,
                "message": message,
                "policy_type": policy_type,
                "username": payload.get("username"),
                "policy_id": payload.get("policy_id"),
                "policy_event_id": payload.get("policy_event_id"),
            }
        raise ValueError("Desteklenmeyen ajan görevi.")
