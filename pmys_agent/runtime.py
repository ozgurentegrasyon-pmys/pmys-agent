import importlib
import json
import logging
import threading
import time
from pathlib import Path
from .context import Context, TaskCancelled
from .dependencies import Dependencies, MODULES
from . import inventory
from .state import State
from .transport import Transport, TransportError


class Runtime:
    def __init__(self, configuration, install_dependencies=True):
        self.config = configuration
        self.directory = Path(configuration.get("data_dir", "/var/lib/pmys-agent"))
        self.logger = logging.getLogger("pmys-agent")
        self.state = State(self.directory)
        self.state.bind(configuration["server_url"], configuration["device_id"])
        self.transport = Transport(configuration["server_url"], configuration["token"])
        self.cancel_event = threading.Event()
        self.stop_event = threading.Event()
        self.restart_event = threading.Event()
        self.context = Context(
            configuration["device_id"],
            self.transport,
            self.directory,
            self.directory / "models",
            self.cancel_event,
        )
        self.enabled = set(self.state.get("modules", configuration.get("modules", []))) & set(
            MODULES
        )
        self.plugins = {}
        self.plugin_errors = {}
        self.plugin_lock = threading.RLock()
        self.active_task = None
        self.dependencies = Dependencies(self.state, self.logger, install_dependencies)
        recovered = self.state.recover()
        if recovered:
            self.logger.warning(
                "%s interrupted tasks were recovered without re-execution", recovered
            )

    def load_plugins(self):
        attempted = {}
        while not self.stop_event.is_set():
            for module in sorted(self.enabled):
                with self.plugin_lock:
                    if module in self.plugins:
                        continue
                if time.monotonic() - attempted.get(module, -60) < 60:
                    continue
                attempted[module] = time.monotonic()
                try:
                    self.plugin_errors.pop(module, None)
                    self.dependencies.ensure(module)
                    implementation = importlib.import_module("pmys_agent.plugins." + module)
                    plugin = implementation.Plugin(self.context)
                    with self.plugin_lock:
                        if module not in self.enabled:
                            if callable(getattr(plugin, "close", None)):
                                plugin.close()
                            continue
                        self.plugins[module] = plugin
                        self.plugin_errors.pop(module, None)
                    self.logger.info("Module ready: %s", module)
                except Exception as error:
                    self.plugin_errors[module] = type(error).__name__ + ": " + str(error)[:300]
                    self.logger.warning("Module unavailable: %s (%s)", module, type(error).__name__)
            self.stop_event.wait(5)

    def heartbeat_once(self):
        with self.plugin_lock:
            plugins = {
                name: plugin for name, plugin in self.plugins.items() if name in self.enabled
            }
        telemetry = {}
        for name, plugin in plugins.items():
            try:
                telemetry[name] = plugin.collect()
            except Exception as error:
                telemetry[name] = {"available": False, "error": type(error).__name__}
                self.logger.warning("Module telemetry failed: %s (%s)", name, type(error).__name__)
        response = self.transport.request(
            "POST",
            "/api/agent/heartbeat",
            json={"inventory": inventory.collect(self.directory), "telemetry": telemetry},
            timeout=90,
        )
        for name in response.get("acknowledged", []):
            plugin = plugins.get(name)
            if (
                plugin
                and callable(getattr(plugin, "acknowledge", None))
                and name in telemetry
                and telemetry[name].get("available") is not False
            ):
                try:
                    plugin.acknowledge(telemetry[name])
                except Exception as error:
                    self.logger.warning(
                        "Modülün telemetri onayı kaydedilemedi (%s, %s).",
                        name,
                        type(error).__name__,
                    )
        updated = set(response.get("modules", [])) & set(MODULES)
        removed = self.enabled - updated
        self.enabled = updated
        self.state.put("modules", sorted(updated))
        active_task = self.active_task
        if active_task and (
            active_task["module"] in removed
            or active_task["id"] in response.get("cancelled_tasks", [])
        ):
            self.cancel_event.set()
        with self.plugin_lock:
            withdrawn = [(name, self.plugins.pop(name, None)) for name in removed]
        for name, plugin in withdrawn:
            if callable(getattr(plugin, "close", None)):
                try:
                    plugin.close()
                except Exception as error:
                    self.logger.warning(
                        "Ataması kaldırılan modül kapatılamadı (%s, %s).",
                        name,
                        type(error).__name__,
                    )
        return response

    def heartbeat_loop(self):
        while not self.stop_event.is_set():
            started = time.monotonic()
            try:
                self.heartbeat_once()
            except Exception as error:
                self.logger.warning("Heartbeat delivery failed (%s)", type(error).__name__)
            self.stop_event.wait(max(1, 30 - (time.monotonic() - started)))

    def task_status(self, task_id):
        response = self.transport.request("GET", "/api/agent/tasks/" + task_id, timeout=15)
        if (
            not isinstance(response, dict)
            or response.get("id") != task_id
            or response.get("status") not in ("running", "succeeded", "failed", "cancelled")
            or response.get("cancelled") not in (0, 1)
        ):
            raise TransportError(200, "Görev durumu doğrulanamadı.")
        return response

    def check_cancellation(self):
        task = self.active_task
        if task:
            status = self.task_status(task["id"])
            if self.active_task is task and (status["cancelled"] or status["status"] != "running"):
                self.cancel_event.set()

    def cancellation_loop(self):
        while not self.stop_event.wait(5):
            try:
                self.check_cancellation()
            except TransportError:
                pass

    def flush_results(self):
        for task_id, result in self.state.pending_results():
            response = self.transport.request(
                "POST", "/api/agent/tasks/" + task_id + "/result", json=result, timeout=90
            )
            if response.get("id") != task_id or response.get("status") not in (
                "succeeded",
                "failed",
                "cancelled",
            ):
                raise RuntimeError("Server did not acknowledge the result")
            self.state.acknowledge_result(task_id)

    def claim(self):
        request_id = self.state.claim_id()
        ready = sorted(self.enabled.intersection(self.plugins))
        response = self.transport.request(
            "POST",
            "/api/agent/tasks/claim",
            json={"request_id": request_id, "ready_modules": ready},
        )
        if "task" not in response:
            raise RuntimeError("Invalid claim response")
        task = response["task"]
        if task and (
            not task.get("id")
            or task.get("module") not in MODULES
            or not isinstance(task.get("payload", {}), dict)
        ):
            raise ValueError("Invalid task")
        self.state.accept_claim(task)
        return task is not None

    def execute(self, task):
        status = self.task_status(task["id"])
        if status["status"] != "running":
            self.state.acknowledge_claim(task["id"])
            return
        if not self.state.start(task["id"]):
            return
        self.cancel_event.clear()
        self.active_task = task
        try:
            if (
                status["cancelled"]
                or task.get("cancelled")
                or task["module"] not in self.enabled
                or self.cancel_event.is_set()
            ):
                raise TaskCancelled("Görev başlamadan iptal edildi.")
            plugin = self.plugins.get(task["module"])
            if plugin is None:
                raise RuntimeError("Module is not ready")
            result = plugin.execute(task["action"], task.get("payload", {}))
            if not isinstance(result, dict):
                raise TypeError("Plugin result must be a JSON object")
            json.dumps(result, allow_nan=False)
            if len(json.dumps(result).encode()) > 16 * 1024 * 1024:
                raise ValueError("Task result exceeds the 16 MiB delivery limit")
            successful = bool(result.get("success", True)) and not result.get("cancelled", False)
            outcome = {
                "success": successful,
                "result": result,
                "error": "Task cancelled"
                if result.get("cancelled")
                else str(result.get("error", "")),
            }
        except TaskCancelled as error:
            outcome = {"success": False, "result": {"cancelled": True}, "error": str(error)}
        except Exception as error:
            outcome = {
                "success": False,
                "result": {},
                "error": type(error).__name__ + ": " + str(error)[:1800],
            }
            self.logger.warning("Task %s failed (%s)", task["id"], type(error).__name__)
        self.state.complete(task["id"], outcome)
        self.active_task = None

    def run(self):
        for target, name in (
            (self.load_plugins, "dependencies"),
            (self.heartbeat_loop, "heartbeat"),
            (self.cancellation_loop, "cancellation"),
        ):
            threading.Thread(target=target, name="pmys-" + name, daemon=True).start()
        while not self.stop_event.is_set():
            try:
                self.flush_results()
                if self.restart_event.is_set():
                    break
                task = self.state.next_task()
                if task:
                    if (
                        task["module"] in self.plugins
                        or task["module"] not in self.enabled
                        or task["module"] in self.plugin_errors
                    ):
                        self.execute(task)
                        continue
                elif self.enabled.intersection(self.plugins):
                    if self.claim():
                        continue
            except (TransportError, OSError, RuntimeError, ValueError) as error:
                self.logger.warning("Agent synchronization failed (%s)", type(error).__name__)
            self.stop_event.wait(5)
        self.stop_event.set()
