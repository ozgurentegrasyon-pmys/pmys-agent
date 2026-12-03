import time
import subprocess
import os
from .logger import logger
from .utils import get_logged_in_user


def get_idle_time_ms(display=None, username=None):
    try:
        env = os.environ.copy()
        if display:
            env["DISPLAY"] = display
        if username:
            xauthority = os.path.expanduser(f"~{username}/.Xauthority")
            if os.path.isfile(xauthority):
                env["XAUTHORITY"] = xauthority
        idle_ms = subprocess.check_output(
            ["xprintidle"], text=True, stderr=subprocess.DEVNULL, env=env
        ).strip()
        return int(idle_ms)
    except Exception:
        return -1


def calculate_activity_score(idle_ms, interval):
    if idle_ms < 0:
        return None
    idle_seconds = idle_ms / 1000.0
    activity_score = max(0.0, min(100.0, 100.0 - idle_seconds / interval * 100.0))
    return round(activity_score, 2)


def start_activity_monitor(uuid, mq_manager, interval=300):
    logger.info(" Kullanıcı Aktivite İzleme Servisi başlatıldı.")
    while not mq_manager.stop_event.is_set():
        try:
            uid, username, display, dbus = get_logged_in_user(detailed=True)
            username = username or "unknown"
            idle_ms = get_idle_time_ms(
                display=display, username=username if username != "unknown" else None
            )
            sensor_available = idle_ms >= 0
            activity_score = calculate_activity_score(idle_ms, interval)
            if sensor_available:
                idle_seconds = round(idle_ms / 1000.0, 2)
            else:
                idle_seconds = None
            message = {
                "uuid": uuid,
                "action": "user_activity",
                "details": {
                    "username": username,
                    "activity_score": activity_score,
                    "idle_seconds": idle_seconds,
                    "sensor_available": sensor_available,
                    "sample_interval_sec": interval,
                },
                "timestamp": time.time(),
            }
            mq_manager.publish("client_status", message)
            if not sensor_available:
                logger.warning(
                    "[ActivityMonitor] xprintidle verisi alınamadı. Ölçüm ML baseline'ına dahil edilmemeli."
                )
        except Exception as e:
            logger.error(f"Aktivite Monitor Hatası: {e}")
        mq_manager.stop_event.wait(interval)
