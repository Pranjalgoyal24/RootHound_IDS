"""System health and monitoring capability telemetry using psutil."""

from __future__ import annotations

import os
import platform
from datetime import datetime
from typing import Any

import psutil

from agent.collect_logs import HAS_WIN32


def get_system_health(
    last_collection_at: str = "Never",
    last_collection_status: str = "Not Run",
    last_collection_message: str = "",
) -> dict[str, Any]:
    """Gather OS, CPU, RAM, disk utilization, and log-monitoring readiness."""
    system_name = platform.system()
    os_release = f"{system_name} {platform.release()} ({platform.version()})"

    cpu_percent = psutil.cpu_percent(interval=0.1)
    cpu_cores_logical = psutil.cpu_count(logical=True) or 0
    cpu_cores_physical = psutil.cpu_count(logical=False) or 0

    mem = psutil.virtual_memory()
    ram_total_gb = round(mem.total / (1024**3), 2)
    ram_used_gb = round(mem.used / (1024**3), 2)
    ram_percent = mem.percent

    drive_root = os.path.abspath(os.sep)
    try:
        disk = psutil.disk_usage(drive_root)
        disk_total_gb = round(disk.total / (1024**3), 2)
        disk_used_gb = round(disk.used / (1024**3), 2)
        disk_percent = disk.percent
    except OSError:
        disk_total_gb = 0.0
        disk_used_gb = 0.0
        disk_percent = 0.0

    try:
        boot_ts = psutil.boot_time()
        boot_time = datetime.fromtimestamp(boot_ts).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        boot_time = "Unavailable"

    if system_name != "Windows":
        event_log_capability = "Unsupported OS (Simulation Mode Available)"
    elif not HAS_WIN32:
        event_log_capability = "pywin32 Missing (Simulation Mode Available)"
    elif last_collection_status == "access_denied":
        event_log_capability = "Privilege Required (Run as Admin or Use Simulation)"
    else:
        event_log_capability = "Windows Security Log Ready"

    return {
        "os_name": system_name,
        "os_details": os_release,
        "architecture": platform.machine(),
        "hostname": platform.node(),
        "python_version": platform.python_version(),
        "boot_time": boot_time,
        "cpu_percent": cpu_percent,
        "cpu_cores_logical": cpu_cores_logical,
        "cpu_cores_physical": cpu_cores_physical,
        "ram_total_gb": ram_total_gb,
        "ram_used_gb": ram_used_gb,
        "ram_percent": ram_percent,
        "disk_mount": drive_root,
        "disk_total_gb": disk_total_gb,
        "disk_used_gb": disk_used_gb,
        "disk_percent": disk_percent,
        "monitoring_status": event_log_capability,
        "last_collection_at": last_collection_at,
        "last_collection_status": last_collection_status,
        "last_collection_message": last_collection_message,
        "checked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
