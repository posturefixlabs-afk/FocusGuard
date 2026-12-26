"""Opt-in process-name blocking for the configured non-root desktop user."""
from __future__ import annotations

import json
import os
from pathlib import Path
import pwd
import re
import signal
import subprocess
import time
from typing import Callable

from .hosts import atomic_write

DEFAULT_CONFIG = Path("/etc/focusguard/app-blocklist.json")
SERVICE_PATH = Path("/etc/systemd/system/focusguard-app-blocker.service")
RESERVED_NAMES = {
    "systemd", "init", "sshd", "sudo", "su", "bash", "sh", "zsh", "fish",
    "login", "dbus-daemon", "focusguard",
}


def _validate_name(name: str) -> str:
    value = name.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}", value):
        raise ValueError("process name must be a simple executable/comm name")
    if value.lower() in RESERVED_NAMES:
        raise ValueError(f"refusing to block reserved system or shell process: {value}")
    return value


def load_app_config(path: Path = DEFAULT_CONFIG) -> dict:
    if not path.exists():
        return {"target_uid": None, "target_user": None, "process_names": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"application blocklist is unreadable: {exc}") from exc
    if not isinstance(data, dict) or type(data.get("target_uid")) is not int:
        raise RuntimeError("application blocklist target UID is invalid")
    if data["target_uid"] == 0:
        raise RuntimeError("application blocker must target a non-root user")
    names = data.get("process_names")
    if not isinstance(names, list) or any(not isinstance(name, str) for name in names):
        raise RuntimeError("application blocklist names must be a list of strings")
    target_user = data.get("target_user")
    if target_user is not None and not isinstance(target_user, str):
        raise RuntimeError("application blocklist target user is invalid")
    clean = sorted({_validate_name(name) for name in names})
    return {"target_uid": data["target_uid"], "target_user": target_user, "process_names": clean}


def add_blocked_app(
    name: str, username: str, *, path: Path = DEFAULT_CONFIG
) -> dict:
    value = _validate_name(name)
    try:
        account = pwd.getpwnam(username)
    except KeyError as exc:
        raise ValueError(f"unknown local user: {username}") from exc
    if account.pw_uid == 0:
        raise ValueError("application blocking cannot target root")
    config = load_app_config(path)
    if config["target_uid"] is not None and config["target_uid"] != account.pw_uid:
        raise ValueError("this blocklist already targets a different user")
    config["target_uid"] = account.pw_uid
    config["target_user"] = account.pw_name
    if value not in config["process_names"]:
        config["process_names"].append(value)
    config["process_names"] = sorted(config["process_names"])
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps(config, indent=2) + "\n")
    return config


def remove_blocked_app(name: str, *, path: Path = DEFAULT_CONFIG) -> bool:
    value = _validate_name(name)
    config = load_app_config(path)
    if value not in config["process_names"]:
        return False
    config["process_names"].remove(value)
    atomic_write(path, json.dumps(config, indent=2) + "\n")
    return True


def terminate_process(pid: int, *, grace_seconds: float = 0.75) -> None:
    """Terminate a process without risking PID reuse when pidfds are available."""
    if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
        descriptor = os.pidfd_open(pid)
        try:
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
            time.sleep(grace_seconds)
            try:
                signal.pidfd_send_signal(descriptor, signal.SIGKILL)
            except ProcessLookupError:
                pass
        finally:
            os.close(descriptor)
        return
    os.kill(pid, signal.SIGTERM)
    time.sleep(grace_seconds)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def scan_processes(
    config: dict, *, proc_root: Path = Path("/proc"),
    terminate: Callable[[int], None] = terminate_process,
) -> list[tuple[int, str]]:
    target_uid = config.get("target_uid")
    names = set(config.get("process_names", []))
    if type(target_uid) is not int or target_uid == 0 or not names:
        return []
    blocked = []
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            status = (entry / "status").read_text(encoding="utf-8")
            uid_line = next(line for line in status.splitlines() if line.startswith("Uid:"))
            effective_uid = int(uid_line.split()[2])
            if effective_uid != target_uid:
                continue
            comm = (entry / "comm").read_text(encoding="utf-8").strip()
            matched = comm if comm in names else None
            if matched is None:
                executable = (entry / "exe").resolve(strict=True).name
                if executable.endswith(" (deleted)"):
                    executable = executable[:-10]
                matched = executable if executable in names else None
            if matched is None:
                continue
            pid = int(entry.name)
            terminate(pid)
            blocked.append((pid, matched))
        except (OSError, ValueError, StopIteration, ProcessLookupError, PermissionError):
            continue
    return blocked


def run_blocker(
    *, config_path: Path = DEFAULT_CONFIG, proc_root: Path = Path("/proc"),
    interval_seconds: float = 1.0, terminate: Callable[[int], None] = terminate_process,
) -> None:
    if interval_seconds < 0.25:
        raise ValueError("process scan interval must be at least 0.25 seconds")
    config = load_app_config(config_path)
    if not config["process_names"] or config["target_uid"] is None:
        raise RuntimeError("application blocklist is empty; add an application before starting the blocker")
    print(
        f"FocusGuard app blocker active for {config['target_user']} "
        f"(uid {config['target_uid']}): {', '.join(config['process_names'])}",
        flush=True,
    )
    while True:
        # Reload each pass so CLI add/remove operations take effect without restarting systemd.
        config = load_app_config(config_path)
        for pid, name in scan_processes(config, proc_root=proc_root, terminate=terminate):
            print(f"Blocked process {name} (pid {pid})", flush=True)
        time.sleep(interval_seconds)


def render_app_blocker_service(executable: str) -> str:
    if not executable.startswith("/") or any(char in executable for char in "\r\n"):
        raise ValueError("FocusGuard executable path must be absolute")
    return f"""# Managed by FocusGuard.
[Unit]
Description=FocusGuard per-user application blocker
After=multi-user.target

[Service]
Type=simple
ExecStart={executable} app-blocker-daemon
User=root
Group=root
Restart=always
RestartSec=2
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
CapabilityBoundingSet=CAP_KILL
AmbientCapabilities=CAP_KILL
RestrictAddressFamilies=AF_UNIX

[Install]
WantedBy=multi-user.target
"""


def install_app_blocker(
    executable: str, *, service_path: Path = SERVICE_PATH,
    config_path: Path | None = None, runner: Callable = subprocess.run,
) -> None:
    if os.geteuid() != 0:
        raise PermissionError("application blocker installation requires root")
    if not load_app_config(config_path or DEFAULT_CONFIG)["process_names"]:
        raise RuntimeError("add at least one blocked application before installing the service")
    if service_path.exists() and "Managed by FocusGuard" not in service_path.read_text(encoding="utf-8"):
        raise RuntimeError(f"refusing to overwrite unmanaged systemd unit: {service_path}")
    previous = service_path.read_text(encoding="utf-8") if service_path.exists() else None
    atomic_write(service_path, render_app_blocker_service(executable))
    try:
        runner(["systemctl", "daemon-reload"], check=True, capture_output=True, text=True)
        runner(["systemctl", "enable", "--now", "focusguard-app-blocker.service"],
               check=True, capture_output=True, text=True)
    except Exception:
        if previous is None:
            service_path.unlink(missing_ok=True)
        else:
            atomic_write(service_path, previous)
        runner(["systemctl", "daemon-reload"], check=False, capture_output=True, text=True)
        raise


def remove_app_blocker(
    *, service_path: Path = SERVICE_PATH, runner: Callable = subprocess.run
) -> None:
    if os.geteuid() != 0:
        raise PermissionError("application blocker removal requires root")
    if not service_path.exists():
        return
    if "Managed by FocusGuard" not in service_path.read_text(encoding="utf-8"):
        raise RuntimeError(f"refusing to remove unmanaged systemd unit: {service_path}")
    runner(["systemctl", "disable", "--now", "focusguard-app-blocker.service"],
           check=True, capture_output=True, text=True)
    service_path.unlink(missing_ok=True)
    runner(["systemctl", "daemon-reload"], check=True, capture_output=True, text=True)
