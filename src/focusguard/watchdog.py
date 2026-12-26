"""Conservative recovery for the dedicated systemd-resolved DNS service."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
from typing import Callable

from .hosts import atomic_write

SERVICE_PATH = Path("/etc/systemd/system/focusguard-watchdog.service")
TIMER_PATH = Path("/etc/systemd/system/focusguard-watchdog.timer")
BACKUP_DIR = Path("/var/lib/focusguard/watchdog-backups")


def render_watchdog_service(executable: str) -> str:
    if not executable.startswith("/") or any(c in executable for c in "\r\n"):
        raise ValueError("FocusGuard executable path must be absolute")
    return f"""[Unit]
Description=FocusGuard DNS health recovery
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart={executable} watchdog
User=root
Group=root
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=read-only
ReadWritePaths=/etc/focusguard /etc/NetworkManager/dnsmasq.d
PrivateTmp=true
"""


def render_watchdog_timer() -> str:
    return """[Unit]
Description=Periodic FocusGuard DNS health check

[Timer]
OnBootSec=90s
OnUnitActiveSec=1min
AccuracySec=15s
Unit=focusguard-watchdog.service

[Install]
WantedBy=timers.target
"""


def install_watchdog(
    *, runner: Callable = subprocess.run, service_path: Path = SERVICE_PATH,
    timer_path: Path = TIMER_PATH, backup_dir: Path = BACKUP_DIR,
    executable: str | None = None,
) -> None:
    """Install and enable the timer, preserving pre-existing unit files."""
    if os.geteuid() != 0:
        raise PermissionError("watchdog installation requires root; rerun with sudo")
    executable = executable or shutil.which("focusguard")
    if not executable:
        raise RuntimeError("focusguard executable was not found; install the package first")
    targets = (
        (service_path, render_watchdog_service(executable)),
        (timer_path, render_watchdog_timer()),
    )
    records = []
    try:
        for target, content in targets:
            if target.exists() and "Managed by FocusGuard" not in target.read_text(encoding="utf-8"):
                raise RuntimeError(f"refusing to overwrite unmanaged systemd unit: {target}")
            backup = backup_dir / target.name
            existed = target.exists()
            if existed and not backup.exists():
                backup.parent.mkdir(parents=True, exist_ok=True)
                backup.write_text(target.read_text(encoding="utf-8"), encoding="utf-8")
            records.append((target, backup, existed))
            atomic_write(target, "# Managed by FocusGuard.\n" + content)
        runner(["systemctl", "daemon-reload"], check=True, capture_output=True, text=True)
        runner(["systemctl", "enable", "--now", "focusguard-watchdog.timer"],
               check=True, capture_output=True, text=True)
    except Exception:
        for target, backup, existed in reversed(records):
            if existed and backup.exists():
                atomic_write(target, backup.read_text(encoding="utf-8"))
            elif not existed:
                target.unlink(missing_ok=True)
        try:
            runner(["systemctl", "daemon-reload"], check=True, capture_output=True, text=True)
        except Exception:
            pass
        raise


def remove_watchdog(
    *, runner: Callable = subprocess.run, service_path: Path = SERVICE_PATH,
    timer_path: Path = TIMER_PATH, backup_dir: Path = BACKUP_DIR,
) -> None:
    if os.geteuid() != 0:
        raise PermissionError("watchdog removal requires root; rerun with sudo")
    runner(["systemctl", "disable", "--now", "focusguard-watchdog.timer"],
           check=True, capture_output=True, text=True)
    for target in (timer_path, service_path):
        if target.exists() and "Managed by FocusGuard" not in target.read_text(encoding="utf-8"):
            raise RuntimeError(f"refusing to remove unmanaged systemd unit: {target}")
        backup = backup_dir / target.name
        if backup.exists():
            atomic_write(target, backup.read_text(encoding="utf-8"))
        else:
            target.unlink(missing_ok=True)
    runner(["systemctl", "daemon-reload"], check=True, capture_output=True, text=True)


def recover_resolved_service(
    *, state_path: Path, runner: Callable = subprocess.run
) -> tuple[bool, str]:
    """Restart only the dedicated dnsmasq service if it is down.

    Resolver routes and configuration files are never rewritten automatically.
    """
    if not state_path.exists():
        return False, "No systemd-resolved activation manifest; no recovery attempted"
    try:
        status = runner(
            ["systemctl", "is-active", "focusguard-dnsmasq.service"],
            check=False, capture_output=True, text=True, timeout=8,
        )
        if status.returncode == 0 and status.stdout.strip() == "active":
            return True, "FocusGuard DNS service is already active"
        runner(
            ["systemctl", "restart", "focusguard-dnsmasq.service"],
            check=True, capture_output=True, text=True, timeout=20,
        )
        verify = runner(
            ["systemctl", "is-active", "focusguard-dnsmasq.service"],
            check=False, capture_output=True, text=True, timeout=8,
        )
        if verify.returncode == 0 and verify.stdout.strip() == "active":
            return True, "Restarted the dedicated FocusGuard DNS service"
        return False, "DNS service restart did not restore an active service"
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"DNS service recovery failed: {exc}"
