"""Reviewable, reversible and boot-persistent nftables DNS restrictions.

These rules block conventional DNS and DNS-over-TLS/QUIC ports only. They
cannot reliably block DNS-over-HTTPS, VPNs, proxies or arbitrary tunnels.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
from typing import Callable

from .hosts import atomic_write

RULES_PATH = Path("/etc/focusguard/firewall.nft")
STATE_PATH = Path("/var/lib/focusguard/firewall-state.json")
SERVICE_PATH = Path("/etc/systemd/system/focusguard-firewall.service")
SERVICE_BACKUP = Path("/var/lib/focusguard/firewall-service.original")


def render_nftables_rules() -> str:
    return """# FocusGuard managed rules; review before installation.
table inet focusguard {
  chain output {
    type filter hook output priority 0; policy accept;
    meta skuid dnsmasq udp dport 53 accept
    meta skuid dnsmasq tcp dport 53 accept
    oifname != "lo" udp dport 53 reject
    oifname != "lo" tcp dport 53 reject
    oifname != "lo" udp dport 853 reject
    oifname != "lo" tcp dport 853 reject
  }
}
"""


def render_firewall_service(nft_executable: str, rules_path: Path = RULES_PATH) -> str:
    if not nft_executable.startswith("/") or any(char in nft_executable for char in "\r\n"):
        raise ValueError("nft executable path must be absolute")
    if not rules_path.is_absolute() or any(char in str(rules_path) for char in "\r\n"):
        raise ValueError("firewall rules path must be absolute")
    return f"""# Managed by FocusGuard.
[Unit]
Description=FocusGuard DNS egress firewall
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={nft_executable} -f {rules_path}
ExecStop=-{nft_executable} delete table inet focusguard
User=root
Group=root
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
"""


def validate_nftables_rules(text: str) -> None:
    if not isinstance(text, str) or "table inet focusguard" not in text:
        raise ValueError("missing FocusGuard nftables table")
    if text.count("{") != text.count("}"):
        raise ValueError("unbalanced nftables braces")
    if "dport 53" not in text or "dport 853" not in text:
        raise ValueError("DNS and encrypted DNS restrictions are required")
    if "meta skuid dnsmasq" not in text:
        raise ValueError("the dedicated dnsmasq service must be allowed to reach upstream DNS")


def _dnsmasq_process_running(uid: int, proc_root: Path = Path("/proc")) -> bool:
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return False
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8").strip()
            if comm != "dnsmasq":
                continue
            status = (entry / "status").read_text(encoding="utf-8")
            uid_line = next(line for line in status.splitlines() if line.startswith("Uid:"))
            if int(uid_line.split()[2]) == uid:
                return True
        except (OSError, ValueError, StopIteration):
            continue
    return False


def activate_firewall(
    *, rules_path: Path = RULES_PATH, state_path: Path = STATE_PATH,
    service_path: Path = SERVICE_PATH, backup_path: Path = SERVICE_BACKUP,
    runner: Callable = subprocess.run,
) -> None:
    if os.geteuid() != 0:
        raise PermissionError("firewall activation requires root")
    if state_path.exists():
        raise RuntimeError("FocusGuard firewall state already exists; inspect it before retrying")
    nft = shutil.which("nft")
    if nft is None:
        raise RuntimeError("nft command is required for firewall activation")
    if rules_path.is_symlink() or service_path.is_symlink() or backup_path.is_symlink() or state_path.is_symlink():
        raise RuntimeError("refusing to use symlinks for firewall rules, state, service or backup paths")
    if not rules_path.exists():
        raise FileNotFoundError(f"reviewable firewall rules are missing: {rules_path}")
    rules_template = rules_path.read_text(encoding="utf-8")
    validate_nftables_rules(rules_template)
    existing = runner(
        ["nft", "list", "table", "inet", "focusguard"],
        check=False, capture_output=True, text=True, timeout=8,
    )
    if existing.returncode == 0:
        raise RuntimeError("nftables table inet focusguard already exists; refusing to replace it")
    if service_path.exists() and "Managed by FocusGuard" not in service_path.read_text(encoding="utf-8"):
        raise RuntimeError(f"refusing to overwrite unmanaged systemd unit: {service_path}")
    try:
        dnsmasq_uid = pwd.getpwnam("dnsmasq").pw_uid
    except KeyError as exc:
        raise RuntimeError("the dedicated dnsmasq system account is required for safe firewall DNS forwarding") from exc
    if dnsmasq_uid == 0:
        raise RuntimeError("refusing to allow upstream DNS from the root account")
    if not _dnsmasq_process_running(dnsmasq_uid):
        raise RuntimeError("FocusGuard dnsmasq must be running as the dnsmasq system account before firewall activation")
    service_existed = service_path.exists()
    previous_service = service_path.read_text(encoding="utf-8") if service_existed else None
    if service_existed and not backup_path.exists():
        backup_path.parent.mkdir(parents=True, exist_ok=True)
        backup_path.write_text(previous_service or "", encoding="utf-8")
    atomic_write(service_path, render_firewall_service(nft, rules_path))
    try:
        runner(["nft", "-c", "-f", str(rules_path)], check=True,
               capture_output=True, text=True, timeout=15)
        runner(["systemctl", "daemon-reload"], check=True,
               capture_output=True, text=True, timeout=15)
        runner(["systemctl", "enable", "--now", "focusguard-firewall.service"],
               check=True, capture_output=True, text=True, timeout=20)
        verify = runner(
            ["nft", "list", "table", "inet", "focusguard"],
            check=False, capture_output=True, text=True, timeout=8,
        )
        if verify.returncode != 0:
            raise RuntimeError("nftables table was not present after activation")
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state = {
            "family": "inet", "table": "focusguard",
            "service_path": str(service_path), "backup_path": str(backup_path),
            "service_existed": service_existed,
        }
        atomic_write(state_path, json.dumps(state, indent=2) + "\n")
    except Exception:
        runner(["systemctl", "disable", "--now", "focusguard-firewall.service"],
               check=False, capture_output=True, text=True, timeout=15)
        runner(["nft", "delete", "table", "inet", "focusguard"],
               check=False, capture_output=True, text=True, timeout=8)
        if service_existed and previous_service is not None:
            atomic_write(service_path, previous_service)
        else:
            service_path.unlink(missing_ok=True)
        runner(["systemctl", "daemon-reload"], check=False,
               capture_output=True, text=True, timeout=15)
        raise


def rollback_firewall(
    *, state_path: Path = STATE_PATH, service_path: Path = SERVICE_PATH,
    backup_path: Path = SERVICE_BACKUP, runner: Callable = subprocess.run
) -> None:
    if os.geteuid() != 0:
        raise PermissionError("firewall rollback requires root")
    if state_path.is_symlink() or service_path.is_symlink() or backup_path.is_symlink():
        raise RuntimeError("refusing to use symlinks during firewall rollback")
    if not state_path.exists():
        raise FileNotFoundError("no FocusGuard firewall activation state was found")
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"firewall activation state is invalid: {exc}") from exc
    if not isinstance(state, dict):
        raise RuntimeError("firewall activation state must be a JSON object")
    expected = {
        "family": "inet", "table": "focusguard",
        "service_path": str(service_path), "backup_path": str(backup_path),
        "service_existed": state.get("service_existed"),
    }
    if state != expected or type(state.get("service_existed")) is not bool:
        raise RuntimeError("firewall activation state contains unexpected paths or table")
    if service_path.exists() and "Managed by FocusGuard" not in service_path.read_text(encoding="utf-8"):
        raise RuntimeError("refusing to remove an unmanaged firewall service")
    runner(["systemctl", "disable", "--now", "focusguard-firewall.service"],
           check=True, capture_output=True, text=True, timeout=20)
    existing = runner(
        ["nft", "list", "table", "inet", "focusguard"],
        check=False, capture_output=True, text=True, timeout=8,
    )
    if existing.returncode == 0:
        runner(["nft", "delete", "table", "inet", "focusguard"], check=True,
               capture_output=True, text=True, timeout=8)
    if state["service_existed"]:
        if not backup_path.exists():
            raise RuntimeError(f"missing original firewall service backup: {backup_path}")
        atomic_write(service_path, backup_path.read_text(encoding="utf-8"))
    else:
        service_path.unlink(missing_ok=True)
    runner(["systemctl", "daemon-reload"], check=True,
           capture_output=True, text=True, timeout=15)
    state_path.unlink()
