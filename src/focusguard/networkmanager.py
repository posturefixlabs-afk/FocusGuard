"""Transactional NetworkManager dnsmasq integration for Linux Mint.

The module is intentionally explicit: generating config is side-effect free;
activation writes two managed drop-ins, restarts NetworkManager, verifies the
local resolver, and restores the previous files if activation fails.
"""
from __future__ import annotations

import configparser
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Callable

from .dns import render_dnsmasq_config
from .hosts import atomic_write
from .policy import Policy

NM_CONF_REL = Path("etc/NetworkManager/conf.d/90-focusguard-dns.conf")
DNS_CONF_REL = Path("etc/NetworkManager/dnsmasq.d/focusguard.conf")
STATE_REL = Path("var/lib/focusguard/networkmanager-state.json")
BACKUP_REL = Path("var/lib/focusguard/networkmanager-backups")


def render_nm_config() -> str:
    return "# Managed by FocusGuard.\n[main]\ndns=dnsmasq\n"


def render_nm_dnsmasq_config(domains: set[str]) -> str:
    """Render NetworkManager's dnsmasq snippet (upstreams remain NM-managed)."""
    from .domains import normalize_domain

    lines = ["# Managed by FocusGuard; NetworkManager supplies upstream DNS."]
    for domain in sorted({normalize_domain(item) for item in domains}):
        lines.extend((f"address=/{domain}/0.0.0.0", f"address=/{domain}/::"))
    return "\n".join(lines) + "\n"


def _check_root() -> None:
    if os.geteuid() != 0:
        raise PermissionError("NetworkManager integration requires root; rerun with sudo")


def _check_networkmanager(root: Path) -> None:
    if not (root / "run/NetworkManager").exists() and root == Path("/"):
        raise RuntimeError("NetworkManager does not appear to be running")
    if root == Path("/") and shutil.which("nmcli") is None:
        raise RuntimeError("nmcli is required for NetworkManager integration")


def _check_conflicts(root: Path) -> None:
    directory = root / "etc/NetworkManager/conf.d"
    if not directory.exists():
        return
    for path in sorted(directory.glob("*.conf")):
        if path.name == NM_CONF_REL.name:
            continue
        parser = configparser.ConfigParser()
        try:
            parser.read(path, encoding="utf-8")
        except configparser.Error as exc:
            raise RuntimeError(f"cannot safely inspect {path}: {exc}") from exc
        if parser.has_option("main", "dns"):
            value = parser.get("main", "dns").strip().lower()
            if value not in {"default", "dnsmasq"}:
                raise RuntimeError(
                    f"conflicting NetworkManager DNS setting in {path}: dns={value}; "
                    "resolve this manually before enabling FocusGuard"
                )


def _snapshot(target: Path, backup: Path) -> dict:
    existed = target.exists()
    if existed and not backup.exists():
        backup.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, backup)
    return {"path": str(target), "backup": str(backup), "existed": existed}


def _restore_records(records: list[dict]) -> None:
    for record in reversed(records):
        target = Path(record["path"])
        backup = Path(record["backup"])
        if record["existed"]:
            if not backup.exists():
                raise RuntimeError(f"missing rollback backup: {backup}")
            atomic_write(target, backup.read_text(encoding="utf-8"))
        else:
            target.unlink(missing_ok=True)


def activate_networkmanager(
    policy: Policy,
    *,
    root: Path = Path("/"),
    runner: Callable = subprocess.run,
) -> None:
    """Activate NM's dnsmasq plugin and roll back files if restart/verification fails."""
    _check_root()
    _check_networkmanager(root)
    _check_conflicts(root)
    etc = root / "etc"
    state_path = root / STATE_REL
    targets = (
        (etc / NM_CONF_REL.relative_to("etc"), render_nm_config()),
        (etc / DNS_CONF_REL.relative_to("etc"), render_nm_dnsmasq_config(effective_domains)),
    )
    records: list[dict] = []
    try:
        for target, rendered in targets:
            backup = root / BACKUP_REL / target.relative_to(root)
            records.append(_snapshot(target, backup))
            atomic_write(target, rendered)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps({"files": records}, indent=2) + "\n", encoding="utf-8")
        if root == Path("/"):
            runner(["nmcli", "general", "reload"], check=True, capture_output=True, text=True)
            runner(["systemctl", "restart", "NetworkManager"], check=True, capture_output=True, text=True)
            resolv_conf = Path("/etc/resolv.conf").read_text(encoding="utf-8")
            nameservers = {
                line.split()[1]
                for line in resolv_conf.splitlines()
                if line.strip().startswith("nameserver ") and len(line.split()) >= 2
            }
            if not ({"127.0.0.1", "::1"} & nameservers):
                raise RuntimeError("system resolver is not pointing at NetworkManager's local DNS proxy")
    except Exception:
        _restore_records(records)
        if root == Path("/"):
            try:
                runner(["nmcli", "general", "reload"], check=True, capture_output=True, text=True)
                runner(["systemctl", "restart", "NetworkManager"], check=True, capture_output=True, text=True)
            except Exception:
                pass
        state_path.unlink(missing_ok=True)
        raise


def rollback_networkmanager(
    *,
    root: Path = Path("/"),
    runner: Callable = subprocess.run,
) -> None:
    """Restore the pre-FocusGuard NetworkManager files and reload the service."""
    _check_root()
    state_path = root / STATE_REL
    if not state_path.exists():
        raise FileNotFoundError("no FocusGuard NetworkManager activation state was found")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    records = state.get("files")
    if not isinstance(records, list) or len(records) != 2:
        raise RuntimeError("NetworkManager rollback state is invalid")
    _restore_records(records)
    if root == Path("/"):
        runner(["nmcli", "general", "reload"], check=True, capture_output=True, text=True)
        runner(["systemctl", "restart", "NetworkManager"], check=True, capture_output=True, text=True)
    state_path.unlink()
