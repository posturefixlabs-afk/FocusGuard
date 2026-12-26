"""Preflight and reversible deployment of generated policy files.

This module installs reviewed artifacts only. Active NetworkManager DNS
integration is managed separately by focusguard.networkmanager.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil

from .browser import firefox_policy, chromium_policy, render_policy
from .dns import render_dnsmasq_config
from .firewall import render_nftables_rules
from .hosts import atomic_write
from .policy import Policy

SYSTEM_CONFIG = Path("/etc/focusguard")
BACKUP_DIR = Path("/var/lib/focusguard/config-backups")
DEPLOYMENT_STATE = Path("/var/lib/focusguard/config-deployment-state.json")


def preflight() -> dict[str, bool]:
    return {
        "root": os.geteuid() == 0,
        "systemd": Path("/run/systemd/system").exists(),
        "networkmanager": Path("/run/NetworkManager").exists() and shutil.which("nmcli") is not None,
        "dnsmasq": shutil.which("dnsmasq") is not None,
        "nft": shutil.which("nft") is not None,
        "firefox": shutil.which("firefox") is not None,
        "chromium": any(shutil.which(name) for name in ("chromium", "chromium-browser", "google-chrome")),
    }


def install_reviewed_configs(policy: Policy, *, root: Path = Path("/")) -> list[Path]:
    """Install managed browser and reviewable network configs transactionally."""
    if os.geteuid() != 0:
        raise PermissionError("configuration installation requires root")
    etc = root / "etc"
    var = root / "var/lib/focusguard"
    backup_dir = var / "config-backups"
    state_path = var / "config-deployment-state.json"
    if (var / "firewall-state.json").exists():
        raise RuntimeError("roll back the active FocusGuard firewall before reinstalling generated configuration files")
    configs = {
        etc / "focusguard/dnsmasq.conf": render_dnsmasq_config(policy.effective_domains()),
        etc / "focusguard/firewall.nft": render_nftables_rules(),
        etc / "firefox/policies/policies.json": render_policy(firefox_policy()),
        etc / "chromium/policies/managed/focusguard.json": render_policy(chromium_policy()),
    }
    records = []
    written = []
    try:
        for target, content in configs.items():
            if target.is_symlink():
                raise RuntimeError(f"refusing to replace symlink configuration: {target}")
            backup = backup_dir / target.relative_to(root)
            existed = target.exists()
            if existed and not backup.exists():
                backup.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target, backup)
            records.append({"path": str(target), "backup": str(backup), "existed": existed})
            atomic_write(target, content)
            written.append(target)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(state_path, json.dumps({"files": records}, indent=2) + "\n")
    except Exception:
        _restore_config_records(records)
        raise
    return written


def _restore_config_records(records: list[dict]) -> None:
    errors = []
    for record in reversed(records):
        try:
            target = Path(record["path"])
            backup = Path(record["backup"])
            if record["existed"]:
                if not backup.exists():
                    raise RuntimeError(f"missing configuration backup: {backup}")
                atomic_write(target, backup.read_text(encoding="utf-8"))
            else:
                target.unlink(missing_ok=True)
        except Exception as exc:
            errors.append(str(exc))
    if errors:
        raise RuntimeError("one or more configuration restores failed: " + "; ".join(errors))


def rollback_reviewed_configs(*, root: Path = Path("/")) -> None:
    """Restore the original browser and generated config files."""
    if os.geteuid() != 0:
        raise PermissionError("configuration rollback requires root")
    state_path = root / "var/lib/focusguard/config-deployment-state.json"
    firewall_state = root / "var/lib/focusguard/firewall-state.json"
    if firewall_state.exists():
        raise RuntimeError("roll back the active FocusGuard firewall before rolling back generated configuration files")
    if not state_path.exists():
        raise FileNotFoundError("no FocusGuard configuration deployment state was found")
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"configuration deployment state is invalid: {exc}") from exc
    records = state.get("files") if isinstance(state, dict) else None
    expected_targets = {
        str(root / "etc/focusguard/dnsmasq.conf"),
        str(root / "etc/focusguard/firewall.nft"),
        str(root / "etc/firefox/policies/policies.json"),
        str(root / "etc/chromium/policies/managed/focusguard.json"),
    }
    if not isinstance(records, list) or len(records) != len(expected_targets):
        raise RuntimeError("configuration deployment manifest is invalid")
    actual_targets = {item.get("path") for item in records if isinstance(item, dict)}
    if actual_targets != expected_targets:
        raise RuntimeError("configuration deployment manifest contains unexpected paths")
    for item in records:
        if not isinstance(item.get("backup"), str) or type(item.get("existed")) is not bool:
            raise RuntimeError("configuration deployment manifest contains invalid records")
        expected_backup = str(root / "var/lib/focusguard/config-backups" / Path(item["path"]).relative_to(root))
        if item["backup"] != expected_backup:
            raise RuntimeError("configuration deployment manifest contains an unexpected backup path")
    _restore_config_records(records)
    state_path.unlink()
