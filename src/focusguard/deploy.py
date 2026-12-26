"""Preflight and reversible deployment of generated policy files.

This module deliberately does not change the active system resolver or firewall.
It installs reviewed configuration artifacts only; activation is a separate,
explicit administrator action with platform-specific checks.
"""
from __future__ import annotations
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

def preflight() -> dict[str, bool]:
    return {
        "root": os.geteuid() == 0,
        "systemd": Path("/run/systemd/system").exists(),\n        "networkmanager": Path("/run/NetworkManager").exists() and shutil.which("nmcli") is not None,
        "dnsmasq": shutil.which("dnsmasq") is not None,
        "nft": shutil.which("nft") is not None,
        "firefox": shutil.which("firefox") is not None,
        "chromium": any(shutil.which(name) for name in ("chromium", "chromium-browser", "google-chrome")),
    }

def install_reviewed_configs(policy: Policy, *, root: Path = Path("/")) -> list[Path]:
    """Install configs below root, preserving first originals and using atomic writes."""
    if os.geteuid() != 0:
        raise PermissionError("configuration installation requires root")
    etc = root / "etc"
    var = root / "var/lib/focusguard/config-backups"
    configs = {
        etc / "focusguard/dnsmasq.conf": render_dnsmasq_config(policy.effective_domains()),
        etc / "focusguard/firewall.nft": render_nftables_rules(),
        etc / "firefox/policies/policies.json": render_policy(firefox_policy()),
        etc / "chromium/policies/managed/focusguard.json": render_policy(chromium_policy()),
    }
    written = []
    for target, content in configs.items():
        backup = var / target.relative_to(root)
        if target.exists() and not backup.exists():
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, backup)
        atomic_write(target, content)
        written.append(target)
    return written
