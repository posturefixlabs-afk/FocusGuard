"""Reviewable and reversible nftables DNS egress restrictions.

These rules block conventional DNS and DNS-over-TLS/QUIC ports only. They
cannot reliably block DNS-over-HTTPS, VPNs, proxies or arbitrary tunnels.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Callable

from .hosts import atomic_write

RULES_PATH = Path("/etc/focusguard/firewall.nft")
STATE_PATH = Path("/var/lib/focusguard/firewall-state.json")


def render_nftables_rules() -> str:
    return """# FocusGuard managed rules; review before installation.
table inet focusguard {
  chain output {
    type filter hook output priority 0; policy accept;
    oifname != "lo" udp dport 53 reject
    oifname != "lo" tcp dport 53 reject
    oifname != "lo" udp dport 853 reject
    oifname != "lo" tcp dport 853 reject
  }
}
"""


def validate_nftables_rules(text: str) -> None:
    if not isinstance(text, str) or "table inet focusguard" not in text:
        raise ValueError("missing FocusGuard nftables table")
    if text.count("{") != text.count("}"):
        raise ValueError("unbalanced nftables braces")
    if "dport 53" not in text or "dport 853" not in text:
        raise ValueError("DNS and encrypted DNS restrictions are required")


def activate_firewall(
    *, rules_path: Path = RULES_PATH, state_path: Path = STATE_PATH,
    runner: Callable = subprocess.run,
) -> None:
    if os.geteuid() != 0:
        raise PermissionError("firewall activation requires root")
    if state_path.exists():
        raise RuntimeError("FocusGuard firewall state already exists; inspect it before retrying")
    if shutil.which("nft") is None:
        raise RuntimeError("nft command is required for firewall activation")
    if not rules_path.exists():
        raise FileNotFoundError(f"reviewable firewall rules are missing: {rules_path}")
    rules = rules_path.read_text(encoding="utf-8")
    validate_nftables_rules(rules)
    existing = runner(
        ["nft", "list", "table", "inet", "focusguard"],
        check=False, capture_output=True, text=True, timeout=8,
    )
    if existing.returncode == 0:
        raise RuntimeError("nftables table inet focusguard already exists; refusing to replace it")
    runner(["nft", "-c", "-f", str(rules_path)], check=True,
           capture_output=True, text=True, timeout=15)
    runner(["nft", "-f", str(rules_path)], check=True,
           capture_output=True, text=True, timeout=15)
    verify = runner(
        ["nft", "list", "table", "inet", "focusguard"],
        check=False, capture_output=True, text=True, timeout=8,
    )
    if verify.returncode != 0:
        runner(["nft", "delete", "table", "inet", "focusguard"], check=False,
               capture_output=True, text=True, timeout=8)
        raise RuntimeError("nftables table was not present after activation")
    state_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(state_path, json.dumps({"family": "inet", "table": "focusguard"}, indent=2) + "\n")


def rollback_firewall(
    *, state_path: Path = STATE_PATH, runner: Callable = subprocess.run
) -> None:
    if os.geteuid() != 0:
        raise PermissionError("firewall rollback requires root")
    if not state_path.exists():
        raise FileNotFoundError("no FocusGuard firewall activation state was found")
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"firewall activation state is invalid: {exc}") from exc
    if state != {"family": "inet", "table": "focusguard"}:
        raise RuntimeError("firewall activation state contains an unexpected table")
    runner(["nft", "delete", "table", "inet", "focusguard"], check=True,
           capture_output=True, text=True, timeout=8)
    state_path.unlink()
