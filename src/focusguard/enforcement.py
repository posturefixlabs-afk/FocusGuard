"""Refresh the currently active DNS backend after policy changes."""
from __future__ import annotations

from pathlib import Path
import re
import subprocess
from typing import Callable

from .hosts import atomic_write
from .networkmanager import DNS_CONF_REL, STATE_REL as NM_STATE_REL, render_nm_dnsmasq_config
from .policy import Policy
from .systemd_resolved import DNSMASQ_CONF_REL, STATE_REL as RESOLVED_STATE_REL, render_dnsmasq_config


def _resolved_reports_blocked(result: subprocess.CompletedProcess, expected_address: str) -> bool:
    """Accept a sinkhole address or systemd-resolved's equivalent NODATA result.

    systemd-resolved may suppress dnsmasq's 0.0.0.0/:: sinkhole records and
    report that the requested RR type is absent. That is still fail-closed:
    the client receives no address with which to connect. Other resolver
    errors must remain failures so an unavailable or misrouted resolver cannot
    be mistaken for successful enforcement.
    """
    if result.returncode == 0:
        return expected_address in (result.stdout or "")
    detail = f"{result.stdout or ''}\n{result.stderr or ''}".lower()
    return "does not have any rr of the requested type" in detail


def apply_active_policy(
    policy: Policy, *, networkmanager_state: Path = Path("/var/lib/focusguard/networkmanager-state.json"),
    resolved_state: Path = Path("/var/lib/focusguard/systemd-resolved-state.json"),
    root: Path = Path("/"), runner: Callable = subprocess.run,
    manage_system: bool | None = None,
) -> str:
    """Refresh exactly one recorded DNS backend and verify the blocked-domain answer."""
    if manage_system is None:
        manage_system = root == Path("/")
    nm_active = (root / NM_STATE_REL).exists() if root != Path("/") else networkmanager_state.exists()
    resolved_active = (root / RESOLVED_STATE_REL).exists() if root != Path("/") else resolved_state.exists()
    if nm_active == resolved_active:
        raise RuntimeError("exactly one active FocusGuard DNS backend is required before applying policy")
    domains = policy.effective_domains()
    if not domains:
        raise RuntimeError("refusing to apply an empty blocking policy")

    if resolved_active:
        target = root / DNSMASQ_CONF_REL
        if not target.exists():
            raise RuntimeError(f"active systemd-resolved dnsmasq configuration is missing: {target}")
        previous = target.read_text(encoding="utf-8")
        upstreams = tuple(re.findall(r"^server=(\S+)$", previous, flags=re.MULTILINE))
        if not upstreams:
            raise RuntimeError("cannot safely determine the active upstream DNS servers")
        atomic_write(target, render_dnsmasq_config(domains, upstreams))
        try:
            if manage_system:
                runner(["systemctl", "restart", "focusguard-dnsmasq.service"], check=True,
                       capture_output=True, text=True, timeout=20)
                test_domain = sorted(domains)[0]
                # Verify both address families. systemd-resolved can translate
                # dnsmasq's 0.0.0.0/:: sinkhole records into an explicit NODATA
                # response ("does not have any RR..."), which is also fail-closed.
                for record_type, expected_address in (("A", "0.0.0.0"), ("AAAA", "::")):
                    result = runner(
                        ["resolvectl", "query", f"--type={record_type}", test_domain],
                        check=False, capture_output=True, text=True, timeout=8,
                    )
                    if not _resolved_reports_blocked(result, expected_address):
                        raise RuntimeError(
                            f"policy verification failed for {test_domain} ({record_type})"
                        )
        except Exception:
            atomic_write(target, previous)
            if manage_system:
                runner(["systemctl", "restart", "focusguard-dnsmasq.service"], check=False,
                       capture_output=True, text=True, timeout=20)
            raise
        return "systemd-resolved"

    target = root / DNS_CONF_REL
    if not target.exists():
        raise RuntimeError(f"active NetworkManager dnsmasq configuration is missing: {target}")
    previous = target.read_text(encoding="utf-8")
    atomic_write(target, render_nm_dnsmasq_config(domains))
    try:
        if manage_system:
            runner(["nmcli", "general", "reload"], check=True, capture_output=True, text=True, timeout=20)
            test_domain = sorted(domains)[0]
            result = runner(["getent", "ahostsv4", test_domain], check=False,
                            capture_output=True, text=True, timeout=8)
            if result.returncode != 0 or "0.0.0.0" not in result.stdout:
                raise RuntimeError(f"policy verification failed for {test_domain}")
    except Exception:
        atomic_write(target, previous)
        if manage_system:
            runner(["nmcli", "general", "reload"], check=False, capture_output=True, text=True, timeout=20)
        raise
    return "networkmanager"
