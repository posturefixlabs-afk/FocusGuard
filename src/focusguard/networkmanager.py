"""Transactional NetworkManager dnsmasq integration for Linux Mint.

Activation is explicit. It backs up existing files, installs managed drop-ins,
restarts NetworkManager, verifies the local resolver and a blocked-domain DNS
answer, and restores the previous files if any step fails.
"""
from __future__ import annotations

import configparser
import json
import os
import pwd
from pathlib import Path
import shutil
import subprocess
from typing import Callable

from .domains import normalize_domain
from .hosts import atomic_write
from .policy import Policy

NM_CONF_REL = Path("etc/NetworkManager/conf.d/90-focusguard-dns.conf")
DNS_CONF_REL = Path("etc/NetworkManager/dnsmasq.d/focusguard.conf")
STATE_REL = Path("var/lib/focusguard/networkmanager-state.json")
BACKUP_REL = Path("var/lib/focusguard/networkmanager-backups")


def render_nm_config() -> str:
    return "# Managed by FocusGuard.\n[main]\ndns=dnsmasq\n"


def render_nm_dnsmasq_config(domains: set[str]) -> str:
    """Render NetworkManager's dnsmasq snippet; upstream DNS remains NM-managed."""
    normalized = sorted({normalize_domain(item) for item in domains})
    lines = [
        "# Managed by FocusGuard; NetworkManager supplies upstream DNS.",
        "user=dnsmasq",
    ]
    for domain in normalized:
        lines.append(f"address=/{domain}/#")
    return "\n".join(lines) + "\n"


def _check_root() -> None:
    if os.geteuid() != 0:
        raise PermissionError("NetworkManager integration requires root; rerun with sudo")


def _check_networkmanager(root: Path) -> None:
    if root == Path("/"):
        if not (root / "run/NetworkManager").exists():
            raise RuntimeError("NetworkManager does not appear to be running")
        if shutil.which("nmcli") is None:
            raise RuntimeError("nmcli is required for NetworkManager integration")
        if shutil.which("dnsmasq") is None:
            raise RuntimeError("dnsmasq is required for NetworkManager's DNS filtering plugin")
        try:
            pwd.getpwnam("dnsmasq")
        except KeyError as exc:
            raise RuntimeError("the dnsmasq system account is required for safe upstream DNS filtering") from exc


def _check_resolver_compatibility(root: Path) -> None:
    """Refuse the current dnsmasq integration when systemd-resolved owns the stub."""
    resolv_conf = root / "etc/resolv.conf"
    # Unit tests use isolated filesystem roots, not complete Linux installations.
    # Only the real host must have an inspectable resolver configuration.
    if root != Path("/") and not resolv_conf.exists():
        return
    try:
        resolved_target = resolv_conf.resolve(strict=True)
        content = resolv_conf.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"cannot safely inspect {resolv_conf}: {exc}") from exc
    if "/systemd/resolve/" in str(resolved_target) or any(
        line.strip() == "nameserver 127.0.0.53" for line in content.splitlines()
    ):
        raise RuntimeError(
            "systemd-resolved currently owns /etc/resolv.conf; this NetworkManager "
            "dnsmasq integration is not yet compatible with that resolver mode. "
            "No configuration was changed. Keep your current DNS setup and use "
            "the planned systemd-resolved integration instead."
        )


def _check_conflicts(root: Path) -> None:
    candidates = [root / "etc/NetworkManager/NetworkManager.conf"]
    directory = root / "etc/NetworkManager/conf.d"
    if directory.exists():
        candidates.extend(sorted(directory.glob("*.conf")))
    for path in candidates:
        if path.name == NM_CONF_REL.name or not path.exists():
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
                    "resolve it manually before enabling FocusGuard"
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
    """Enable NetworkManager's dnsmasq plugin with verification and auto-rollback."""
    _check_root()
    _check_networkmanager(root)
    _check_resolver_compatibility(root)
    _check_conflicts(root)
    effective_domains = policy.effective_domains()
    if not effective_domains:
        raise RuntimeError("no blocked domains are configured; import a reviewed feed or add domains before activation")

    state_path = root / STATE_REL
    targets = (
        (root / NM_CONF_REL, render_nm_config()),
        (root / DNS_CONF_REL, render_nm_dnsmasq_config(effective_domains)),
    )
    records: list[dict] = []
    try:
        for target, rendered in targets:
            backup = root / BACKUP_REL / target.relative_to(root)
            records.append(_snapshot(target, backup))
            atomic_write(target, rendered)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(state_path, json.dumps({"files": records}, indent=2) + "\n")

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
            test_domain = sorted(effective_domains)[0]
            query = runner(
                ["getent", "ahostsv4", test_domain],
                check=False, capture_output=True, text=True,
            )
            if query.returncode != 0 or "0.0.0.0" not in query.stdout:
                raise RuntimeError(f"DNS filtering verification failed for {test_domain}")
    except Exception as activation_error:
        try:
            _restore_records(records)
        except Exception as rollback_error:
            raise RuntimeError(
                f"NetworkManager activation failed ({activation_error}); "
                f"configuration rollback also failed ({rollback_error}). "
                "Do not retry activation until the resolver configuration is inspected."
            ) from rollback_error
        if root == Path("/"):
            try:
                runner(["nmcli", "general", "reload"], check=True, capture_output=True, text=True)
                runner(["systemctl", "restart", "NetworkManager"], check=True, capture_output=True, text=True)
            except Exception as restart_error:
                raise RuntimeError(
                    f"NetworkManager activation failed ({activation_error}); original files were restored, "
                    f"but restarting NetworkManager with them failed ({restart_error})."
                ) from restart_error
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
