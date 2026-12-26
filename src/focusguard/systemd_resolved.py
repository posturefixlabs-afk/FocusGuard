"""Transactional systemd-resolved integration via a dedicated dnsmasq instance."""
from __future__ import annotations

import ipaddress
import json
import os
import pwd
from pathlib import Path
import shutil
import subprocess
from typing import Callable

from .dns import DEFAULT_UPSTREAMS
from .domains import normalize_domain
from .hosts import atomic_write
from .policy import Policy

RESOLVED_DROPIN_REL = Path("etc/systemd/resolved.conf.d/99-focusguard.conf")
DNSMASQ_CONF_REL = Path("etc/focusguard/dnsmasq-resolved.conf")
SERVICE_REL = Path("etc/systemd/system/focusguard-dnsmasq.service")
STATE_REL = Path("var/lib/focusguard/systemd-resolved-state.json")
BACKUP_REL = Path("var/lib/focusguard/systemd-resolved-backups")


def _validated_upstreams(upstreams: tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(upstreams, (tuple, list)) or not upstreams:
        raise ValueError("at least one explicit upstream DNS server is required")
    result = []
    for server in upstreams:
        if not isinstance(server, str):
            raise ValueError("upstream DNS addresses must be strings")
        try:
            address = ipaddress.ip_address(server)
        except ValueError as exc:
            raise ValueError(f"invalid upstream DNS address: {server!r}") from exc
        if address.is_loopback:
            raise ValueError("upstream DNS must not point to a local resolver (DNS loop risk)")
        result.append(str(address))
    if len(set(result)) != len(result):
        raise ValueError("upstream DNS addresses must be unique")
    return tuple(result)


def render_resolved_dropin() -> str:
    return (
        "# Managed by FocusGuard. Restore with: focusguard resolved-rollback\n"
        "[Resolve]\nDNS=127.0.0.1\nDomains=~.\nDNSStubListener=yes\n"
    )


def render_dnsmasq_config(
    domains: set[str], upstreams: tuple[str, ...] = DEFAULT_UPSTREAMS
) -> str:
    servers = _validated_upstreams(upstreams)
    if not isinstance(domains, (set, frozenset)):
        raise ValueError("domains must be a set")
    normalized = sorted({normalize_domain(domain) for domain in domains})
    lines = [
        "# Managed by FocusGuard.",
        "no-resolv", "no-hosts", "bind-interfaces",
        "listen-address=127.0.0.1", "port=53", "cache-size=10000",
        "domain-needed", "bogus-priv", "stop-dns-rebind", "user=dnsmasq",
    ]
    lines.extend(f"server={server}" for server in servers)
    for domain in normalized:
        lines.append(f"address=/{domain}/#")
    return "\n".join(lines) + "\n"


def render_service(dnsmasq_path: str = "/usr/sbin/dnsmasq") -> str:
    if not isinstance(dnsmasq_path, str) or not dnsmasq_path.startswith("/") or any(
        char in dnsmasq_path for char in "\r\n"
    ):
        raise ValueError("dnsmasq executable path must be absolute and valid")
    return f"""[Unit]
Description=FocusGuard local DNS filtering resolver
# Managed by FocusGuard.
After=network.target
Wants=network.target

[Service]
Type=simple
ExecStart={dnsmasq_path} --keep-in-foreground --conf-file=/etc/focusguard/dnsmasq-resolved.conf --pid-file=/run/focusguard-dnsmasq.pid
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/run

[Install]
WantedBy=multi-user.target
"""


def _check_root() -> None:
    if os.geteuid() != 0:
        raise PermissionError("systemd-resolved integration requires root; rerun with sudo")


def _check_host(root: Path) -> None:
    if root != Path("/"):
        return
    for executable in ("dnsmasq", "systemctl", "resolvectl"):
        if shutil.which(executable) is None:
            raise RuntimeError(f"{executable} is required for systemd-resolved integration")
    try:
        pwd.getpwnam("dnsmasq")
    except KeyError as exc:
        raise RuntimeError("the dnsmasq system account is required for safe upstream DNS filtering") from exc
    active = subprocess.run(
        ["systemctl", "is-active", "--quiet", "systemd-resolved"],
        check=False, capture_output=True, text=True,
    )
    if active.returncode:
        raise RuntimeError("systemd-resolved must be active before FocusGuard can integrate with it")
    resolv_conf = Path("/etc/resolv.conf")
    try:
        target = resolv_conf.resolve(strict=True)
        content = resolv_conf.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"cannot safely inspect {resolv_conf}: {exc}") from exc
    if "systemd/resolve/" not in str(target) or "nameserver 127.0.0.53" not in content:
        raise RuntimeError("system is not using the systemd-resolved stub at 127.0.0.53; no changes made")


def _check_conflicts(root: Path) -> None:
    """Refuse existing explicit global DNS/routing directives to avoid overriding them."""
    main = root / "etc/systemd/resolved.conf"
    candidates = [main] if main.exists() else []
    dropins = root / "etc/systemd/resolved.conf.d"
    if dropins.exists():
        candidates.extend(sorted(dropins.glob("*.conf")))
    for path in candidates:
        if path.name == RESOLVED_DROPIN_REL.name:
            continue
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")) or "=" not in line:
                continue
            key, value = (part.strip() for part in line.split("=", 1))
            normalized_key = key.lower()
            if (normalized_key in {"dns", "domains", "dnsstublistenerextra"} and value) or (
                normalized_key == "dnsstublistener" and value.lower() != "yes"
            ):
                raise RuntimeError(
                    f"conflicting systemd-resolved setting in {path}: {key}; "
                    "review existing DNS configuration before enabling FocusGuard"
                )


def _snapshot(target: Path, backup: Path) -> dict:
    existed = target.exists()
    if existed and not backup.exists():
        backup.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, backup)
    return {"path": str(target), "backup": str(backup), "existed": existed}


def _restore_records(records: list[dict]) -> None:
    """Attempt every restore, keeping the resolver drop-in (the first record) last."""
    errors: list[str] = []
    for record in reversed(records):
        target, backup = Path(record["path"]), Path(record["backup"])
        try:
            if target.is_symlink() or backup.is_symlink():
                raise RuntimeError(f"refusing rollback through symlink: {target} or {backup}")
            if record["existed"]:
                if not backup.exists():
                    raise RuntimeError(f"missing rollback backup: {backup}")
                atomic_write(target, backup.read_text(encoding="utf-8"))
            else:
                target.unlink(missing_ok=True)
        except Exception as exc:
            errors.append(f"{target}: {exc}")
    if errors:
        raise RuntimeError("one or more configuration restores failed: " + "; ".join(errors))


def _recover_services(runner: Callable) -> None:
    """Try both recovery operations even if daemon-reload fails."""
    errors: list[str] = []
    for args in (
        ["systemctl", "daemon-reload"],
        ["systemctl", "restart", "systemd-resolved.service"],
    ):
        try:
            _run(runner, args)
        except Exception as exc:
            errors.append(f"{' '.join(args)}: {exc}")
    if errors:
        raise RuntimeError("service recovery failed: " + "; ".join(errors))


def _run(runner: Callable, args: list[str], *, check: bool = True):
    return runner(args, check=check, capture_output=True, text=True)


def activate_systemd_resolved(
    policy: Policy, *, root: Path = Path("/"),
    upstreams: tuple[str, ...] = DEFAULT_UPSTREAMS,
    runner: Callable = subprocess.run,
    manage_system: bool | None = None,
) -> None:
    """Install the dedicated resolver, then verify filtering via resolvectl."""
    _check_root()
    if manage_system is None:
        manage_system = root == Path("/")
    _check_host(root)
    _check_conflicts(root)
    domains = policy.effective_domains()
    if not domains:
        raise RuntimeError("no blocked domains are configured; import a reviewed feed or add domains before activation")
    dns_content = render_dnsmasq_config(domains, upstreams)
    dnsmasq_path = shutil.which("dnsmasq") or "/usr/sbin/dnsmasq"
    service_content = render_service(dnsmasq_path)
    state_path = root / STATE_REL
    if state_path.exists():
        raise RuntimeError("systemd-resolved integration is already recorded; rollback before reactivating")
    targets = (
        (root / RESOLVED_DROPIN_REL, render_resolved_dropin()),
        (root / DNSMASQ_CONF_REL, dns_content),
        (root / SERVICE_REL, service_content),
    )
    records: list[dict] = []
    try:
        for target, rendered in targets:
            if target.is_symlink():
                raise RuntimeError(f"refusing to replace symlink configuration: {target}")
            if target.exists() and "# Managed by FocusGuard." not in target.read_text(encoding="utf-8"):
                raise RuntimeError(f"refusing to overwrite unmanaged configuration: {target}")
            backup = root / BACKUP_REL / target.relative_to(root)
            records.append(_snapshot(target, backup))
            atomic_write(target, rendered)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(state_path, json.dumps({"files": records}, indent=2) + "\n")
        if manage_system:
            _run(runner, [dnsmasq_path, "--test", "--conf-file=/etc/focusguard/dnsmasq-resolved.conf"])
            _run(runner, ["systemctl", "daemon-reload"])
            _run(runner, ["systemctl", "enable", "--now", "focusguard-dnsmasq.service"])
            _run(runner, ["systemctl", "restart", "systemd-resolved.service"])
            resolv_conf = root / "etc/resolv.conf"
            if "nameserver 127.0.0.53" not in resolv_conf.read_text(encoding="utf-8"):
                raise RuntimeError("systemd-resolved stub listener is not present after activation")
            domain = sorted(domains)[0]
            # Verify both address families explicitly. A generic query can hide
            # a leak in the other family or return only one RR type.
            for record_type, expected_address in (("A", "0.0.0.0"), ("AAAA", "::")):
                family = "ahostsv4" if record_type == "A" else "ahostsv6"
                result = _run(
                    runner,
                    ["getent", family, domain],
                    check=False,
                )
                if result.returncode or expected_address not in result.stdout:
                    raise RuntimeError(
                        f"DNS filtering verification failed for {domain} ({record_type})"
                    )
    except Exception as activation_error:
        try:
            # Never remove the resolver's 127.0.0.1 route while dnsmasq may still run.
            # If stopping the service fails, preserve the installed files and state for
            # manual recovery rather than risking a resolver pointed at a dead service.
            if manage_system:
                _run(runner, ["systemctl", "disable", "--now", "focusguard-dnsmasq.service"])
            restore_error: Exception | None = None
            try:
                _restore_records(records)
            except Exception as exc:
                restore_error = exc
            service_error: Exception | None = None
            if manage_system:
                try:
                    _recover_services(runner)
                except Exception as exc:
                    service_error = exc
            if restore_error or service_error:
                details = "; ".join(str(error) for error in (restore_error, service_error) if error)
                raise RuntimeError(details)
        except Exception as rollback_error:
            raise RuntimeError(
                f"systemd-resolved activation failed ({activation_error}); rollback also failed "
                f"({rollback_error}). Inspect resolver state before retrying."
            ) from rollback_error
        state_path.unlink(missing_ok=True)
        raise


def rollback_systemd_resolved(
    *, root: Path = Path("/"), runner: Callable = subprocess.run,
    manage_system: bool | None = None,
) -> None:
    """Disable the FocusGuard DNS service and restore first-original configuration."""
    _check_root()
    if manage_system is None:
        manage_system = root == Path("/")
    state_path = root / STATE_REL
    if not state_path.exists():
        raise FileNotFoundError("no FocusGuard systemd-resolved activation state was found")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    if not isinstance(state, dict):
        raise RuntimeError("systemd-resolved rollback state is invalid")
    records = state.get("files")
    expected = (
        (root / RESOLVED_DROPIN_REL, root / BACKUP_REL / RESOLVED_DROPIN_REL),
        (root / DNSMASQ_CONF_REL, root / BACKUP_REL / DNSMASQ_CONF_REL),
        (root / SERVICE_REL, root / BACKUP_REL / SERVICE_REL),
    )
    if not isinstance(records, list) or len(records) != len(expected):
        raise RuntimeError("systemd-resolved rollback state is invalid")
    for record, (target, backup) in zip(records, expected):
        if (
            not isinstance(record, dict)
            or record.get("path") != str(target)
            or record.get("backup") != str(backup)
            or type(record.get("existed")) is not bool
        ):
            raise RuntimeError("systemd-resolved rollback state contains an unexpected path or value")
    if manage_system:
        # Stop first. If this fails, leave the resolver configuration and recovery
        # manifest intact so the active DNS path is not silently dismantled.
        _run(runner, ["systemctl", "disable", "--now", "focusguard-dnsmasq.service"])
    restore_error: Exception | None = None
    try:
        _restore_records(records)
    except Exception as exc:
        restore_error = exc
    service_error: Exception | None = None
    if manage_system:
        try:
            _recover_services(runner)
        except Exception as exc:
            service_error = exc
    if restore_error or service_error:
        details = "; ".join(str(error) for error in (restore_error, service_error) if error)
        raise RuntimeError(f"rollback incomplete: {details}")
    state_path.unlink()
