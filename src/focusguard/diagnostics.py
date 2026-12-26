"""Read-only runtime diagnostics for the systemd-resolved backend.

The doctor command reports observed state; it never changes system configuration.
"""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Callable

from .policy import Policy


def diagnose_systemd_resolved(
    policy: Policy,
    *,
    state_path: Path,
    runner: Callable = subprocess.run,
) -> list[tuple[str, bool, str]]:
    """Return named checks as (name, passed, detail) tuples."""
    checks: list[tuple[str, bool, str]] = []

    if not state_path.exists():
        return [(
            "activation manifest",
            False,
            f"No systemd-resolved activation state found at {state_path}",
        )]

    def execute(args: list[str]):
        try:
            return runner(
                args, check=False, capture_output=True, text=True, timeout=8
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return None, str(exc)

    service = execute(["systemctl", "is-active", "focusguard-dnsmasq.service"])
    if isinstance(service, tuple):
        checks.append(("dnsmasq service", False, service[1]))
    else:
        active = service.returncode == 0 and service.stdout.strip() == "active"
        checks.append((
            "dnsmasq service",
            active,
            service.stdout.strip() or service.stderr.strip() or "No service status returned",
        ))

    status = execute(["resolvectl", "status"])
    if isinstance(status, tuple):
        checks.append(("resolver routing", False, status[1]))
    else:
        output = status.stdout
        has_local_dns = "127.0.0.1" in output
        has_global_route = "~." in output
        passed = status.returncode == 0 and has_local_dns and has_global_route
        detail = (
            "Global DNS route points to the local FocusGuard resolver"
            if passed else
            "Expected 127.0.0.1 DNS and the ~. global routing domain were not both observed"
        )
        checks.append(("resolver routing", passed, detail))

    domains = sorted(policy.effective_domains())
    if not domains:
        checks.append(("blocked-domain test", False, "No blocked domains are configured"))
    else:
        domain = domains[0]
        blocked = execute(["resolvectl", "query", "--type=A", domain])
        if isinstance(blocked, tuple):
            checks.append(("blocked-domain test", False, blocked[1]))
        else:
            passed = blocked.returncode == 0 and "0.0.0.0" in blocked.stdout
            checks.append((
                "blocked-domain test",
                passed,
                f"{domain} returned the expected 0.0.0.0 answer"
                if passed else
                f"{domain} did not return the expected 0.0.0.0 answer",
            ))

    allowed = execute(["resolvectl", "query", "--type=A", "example.com"])
    if isinstance(allowed, tuple):
        checks.append(("normal-DNS test", False, allowed[1]))
    else:
        answer = allowed.stdout
        passed = allowed.returncode == 0 and bool(answer.strip()) and "0.0.0.0" not in answer
        checks.append((
            "normal-DNS test",
            passed,
            "example.com resolved without being sinkholed"
            if passed else
            "example.com did not resolve normally; check connectivity and upstream DNS",
        ))

    return checks
