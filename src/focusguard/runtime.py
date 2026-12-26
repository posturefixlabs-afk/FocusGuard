"""Backend-aware, read-only runtime diagnostics."""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Callable

from .diagnostics import diagnose_systemd_resolved
from .policy import Policy


def diagnose_networkmanager(
    policy: Policy, *, state_path: Path, runner: Callable = subprocess.run
) -> list[tuple[str, bool, str]]:
    """Check NetworkManager dnsmasq routing without changing system state."""
    if not state_path.exists():
        return [("activation manifest", False, f"No NetworkManager activation state at {state_path}")]

    def run(args: list[str]):
        try:
            return runner(args, check=False, capture_output=True, text=True, timeout=8)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return None, str(exc)

    checks: list[tuple[str, bool, str]] = []
    resolv = run(["cat", "/etc/resolv.conf"])
    if isinstance(resolv, tuple):
        checks.append(("resolver configuration", False, resolv[1]))
    else:
        nameservers = {
            line.split()[1] for line in resolv.stdout.splitlines()
            if line.strip().startswith("nameserver ") and len(line.split()) >= 2
        }
        passed = resolv.returncode == 0 and bool({"127.0.0.1", "::1"} & nameservers)
        checks.append((
            "resolver configuration", passed,
            "System resolver points to the local DNS proxy" if passed
            else "Expected a local NetworkManager dnsmasq resolver in /etc/resolv.conf",
        ))

    domains = sorted(policy.effective_domains())
    if not domains:
        checks.append(("blocked-domain test", False, "No blocked domains are configured"))
    else:
        domain = domains[0]
        blocked = run(["getent", "ahostsv4", domain])
        if isinstance(blocked, tuple):
            checks.append(("blocked-domain test", False, blocked[1]))
        else:
            passed = blocked.returncode == 0 and "0.0.0.0" in blocked.stdout
            checks.append((
                "blocked-domain test", passed,
                f"{domain} returned 0.0.0.0" if passed
                else f"{domain} did not return the expected 0.0.0.0 answer",
            ))

    allowed = run(["getent", "ahostsv4", "example.com"])
    if isinstance(allowed, tuple):
        checks.append(("normal-DNS test", False, allowed[1]))
    else:
        passed = allowed.returncode == 0 and bool(allowed.stdout.strip()) and "0.0.0.0" not in allowed.stdout
        checks.append((
            "normal-DNS test", passed,
            "example.com resolved normally" if passed
            else "example.com did not resolve normally; check connectivity and upstream DNS",
        ))
    return checks


def recover_networkmanager(
    policy: Policy, *, state_path: Path, runner: Callable = subprocess.run
) -> tuple[bool, str]:
    """Reload NetworkManager DNS configuration only when read-only checks fail."""
    checks = diagnose_networkmanager(policy, state_path=state_path, runner=runner)
    if not state_path.exists():
        return False, "NetworkManager activation manifest is missing"
    if all(passed for _, passed, _ in checks):
        return True, "NetworkManager DNS is healthy; no recovery action was needed"
    try:
        runner(
            ["nmcli", "general", "reload"], check=True,
            capture_output=True, text=True, timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"NetworkManager configuration reload failed: {exc}"
    refreshed = diagnose_networkmanager(policy, state_path=state_path, runner=runner)
    failures = [f"{name}: {detail}" for name, passed, detail in refreshed if not passed]
    if failures:
        return False, "NetworkManager DNS remains unhealthy after a safe configuration reload: " + "; ".join(failures)
    return True, "NetworkManager DNS recovered after a configuration reload"


def diagnose_active_backend(
    policy: Policy, *, networkmanager_state: Path, resolved_state: Path,
    runner: Callable = subprocess.run,
) -> tuple[str, list[tuple[str, bool, str]]]:
    """Select the recorded backend; refuse ambiguous dual activation."""
    nm_active = networkmanager_state.exists()
    resolved_active = resolved_state.exists()
    if nm_active and resolved_active:
        return "conflict", [(
            "backend selection", False,
            "Both DNS backend manifests exist. Do not run both backends; inspect and roll back one.",
        )]
    if resolved_active:
        return "systemd-resolved", diagnose_systemd_resolved(
            policy, state_path=resolved_state, runner=runner
        )
    if nm_active:
        return "networkmanager", diagnose_networkmanager(
            policy, state_path=networkmanager_state, runner=runner
        )
    return "none", [(
        "activation manifest", False,
        "No FocusGuard DNS backend is recorded as active.",
    )]
