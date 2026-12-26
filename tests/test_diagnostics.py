from pathlib import Path
from subprocess import CompletedProcess

from focusguard.diagnostics import diagnose_systemd_resolved
from focusguard.policy import Policy


def _runner(results):
    def run(args, **kwargs):
        key = tuple(args)
        return CompletedProcess(args, *results[key])
    return run


def test_doctor_reports_healthy_resolved_backend(tmp_path):
    state = tmp_path / "state.json"
    state.write_text("{}")
    results = {
        ("systemctl", "is-active", "focusguard-dnsmasq.service"): (0, "active\n", ""),
        ("resolvectl", "status"): (0, "Global\n DNS Servers: 127.0.0.1\n DNS Domain: ~.\n", ""),
        ("resolvectl", "query", "--type=A", "adult.example"): (0, "adult.example: 0.0.0.0\n", ""),
        ("resolvectl", "query", "--type=A", "example.com"): (0, "example.com: 93.184.216.34\n", ""),
    }
    checks = diagnose_systemd_resolved(
        Policy(categories={"adult": {"adult.example"}}),
        state_path=state,
        runner=_runner(results),
    )
    assert all(passed for _, passed, _ in checks)


def test_doctor_detects_service_and_dns_failures(tmp_path):
    state = tmp_path / "state.json"
    state.write_text("{}")
    results = {
        ("systemctl", "is-active", "focusguard-dnsmasq.service"): (3, "inactive\n", ""),
        ("resolvectl", "status"): (0, "Global\n DNS Servers: 192.168.1.1\n", ""),
        ("resolvectl", "query", "--type=A", "adult.example"): (0, "adult.example: 192.0.2.5\n", ""),
        ("resolvectl", "query", "--type=A", "example.com"): (0, "example.com: 0.0.0.0\n", ""),
    }
    checks = diagnose_systemd_resolved(
        Policy(categories={"adult": {"adult.example"}}),
        state_path=state,
        runner=_runner(results),
    )
    assert not all(passed for _, passed, _ in checks)


def test_doctor_does_not_claim_protection_without_activation_manifest(tmp_path):
    checks = diagnose_systemd_resolved(
        Policy(categories={"adult": {"adult.example"}}),
        state_path=tmp_path / "missing.json",
    )
    assert checks == [(
        "activation manifest",
        False,
        f"No systemd-resolved activation state found at {tmp_path / 'missing.json'}",
    )]
