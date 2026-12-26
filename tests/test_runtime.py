from subprocess import CompletedProcess

from focusguard.policy import Policy
from focusguard.runtime import diagnose_active_backend, diagnose_networkmanager


def policy():
    return Policy(categories={"adult": {"adult.example"}})


def test_networkmanager_diagnostics_pass_when_filter_and_normal_dns_work(tmp_path):
    state = tmp_path / "state.json"
    state.write_text("{}")

    def runner(args, **kwargs):
        if args[0] == "cat":
            return CompletedProcess(args, 0, "nameserver 127.0.0.1\n", "")
        if args[-1] == "adult.example":
            return CompletedProcess(args, 0, "0.0.0.0 adult.example\n", "")
        return CompletedProcess(args, 0, "93.184.216.34 example.com\n", "")

    checks = diagnose_networkmanager(policy(), state_path=state, runner=runner)
    assert len(checks) == 3
    assert all(check[1] for check in checks)


def test_backend_selector_refuses_both_manifests(tmp_path):
    nm = tmp_path / "nm.json"
    resolved = tmp_path / "resolved.json"
    nm.write_text("{}")
    resolved.write_text("{}")
    backend, checks = diagnose_active_backend(
        policy(), networkmanager_state=nm, resolved_state=resolved
    )
    assert backend == "conflict"
    assert not checks[0][1]


def test_backend_selector_reports_no_active_backend(tmp_path):
    backend, checks = diagnose_active_backend(
        policy(), networkmanager_state=tmp_path / "nm",
        resolved_state=tmp_path / "resolved",
    )
    assert backend == "none"
    assert not checks[0][1]
