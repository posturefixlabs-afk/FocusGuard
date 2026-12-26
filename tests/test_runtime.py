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


def test_networkmanager_recovery_does_not_reload_healthy_backend(tmp_path):
    from focusguard.runtime import recover_networkmanager
    state = tmp_path / "state.json"
    state.write_text("{}")
    calls = []
    def runner(args, **kwargs):
        calls.append(args)
        if args[0] == "cat":
            return CompletedProcess(args, 0, "nameserver 127.0.0.1\\n", "")
        if args[-1] == "adult.example":
            return CompletedProcess(args, 0, "0.0.0.0 adult.example\\n", "")
        return CompletedProcess(args, 0, "93.184.216.34 example.com\\n", "")
    passed, detail = recover_networkmanager(policy(), state_path=state, runner=runner)
    assert passed
    assert "no recovery action" in detail
    assert not any(args[0] == "nmcli" for args in calls)


def test_networkmanager_recovery_reloads_only_after_failed_checks(tmp_path):
    from focusguard.runtime import recover_networkmanager
    state = tmp_path / "state.json"
    state.write_text("{}")
    reloaded = False
    calls = []
    def runner(args, **kwargs):
        nonlocal reloaded
        calls.append(args)
        if args[0] == "nmcli":
            reloaded = True
            return CompletedProcess(args, 0, "", "")
        if args[0] == "cat":
            text = "nameserver 127.0.0.1\\n" if reloaded else "nameserver 192.168.18.1\\n"
            return CompletedProcess(args, 0, text, "")
        if args[-1] == "adult.example":
            text = "0.0.0.0 adult.example\\n" if reloaded else "192.0.2.2 adult.example\\n"
            return CompletedProcess(args, 0, text, "")
        return CompletedProcess(args, 0, "93.184.216.34 example.com\\n", "")
    passed, detail = recover_networkmanager(policy(), state_path=state, runner=runner)
    assert passed
    assert "recovered" in detail
    assert any(args == ["nmcli", "general", "reload"] for args in calls)


def test_networkmanager_recovery_reports_reload_failure(tmp_path):
    import subprocess
    from focusguard.runtime import recover_networkmanager
    state = tmp_path / "state.json"
    state.write_text("{}")
    def runner(args, **kwargs):
        if args[0] == "cat":
            return CompletedProcess(args, 0, "nameserver 192.168.18.1\\n", "")
        if args[-1] == "adult.example":
            return CompletedProcess(args, 0, "192.0.2.2 adult.example\\n", "")
        return CompletedProcess(args, 0, "93.184.216.34 example.com\\n", "")
    def fail_reload(args, **kwargs):
        raise subprocess.CalledProcessError(1, args, stderr="reload failed")
    calls = 0
    def combined(args, **kwargs):
        nonlocal calls
        calls += 1
        return fail_reload(args, **kwargs) if args[0] == "nmcli" else runner(args, **kwargs)
    passed, detail = recover_networkmanager(policy(), state_path=state, runner=combined)
    assert not passed
    assert "reload failed" in detail
