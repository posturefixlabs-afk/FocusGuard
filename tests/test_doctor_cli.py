from argparse import Namespace

import focusguard.cli as cli


def test_doctor_returns_failure_when_any_live_check_fails(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "SYSTEMD_RESOLVED_STATE", tmp_path / "state.json")
    monkeypatch.setattr(
        cli,
        "diagnose_active_backend",
        lambda policy, networkmanager_state, resolved_state: ("systemd-resolved", [
            ("dnsmasq service", True, "active"),
            ("blocked-domain test", False, "unexpected answer"),
        ]),
    )
    assert cli.command_doctor(Namespace()) == 1
    output = capsys.readouterr().out
    assert "[PASS] dnsmasq service" in output
    assert "[FAIL] blocked-domain test" in output
    assert "Result: 1/2 checks passed" in output


def test_doctor_returns_success_when_all_live_checks_pass(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "SYSTEMD_RESOLVED_STATE", tmp_path / "state.json")
    monkeypatch.setattr(
        cli,
        "diagnose_active_backend",
        lambda policy, networkmanager_state, resolved_state: ("systemd-resolved", [("dnsmasq service", True, "active")]),
    )
    assert cli.command_doctor(Namespace()) == 0
    assert "Result: 1/1 checks passed" in capsys.readouterr().out


def test_doctor_is_registered_in_cli_parser():
    args = cli.build_parser().parse_args(["doctor"])
    assert args.command == "doctor"
    assert args.handler is cli.command_doctor
