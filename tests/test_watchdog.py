from pathlib import Path
from subprocess import CompletedProcess

import pytest

import focusguard.watchdog as wd


def test_watchdog_units_are_hardened_and_periodic():
    service = wd.render_watchdog_service("/usr/bin/focusguard")
    timer = wd.render_watchdog_timer()
    assert "NoNewPrivileges=true" in service
    assert "ProtectHome=read-only" in service
    assert "ReadWritePaths=/etc/focusguard /etc/NetworkManager/dnsmasq.d" in service
    assert "ExecStart=/usr/bin/focusguard watchdog" in service
    assert "OnUnitActiveSec=1min" in timer


def test_install_watchdog_preserves_original_units_and_enables_timer(tmp_path, monkeypatch):
    monkeypatch.setattr(wd.os, "geteuid", lambda: 0)
    service = tmp_path / "focusguard-watchdog.service"
    timer = tmp_path / "focusguard-watchdog.timer"
    service.write_text("# Managed by FocusGuard\noriginal service\n")
    calls = []

    def runner(args, **kwargs):
        calls.append(args)
        return CompletedProcess(args, 0, "", "")

    wd.install_watchdog(
        runner=runner, service_path=service, timer_path=timer,
        backup_dir=tmp_path / "backup", executable="/usr/bin/focusguard",
    )
    assert "original service" in (tmp_path / "backup/focusguard-watchdog.service").read_text()
    assert "Managed by FocusGuard" in service.read_text()
    assert calls[-1] == ["systemctl", "enable", "--now", "focusguard-watchdog.timer"]


def test_install_refuses_unmanaged_unit_without_overwriting(tmp_path, monkeypatch):
    monkeypatch.setattr(wd.os, "geteuid", lambda: 0)
    service = tmp_path / "service"
    timer = tmp_path / "timer"
    service.write_text("someone else's unit")
    with pytest.raises(RuntimeError, match="unmanaged"):
        wd.install_watchdog(
            service_path=service, timer_path=timer,
            backup_dir=tmp_path / "backup", executable="/usr/bin/focusguard",
        )
    assert service.read_text() == "someone else's unit"


def test_recovery_restarts_only_when_service_is_inactive(tmp_path):
    state = tmp_path / "state"
    state.write_text("{}")
    calls = []

    def runner(args, **kwargs):
        calls.append(args)
        if args[1] == "is-active":
            if len([c for c in calls if c[1] == "is-active"]) == 1:
                return CompletedProcess(args, 3, "inactive\n", "")
            return CompletedProcess(args, 0, "active\n", "")
        return CompletedProcess(args, 0, "", "")

    passed, detail = wd.recover_resolved_service(state_path=state, runner=runner)
    assert passed
    assert "Restarted" in detail
    assert ["systemctl", "restart", "focusguard-dnsmasq.service"] in calls


def test_recovery_does_not_act_without_manifest(tmp_path):
    passed, detail = wd.recover_resolved_service(state_path=tmp_path / "missing")
    assert not passed
    assert "No systemd-resolved" in detail
