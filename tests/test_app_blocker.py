from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace

import pytest

import focusguard.app_blocker as blocker


def test_add_remove_apps_and_lock_to_one_nonroot_user(tmp_path, monkeypatch):
    monkeypatch.setattr(
        blocker.pwd, "getpwnam",
        lambda name: SimpleNamespace(pw_uid=1000 if name == "daniel" else 1001, pw_name=name),
    )
    path = tmp_path / "apps.json"
    config = blocker.add_blocked_app("firefox", "daniel", path=path)
    assert config["target_uid"] == 1000
    assert config["process_names"] == ["firefox"]
    blocker.add_blocked_app("chromium", "daniel", path=path)
    assert blocker.load_app_config(path)["process_names"] == ["chromium", "firefox"]
    with pytest.raises(ValueError, match="different user"):
        blocker.add_blocked_app("vlc", "other", path=path)
    assert blocker.remove_blocked_app("firefox", path=path)
    assert not blocker.remove_blocked_app("firefox", path=path)


def test_reserved_or_invalid_process_names_are_rejected():
    with pytest.raises(ValueError, match="reserved"):
        blocker._validate_name("bash")
    with pytest.raises(ValueError, match="simple"):
        blocker._validate_name("../firefox")


def test_scan_processes_only_targets_matching_nonroot_uid(tmp_path):
    proc = tmp_path / "proc"
    binary = tmp_path / "usr/bin/firefox"
    binary.parent.mkdir(parents=True)
    binary.write_text("fake binary")
    chromium = tmp_path / "usr/bin/chromium"
    chromium.write_text("fake chromium")
    for pid, uid, comm, exe in [
        (101, 1000, "firefox", binary),
        (102, 0, "firefox", binary),
        (103, 1000, "chromium", chromium),
    ]:
        entry = proc / str(pid)
        entry.mkdir(parents=True)
        (entry / "status").write_text(f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        (entry / "comm").write_text(comm + "\n")
        (entry / "exe").symlink_to(exe)
    terminated = []
    result = blocker.scan_processes(
        {"target_uid": 1000, "process_names": ["firefox"]},
        proc_root=proc, terminate=terminated.append,
    )
    assert result == [(101, "firefox")]
    assert terminated == [101]


def test_app_blocker_service_is_hardened():
    unit = blocker.render_app_blocker_service("/opt/focusguard/bin/focusguard")
    assert "CapabilityBoundingSet=CAP_KILL" in unit
    assert "NoNewPrivileges=true" in unit
    assert "Restart=always" in unit
    assert "app-blocker-daemon" in unit


def test_install_and_remove_app_blocker_service(tmp_path, monkeypatch):
    monkeypatch.setattr(blocker.os, "geteuid", lambda: 0)
    monkeypatch.setattr(blocker, "DEFAULT_CONFIG", tmp_path / "apps.json")
    blocker.DEFAULT_CONFIG.write_text(
        '{"target_uid":1000,"target_user":"daniel","process_names":["firefox"]}'
    )
    service = tmp_path / "focusguard-app-blocker.service"
    calls = []
    def runner(args, **kwargs):
        calls.append(args)
        return CompletedProcess(args, 0, "", "")
    blocker.install_app_blocker("/usr/bin/focusguard", service_path=service, config_path=blocker.DEFAULT_CONFIG, runner=runner)
    assert "Managed by FocusGuard" in service.read_text()
    assert calls[-1] == ["systemctl", "enable", "--now", "focusguard-app-blocker.service"]
    blocker.remove_app_blocker(service_path=service, runner=runner)
    assert not service.exists()
    assert calls[-2] == ["systemctl", "disable", "--now", "focusguard-app-blocker.service"]


def test_install_refuses_unmanaged_app_blocker_unit(tmp_path, monkeypatch):
    monkeypatch.setattr(blocker.os, "geteuid", lambda: 0)
    monkeypatch.setattr(blocker, "DEFAULT_CONFIG", tmp_path / "apps.json")
    blocker.DEFAULT_CONFIG.write_text(
        '{"target_uid":1000,"target_user":"daniel","process_names":["firefox"]}'
    )
    service = tmp_path / "focusguard-app-blocker.service"
    service.write_text("unmanaged")
    with pytest.raises(RuntimeError, match="unmanaged"):
        blocker.install_app_blocker("/usr/bin/focusguard", service_path=service, config_path=blocker.DEFAULT_CONFIG)
    assert service.read_text() == "unmanaged"
