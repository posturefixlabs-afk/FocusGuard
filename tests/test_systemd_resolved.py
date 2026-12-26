import pytest

import focusguard.systemd_resolved as sr
from focusguard.policy import Policy


def adult_policy():
    return Policy(categories={"adult": {"adult.example"}})


def test_renderers_route_resolved_to_local_dnsmasq_and_avoid_loop():
    dropin = sr.render_resolved_dropin()
    assert "DNS=127.0.0.1" in dropin
    assert "Domains=~." in dropin
    assert "DNSStubListener=yes" in dropin
    config = sr.render_dnsmasq_config({"z.example", "a.example"})
    assert "no-resolv" in config
    assert "listen-address=127.0.0.1" in config
    assert "server=1.1.1.1" in config
    assert config.index("address=/a.example/0.0.0.0") < config.index("address=/z.example/0.0.0.0")
    assert "127.0.0.53" not in config


@pytest.mark.parametrize("upstreams", [
    (), ("not-an-ip",), ("127.0.0.53",), ("127.0.0.1",), ("1.1.1.1", "1.1.1.1"),
])
def test_invalid_upstreams_are_rejected(upstreams):
    with pytest.raises(ValueError):
        sr.render_dnsmasq_config({"adult.example"}, upstreams)


def test_service_is_dedicated_and_foreground():
    service = sr.render_service("/usr/sbin/dnsmasq")
    assert "ExecStart=/usr/sbin/dnsmasq" in service
    assert "--keep-in-foreground" in service
    assert "/etc/focusguard/dnsmasq-resolved.conf" in service


def test_activation_writes_three_configs_and_first_original_backups(tmp_path, monkeypatch):
    monkeypatch.setattr(sr.os, "geteuid", lambda: 0)
    original = tmp_path / sr.DNSMASQ_CONF_REL
    original.parent.mkdir(parents=True)
    original.write_text("# Managed by FocusGuard.\n# original fixture\n")
    sr.activate_systemd_resolved(adult_policy(), root=tmp_path)
    assert "adult.example" in (tmp_path / sr.DNSMASQ_CONF_REL).read_text()
    assert (tmp_path / sr.SERVICE_REL).exists()
    state = tmp_path / sr.STATE_REL
    assert state.exists()
    backup = tmp_path / sr.BACKUP_REL / sr.DNSMASQ_CONF_REL
    assert backup.read_text() == "# Managed by FocusGuard.\n# original fixture\n"


def test_rollback_restores_original_and_removes_new_files(tmp_path, monkeypatch):
    monkeypatch.setattr(sr.os, "geteuid", lambda: 0)
    original = tmp_path / sr.DNSMASQ_CONF_REL
    original.parent.mkdir(parents=True)
    original.write_text("# Managed by FocusGuard.\n# original fixture\n")
    sr.activate_systemd_resolved(adult_policy(), root=tmp_path)
    sr.rollback_systemd_resolved(root=tmp_path)
    assert original.read_text() == "# Managed by FocusGuard.\n# original fixture\n"
    assert original.exists()
    assert not (tmp_path / sr.SERVICE_REL).exists()
    assert not (tmp_path / sr.STATE_REL).exists()


def test_activation_refuses_existing_resolved_dns_configuration(tmp_path, monkeypatch):
    monkeypatch.setattr(sr.os, "geteuid", lambda: 0)
    config = tmp_path / "etc/systemd/resolved.conf.d/10-custom.conf"
    config.parent.mkdir(parents=True)
    config.write_text("[Resolve]\nDNS=192.0.2.1\n")
    with pytest.raises(RuntimeError, match="conflicting systemd-resolved"):
        sr.activate_systemd_resolved(adult_policy(), root=tmp_path)
    assert not (tmp_path / sr.STATE_REL).exists()


def test_activation_refuses_empty_policy_before_writing(tmp_path, monkeypatch):
    monkeypatch.setattr(sr.os, "geteuid", lambda: 0)
    with pytest.raises(RuntimeError, match="no blocked domains"):
        sr.activate_systemd_resolved(Policy(), root=tmp_path)
    assert not (tmp_path / sr.STATE_REL).exists()


def test_activation_refuses_non_root(tmp_path, monkeypatch):
    monkeypatch.setattr(sr.os, "geteuid", lambda: 1000)
    with pytest.raises(PermissionError):
        sr.activate_systemd_resolved(adult_policy(), root=tmp_path)



def test_partial_file_write_failure_restores_prior_state(tmp_path, monkeypatch):
    monkeypatch.setattr(sr.os, "geteuid", lambda: 0)
    real_write = sr.atomic_write
    calls = 0

    def failing_write(path, content):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated disk failure")
        return real_write(path, content)

    monkeypatch.setattr(sr, "atomic_write", failing_write)
    with pytest.raises(OSError, match="simulated disk failure"):
        sr.activate_systemd_resolved(adult_policy(), root=tmp_path)
    assert not (tmp_path / sr.RESOLVED_DROPIN_REL).exists()
    assert not (tmp_path / sr.DNSMASQ_CONF_REL).exists()
    assert not (tmp_path / sr.STATE_REL).exists()


def test_activation_refuses_unmanaged_target_file(tmp_path, monkeypatch):
    monkeypatch.setattr(sr.os, "geteuid", lambda: 0)
    target = tmp_path / sr.SERVICE_REL
    target.parent.mkdir(parents=True)
    target.write_text("[Unit]\nDescription=Someone else's DNS service\n")
    with pytest.raises(RuntimeError, match="unmanaged configuration"):
        sr.activate_systemd_resolved(adult_policy(), root=tmp_path)
    assert "Someone else's" in target.read_text()


def test_activation_refuses_extra_resolver_stub_listener(tmp_path, monkeypatch):
    monkeypatch.setattr(sr.os, "geteuid", lambda: 0)
    config = tmp_path / "etc/systemd/resolved.conf.d/10-extra.conf"
    config.parent.mkdir(parents=True)
    config.write_text("[Resolve]\nDNSStubListenerExtra=127.0.0.1\n")
    with pytest.raises(RuntimeError, match="conflicting systemd-resolved"):
        sr.activate_systemd_resolved(adult_policy(), root=tmp_path)


def test_activation_refuses_symlink_target(tmp_path, monkeypatch):
    monkeypatch.setattr(sr.os, "geteuid", lambda: 0)
    target = tmp_path / sr.SERVICE_REL
    target.parent.mkdir(parents=True)
    other = tmp_path / "someone-elses-service"
    other.write_text("# Managed by FocusGuard.\n[Unit]\n")
    target.symlink_to(other)
    with pytest.raises(RuntimeError, match="symlink"):
        sr.activate_systemd_resolved(adult_policy(), root=tmp_path)
    assert target.is_symlink()


def test_rollback_rejects_tampered_manifest_paths(tmp_path, monkeypatch):
    import json

    monkeypatch.setattr(sr.os, "geteuid", lambda: 0)
    state = tmp_path / sr.STATE_REL
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({"files": [
        {"path": "/tmp/unrelated", "backup": "/tmp/backup", "existed": False},
        {"path": "/tmp/unrelated2", "backup": "/tmp/backup2", "existed": False},
        {"path": "/tmp/unrelated3", "backup": "/tmp/backup3", "existed": False},
    ]}))
    with pytest.raises(RuntimeError, match="unexpected path"):
        sr.rollback_systemd_resolved(root=tmp_path)
    assert state.exists()
