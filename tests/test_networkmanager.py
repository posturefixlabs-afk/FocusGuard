import pytest

import focusguard.networkmanager as nm
from focusguard.policy import Policy


def test_nm_renderers_are_deterministic_and_block_subdomains():
    assert nm.render_nm_config() == "# Managed by FocusGuard.\n[main]\ndns=dnsmasq\n"
    rendered = nm.render_nm_dnsmasq_config({"z.example", "a.example"})
    assert rendered.index("address=/a.example/#") < rendered.index("address=/z.example/#")
    assert "address=/a.example/0.0.0.0" not in rendered
    assert "server=" not in rendered
    assert "user=dnsmasq" in rendered


def test_activation_writes_configs_and_records_first_backup(tmp_path, monkeypatch):
    monkeypatch.setattr(nm.os, "geteuid", lambda: 0)
    conf = tmp_path / nm.NM_CONF_REL
    conf.parent.mkdir(parents=True)
    conf.write_text("[main]\ndns=default\n")
    nm.activate_networkmanager(Policy(categories={"adult": {"adult.example"}}), root=tmp_path)
    assert "dns=dnsmasq" in conf.read_text()
    assert "adult.example" in (tmp_path / nm.DNS_CONF_REL).read_text()
    state = tmp_path / nm.STATE_REL
    assert state.exists()
    record = tmp_path / nm.BACKUP_REL / nm.NM_CONF_REL
    assert record.read_text() == "[main]\ndns=default\n"


def test_rollback_restores_original_and_removes_new_files(tmp_path, monkeypatch):
    monkeypatch.setattr(nm.os, "geteuid", lambda: 0)
    conf = tmp_path / nm.NM_CONF_REL
    conf.parent.mkdir(parents=True)
    conf.write_text("[main]\ndns=default\n")
    nm.activate_networkmanager(Policy(categories={"adult": {"adult.example"}}), root=tmp_path)
    nm.rollback_networkmanager(root=tmp_path)
    assert conf.read_text() == "[main]\ndns=default\n"
    assert not (tmp_path / nm.DNS_CONF_REL).exists()
    assert not (tmp_path / nm.STATE_REL).exists()


def test_resolver_guard_refuses_systemd_resolved_stub(tmp_path):
    resolv = tmp_path / "etc/resolv.conf"
    resolv.parent.mkdir(parents=True)
    target = tmp_path / "run/systemd/resolve/stub-resolv.conf"
    target.parent.mkdir(parents=True)
    target.write_text("nameserver 127.0.0.53\\n")
    resolv.symlink_to(target)
    with pytest.raises(RuntimeError, match="systemd-resolved"):
        nm._check_resolver_compatibility(tmp_path)


def test_activation_refuses_conflicting_dns_plugin(tmp_path, monkeypatch):
    monkeypatch.setattr(nm.os, "geteuid", lambda: 0)
    other = tmp_path / "etc/NetworkManager/conf.d/10-custom.conf"
    other.parent.mkdir(parents=True)
    other.write_text("[main]\ndns=systemd-resolved\n")
    with pytest.raises(RuntimeError, match="conflicting"):
        nm.activate_networkmanager(Policy(), root=tmp_path)


def test_activation_requires_root(tmp_path, monkeypatch):
    monkeypatch.setattr(nm.os, "geteuid", lambda: 1000)
    with pytest.raises(PermissionError):
        nm.activate_networkmanager(Policy(), root=tmp_path)


def test_activation_refuses_empty_policy(tmp_path, monkeypatch):
    monkeypatch.setattr(nm.os, "geteuid", lambda: 0)
    with pytest.raises(RuntimeError, match="no blocked domains"):
        nm.activate_networkmanager(Policy(), root=tmp_path)
