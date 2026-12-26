from pathlib import Path

import pytest
import focusguard.deploy as deploy
from focusguard.policy import Policy

def test_preflight_reports_core_tools(monkeypatch):
    monkeypatch.setattr(deploy.os, "geteuid", lambda: 1000)
    result = deploy.preflight()
    assert result["root"] is False
    assert set(result) == {"root", "systemd", "networkmanager", "dnsmasq", "nft", "firefox", "chromium"}

def test_deployment_preserves_first_original_and_writes_managed_files(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy.os, "geteuid", lambda: 0)
    target = tmp_path / "etc/firefox/policies/policies.json"
    target.parent.mkdir(parents=True)
    target.write_text('{"existing": true}\n')
    written = deploy.install_reviewed_configs(Policy(categories={"adult": {"adult.example"}}), root=tmp_path)
    assert target in written
    backup = tmp_path / "var/lib/focusguard/config-backups/etc/firefox/policies/policies.json"
    assert backup.read_text() == '{"existing": true}\n'
    assert '"DNSOverHTTPS"' in target.read_text()
    assert (tmp_path / "etc/focusguard/dnsmasq.conf").exists()
    assert "adult.example" in (tmp_path / "etc/focusguard/dnsmasq.conf").read_text()

def test_deployment_requires_root(monkeypatch, tmp_path):
    monkeypatch.setattr(deploy.os, "geteuid", lambda: 1000)
    import pytest
    with pytest.raises(PermissionError):
        deploy.install_reviewed_configs(Policy(), root=tmp_path)


def test_deployment_rollback_restores_originals_and_removes_new_files(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy.os, "geteuid", lambda: 0)
    target = tmp_path / "etc/firefox/policies/policies.json"
    target.parent.mkdir(parents=True)
    target.write_text('{"existing": true}\\n')
    deploy.install_reviewed_configs(
        Policy(categories={"adult": {"adult.example"}}), root=tmp_path
    )
    deploy.rollback_reviewed_configs(root=tmp_path)
    assert target.read_text() == '{"existing": true}\\n'
    assert not (tmp_path / "etc/chromium/policies/managed/focusguard.json").exists()
    assert not (tmp_path / "etc/focusguard/dnsmasq.conf").exists()
    assert not (tmp_path / "var/lib/focusguard/config-deployment-state.json").exists()


def test_config_rollback_requires_firewall_rollback_first(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy.os, "geteuid", lambda: 0)
    state = tmp_path / "var/lib/focusguard/config-deployment-state.json"
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text('{"files":[]}')
    firewall_state = tmp_path / "var/lib/focusguard/firewall-state.json"
    firewall_state.write_text('{"family":"inet","table":"focusguard"}')
    with pytest.raises(RuntimeError, match="roll back the active FocusGuard firewall"):
        deploy.rollback_reviewed_configs(root=tmp_path)


def test_config_install_requires_firewall_rollback_first(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy.os, "geteuid", lambda: 0)
    state = tmp_path / "var/lib/focusguard/firewall-state.json"
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text('{"family":"inet","table":"focusguard"}')
    with pytest.raises(RuntimeError, match="roll back the active FocusGuard firewall"):
        deploy.install_reviewed_configs(
            Policy(categories={"adult": {"adult.example"}}), root=tmp_path
        )
