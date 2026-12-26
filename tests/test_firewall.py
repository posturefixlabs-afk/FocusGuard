import pytest
from subprocess import CompletedProcess

import focusguard.firewall as firewall


def test_dns_rules_block_plain_dns_and_dot_doq_but_allow_loopback():
    rules = firewall.render_nftables_rules()
    firewall.validate_nftables_rules(rules)
    assert "meta skuid dnsmasq udp dport 53 accept" in rules
    assert "meta skuid dnsmasq tcp dport 53 accept" in rules
    assert "udp dport 53 reject" in rules
    assert "tcp dport 53 reject" in rules
    assert "udp dport 853 reject" in rules
    assert "tcp dport 853 reject" in rules
    assert 'oifname != "lo"' in rules


def test_firewall_rejects_missing_dns_rules():
    with pytest.raises(ValueError):
        firewall.validate_nftables_rules("table inet focusguard {}")


def test_firewall_service_is_boot_persistent_and_limited():
    unit = firewall.render_firewall_service("/usr/sbin/nft", firewall.RULES_PATH)
    assert "WantedBy=multi-user.target" in unit
    assert "ExecStart=/usr/sbin/nft -f" in unit
    assert "CapabilityBoundingSet=CAP_NET_ADMIN" in unit
    assert "NoNewPrivileges=true" in unit


def test_activate_firewall_validates_enables_and_records_state(tmp_path, monkeypatch):
    monkeypatch.setattr(firewall.os, "geteuid", lambda: 0)
    monkeypatch.setattr(firewall.shutil, "which", lambda name: "/usr/sbin/nft")
    monkeypatch.setattr(firewall.pwd, "getpwnam", lambda name: type("Account", (), {"pw_uid": 108})())
    monkeypatch.setattr(firewall, "_dnsmasq_process_running", lambda uid: True)
    rules = tmp_path / "firewall.nft"
    rules.write_text(firewall.render_nftables_rules())
    state = tmp_path / "state.json"
    service = tmp_path / "focusguard-firewall.service"
    backup = tmp_path / "firewall-service.original"
    calls = []
    active = False

    def runner(args, **kwargs):
        nonlocal active
        calls.append(args)
        if args[:3] == ["nft", "list", "table"]:
            return CompletedProcess(args, 0 if active else 1,
                                     "table inet focusguard" if active else "", "")
        if args[:3] == ["systemctl", "enable", "--now"]:
            active = True
        return CompletedProcess(args, 0, "", "")

    firewall.activate_firewall(
        rules_path=rules, state_path=state, service_path=service,
        backup_path=backup, runner=runner,
    )
    assert state.exists()
    assert service.exists()
    assert "Managed by FocusGuard" in service.read_text()
    assert "meta skuid dnsmasq udp dport 53 accept" in rules.read_text()
    assert ["nft", "-c", "-f", str(rules)] in calls
    assert ["systemctl", "enable", "--now", "focusguard-firewall.service"] in calls


def test_activate_refuses_existing_table(tmp_path, monkeypatch):
    monkeypatch.setattr(firewall.os, "geteuid", lambda: 0)
    monkeypatch.setattr(firewall.shutil, "which", lambda name: "/usr/sbin/nft")
    rules = tmp_path / "firewall.nft"
    rules.write_text(firewall.render_nftables_rules())
    def runner(args, **kwargs):
        return CompletedProcess(args, 0, "table inet focusguard", "")
    with pytest.raises(RuntimeError, match="already exists"):
        firewall.activate_firewall(
            rules_path=rules, state_path=tmp_path / "state",
            service_path=tmp_path / "service", runner=runner,
        )


def test_activate_refuses_unmanaged_service_file(tmp_path, monkeypatch):
    monkeypatch.setattr(firewall.os, "geteuid", lambda: 0)
    monkeypatch.setattr(firewall.shutil, "which", lambda name: "/usr/sbin/nft")
    rules = tmp_path / "firewall.nft"
    rules.write_text(firewall.render_nftables_rules())
    service = tmp_path / "service"
    service.write_text("other service")
    with pytest.raises(RuntimeError, match="unmanaged"):
        firewall.activate_firewall(
            rules_path=rules, state_path=tmp_path / "state",
            service_path=service, runner=lambda *a, **k: CompletedProcess(a, 1, "", ""),
        )
    assert service.read_text() == "other service"


def test_rollback_firewall_disables_service_and_removes_managed_table(tmp_path, monkeypatch):
    monkeypatch.setattr(firewall.os, "geteuid", lambda: 0)
    state = tmp_path / "state.json"
    service = tmp_path / "focusguard-firewall.service"
    backup = tmp_path / "firewall-service.original"
    service.write_text("# Managed by FocusGuard.\nunit\n")
    state.write_text(__import__("json").dumps({
        "family": "inet", "table": "focusguard",
        "service_path": str(service), "backup_path": str(backup),
        "service_existed": False,
    }))
    calls = []
    active = True
    def runner(args, **kwargs):
        nonlocal active
        calls.append(args)
        if args[:3] == ["systemctl", "disable", "--now"]:
            active = False
        if args[:3] == ["nft", "list", "table"]:
            return CompletedProcess(args, 0 if active else 1, "", "")
        return CompletedProcess(args, 0, "", "")
    firewall.rollback_firewall(
        state_path=state, service_path=service, backup_path=backup, runner=runner
    )
    assert ["systemctl", "disable", "--now", "focusguard-firewall.service"] in calls
    assert not service.exists()
    assert not state.exists()


def test_firewall_refuses_when_dnsmasq_is_not_running_as_service_user(tmp_path, monkeypatch):
    monkeypatch.setattr(firewall.os, "geteuid", lambda: 0)
    monkeypatch.setattr(firewall.shutil, "which", lambda name: "/usr/sbin/nft")
    monkeypatch.setattr(firewall.pwd, "getpwnam", lambda name: type("Account", (), {"pw_uid": 108})())
    monkeypatch.setattr(firewall, "_dnsmasq_process_running", lambda uid: False)
    rules = tmp_path / "firewall.nft"
    rules.write_text(firewall.render_nftables_rules())
    calls = []
    def runner(args, **kwargs):
        calls.append(args)
        return CompletedProcess(args, 1, "", "")
    with pytest.raises(RuntimeError, match="must be running as the dnsmasq system account"):
        firewall.activate_firewall(
            rules_path=rules, state_path=tmp_path / "state",
            service_path=tmp_path / "service", runner=runner,
        )
    assert calls == [["nft", "list", "table", "inet", "focusguard"]]
    assert not (tmp_path / "service").exists()
