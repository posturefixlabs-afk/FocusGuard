import pytest
from focusguard.firewall import render_nftables_rules, validate_nftables_rules

def test_dns_rules_restrict_external_plain_dns():
    rules = render_nftables_rules()
    validate_nftables_rules(rules)
    assert 'udp dport 53 reject' in rules
    assert 'tcp dport 53 reject' in rules

def test_firewall_rejects_missing_dns_rules():
    with pytest.raises(ValueError):
        validate_nftables_rules("table inet focusguard {}")


from subprocess import CompletedProcess

import pytest

import focusguard.firewall as firewall


def test_firewall_blocks_dns_and_dot_doq_but_not_loopback():
    rules = firewall.render_nftables_rules()
    assert "udp dport 53 reject" in rules
    assert "tcp dport 53 reject" in rules
    assert "udp dport 853 reject" in rules
    assert "tcp dport 853 reject" in rules
    assert "oifname != \"lo\"" in rules


def test_activate_firewall_validates_applies_and_records_state(tmp_path, monkeypatch):
    monkeypatch.setattr(firewall.os, "geteuid", lambda: 0)
    monkeypatch.setattr(firewall.shutil, "which", lambda name: "/usr/sbin/nft")
    rules = tmp_path / "firewall.nft"
    rules.write_text(firewall.render_nftables_rules())
    state = tmp_path / "state.json"
    calls = []

    def runner(args, **kwargs):
        calls.append(args)
        if args[:3] == ["nft", "list", "table"]:
            return CompletedProcess(args, 0 if len([c for c in calls if c[:3] == ["nft", "list", "table"]]) > 1 else 1, "table inet focusguard" if len([c for c in calls if c[:3] == ["nft", "list", "table"]]) > 1 else "", "")
        return CompletedProcess(args, 0, "", "")

    firewall.activate_firewall(rules_path=rules, state_path=state, runner=runner)
    assert state.exists()
    assert ["nft", "-c", "-f", str(rules)] in calls
    assert ["nft", "-f", str(rules)] in calls


def test_activate_refuses_existing_foreign_table(tmp_path, monkeypatch):
    monkeypatch.setattr(firewall.os, "geteuid", lambda: 0)
    monkeypatch.setattr(firewall.shutil, "which", lambda name: "/usr/sbin/nft")
    rules = tmp_path / "firewall.nft"
    rules.write_text(firewall.render_nftables_rules())
    def runner(args, **kwargs):
        return CompletedProcess(args, 0, "table inet focusguard", "")
    with pytest.raises(RuntimeError, match="already exists"):
        firewall.activate_firewall(rules_path=rules, state_path=tmp_path / "state", runner=runner)


def test_rollback_firewall_deletes_only_managed_table(tmp_path, monkeypatch):
    monkeypatch.setattr(firewall.os, "geteuid", lambda: 0)
    state = tmp_path / "state.json"
    state.write_text('{"family":"inet","table":"focusguard"}')
    calls = []
    def runner(args, **kwargs):
        calls.append(args)
        return CompletedProcess(args, 0, "", "")
    firewall.rollback_firewall(state_path=state, runner=runner)
    assert calls == [["nft", "delete", "table", "inet", "focusguard"]]
    assert not state.exists()
