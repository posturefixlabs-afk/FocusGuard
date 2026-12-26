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
