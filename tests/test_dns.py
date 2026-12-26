import pytest
from focusguard.dns import render_dnsmasq_config, render_resolver_config

def test_dnsmasq_config_is_deterministic_and_blocks_subdomains():
    text = render_dnsmasq_config({"example.com", "bad.example"})
    assert text.index("address=/bad.example/#") < text.index("address=/example.com/#")
    assert "address=/example.com/#" in text
    assert "user=dnsmasq" in text
    assert "address=/example.com/0.0.0.0" not in text

def test_dnsmasq_rejects_invalid_domains():
    with pytest.raises(ValueError):
        render_dnsmasq_config({"https://example.com"})

def test_resolver_config_ends_with_real_newline():
    rendered = render_resolver_config("1.1.1.1")
    assert rendered == "server=1.1.1.1\n"

def test_upstream_rejects_newline_injection():
    with pytest.raises(ValueError):
        render_resolver_config("1.1.1.1\nconf-file=/tmp/evil")
