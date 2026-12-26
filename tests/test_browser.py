from focusguard.browser import firefox_policy, chromium_policy, render_policy

def test_firefox_policy_locks_doh_off():
    policy = firefox_policy()["policies"]
    assert policy["DNSOverHTTPS"] == {"Enabled": False, "Locked": True}
    assert policy["Preferences"]["network.trr.mode"]["Value"] == 5

def test_chromium_policy_disables_doh_and_quic():
    policy = chromium_policy()
    assert policy["DnsOverHttpsMode"] == "off"
    assert policy["BuiltInDnsClientEnabled"] is False
    assert policy["QuicAllowed"] is False

def test_policy_json_is_valid():
    import json
    assert json.loads(render_policy(chromium_policy()))["DnsOverHttpsMode"] == "off"
