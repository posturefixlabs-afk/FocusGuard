"""Generate managed enterprise policies for common Linux browsers."""
from __future__ import annotations
import json

def firefox_policy() -> dict:
    # DNSOverHTTPS is disabled by policy. This is defense-in-depth, not a
    # substitute for network-level controls or protection against portable builds.
    return {"policies": {
        "DNSOverHTTPS": {"Enabled": False, "Locked": True},
        "DisableFirefoxStudies": True,
        "DisableTelemetry": True,
        "Preferences": {
            "network.trr.mode": {"Value": 5, "Status": "locked"},
        },
    }}

def chromium_policy() -> dict:
    return {
        "DnsOverHttpsMode": "off",
        "DnsOverHttpsTemplates": "",
        "BuiltInDnsClientEnabled": False,
        "QuicAllowed": False,
    }

def render_policy(policy: dict) -> str:
    if not isinstance(policy, dict):
        raise ValueError("browser policy must be an object")
    return json.dumps(policy, indent=2, sort_keys=True) + "\n"
