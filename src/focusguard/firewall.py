"""Render nftables defense-in-depth rules for conventional DNS bypasses.

These rules are intentionally not applied automatically. They block outbound
DNS over TCP/UDP 53 except loopback; they do not comprehensively block DoH,
DoT, VPNs, proxies, IPv6 tunnels, or arbitrary encrypted transports.
"""
from __future__ import annotations

def render_nftables_rules() -> str:
    return """# FocusGuard managed rules; review before installation.
table inet focusguard {
  chain output {
    type filter hook output priority 0; policy accept;
    oifname != "lo" udp dport 53 reject
    oifname != "lo" tcp dport 53 reject
  }
}
"""

def validate_nftables_rules(text: str) -> None:
    if not isinstance(text, str) or "table inet focusguard" not in text:
        raise ValueError("missing FocusGuard nftables table")
    if text.count("{") != text.count("}"):
        raise ValueError("unbalanced nftables braces")
    if "dport 53" not in text:
        raise ValueError("DNS restrictions are missing")
