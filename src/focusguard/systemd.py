"""Systemd unit rendering for FocusGuard's local DNS service."""
from __future__ import annotations

def dnsmasq_dropin() -> str:
    return """[Unit]
Description=FocusGuard local DNS filtering dependency
After=network-online.target
Wants=network-online.target

[Service]
ExecStartPre=/usr/sbin/dnsmasq --test --conf-file=/etc/focusguard/dnsmasq.conf
"""
