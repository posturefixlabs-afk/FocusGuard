"""Render a local dnsmasq filtering configuration without side effects."""
from __future__ import annotations
import ipaddress
from .domains import normalize_domain

DEFAULT_UPSTREAMS = ("1.1.1.1", "1.0.0.1")

def render_dnsmasq_config(domains: set[str], upstreams: tuple[str, ...] = DEFAULT_UPSTREAMS) -> str:
    if not isinstance(domains, (set, frozenset)):
        raise ValueError("domains must be a set")
    if not isinstance(upstreams, (tuple, list)) or not upstreams:
        raise ValueError("at least one upstream DNS server is required")
    servers = []
    for server in upstreams:
        if not isinstance(server, str):
            raise ValueError("upstream DNS addresses must be strings")
        try:
            servers.append(str(ipaddress.ip_address(server)))
        except ValueError as exc:
            raise ValueError(f"invalid upstream DNS address: {server!r}") from exc
    normalized = sorted({normalize_domain(domain) for domain in domains})
    lines = [
        "# Managed by FocusGuard. Changes inside this file may be replaced.",
        "no-resolv", "no-hosts", "bind-interfaces",
        "listen-address=127.0.0.1", "listen-address=::1",
        "cache-size=10000", "domain-needed", "bogus-priv",
        "stop-dns-rebind",
    ]
    lines.extend(f"server={server}" for server in servers)
    for domain in normalized:
        lines.extend((f"address=/{domain}/0.0.0.0", f"address=/{domain}/::"))
    return "\n".join(lines) + "\n"

def render_resolver_config(upstream: str = "1.1.1.1") -> str:
    """Compatibility helper for rendering one validated upstream."""
    try:
        address = str(ipaddress.ip_address(upstream))
    except (ValueError, TypeError) as exc:
        raise ValueError("upstream must be a valid IP address") from exc
    return f"server={address}\\n"
