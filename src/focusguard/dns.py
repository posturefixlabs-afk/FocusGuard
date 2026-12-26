"""Render and validate a local dnsmasq filtering configuration.

The renderer is side-effect free. Installation and service activation are
performed separately by the privileged installer after explicit confirmation.
"""
from __future__ import annotations

from .domains import normalize_domain

DNSMASQ_HEADER = """# Managed by FocusGuard. Changes inside this file may be replaced.
no-resolv
no-hosts
bind-interfaces
listen-address=127.0.0.1
listen-address=::1
cache-size=10000
domain-needed
bogus-priv
stop-dns-rebind
"""

def render_dnsmasq_config(domains: set[str]) -> str:
    if not isinstance(domains, (set, frozenset)):
        raise ValueError("domains must be a set")
    normalized = sorted({normalize_domain(domain) for domain in domains})
    lines = [DNSMASQ_HEADER.rstrip()]
    for domain in normalized:
        lines.append(f"address=/{domain}/0.0.0.0")
        lines.append(f"address=/{domain}/::")
    return "\n".join(lines) + "\n"

def render_resolver_config(upstream: str = "1.1.1.1") -> str:
    """Return an explicit upstream setting; caller must review provider choice."""
    if not isinstance(upstream, str) or not upstream.strip() or any(c in upstream for c in "\r\n#"):
        raise ValueError("upstream resolver must be a single non-empty address")
    return f"server={upstream.strip()}\n"
