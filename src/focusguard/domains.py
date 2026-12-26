"""Domain normalization and matching helpers."""

from __future__ import annotations
import ipaddress
import re

_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(value: str) -> str:
    """Return a canonical hostname, rejecting URLs, paths, IPs and invalid names."""
    if not isinstance(value, str):
        raise ValueError("domain must be text")
    candidate = value.strip().lower().rstrip(".")
    if not candidate or "://" in candidate or "/" in candidate or ":" in candidate:
        raise ValueError(f"not a plain domain: {value!r}")
    try:
        ipaddress.ip_address(candidate.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses are not domain names")
    try:
        candidate = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid internationalized domain: {value!r}") from exc
    if len(candidate) > 253:
        raise ValueError("domain is too long")
    labels = candidate.split(".")
    if len(labels) < 2 or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
        raise ValueError(f"invalid domain: {value!r}")
    return candidate


def domain_matches(hostname: str, blocked_domain: str) -> bool:
    """Match a domain and all subdomains, without suffix false positives."""
    host = normalize_domain(hostname)
    blocked = normalize_domain(blocked_domain)
    return host == blocked or host.endswith("." + blocked)


def parse_domain_lines(content: str) -> set[str]:
    """Parse plain-domain or hosts-file lists; ignore comments and local mappings."""
    domains: set[str] = set()
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        candidates = fields[1:] if len(fields) > 1 else fields
        for candidate in candidates:
            try:
                domains.add(normalize_domain(candidate))
            except ValueError:
                continue
    return domains
