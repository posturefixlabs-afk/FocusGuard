"""Integrity-checked parsing for externally sourced domain blocklists.

This module does not download feeds or trust remote metadata. Callers must obtain
the expected SHA-256 digest through a separately trusted review/update process.
"""

from __future__ import annotations

import hashlib
import re

from .domains import parse_domain_lines

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DEFAULT_MAX_FEED_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_DOMAINS = 1_000_000


def parse_verified_feed(
    content: bytes,
    expected_sha256: str,
    *,
    max_bytes: int = DEFAULT_MAX_FEED_BYTES,
    max_domains: int = DEFAULT_MAX_DOMAINS,
) -> set[str]:
    """Verify exact feed bytes, decode UTF-8, and return normalized domains.

    A digest only provides integrity when the expected value itself comes from
    a trusted source. This function intentionally performs no network access.
    """
    if not isinstance(content, bytes):
        raise ValueError("feed content must be bytes")
    if not isinstance(expected_sha256, str) or not _SHA256_RE.fullmatch(expected_sha256):
        raise ValueError("expected_sha256 must be a 64-character hexadecimal SHA-256 digest")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if not isinstance(max_domains, int) or isinstance(max_domains, bool) or max_domains <= 0:
        raise ValueError("max_domains must be a positive integer")
    if len(content) > max_bytes:
        raise ValueError(f"feed exceeds the {max_bytes}-byte size limit")

    actual_sha256 = hashlib.sha256(content).hexdigest()
    if actual_sha256.lower() != expected_sha256.lower():
        raise ValueError("feed SHA-256 does not match the reviewed digest")

    try:
        text = content.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("feed is not valid UTF-8") from exc

    domains = parse_domain_lines(text)
    if not domains:
        raise ValueError("feed contains no valid domains")
    if len(domains) > max_domains:
        raise ValueError(f"feed contains more than the {max_domains}-domain limit")
    return domains
