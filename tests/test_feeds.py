import hashlib

import pytest

from focusguard.feeds import parse_verified_feed


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def test_verified_plain_domain_feed_is_normalized():
    content = b"# reviewed feed\nEXAMPLE.COM.\nsub.example.com\n"
    assert parse_verified_feed(content, digest(content)) == {
        "example.com",
        "sub.example.com",
    }


def test_verified_hosts_feed_extracts_hostnames():
    content = b"0.0.0.0 example.com www.example.com\n:: tracker.example\n"
    assert parse_verified_feed(content, digest(content)) == {
        "example.com",
        "www.example.com",
        "tracker.example",
    }


def test_feed_digest_mismatch_is_rejected():
    content = b"example.com\n"
    with pytest.raises(ValueError, match="SHA-256"):
        parse_verified_feed(content, "0" * 64)


def test_invalid_digest_is_rejected():
    with pytest.raises(ValueError, match="64-character"):
        parse_verified_feed(b"example.com\n", "not-a-digest")


def test_feed_size_limit_is_enforced():
    content = b"example.com\n"
    with pytest.raises(ValueError, match="size limit"):
        parse_verified_feed(content, digest(content), max_bytes=2)


def test_invalid_utf8_is_rejected():
    content = b"example.com\n\xff"
    with pytest.raises(ValueError, match="UTF-8"):
        parse_verified_feed(content, digest(content))


def test_empty_feed_is_rejected():
    content = b"# no domains here\n"
    with pytest.raises(ValueError, match="no valid domains"):
        parse_verified_feed(content, digest(content))


def test_domain_count_limit_is_enforced():
    content = b"one.example\ntwo.example\n"
    with pytest.raises(ValueError, match="domain limit"):
        parse_verified_feed(content, digest(content), max_domains=1)


@pytest.mark.parametrize("kwargs", [{"max_bytes": 0}, {"max_domains": 0}, {"max_bytes": True}])
def test_invalid_limits_are_rejected(kwargs):
    content = b"example.com\n"
    with pytest.raises(ValueError):
        parse_verified_feed(content, digest(content), **kwargs)
